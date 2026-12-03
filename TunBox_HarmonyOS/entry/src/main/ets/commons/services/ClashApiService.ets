/**
 * Clash RESTful API 客户端
 * 移植自 upstream: packages/tunbox_shared/lib/services/clash_service_base.dart
 *                clash_service_latency_support.dart
 *                clash_service_data_plane_support.dart
 * 对应 Android 端 MihomoApiWaiter / MihomoApiHealthProbe / MihomoProxySelection 的职责。
 */
import { http } from '@kit.NetworkKit';
import { util } from '@kit.ArkTS';
import { AppLogger } from '../utils/AppLogger';
import { LatencyPolicy } from './LatencyState';
import {
  LatencyProbe as CoreLatencyProbe,
  LatencyKernelEndpoint,
  LatencyHttpReply,
  LatencyHttpTransport
} from '../latency/LatencyProbe';
import { LatencyDnsVerdict } from '../latency/LatencyDnsVerdict';
// 失败分类表与结果类型住在**零 import** 的 LatencyKinds.ets（单一真源；
// services 侧只值依赖零 import 模块 ⇒ Node 行为闸门的扁平暂存沙箱能跑）。
import { LatencyProbeKind, LatencyProbeResult } from '../latency/LatencyKinds';

const TAG = 'ClashApiService';
/** 钉选收敛窗口：内核冷启动时 GET /proxies 的表可能还没把 provider 节点/组列全，
 *  首个 PUT 可能 400 —— 在窗口内重试到表收敛，而不是把瞬态当永久失败。 */
const SELECT_CONVERGE_TIMEOUT_MS: number = 3000;
const SELECT_CONVERGE_INTERVAL_MS: number = 400;
/** 内核 /proxies 里属于「策略组」而不是「节点」的 type（内核真相兜底要用）。 */
const GROUP_TYPES: string[] = ['Selector', 'URLTest', 'Fallback', 'LoadBalance', 'Smart', 'Relay'];

/** 钉选链上的一跳：组名 + 组类型（只有 type=Selector 允许 PUT）。 */
export class SelectionHop {
  name: string;
  type: string;

  constructor(name: string, type: string) {
    this.name = name;
    this.type = type;
  }
}

/** 内核里一个策略组的当前状态（唯一事实源，供「主组 → 当前出口」使用）。 */
export class KernelGroupSelection {
  dynamic: boolean = false;
  /** 实际采用的组名（指定组不存在时回退 GLOBAL / 首个 Selector）。 */
  group: string = '';
  /** 该组当前选中的条目名（可能是节点，也可能是子组）。 */
  now: string = '';
  /** now 是否为「可直接作为出口的叶子节点」。 */
  nowIsLeaf: boolean = false;
  /** 组的全部成员（含子组/信息条目）。 */
  members: string[] = [];
  /** 只含真实叶子节点（排除子组与「剩余流量/到期」信息条目）。 */
  leafMembers: string[] = [];
}

export interface LatencyResult {
  nodeName: string;
  delayMs: number; // -1 = 超时/失败
}

export interface TrafficSnapshot {
  uploadBytes: number;
  downloadBytes: number;
  uploadSpeed: number;
  downloadSpeed: number;
}

/**
 * 单条活动连接（GET /connections 的 connections[] 条目，实时连接面板数据源）。
 * 字段刻意收敛为 UI 展示所需的最小集合；up/down 是该连接的累计字节（非速率）。
 */
export class ConnectionEntry {
  /** 内核侧连接唯一 ID（DELETE /connections/{id} 用） */
  id: string = '';
  /** 上行累计字节 */
  upload: number = 0;
  /** 下行累计字节 */
  download: number = 0;
  /** 建立时间（epoch ms；内核缺 start 字段时为 0） */
  startMs: number = 0;
  /** 规则链：如 ["DOMAIN-SUFFIX,google.com,PROXY","PROXY"] */
  chains: string[] = [];
  /** 出站链里的最终出口节点名（与已知节点求交取末个命中；不保证存在） */
  outbound: string = '';
  /** 目标 host:port（metadata.host 优先，缺省退 destinationIP） */
  host: string = '';
  /** 目标端口 */
  port: number = 0;
  /** 传输层：tcp / udp */
  network: string = '';
  /** 命中的规则原文（chains 首项），空表示无规则（如 DIRECT 直连） */
  rule: string = '';
}


/**
 * 测速传输层适配：把 ClashApiService 的**在途登记 / 取消**语义接到
 * 测速内核的「一次 GET、给一个回复」抽象上。
 *
 * 为什么不直接用内核自带的 `ArkHttpTransport`：
 * 那个实现不登记在途表 => 用户取消 / 新批次抢占时，客户端侧的 http 句柄
 * 不会被 destroy => 旧批次继续占着 127.0.0.1 的连接（真机：同 host 连接池 ≈ 8，
 * 旧批次不放手 => 新批次排队 => 假超时）。这里保留 `inflight` 登记语义。
 */
class ClashApiDelayTransport implements LatencyHttpTransport {
  private readonly owner: ClashApiService;

  constructor(owner: ClashApiService) {
    this.owner = owner;
  }

  async get(url: string, headers: Record<string, string>, timeoutMs: number): Promise<LatencyHttpReply> {
    const reply = new LatencyHttpReply();
    const req = http.createHttp();
    this.owner.trackInflight(req);
    try {
      const resp = await req.request(url, {
        method: http.RequestMethod.GET,
        header: headers,
        connectTimeout: timeoutMs,
        readTimeout: timeoutMs,
        usingCache: false,
        usingProxy: false
      });
      reply.responseCode = resp.responseCode;
      if (typeof resp.result === 'string') {
        reply.body = resp.result as string;
      } else if (resp.result instanceof ArrayBuffer) {
        reply.body = util.TextDecoder.create('utf-8').decodeToString(new Uint8Array(resp.result));
      }
      return reply;
    } finally {
      this.owner.untrackInflight(req);
      req.destroy();
    }
  }
}


/**
 * 组测速（`GET /group/{name}/delay`）的结构化结果。
 *
 * 为什么需要它（根因 T5，方案 C10）：内核在**全部成员失败**时返回 **504**
 * （body `get delay: all proxies timeout`）—— 那是「节点全不通、**通道正常**」。
 * 旧接口对**任何非 200 一律 return null**，调用方只能判定「内核不可用」，
 * 于是「所有节点都不通」与「内核挂了」在 UI 上完全无法区分
 * （用户报障原文：要么测速全部失败，要么启动代理失败）。
 *
 * ## 对外契约（供 UI 侧接入）
 *
 * | 情况 | ok | allTimedOut | failKind | 说明 |
 * |---|---|---|---|---|
 * | 200 且有成功节点 | true | false | '' | `delays` 只含 delay>0 的成员 |
 * | 200 但无一成员成功 | true | false | '' | `delays` 为空 = 本轮没测到任何节点 |
 * | **504**（全部成员超时） | **false** | **true** | TIMEOUT | **通道正常**，只是节点全不通 |
 * | 401 / 403 | false | false | CORE_NOT_READY | secret 错配 = 通道不可用 |
 * | 404 | false | false | SWITCH_FAILED | 内核里没有这个组 |
 * | 503 | false | false | TIMEOUT | 单节点拨号失败语义 |
 * | 其它非 200 | false | false | NETWORK_UNREACHABLE | |
 * | 传输异常 | false | false | CORE_NOT_READY | 本机没拿到 HTTP 响应 = 通道不可用 |
 *
 * ⚠ **本方法不抛异常**：所有失败都用返回值表达（`failKind` + `detail`）。
 */
export class GroupLatencyResult {
  /** 是否拿到**可用**响应（= 有成功节点）。注意：504 是「不可用但通道正常」→ false。 */
  ok: boolean = false;
  /** 成功节点的延迟（只含 delay > 0 的成员） */
  delays: Map<string, number> = new Map<string, number>();
  /** HTTP 状态码（0 = 传输层失败，没有拿到响应） */
  httpCode: number = 0;
  /** 失败分类（LatencyProbeKind.*；空串 = 无失败） */
  failKind: string = '';
  /** 脱敏诊断信息（绝不包含 secret / 订阅地址 / 节点口令） */
  detail: string = '';
  /** 504 = 全部成员超时（**通道正常**，节点全不通） */
  allTimedOut: boolean = false;
}

/**
 * controller 真实可用性探测结果。
 *
 * 「内核就绪」必须是四者一致：进程存活 + endpoint 端口正确 + secret 一致 +
 * 一次真实 GET /version 返回 200。仅凭进程内状态机的 ACTIVE 布尔量会把
 * 「内核已死 / 被别的 secret 覆盖」误判为就绪。
 */
export class ControllerProbe {
  /** 被探测的 endpoint 端口 */
  port: number = 0;
  /** 当前 endpoint 是否配置了 secret */
  secretConfigured: boolean = false;
  /** 是否收到 HTTP 响应（进程存活） */
  reachable: boolean = false;
  /** HTTP 状态码（0 = 无响应） */
  httpCode: number = 0;
  /** secret 是否被内核接受（200 才算） */
  secretAccepted: boolean = false;
  /** 脱敏诊断信息 */
  detail: string = '';
}

export class ClashApiService {
  /** 上一次观察到的自动选路出口（Smart 的 per-site 摘要），用于触发出口 IP 重查。 */
  private static lastDynamicExit: string = '';
  static readonly GROUP_TYPES: string[] = GROUP_TYPES;
  private apiPort: number = 9090;
  private secret: string = '';
  private endpointRevision: number = 0;
  private proxyProviders: Map<string, string> = new Map<string, string>();

  /**
   * 在途延迟测试请求集合。
   * 批量测速会同时挂起 N 路 /proxies/{name}/delay；页面退出或新批次开始时若只靠
   * 逻辑标志位，内核侧这些出站连接仍会跑到各自超时（最长 2.5~5s）继续占用通道，
   * 表现为「旧批次和新批次抢通道、整体变慢」。cancelInflight() 直接 destroy 掉
   * 在途请求，通道立刻释放。
   */
  private inflight: Set<http.HttpRequest> = new Set<http.HttpRequest>();

  /** 登记一个在途测速请求（取消时统一 destroy） */
  trackInflight(req: http.HttpRequest): void {
    this.inflight.add(req);
  }

  /** 注销一个已结束/已销毁的测速请求 */
  untrackInflight(req: http.HttpRequest): void {
    this.inflight.delete(req);
  }

  /** 中断所有在途延迟测试请求，返回被中断的数量（其余业务请求不受影响）。 */
  cancelInflight(): number {
    const n = this.inflight.size;
    for (const req of this.inflight) {
      try {
        req.destroy();
      } catch (e) {
        // 已结束的请求 destroy 抛错属正常
      }
    }
    this.inflight.clear();
    return n;
  }

  setEndpoint(port: number, secret: string): void {
    if (this.apiPort !== port || this.secret !== secret) {
      this.endpointRevision++;
      this.proxyProviders.clear();
    }
    this.apiPort = port;
    this.secret = secret;
  }

  /**
   * 废弃同名保留：provider 成员已同直测 /proxies（FlClash 无 provider 专属特例）。
   * 保留仅供既有调用点查询归属，测速路径不再用它选路由。
   */
  providerForProxy(name: string): string {
    return this.proxyProviders.get(name) ?? '';
  }

  /**
   * 当前 endpoint 端口。测速通道判定需要它来验证「端口 + secret 一致」，
   * 不能只看进程内状态机的 ACTIVE。
   */
  currentPort(): number {
    return this.apiPort;
  }

  /** 当前 endpoint secret（仅用于一致性比对，不得写入日志） */
  currentSecret(): string {
    return this.secret;
  }

  /** 当前 endpoint 是否与给定 secret 完全一致（测速内核通道一致性判据） */
  hasSecret(secret: string): boolean {
    return secret.length > 0 && this.secret === secret;
  }

  private baseUrl(): string {
    return `http://127.0.0.1:${this.apiPort}`;
  }

  /** 内核 REST 基址（供 FlClash 等价测速引擎直连，`TunBoxDelay` 需要裸 baseUrl）。 */
  endpointBase(): string {
    return this.baseUrl();
  }

  /** controller secret（可能为空串 = 无鉴权）。 */
  endpointSecret(): string {
    return this.secret;
  }

  private authHeader(): Record<string, string> {
    const h: Record<string, string> = {};
    if (this.secret.length > 0) {
      h['Authorization'] = `Bearer ${this.secret}`;
    }
    return h;
  }

  private errText(e: Object): string {
    return AppLogger.errText(e);
  }

  /** 等待 API 就绪（对应 MihomoApiWaiter），超时返回 false */
  async waitReady(timeoutMs: number, intervalMs: number = 150): Promise<boolean> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      if (await this.healthProbe()) {
        return true;
      }
      await ClashApiService.sleep(intervalMs);
    }
    return false;
  }

  /**
   * 内核内存占用（GET /memory，mihomo 实验端点，返回 `inuse` 字节数）。
   *
   * 数据页「内存占用」卡片的数据源（对齐 ClashPlus `CoreController::getMemory`：
   * 该值由内核 FFI 直接给，鸿蒙侧等价物就是这条 REST 端点）。
   * 端点不可用 / 未连接 / 内核版本不带该路由时返回 -1，由 UI 显示「--」而不是 0。
   */
  async fetchMemoryInuse(): Promise<number> {
    const req = http.createHttp();
    try {
      const resp = await req.request(`${this.baseUrl()}/memory`, {
        method: http.RequestMethod.GET,
        header: this.authHeader(),
        connectTimeout: 3000,
        readTimeout: 3000,
        usingCache: false,
        usingProxy: false
      });
      const body: string = typeof resp.result === 'string' ? resp.result as string : '';
      if (resp.responseCode !== 200) {
        // 401 = secret 与内核不一致；404 = 该内核没有 /memory 路由；0/负数 = 连接失败
        AppLogger.warn(TAG, `memory endpoint http=${resp.responseCode} body=${body.substring(0, 120)}`);
        return -1;
      }
      if (body.length === 0) {
        AppLogger.warn(TAG, 'memory endpoint returned empty body');
        return -1;
      }
      const json: Record<string, Object> = JSON.parse(body) as Record<string, Object>;
      // 不同内核版本的字段名不一致：mihomo 上游用 `inuse`，mihomo-smart 这版是 `memory`。
      // 两个都认，另外容忍字符串数字（部分分支把数值序列化成字符串）。
      const candidates: string[] = ['memory', 'inuse', 'inuseBytes', 'in_use'];
      for (let i = 0; i < candidates.length; i++) {
        const raw: Object | undefined = json[candidates[i]];
        if (typeof raw === 'number') {
          AppLogger.info(TAG, `memory inuse=${raw as number} (key=${candidates[i]})`);
          return raw as number;
        }
        if (typeof raw === 'string') {
          const parsed: number = Number(raw as string);
          if (Number.isFinite(parsed) && parsed > 0) {
            AppLogger.info(TAG, `memory inuse=${parsed} (key=${candidates[i]}, string)`);
            return parsed;
          }
        }
      }
      AppLogger.warn(TAG, `memory endpoint unknown payload: ${body.substring(0, 160)}`);
      return -1;
    } catch (e) {
      AppLogger.warn(TAG, `memory fetch failed: ${AppLogger.errText(e)}`);
      return -1;
    } finally {
      req.destroy();
    }
  }


  /** 健康探测（对应 MihomoApiHealthProbe）：GET /version */
  async healthProbe(): Promise<boolean> {
    const req = http.createHttp();
    try {
      const resp = await req.request(`${this.baseUrl()}/version`, {
        method: http.RequestMethod.GET,
        header: this.authHeader(),
        connectTimeout: 1500,
        readTimeout: 1500,
        usingCache: false,
        usingProxy: false
      });
      return resp.responseCode === 200;
    } catch (e) {
      return false;
    } finally {
      req.destroy();
    }
  }

  /** 切换选中节点。必须同时下发到 PROXY 组和 GLOBAL 组:
   *  mihomo 在 global(全局)模式下忽略具名 PROXY 组, 走隐式 GLOBAL 组; 若不设置
   *  GLOBAL, 它默认选 DIRECT → 全局模式下所有流量直连、被国内 DNS 污染打不开。
   *  (真机实证: 全局模式 GLOBAL now=DIRECT, youtube dial 假 IP 超时。)
   *
   *  2026-10-19 稳定性：返回值改为「PROXY 组钉选成功」——旧实现是
   *  `okProxy || okGlobal`，只要 GLOBAL 成功就算成功，于是规则模式下 PROXY 组
   *  没钉上也会返回 true，调用方以为选点已生效（真机表现为「连上了但走的是旧节点」）。
   *  GLOBAL 是**尽力而为**（部分配置不声明 GLOBAL 组，PUT 会 404，属正常）。
   *  失败时重试一次：内核刚起时首个 PUT 偶发 400/超时，重试即可收敛。
   */
  /** Resolve an exact member chain. Native SelectAble is implemented by Selector,
   * URLTest, Fallback and Smart (adapter/outboundgroup/util.go); let PUT decide.
   * LoadBalance has no Set method and cannot be pinned to a single member. */
  private selectionPath(table: Record<string, Object>, group: string, target: string,
    visited: string[] = []): SelectionHop[] {
    if (visited.includes(group) || visited.length > 32) { return []; }
    const entry = table[group] as Record<string, Object>;
    if (entry === undefined || entry === null || !Array.isArray(entry['all'])) { return []; }
    const type = entry['type'] as string;
    if (!['Selector', 'URLTest', 'Fallback', 'Smart'].includes(type)) { return []; }
    const members = entry['all'] as string[];
    if (members.includes(target)) { return [new SelectionHop(group, type)]; }
    const next = visited.concat([group]);
    for (const member of members) {
      const path = this.selectionPath(table, member, target, next);
      if (path.length > 0) { return [new SelectionHop(group, type)].concat(path); }
    }
    return [];
  }

  /**
   * 按组名直接钉选成员（FlClash `patchSelectGroup` 等价物）。
   *
   * 与 `selectNode` 的差别：**不改组结构推导**，只对这一组 PUT 一次，成员名可以是
   * 子策略组（模板类配置的用户选择就是「默认代理 → 香港自动」）。
   */
  async applyGroupSelection(groupName: string, member: string): Promise<boolean> {
    if (groupName.length === 0 || member.length === 0) { return false; }
    try {
      return await this.selectInGroup(groupName, member);
    } catch (e) {
      AppLogger.warn(TAG, `applyGroupSelection failed: ${groupName} -> ${member}: ${AppLogger.errText(e)}`);
      return false;
    }
  }

  /** Apply one explicit startup intent within its primary selector. Automatic
   * children keep their policy when selected as a group; a concrete leaf must
   * have a fully controllable selector path. Unrelated groups cannot prove it. */
  async selectNodeInGroup(groupName: string, nodeName: string,
    current: () => boolean = (): boolean => true,
    timeoutMs: number = SELECT_CONVERGE_TIMEOUT_MS): Promise<boolean> {
    if (groupName.length === 0 || nodeName.length === 0) { return false; }
    const revision = this.endpointRevision;
    const deadline = Date.now() + Math.max(0, Math.min(12000, timeoutMs));
    while (current() && revision === this.endpointRevision) {
      const json = await this.proxiesJson();
      if (!current() || revision !== this.endpointRevision) { return false; }
      if (json !== null) {
        try {
          const parsed = JSON.parse(json) as Record<string, Object>;
          const table = parsed['proxies'] as Record<string, Object>;
          const path: SelectionHop[] = table === undefined || table[nodeName] === undefined ? []
            : this.selectionPath(table, groupName, nodeName);
          let accepted = path.length > 0 || (groupName === nodeName && table !== undefined
            && table[nodeName] !== undefined);
          for (let i = path.length - 1; i >= 0 && accepted; i--) {
            if (!current() || revision !== this.endpointRevision) { return false; }
            const member = i + 1 < path.length ? path[i + 1].name : nodeName;
            accepted = await this.selectInGroup(path[i].name, member);
          }
          if (accepted) {
            const afterJson = await this.proxiesJson();
            if (!current() || revision !== this.endpointRevision) { return false; }
            if (afterJson !== null) {
              const after = (JSON.parse(afterJson) as Record<string, Object>)['proxies'] as Record<string, Object>;
              for (let i = 0; i < path.length; i++) {
                const entry = after[path[i].name] as Record<string, Object>;
                const member = i + 1 < path.length ? path[i + 1].name : nodeName;
                if (entry === undefined || entry['now'] !== member) { accepted = false; break; }
              }
              if (accepted) {
                const selected = await this.readKernelSelection(groupName);
                if (!current() || revision !== this.endpointRevision) { return false; }
                const exit = selected === null ? undefined : after[selected.now] as Record<string, Object>;
                if (selected !== null && selected.group === groupName && selected.dynamic) { return true; }
                if (selected !== null && selected.group === groupName && selected.nowIsLeaf
                  && exit !== undefined
                  && !['Compatible', 'Reject', 'RejectDrop', 'Pass', 'PassRule'].includes(exit['type'] as string)) { return true; }
              }
            }
          }
        } catch (e) {
          AppLogger.warn(TAG, `scoped selection failed: ${AppLogger.errText(e)}`);
        }
      }
      if (Date.now() >= deadline) { return false; }
      await new Promise<void>((resolve) => setTimeout((): void => resolve(), SELECT_CONVERGE_INTERVAL_MS));
    }
    return false;
  }

  /** Dynamic Smart needs at least one proxy exit in this catalog, not just a group or DIRECT. */
  private hasSmartCandidate(table: Record<string, Object>, name: string, visited: Set<string>): boolean {
    if (visited.has(name)) { return false; }
    visited.add(name);
    const entry = table[name] as Record<string, Object>;
    if (entry === undefined || entry === null) { return false; }
    const type = entry['type'];
    if (typeof type !== 'string' || type.length === 0) { return false; }
    if (!GROUP_TYPES.includes(type)) {
      return !['Direct', 'Compatible', 'Reject', 'RejectDrop', 'Pass', 'PassRule'].includes(type);
    }
    const members = entry['all'];
    return Array.isArray(members) && (members as string[]).some((member: string): boolean =>
      this.hasSmartCandidate(table, member, visited));
  }

  /** Resume native Smart policy; parent selection alone retains cached fixed pins.
   * Uses the existing unfixedProxy route, never deletes cache.db or other choices. */
  async selectSmartInGroup(groupName: string, smartName: string,
    current: () => boolean = (): boolean => true,
    timeoutMs: number = SELECT_CONVERGE_TIMEOUT_MS): Promise<boolean> {
    if (groupName.length === 0 || smartName.length === 0 || !current()) { return false; }
    const revision = this.endpointRevision;
    const deadline = Date.now() + Math.max(0, Math.min(12000, timeoutMs));
    const scopedCurrent = (): boolean => current() && revision === this.endpointRevision;
    try {
      const json = await this.proxiesJson();
      if (!scopedCurrent() || json === null) { return false; }
      const table = (JSON.parse(json) as Record<string, Object>)['proxies'] as Record<string, Object>;
      if (table === undefined || table === null) { return false; }
      const smart = table[smartName] as Record<string, Object>;
      if (smart === undefined || smart === null || smart['type'] !== 'Smart'
        || typeof smart['fixed'] !== 'string') { return false; }
      if (groupName !== smartName && this.selectionPath(table, groupName, smartName).length === 0) { return false; }
      if (smart['fixed'] !== '') {
        const remaining = deadline - Date.now();
        if (remaining <= 0 || !scopedCurrent()) { return false; }
        const req = http.createHttp();
        try {
          const response = await req.request(`${this.baseUrl()}/proxies/${encodeURIComponent(smartName)}`, {
            method: http.RequestMethod.DELETE,
            header: this.authHeader(),
            connectTimeout: Math.min(SELECT_CONVERGE_TIMEOUT_MS, remaining),
            readTimeout: Math.min(SELECT_CONVERGE_TIMEOUT_MS, remaining),
            usingCache: false,
            usingProxy: false
          });
          if (!scopedCurrent() || (response.responseCode !== 204 && response.responseCode !== 200)) { return false; }
        } finally { req.destroy(); }
        const clearedJson = await this.proxiesJson();
        if (!scopedCurrent() || clearedJson === null) { return false; }
        const clearedTable = (JSON.parse(clearedJson) as Record<string, Object>)['proxies'] as Record<string, Object>;
        const cleared = clearedTable === undefined || clearedTable === null ? undefined
          : clearedTable[smartName] as Record<string, Object>;
        if (cleared === undefined || cleared === null || cleared['type'] !== 'Smart' || cleared['fixed'] !== '') { return false; }
      }
      if (!scopedCurrent() || !await this.selectNodeInGroup(groupName, smartName, scopedCurrent,
        Math.max(0, deadline - Date.now())) || !scopedCurrent()) { return false; }
      // Verify the root path and Smart fixed state in the same authenticated snapshot.
      const finalJson = await this.proxiesJson();
      if (!scopedCurrent() || finalJson === null) { return false; }
      const finalTable = (JSON.parse(finalJson) as Record<string, Object>)['proxies'] as Record<string, Object>;
      if (finalTable === undefined || finalTable === null) { return false; }
      const finalSmart = finalTable[smartName] as Record<string, Object>;
      if (finalSmart === undefined || finalSmart === null || finalSmart['type'] !== 'Smart'
        || finalSmart['fixed'] !== '') { return false; }
      // Provider 刷新可能在两次回读之间移走候选；仅有 DIRECT 或组名不能证明 Smart 已可用。
      if (!this.hasSmartCandidate(finalTable, smartName, new Set<string>())) { return false; }
      const path = this.selectionPath(finalTable, groupName, smartName);
      if (groupName !== smartName && path.length === 0) { return false; }
      for (let i = 0; i < path.length; i++) {
        const entry = finalTable[path[i].name] as Record<string, Object>;
        const member = i + 1 < path.length ? path[i + 1].name : smartName;
        if (entry === undefined || entry['now'] !== member) { return false; }
      }
      return scopedCurrent();
    } catch (e) {
      AppLogger.warn(TAG, `restore Smart automatic selection failed: ${AppLogger.errText(e)}`);
      return false;
    }
  }

  /** Select only the active primary path; service groups retain their own policies. */
  async selectNode(nodeName: string, groupName: string = 'PROXY',
    current: () => boolean = (): boolean => true): Promise<boolean> {
    return this.selectNodeInGroup(groupName, nodeName, current);
  }

  /**
   * 读内核里某个策略组的**当前状态**（2026-10-27 架构收口：内核 = 唯一真源）。
   *
   * `profile.store-selected: true` 已开，且设备上 `cache.db` 持续写入 ⇒ mihomo 本来
   * 就把每个组的 `now` 持久化了。旧实现无视它，每次冷启动拿 `settings.preferredNodeName`
   * 去覆盖：换机场后那个名字属于旧订阅（真机为 `新加坡01aws`）→ 覆盖失败 → 134s 空转
   * → 「节点选择未生效」。改成 FlClash 口径后，正常路径**根本不需要 PUT**。
   */
  async readKernelSelection(groupName: string): Promise<KernelGroupSelection | null> {
    const json = await this.proxiesJson();
    if (json === null) { return null; }
    let table: Record<string, Object>;
    try {
      const root = JSON.parse(json) as Record<string, Object>;
      table = root['proxies'] as Record<string, Object>;
    } catch (e) {
      return null;
    }
    if (table === undefined || table === null) { return null; }
    const groupNames: Set<string> = new Set<string>();
    for (const key of Object.keys(table)) {
      const entry = table[key] as Record<string, Object>;
      if (entry === undefined || entry === null) { continue; }
      if (GROUP_TYPES.indexOf(entry['type'] as string) >= 0) { groupNames.add(key); }
    }
    const out = new KernelGroupSelection();
    let groupEntry: Record<string, Object> | undefined =
      groupName.length > 0 ? table[groupName] as Record<string, Object> : undefined;
    if (groupEntry !== undefined && groupEntry !== null) {
      out.group = groupName;
    } else {
      groupEntry = undefined;
      const globalEntry = table['GLOBAL'] as Record<string, Object>;
      if (globalEntry !== undefined && globalEntry !== null
        && (globalEntry['type'] as string) === 'Selector') {
        groupEntry = globalEntry;
        out.group = 'GLOBAL';
      } else {
        for (const key of Object.keys(table)) {
          const entry = table[key] as Record<string, Object>;
          if (entry === undefined || entry === null || (entry['type'] as string) !== 'Selector') {
            continue;
          }
          groupEntry = entry;
          out.group = key;
          break;
        }
      }
    }
    if (groupEntry === undefined || groupEntry === null) { return null; }
    const nowRaw = groupEntry['now'] as string;
    out.now = nowRaw === undefined || nowRaw === null ? '' : nowRaw;
    const all = groupEntry['all'] as string[];
    const collectLeaves = (name: string, visited: Set<string>): void => {
      if (visited.has(name)) { return; }
      visited.add(name);
      const entry = table[name] as Record<string, Object>;
      if (entry === undefined || entry === null) { return; }
      if (!groupNames.has(name)) {
        if (!name.startsWith('__') && name.indexOf('剩余') < 0 && name.indexOf('到期') < 0
          && !out.leafMembers.includes(name)) { out.leafMembers.push(name); }
        return;
      }
      if (Array.isArray(entry['all'])) {
        for (const member of entry['all'] as string[]) { collectLeaves(member, visited); }
      }
    };
    if (Array.isArray(all)) {
      for (const m of all) {
        if (m.length === 0) { continue; }
        out.members.push(m);
      }
      collectLeaves(out.group, new Set<string>());
    }
    // now may be a child group. Follow the selected chain, never an arbitrary
    // first leaf, so the home label and live exit describe the same route.
    const selectedPath: Set<string> = new Set<string>();
    if (groupEntry['type'] === 'Smart' && !out.members.includes(out.now)) { out.now = out.group; }
    while (groupNames.has(out.now) && !selectedPath.has(out.now)) {
      selectedPath.add(out.now);
      const child = table[out.now] as Record<string, Object>;
      const next = typeof child['now'] === 'string' ? child['now'] as string : '';
      if (child['type'] === 'Smart') {
        out.dynamic = this.hasSmartCandidate(table, out.now, new Set<string>());
        // Meow 的 Smart 组回报「最近一次真实拨号的成员」（per-site 自动选路没有
        // 单一固定出口，这是最真实的摘要）。它是本组成员时就是当前出口，
        // 主页/节点页据此显示，并用于触发出口 IP 重查。
        if (next.length > 0 && Array.isArray(child['all'])
          && (child['all'] as string[]).includes(next)) {
          out.now = next;
        }
        break;
      }
      out.now = next;
    }
    for (const leaf of out.leafMembers) {
      if (leaf === out.now) { out.nowIsLeaf = true; break; }
    }
    // Smart 自动选路换了出口 → 主页的出口 IP 必须重查，否则会停在旧节点
    //（真机：主页香港 / 数据页新加坡）。只在值真的变化时 bump，避免刷屏。
    if (out.dynamic && out.nowIsLeaf) {
      if (ClashApiService.lastDynamicExit.length > 0 && ClashApiService.lastDynamicExit !== out.now) {
        const ipRevision: number = AppStorage.get<number>('public_ip_revision') ?? 0;
        AppStorage.setOrCreate('public_ip_revision', ipRevision + 1);
      }
      ClashApiService.lastDynamicExit = out.now;
    }
    AppLogger.info(TAG, `kernel selection: group="${out.group}" now="${out.now}" `
      + `nowIsLeaf=${out.nowIsLeaf} members=${out.members.length} leaves=${out.leafMembers.length}`);
    return out;
  }

  /**
   * 内核真相兜底（2026-10-27 二次修，真机复现后定案）。
   *
   * App 侧节点表可能是**换机场前的旧订阅名字**（实测：偏好里是 `新加坡01aws`，
   * 而最终 YAML 里只有 `🇸🇬新加坡•移联01`）。旧实现拿 App 表逐个试钉，47 个候选
   * × 3s 收敛窗口 ≈ 141s 静默空转，用户看到「一直正在连接」。
   *
   * 这里只认内核 `/proxies`：在指定策略组里挑**第一个真实存在的叶子节点**去钉。
   * 返回 null = 通道不可用或该组里没有可钉的叶子节点（调用方按失败处理）。
   */
  async selectLeafFromKernelGroup(groupName: string): Promise<string | null> {
    const json = await this.proxiesJson();
    if (json === null) { return null; }
    let table: Record<string, Object>;
    try {
      const root = JSON.parse(json) as Record<string, Object>;
      table = root['proxies'] as Record<string, Object>;
    } catch (e) {
      return null;
    }
    if (table === undefined || table === null) { return null; }
    const groupNames: Set<string> = new Set<string>();
    for (const key of Object.keys(table)) {
      const entry = table[key] as Record<string, Object>;
      if (entry === undefined || entry === null) { continue; }
      if (ClashApiService.GROUP_TYPES.indexOf(entry['type'] as string) >= 0) {
        groupNames.add(key);
      }
    }
    const pick = (members: string[]): string => {
      for (const m of members) {
        if (m.length === 0 || m.startsWith('__')) { continue; }
        if (groupNames.has(m)) { continue; }
        if (m.indexOf('剩余') >= 0 || m.indexOf('到期') >= 0) { continue; }
        const entry = table[m] as Record<string, Object>;
        if (entry === undefined || entry === null) { continue; }
        return m;
      }
      return '';
    };
    let target: string = '';
    const named = groupName.length > 0 ? table[groupName] as Record<string, Object> : undefined;
    if (named !== undefined && named !== null && Array.isArray(named['all'])) {
      target = pick(named['all'] as string[]);
    }
    // 订阅常同时声明 PROXY / GLOBAL / 自动选择 / 故障转移 多个分组：规则组里没有可钉
    // 叶子时，全局模式真正生效的是 GLOBAL，先试它（mihomo 在 global 模式只认 GLOBAL）。
    if (target.length === 0) {
      const global = table['GLOBAL'] as Record<string, Object>;
      if (global !== undefined && global !== null && Array.isArray(global['all'])) {
        target = pick(global['all'] as string[]);
        if (target.length > 0) {
          AppLogger.warn(TAG, `kernel fallback: pick "${target}" from GLOBAL (group "${groupName}" empty)`);
        }
      }
    }
    if (target.length === 0) {
      // 组名未知（极端情况）：退到内核里第一个 Selector 组的首个叶子。
      for (const key of Object.keys(table)) {
        const entry = table[key] as Record<string, Object>;
        if (entry === undefined || entry === null) { continue; }
        if ((entry['type'] as string) !== 'Selector') { continue; }
        if (!Array.isArray(entry['all'])) { continue; }
        target = pick(entry['all'] as string[]);
        if (target.length > 0) { break; }
      }
    }
    if (target.length === 0) {
      AppLogger.warn(TAG, `kernel fallback: no leaf in group "${groupName}"`);
      return null;
    }
    AppLogger.warn(TAG, `kernel fallback: pick "${target}" from group "${groupName}"`);
    return (await this.selectNodeInGroup(named === undefined ? 'GLOBAL' : groupName, target)) ? target : null;
  }

  /**
   * 读回某代理组当前选中的成员（GET /proxies/{group} 的 `now` 字段）。
   * 返回 null 表示内核不可达/组不存在；空串表示组存在但没有选中项。
   * 用途：连接后确认「选点真的生效了」，而不是只信 PUT 的 204。
   *
   * 超时刻意收紧到 1500/2000（回环请求正常 <10ms）：这是连接主路径上的
   * **观测**调用，绝不允许在 controller 过载时把连接额外拖慢 3s。
   */
  async groupSelection(group: string): Promise<string | null> {
    const req = http.createHttp();
    try {
      const resp = await req.request(`${this.baseUrl()}/proxies/${encodeURIComponent(group)}`, {
        method: http.RequestMethod.GET,
        header: this.authHeader(),
        connectTimeout: 1500,
        readTimeout: 2000,
        usingCache: false,
        usingProxy: false
      });
      if (resp.responseCode !== 200 || typeof resp.result !== 'string') {
        return null;
      }
      const parsed = JSON.parse(resp.result as string) as Record<string, Object>;
      const now = parsed['now'];
      return typeof now === 'string' ? now as string : '';
    } catch (e) {
      return null;
    } finally {
      req.destroy();
    }
  }

  /**
   * 内核完整目录：合并 `GET /proxies` 与 `GET /providers/proxies`。
   *
   * FlClash 的节点/分组一律来自内核，App 不持有清单；TunBox 走同一份内核数据源，
   * 由 `commons/tunbox/CoreCatalog` 解析成组/节点模型。
   *
   * 返回 null = 通道不可用（连接被拒 / 401 / 传输失败），调用方按「目录不可用」处理，
   * 绝不能当成「没有节点」。
   */
  async proxiesJson(reportProviders?: (json: string | null) => void): Promise<string | null> {
    const req = http.createHttp();
    const revision = this.endpointRevision;
    this.inflight.add(req);
    try {
      const resp = await req.request(`${this.baseUrl()}/proxies`, {
        method: http.RequestMethod.GET,
        header: this.authHeader(),
        connectTimeout: 2500,
        readTimeout: 6000,
        usingCache: false,
        usingProxy: false
      });
      if (resp.responseCode !== 200) {
        return null;
      }
      let body: string = '';
      if (typeof resp.result === 'string') {
        body = resp.result as string;
      } else if (resp.result instanceof ArrayBuffer) {
        body = util.TextDecoder.create('utf-8').decodeToString(new Uint8Array(resp.result));
      }
      const merged = await this.withProviderProxies(body, revision, reportProviders);
      return revision === this.endpointRevision ? merged : null;
    } catch (e) {
      AppLogger.warn(TAG, `proxiesJson failed: ${this.errText(e)}`);
      return null;
    } finally {
      this.inflight.delete(req);
      req.destroy();
    }
  }

  /** 手动查询当前控制器的默认解析器；返回 JSON、HTTP 状态码或不可用。 */
  async queryDns(name: string, type: string): Promise<string | number | null> {
    if (name.length === 0 || this.apiPort <= 0 || this.secret.length === 0) { return null; }
    const revision = this.endpointRevision;
    let req: http.HttpRequest | null = null;
    try {
      req = http.createHttp();
      const resp = await req.request(
        `${this.baseUrl()}/dns/query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`, {
          method: http.RequestMethod.GET,
          header: this.authHeader(),
          connectTimeout: 2500,
          readTimeout: 6000,
          usingCache: false,
          usingProxy: false
        });
      if (revision !== this.endpointRevision) { return null; }
      if (resp.responseCode !== 200) { return resp.responseCode; }
      if (typeof resp.result === 'string') { return resp.result as string; }
      if (resp.result instanceof ArrayBuffer) {
        return util.TextDecoder.create('utf-8').decodeToString(new Uint8Array(resp.result));
      }
      return null;
    } catch (e) {
      // 不记录 URL、查询名、响应体或认证信息。
      return null;
    } finally {
      req?.destroy();
    }
  }

  /** mihomo REST /proxies omits provider-owned outbounds. Build the same complete
   * view as FlClash's tunnel.AllProxies(), keeping static names authoritative. */
  private async withProviderProxies(json: string, revision: number,
    reportProviders?: (json: string | null) => void): Promise<string | null> {
    let root: Record<string, Object>;
    try {
      root = JSON.parse(json) as Record<string, Object>;
    } catch (_e) { return null; }
    if (root === null || typeof root !== 'object' || Array.isArray(root)) { return null; }
    const raw = root['proxies'];
    if (raw === null || raw === undefined || typeof raw !== 'object' || Array.isArray(raw)) { return null; }
    const table = raw as Record<string, Object>;
    const occupied: Set<string> = new Set<string>(Object.keys(table));
    const owners: Map<string, string> = new Map<string, string>();
    const providersJson = await this.providersJson();
    if (revision !== this.endpointRevision) { return null; }
    if (providersJson !== null) {
      try {
        const providersRoot = JSON.parse(providersJson) as Record<string, Object>;
        const providers = providersRoot['providers'] as Record<string, Object>;
        if (providers !== null && providers !== undefined && typeof providers === 'object'
          && !Array.isArray(providers)) {
          for (const providerName of Object.keys(providers)) {
            const entry = providers[providerName] as Record<string, Object>;
            if (entry === null || entry === undefined || !Array.isArray(entry['proxies'])) { continue; }
            const proxies = entry['proxies'] as Object[];
            for (const value of proxies) {
              if (value === null || typeof value !== 'object' || Array.isArray(value)) { continue; }
              const proxy = value as Record<string, Object>;
              const name = proxy['name'];
              if (typeof name !== 'string' || name.length === 0 || typeof proxy['type'] !== 'string') { continue; }
              if (occupied.has(name)) {
                const existing = table[name] as Record<string, Object>;
                if (existing !== null && typeof existing === 'object'
                  && existing['provider-name'] === providerName) {
                  owners.set(name, providerName);
                }
                continue;
              }
              table[name] = proxy;
              occupied.add(name);
              owners.set(name, providerName);
            }
          }
        }
      } catch (e) {
        AppLogger.warn(TAG, `provider catalog parse failed: ${this.errText(e)}`);
      }
    }
    if (reportProviders === undefined) {
      this.proxyProviders = owners;
    } else {
      reportProviders(providersJson);
    }
    return JSON.stringify(root);
  }

  /** `GET /providers/proxies`：provider 元数据与真实节点；失败返回 null。 */
  async providersJson(): Promise<string | null> {
    const req = http.createHttp();
    this.inflight.add(req);
    try {
      const resp = await req.request(`${this.baseUrl()}/providers/proxies`, {
        method: http.RequestMethod.GET,
        header: this.authHeader(),
        connectTimeout: 2500,
        readTimeout: 4000,
        usingCache: false,
        usingProxy: false
      });
      if (resp.responseCode !== 200) { return null; }
      if (typeof resp.result === 'string') { return resp.result as string; }
      if (resp.result instanceof ArrayBuffer) {
        return util.TextDecoder.create('utf-8').decodeToString(new Uint8Array(resp.result));
      }
      return null;
    } catch (e) {
      AppLogger.warn(TAG, `providersJson failed: ${this.errText(e)}`);
      return null;
    } finally {
      this.inflight.delete(req);
      req.destroy();
    }
  }

  /** 在指定组里选中节点（FlClash changeProxy 的对等实现，PUT /proxies/{group}）。 */
  async selectProxyInGroup(group: string, nodeName: string): Promise<boolean> {
    return await this.selectInGroup(group, nodeName);
  }

  /**
   * 拉取内核里**真正可测**的节点名列表（延迟测试重做的核心依赖）。
   *
   * 为什么要从内核取而不是用本地订阅列表：
   *  - 内核的代理表才是权威的（provider 节点、被过滤掉的非法节点、当前生效的配置）；
   *  - 已连接时隧道的 controller 就带着全部真实节点，直接复用即可，**不需要第二个内核**。
   *
   * 过滤规则（缺一不可）：
   *  - 去掉内建项（DIRECT / REJECT / GLOBAL / COMPATIBLE / PASS / PASS-RULE …）；
   *  - 去掉**组对象**（Selector / URLTest / Fallback / LoadBalance / Relay）——
   *    实测本项目 `PROXY.all` 里混着 14 个组条目；把组当节点测会拿到"组当前选中
   *    那个节点"的延迟，结果张冠李戴；
   *  - 去掉没有 type 的信息类条目。
   *
   * 返回 null 表示内核不可用（连接被拒 / 401 / 传输失败）——**调用方必须把它当作
   * "通道不可用"处理，绝不能把 null 当成"全部超时"**。
   */
  async testableProxyNames(): Promise<string[] | null> {
    const req = http.createHttp();
    try {
      const resp = await req.request(`${this.baseUrl()}/proxies`, {
        method: http.RequestMethod.GET,
        header: this.authHeader(),
        connectTimeout: 2500,
        readTimeout: 6000,
        usingCache: false,
        usingProxy: false
      });
      if (resp.responseCode !== 200) {
        AppLogger.warn(TAG, `testableProxyNames non-200: code=${resp.responseCode}`);
        return null;
      }
      const body = typeof resp.result === 'string' ? resp.result : JSON.stringify(resp.result);
      const root = JSON.parse(body) as Record<string, Object>;
      const proxies = root['proxies'];
      if (proxies === undefined || proxies === null) {
        return null;
      }
      const table = proxies as Record<string, Object>;
      const out: string[] = [];
      for (const name of Object.keys(table)) {
        const entry = table[name] as Record<string, Object>;
        const typeRaw = entry['type'];
        const type = typeRaw === undefined ? '' : String(typeRaw);
        if (type.length === 0) {
          continue;
        }
        if (LatencyPolicy.isBuiltinNode(name) || !LatencyPolicy.isTestableType(type)) {
          continue;
        }
        out.push(name);
      }
      AppLogger.info(TAG, `testableProxyNames: ${out.length} testable of ${Object.keys(table).length} entries`);
      return out;
    } catch (e) {
      AppLogger.warn(TAG, `testableProxyNames failed: ${this.errText(e)}`);
      return null;
    } finally {
      req.destroy();
    }
  }

  /**
   * GET /proxies → 内核代理表里的**全部**名字（含组名）。
   *
   * 与 testableProxyNames 的区别：那个过滤掉了内置节点与不可测类型，只适合
   * 「哪些节点能测」；这里要回答的是另一个问题 ——
   * **「这个节点到底在不在内核里」**。
   *
   * 组测（GET /group/PROXY/delay）只返回成功的节点，失败的节点**没有状态码**，
   * 内核不告诉你是 404（节点没进配置）还是 504（真超时）。但代理表能回答：
   * 名字不在表里 = 节点压根没被写进内核配置（订阅解析/配置生成阶段丢了它）。
   * 真机 2026-10-19：36 个 anytls 因解析丢凭据被丢弃 → 内核 404 → 「测全部」
   * 全红，用户以为节点坏了（节点实际可用）。
   *
   * @returns null = 内核不可用（调用方必须当作「通道不可用」，不是「没有节点」）
   */
  async proxyTableNames(): Promise<string[] | null> {
    const req = http.createHttp();
    try {
      const resp = await req.request(`${this.baseUrl()}/proxies`, {
        method: http.RequestMethod.GET,
        header: this.authHeader(),
        connectTimeout: 2500,
        readTimeout: 6000,
        usingCache: false,
        usingProxy: false
      });
      if (resp.responseCode !== 200) {
        AppLogger.warn(TAG, `proxyTableNames non-200: code=${resp.responseCode}`);
        return null;
      }
      const body = typeof resp.result === 'string' ? resp.result : JSON.stringify(resp.result);
      const root = JSON.parse(body) as Record<string, Object>;
      const proxies = root['proxies'];
      if (proxies === undefined || proxies === null) {
        return null;
      }
      return Object.keys(proxies as Record<string, Object>);
    } catch (e) {
      AppLogger.warn(TAG, `proxyTableNames failed: ${this.errText(e)}`);
      return null;
    } finally {
      req.destroy();
    }
  }

  /**
   * GET /connections → 经过 `groupName` 的连接**实际使用**的节点名（去重）。
   *
   * 为什么必须看 /connections 而不是 /proxies：内核 `Smart.Now()` 返回的是
   * `s.selected`，只在用户**手动固定**时非空；LightGBM 的按连接选择**不会**写回
   * `now`（见 fork `adapter/outboundgroup/smart.go` 的 `Now()`/`MarshalJSON`）。
   * 所以组详情接口根本反映不出自动选点结果，只有每条连接的 `chains` 才是事实。
   *
   * 不假设 chains 顺序：内核里 `AppendToChains` 由各组自己调用
   * （`smart.go` 只 append 自己，内层节点由适配器 append），实际顺序随实现变化。
   * 这里改成「与已知节点名求交、取最后一个命中的」，与顺序无关。
   *
   * @param knownNames 订阅里的真实节点名（用于识别 chain 里哪个是出口节点）
   * @returns null = 内核不可用（调用方必须当作"通道不可用"，不是"没有节点"）
   */
  async smartActiveNodes(groupName: string, knownNames: string[]): Promise<string[] | null> {
    const req = http.createHttp();
    try {
      const resp = await req.request(`${this.baseUrl()}/connections`, {
        method: http.RequestMethod.GET,
        header: this.authHeader(),
        connectTimeout: 2500,
        readTimeout: 6000,
        usingCache: false,
        usingProxy: false
      });
      if (resp.responseCode !== 200) {
        return null;
      }
      let body: string = '';
      if (typeof resp.result === 'string') {
        body = resp.result as string;
      } else if (resp.result instanceof ArrayBuffer) {
        body = util.TextDecoder.create('utf-8').decodeToString(new Uint8Array(resp.result));
      }
      if (body.length === 0) {
        return null;
      }
      const root = JSON.parse(body) as Record<string, Object>;
      const conns = root['connections'];
      if (conns === undefined || conns === null) {
        // 无活动连接时该字段可能缺失 —— 这是"当前没有流量"，不是通道故障
        return [];
      }
      const list = conns as Object[];
      const known: string[] = knownNames;
      const used: string[] = [];
      for (const item of list) {
        const conn = item as Record<string, Object>;
        const chainsRaw = conn['chains'];
        if (chainsRaw === undefined || chainsRaw === null) {
          continue;
        }
        const chains = chainsRaw as string[];
        let goesThroughGroup = false;
        for (const name of chains) {
          if (name === groupName) {
            goesThroughGroup = true;
            break;
          }
        }
        if (!goesThroughGroup) {
          continue;
        }
        // 取最后一个「已知真实节点名」作为出口节点；组名/DIRECT 等都不在 known 里，天然被排除
        let outbound = '';
        for (const name of chains) {
          if (known.includes(name)) {
            outbound = name;
          }
        }
        if (outbound.length > 0 && !used.includes(outbound)) {
          used.push(outbound);
        }
      }
      return used;
    } catch (e) {
      AppLogger.warn(TAG, `smartActiveNodes failed: ${this.errText(e)}`);
      return null;
    } finally {
      req.destroy();
    }
  }

  /** 在指定代理组选择节点: PUT /proxies/{group} {name} */
  private async selectInGroup(group: string, nodeName: string): Promise<boolean> {    const req = http.createHttp();
    try {
      const headers: Record<string, string> = this.authHeader();
      headers['Content-Type'] = 'application/json';
      const payload: Record<string, string> = {};
      payload['name'] = nodeName;
      const resp = await req.request(`${this.baseUrl()}/proxies/${encodeURIComponent(group)}`, {
        method: http.RequestMethod.PUT,
        header: headers,
        extraData: JSON.stringify(payload),
        connectTimeout: 3000,
        readTimeout: 3000,
        usingCache: false,
        usingProxy: false
      });
      return resp.responseCode === 204 || resp.responseCode === 200;
    } catch (e) {
      AppLogger.error(TAG, `selectInGroup(${group}) failed: ${this.errText(e)}`);
      return false;
    } finally {
      req.destroy();
    }
  }

  /** PUT 加载配置文件；PATCH 修改运行参数。两者在 Mihomo 中不是同一条路由。 */
  private async putConfigs(payload: Record<string, string>, op: string,
    patch: boolean = false): Promise<boolean> {
    const req = http.createHttp();
    try {
      const headers: Record<string, string> = this.authHeader();
      headers['Content-Type'] = 'application/json';
      const resp = await req.request(`${this.baseUrl()}/configs${patch ? '' : '?force=true'}`, {
        method: patch ? http.RequestMethod.PATCH : http.RequestMethod.PUT,
        header: headers,
        extraData: JSON.stringify(payload),
        connectTimeout: 3000,
        readTimeout: 3000,
        usingCache: false,
        usingProxy: false
      });
      return resp.responseCode === 204 || resp.responseCode === 200;
    } catch (e) {
      AppLogger.error(TAG, `${op} failed: ${AppLogger.errText(e)}`);
      return false;
    } finally {
      req.destroy();
    }
  }

  /** 只修改模式，不能用 PUT 重新加载文件并重置策略组。 */
  async setMode(mode: string): Promise<boolean> {
    const payload: Record<string, string> = {};
    // mihomo 原生支持 mode: rule / global / direct（2026-10-17 用户要求主页提供直连按钮）
    payload['mode'] = (mode === 'global' || mode === 'direct') ? mode : 'rule';
    return this.putConfigs(payload, 'setMode', true);
  }

  /**
   * 热重载整份配置文件（规则/DNS/代理组等）：PUT /configs {"path": ...} ?force=true。
   * 内核在同一进程内重建 DNS/Router/Rules 并保持 TUN 与连接，无需 UI 侧重建 VPN。
   * 失败不代表应重建 VPN；调用方保留当前会话并报告未应用或未确认。
   */
  async reloadFromPath(configPath: string): Promise<boolean> {
    const payload: Record<string, string> = {};
    payload['path'] = configPath;
    return this.putConfigs(payload, 'reloadFromPath');
  }

  /**
   * controller 真实可用性探测：GET /version（带当前 secret）。
   * 返回 reachable（进程存活）+ secretAccepted（HTTP 200 = secret 一致）。
   * 这是「测速内核就绪」的唯一权威判据的一部分（配合端口 + secret 一致性比对）。
   */
  async probeController(timeoutMs: number = 1500): Promise<ControllerProbe> {
    const out = new ControllerProbe();
    out.port = this.apiPort;
    out.secretConfigured = this.secret.length > 0;
    const req = http.createHttp();
    try {
      const resp = await req.request(`${this.baseUrl()}/version`, {
        method: http.RequestMethod.GET,
        header: this.authHeader(),
        connectTimeout: timeoutMs,
        readTimeout: timeoutMs,
        usingCache: false,
        usingProxy: false
      });
      out.reachable = true;
      out.httpCode = resp.responseCode;
      out.secretAccepted = resp.responseCode === 200;
      out.detail = `http=${resp.responseCode}`;
    } catch (e) {
      out.reachable = false;
      out.httpCode = 0;
      out.secretAccepted = false;
      out.detail = this.errText(e);
    } finally {
      req.destroy();
    }
    return out;
  }


  /**
   * 延迟测试（详细版，对应 clash_service_latency_support）：
   * GET /proxies/{name}/delay
   *
   * 超时语义：timeoutMs 是**这一次尝试（单个测试 URL）**的预算，原样作为
   * mihomo 的 timeout 参数下发；外层 HTTP 只加少量调度余量。调用方对多个
   * fallback URL 依次调用时，每个 URL 各拿一份独立预算，不再把单节点总预算
   * 按剩余次数切碎（旧实现组测每次只剩 250~500ms → 大面积假超时）。
   *
   * 失败分类随结果返回（LatencyProbeKind），调用方不得再统一折叠成「超时」。
   *
   * ⚠ `lanes` 的语义（2026-10-20 修正，方案 C8/C9）：它是**同时在途的 HTTP
   * 请求数**，不是 worker 数、也不是队列深度。公式 `ceil(lanes/8)` 只有在
   * lanes = 实际在途数时才成立。
   */
  async testLatencyDetailed(nodeName: string, testUrl: string,
    // 默认值只作兜底：真实调用（LatencyEngine → ClashApiService）一律显式传同一真源，
    // 免得日后有人省略该参数时得到「单节点 0.3 秒 / 引擎 5 秒」两把尺子。
    timeoutMs: number = LatencyPolicy.DEFAULT_TIMEOUT_MS, lanes: number = 1,
    dns: LatencyDnsVerdict | null = null): Promise<LatencyProbeResult> {
    const out = new LatencyProbeResult();
    out.nodeName = nodeName;
    const endpoint = new LatencyKernelEndpoint();
    endpoint.baseUrl = this.baseUrl();
    endpoint.secret = this.secret;
    // provider 成员同直测 /proxies（FlClash 无 provider 专属特例），此处不设 providerName。
    const transport = new ClashApiDelayTransport(this);
    // => 测速内核（commons/latency/LatencyProbe.ets）：**一次请求**语义 +
    //    单一失败分类表 + **完整失败响应体**进日志 + DNS 预检短路，
    //    全部只在一处实现（这条路径就是「唯一测速路径」）。
    //
    // WARN 外层超时预算也归内核常量区（LatencyProbeLimits.outerTimeoutMs = inner + 1200）：
    //    旧公式 `ceil(lanes/8) * timeoutMs + 1200` 只有在 lanes = 实际在途数时才成立，
    //    而在途数已由引擎的应用层闸门（LATENCY_INFLIGHT = 8）保证 => batchCount 恒为 1。
    //    `lanes` 保留只为兼容调用点（引擎传的是在途数），日志里留痕便于对照。
    const core = await CoreLatencyProbe.probeOne(nodeName, testUrl, endpoint, transport, timeoutMs, dns);
    out.httpCode = core.httpCode;
    out.failKind = core.failKind;
    out.detail = core.detail;
    out.isVerdict = core.isVerdict;
    out.bodyText = core.bodyText;
    out.elapsedMs = core.elapsedMs;
    out.delayMs = core.failKind === LatencyProbeKind.NONE ? core.delayMs : -1;
    if (core.failKind !== LatencyProbeKind.NONE) {
      AppLogger.warn(TAG, `latency probe result: node=${nodeName} kind=${out.failKind} `
        + `http=${out.httpCode} lanes=${lanes} inner=${timeoutMs}ms detail=${out.detail}`);
    }
    return out;
  }

  /**
   * **组测速（带失败分类）**：`GET /group/{name}/delay` —— 一次请求让内核
   * 对组内**全部节点并发测试**（Go goroutine，无客户端 http 栈的同 host 并发
   * 连接限制）。内核源码实证（mihomo-smart hub/route/groups.go）：
   *  - 传入的 url 参数**会被使用**（`group.URLTest(ctx, url, expected)`）；
   *  - ForceSet("") 只作用于非 Selector 组（PROXY 是 select 类型，用户固定选择
   *    不受影响）；
   *  - 返回 `map[节点名]延迟ms`——**成功的节点才有**，失败的（超时/拨号失败）
   *    不在 map 里，由调用方按「超时」落库（内核源码 URLTest：err!=nil 跳过）。
   *
   * ⚠ **为什么必须有分类**（根因 T5，方案 C10）：内核在**全部成员失败**时返回
   * **504**（body `get delay: all proxies timeout`）—— 那是「节点全不通、
   * **通道正常**」。旧实现对任何非 200 一律 return null → 调用方判定
   * 「内核不可用」→ 用户看到的「所有节点都不通」与「内核挂了」无法区分。
   *
   * 分类口径见 {@link GroupLatencyResult} 的契约表。**本方法不抛异常**。
   */
  async testGroupDetailedResult(groupName: string, testUrl: string,
    timeoutMs: number, expectedNodes: number = 0): Promise<GroupLatencyResult> {
    const out: GroupLatencyResult = new GroupLatencyResult();
    const req = http.createHttp();
    this.inflight.add(req);
    try {
      // 组测是内核并发全测，App 只有一个请求；外层超时给整组留足预算 + 调度余量。
      //
      // 2026-10-22（600 节点订阅「测几个又不测了」）：外层超时原来恒为 `timeoutMs + 5s`
      // = 10s，而内核侧并发上限是 50（core `mBatch=50`）⇒ 600 个节点要 ≈ ceil(600/50)×5s
      // = 60s。10s 到点 → 客户端断连 → 分类成 CORE_NOT_READY → 界面报「通道不可用」。
      // 现在按 `expectedNodes` 估算波数并逐波加预算（上限 5 分钟）。
      const waves = expectedNodes > 0 ? Math.ceil(expectedNodes / 50) : 1;
      const outerTimeoutMs = Math.min(300000, timeoutMs + 5000 + (waves - 1) * timeoutMs);
      const resp = await req.request(
        `${this.baseUrl()}/group/${encodeURIComponent(groupName)}/delay?url=${encodeURIComponent(testUrl)}&timeout=${timeoutMs}`, {
        method: http.RequestMethod.GET,
        header: this.authHeader(),
        connectTimeout: outerTimeoutMs,
        readTimeout: outerTimeoutMs,
        usingCache: false,
        usingProxy: false
      });
      out.httpCode = resp.responseCode;
      let body: string = '';
      if (typeof resp.result === 'string') {
        body = resp.result as string;
      } else if (resp.result instanceof ArrayBuffer) {
        body = util.TextDecoder.create('utf-8').decodeToString(new Uint8Array(resp.result));
      }
      if (resp.responseCode === 200) {
        try {
          const parsed = JSON.parse(body) as Record<string, number>;
          for (const key of Object.keys(parsed)) {
            const delay = parsed[key];
            if (typeof delay === 'number' && delay > 0) {
              out.delays.set(key, delay);
            }
          }
          out.ok = true;
          out.detail = `http=200 measured=${out.delays.size}`;
          AppLogger.info(TAG, `group latency done: group=${groupName} measured=${out.delays.size}/${body.length}`);
        } catch (jsonError) {
          out.failKind = LatencyProbeKind.NETWORK_UNREACHABLE;
          out.detail = `http=200 bad json bodyLen=${body.length} error=${this.errText(jsonError)}`;
          AppLogger.warn(TAG, `group latency JSON error: group=${groupName} ${out.detail}`);
        }
        return out;
      }
      if (resp.responseCode === 504) {
        // 全部成员超时 —— **通道正常**，只是节点全不通（绝不能报成「内核不可用」）
        out.ok = false;
        out.allTimedOut = true;
        out.failKind = LatencyProbeKind.TIMEOUT;
        out.detail = `http=504 all proxies timeout bodyLen=${body.length}`;
        AppLogger.warn(TAG, `group latency all timed out (channel ok): group=${groupName}`);
        return out;
      }
      if (resp.responseCode === 401 || resp.responseCode === 403) {
        // secret 不一致：内核在跑，但用的不是我们这份凭证 → 通道不可用
        out.failKind = LatencyProbeKind.CORE_NOT_READY;
      } else if (resp.responseCode === 404) {
        // 内核代理表里没有这个组 → 切换/下发失败
        out.failKind = LatencyProbeKind.SWITCH_FAILED;
      } else if (resp.responseCode === 503) {
        // 单节点拨号失败语义
        out.failKind = LatencyProbeKind.TIMEOUT;
      } else {
        out.failKind = LatencyProbeKind.NETWORK_UNREACHABLE;
      }
      out.detail = `http=${resp.responseCode} bodyLen=${body.length} kind=${out.failKind}`;
      AppLogger.warn(TAG, `group latency non-200: code=${resp.responseCode} group=${groupName} `
        + `kind=${out.failKind}`);
      return out;
    } catch (e) {
      // 传输层异常：本机没能拿到 HTTP 响应 → 通道不可用（不是节点结论）
      out.failKind = LatencyProbeKind.CORE_NOT_READY;
      out.detail = `transport kind=${out.failKind} error=${this.errText(e)}`;
      AppLogger.warn(TAG, `group latency request error: ${this.errText(e)}`);
      return out;
    } finally {
      this.inflight.delete(req);
      req.destroy();
    }
  }


  /** 流量快照：GET /connections。
   *  mihomo 的 Snapshot 只有 uploadTotal/downloadTotal(累计字节), 没有速率字段;
   *  速率由本类按两次轮询的总量差值计算(比另开 /traffic WebSocket 更省资源)。 */
  private lastDownloadTotal: number = -1;
  private lastUploadTotal: number = -1;
  private lastPollAt: number = 0;

  /** 清空差值基线（连接/断开时调用, 避免跨会话算出假速率） */
  resetTrafficBaseline(): void {
    this.lastUploadTotal = -1;
    this.lastDownloadTotal = -1;
    this.lastPollAt = 0;
    this.trafficLogged = 0;
  }

  /** 一次性诊断: 前 3 次轮询把响应概况写入运行日志(排查面板恒 0 问题) */
  private trafficLogged: number = 0;

  private logTrafficOnce(code: number, bodyLen: number, up: number, down: number): void {
    if (this.trafficLogged < 3) {
      this.trafficLogged = this.trafficLogged + 1;
      AppLogger.info(TAG, `traffic diag: code=${code} len=${bodyLen} up=${up} down=${down}`);
    }
  }

  /**
   * 拉取内核累计流量。
   *
   * 返回 `null` 表示**本次轮询失败**（内核不可达 / 非 200 / 空响应）。调用方**必须**
   * 把 null 当"无有效样本"，而不是"流量为 0"：
   * - 记账侧（TrafficStatsStore）靠它区分"真的 0"与"探测失败"。旧实现失败返回全 0，
   *   记账会把 0 当成"内核累计值归零"重建基线，随后一次成功又把**整个累计值**当增量
   *   补记 —— 既会多记（2026-10-29 单日虚高 819MB 的来源）也会少记。
   * - UI 侧失败时只清零速率、保留上次总量，避免卡片跳 0。
   */
  async traffic(): Promise<TrafficSnapshot | null> {
    const req = http.createHttp();
    try {
      const resp = await req.request(`${this.baseUrl()}/connections`, {
        method: http.RequestMethod.GET,
        header: this.authHeader(),
        connectTimeout: 2000,
        readTimeout: 2000,
        usingCache: false,
        usingProxy: false
      });
      let body: string = '';
      if (typeof resp.result === 'string') {
        body = resp.result as string;
      } else if (resp.result instanceof ArrayBuffer) {
        body = util.TextDecoder.create('utf-8').decodeToString(new Uint8Array(resp.result));
      }
      if (resp.responseCode !== 200 || body.length === 0) {
        return null;
      }
      const json = JSON.parse(body) as Record<string, number>;
      const uploadBytes = json['uploadTotal'] !== undefined ? json['uploadTotal'] : 0;
      const downloadBytes = json['downloadTotal'] !== undefined ? json['downloadTotal'] : 0;
      this.logTrafficOnce(resp.responseCode, body.length, uploadBytes, downloadBytes);
      const now = Date.now();
      let uploadSpeed = 0;
      let downloadSpeed = 0;
      if (this.lastPollAt > 0 && now > this.lastPollAt && this.lastUploadTotal >= 0) {
        const elapsedSeconds = (now - this.lastPollAt) / 1000;
        const du = uploadBytes - this.lastUploadTotal;
        const dd = downloadBytes - this.lastDownloadTotal;
        if (du >= 0) {
          uploadSpeed = du / elapsedSeconds;
        }
        if (dd >= 0) {
          downloadSpeed = dd / elapsedSeconds;
        }
      }
      this.lastUploadTotal = uploadBytes;
      this.lastDownloadTotal = downloadBytes;
      this.lastPollAt = now;
      const result: TrafficSnapshot = {
        uploadBytes: uploadBytes,
        downloadBytes: downloadBytes,
        uploadSpeed: uploadSpeed,
        downloadSpeed: downloadSpeed
      };
      return result;
    } catch (e) {
      if (this.trafficLogged < 3) {
        this.trafficLogged = this.trafficLogged + 1;
        AppLogger.info(TAG, `traffic diag: request failed ${AppLogger.errText(e)}`);
      }
      return null;
    } finally {
      req.destroy();
    }
  }

  /**
   * 拉取活动连接列表（实时连接面板）。
   * 返回 null 表示内核/controller 不可用（与 smartActiveNodes 同语义：调用方必须把
   * null 当"通道不可用"而不是"没有连接"）；connections 字段缺失 = 正常无连接。
   */
  async listConnections(knownNames: string[] = []): Promise<ConnectionEntry[] | null> {
    const req = http.createHttp();
    try {
      const resp = await req.request(`${this.baseUrl()}/connections`, {
        method: http.RequestMethod.GET,
        header: this.authHeader(),
        connectTimeout: 2000,
        readTimeout: 3000,
        usingCache: false,
        usingProxy: false
      });
      if (resp.responseCode !== 200) {
        return null;
      }
      let body: string = '';
      if (typeof resp.result === 'string') {
        body = resp.result as string;
      } else if (resp.result instanceof ArrayBuffer) {
        body = util.TextDecoder.create('utf-8').decodeToString(new Uint8Array(resp.result));
      }
      if (body.length === 0) {
        return null;
      }
      const root = JSON.parse(body) as Record<string, Object>;
      const conns = root['connections'];
      if (conns === undefined || conns === null || !Array.isArray(conns)) {
        // 无活动连接时该字段可能缺失 —— "当前没有流量"，不是通道故障
        return [];
      }
      const out: ConnectionEntry[] = [];
      for (const item of conns as Object[]) {
        const conn = item as Record<string, Object>;
        const entry = new ConnectionEntry();
        const idRaw = conn['id'];
        entry.id = typeof idRaw === 'string' ? idRaw : `${out.length}`;
        entry.upload = typeof conn['upload'] === 'number' ? conn['upload'] as number : 0;
        entry.download = typeof conn['download'] === 'number' ? conn['download'] as number : 0;
        const startRaw = conn['start'];
        entry.startMs = typeof startRaw === 'string' ? Date.parse(startRaw) : 0;
        const metaRaw = conn['metadata'];
        const meta = (metaRaw !== undefined && metaRaw !== null ? metaRaw : {}) as Record<string, Object>;
        const hostRaw = meta['host'];
        const dstRaw = meta['destinationIP'];
        const portRaw = meta['destinationPort'];
        entry.host = typeof hostRaw === 'string' && hostRaw.length > 0
          ? hostRaw : (typeof dstRaw === 'string' ? dstRaw : '');
        entry.port = typeof portRaw === 'string' ? parseInt(portRaw)
          : (typeof portRaw === 'number' ? portRaw : 0);
        const netRaw = meta['network'];
        entry.network = typeof netRaw === 'string' ? netRaw : '';
        const chainsRaw = conn['chains'];
        if (chainsRaw !== undefined && chainsRaw !== null && Array.isArray(chainsRaw)) {
          entry.chains = (chainsRaw as Object[]).map((v: Object) => String(v));
        }
        // 出口节点名：与已知节点名求交取最后一个命中（smart 组的 Now() 不回写，
        // chains 才是事实；与 smartActiveNodes 同一判定口径）。
        for (const name of entry.chains) {
          if (knownNames.length === 0 || knownNames.includes(name)) {
            entry.outbound = name;
          }
        }
        const ruleRaw = conn['rule'];
        const rulePayloadRaw = conn['rulePayload'];
        entry.rule = typeof ruleRaw === 'string' ? (typeof rulePayloadRaw === 'string'
          && (rulePayloadRaw as string).length > 0 ? `${ruleRaw}(${rulePayloadRaw})` : ruleRaw) : '';
        out.push(entry);
      }
      return out;
    } catch (e) {
      AppLogger.warn(TAG, `listConnections failed: ${this.errText(e)}`);
      return null;
    } finally {
      req.destroy();
    }
  }

  /** 关闭单条连接（DELETE /connections/{id}），2xx/204 视为成功。 */
  async closeConnection(id: string): Promise<boolean> {
    if (id.length === 0) {
      return false;
    }
    const req = http.createHttp();
    try {
      const resp = await req.request(`${this.baseUrl()}/connections/${encodeURIComponent(id)}`, {
        method: http.RequestMethod.DELETE,
        header: this.authHeader(),
        connectTimeout: 2000,
        readTimeout: 2000,
        usingCache: false,
        usingProxy: false
      });
      return resp.responseCode >= 200 && resp.responseCode < 300;
    } catch (e) {
      AppLogger.warn(TAG, `closeConnection failed: ${this.errText(e)}`);
      return false;
    } finally {
      req.destroy();
    }
  }

  /** 关闭全部活动连接（DELETE /connections），常用于切换节点后清理旧连接。 */
  async closeAllConnections(): Promise<boolean> {
    const req = http.createHttp();
    try {
      const resp = await req.request(`${this.baseUrl()}/connections`, {
        method: http.RequestMethod.DELETE,
        header: this.authHeader(),
        connectTimeout: 2000,
        readTimeout: 2000,
        usingCache: false,
        usingProxy: false
      });
      return resp.responseCode >= 200 && resp.responseCode < 300;
    } catch (e) {
      AppLogger.warn(TAG, `closeAllConnections failed: ${this.errText(e)}`);
      return false;
    } finally {
      req.destroy();
    }
  }

  private static sleep(ms: number): Promise<void> {
    return new Promise<void>((resolve) => {
      setTimeout(() => resolve(), ms);
    });
  }
}

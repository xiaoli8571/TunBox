/**
 * 节点页就地验真服务（Item 2 后端真源）
 *
 * 职责：
 *  1. 复用当前内核（已连接用隧道核，未连接用无头测速核，非当前订阅按需走独立测速核）
 *     调用 `GET /api/tunbox/verify-node/{name}` 做严格 204 连通性探测 + 真实出口 IP/地区查询；
 *  2. 单航班防竞态：用户连续快速点选多个节点时，立即销毁前一个在途 HTTP 请求（内核同步取消
 *     上游拨号），保证迟到的旧结果绝不覆盖新选节点；
 *  3. 将有效验真结论（可用延迟 / 明确失败）同步回 `LatencyLiveView` 与 `LatencyStoreBridge`，
 *     让列表行上的延迟徽标与底部验真条完全一致；通道级异常绝不写入节点失败结论；
 *  4. 提供「试下一个」候选挑选策略（纯函数，可直接单测）。
 */
import { connection, http } from '@kit.NetworkKit';
import { AppLogger } from '../utils/AppLogger';
import { ConnState, ConnectionOrchestrator } from './ConnectionOrchestrator';
import { ClashApiService } from './ClashApiService';
import { IsolatedLatencyCore, IsolatedLatencyPorts } from './IsolatedLatencyCore';
import { SettingsService } from './SettingsService';
import { SubscriptionService } from './SubscriptionService';
import { BackgroundLatencyService } from './BackgroundLatencyService';
import { LatencyChannel, LatencyContext, LatencyRecord, LatencyState } from './LatencyState';
import { LatencyLiveView } from './LatencyLiveView';
import { LatencyStoreBridge } from './LatencyStoreBridge';
import { LatencyProbeKind, LatencyStrategy } from '../latency/LatencyKinds';
import { LatencyTestUrl } from '../latency/LatencyTestUrl';
import { ProxyNode } from '../models/ProxyNode';
import { CoreCatalog } from '../tunbox/CoreCatalog';
import { CoreCatalogService } from '../tunbox/CoreCatalogService';
import { ProfileRepository } from '../tunbox/ProfileRepository';
import { ProxyPanelMembers } from '../tunbox/ProxyPanelMembers';

const TAG = 'NodeVerifyService';
const VERIFY_PROBE_TIMEOUT_MS: number = 5000;
const VERIFY_HTTP_TIMEOUT_MS: number = 10500;
/** 短时间重复点选同一节点的结果复用窗口：可用 60s / 失败 15s / 通道异常 0s（不缓存）。 */
export const VERIFY_CACHE_OK_TTL_MS: number = 60000;
export const VERIFY_CACHE_FAIL_TTL_MS: number = 15000;
const VERIFY_CACHE_MAX_ENTRIES: number = 128;

export class NodeVerifyStatus {
  static readonly IDLE: string = 'idle';
  static readonly VERIFYING: string = 'verifying';
  static readonly OK: string = 'ok';
  static readonly FAILED: string = 'failed';
  static readonly CHANNEL_ERROR: string = 'channel_error';
}

export class NodeVerifyResult {
  status: string = NodeVerifyStatus.IDLE;
  nodeName: string = '';
  targetName: string = '';
  delayMs: number = 0;
  direct: boolean = false;
  ip: string = '';
  country: string = '';
  countryCode: string = '';
  city: string = '';
  errorKind: string = '';
  httpStatus: number = 0;
  reasonText: string = '';
  locationText: string = '';
  cancelled: boolean = false;
  fromCache: boolean = false;
  verifiedAt: number = 0;

  clone(asCached: boolean = false): NodeVerifyResult {
    const out = new NodeVerifyResult();
    out.status = this.status;
    out.nodeName = this.nodeName;
    out.targetName = this.targetName;
    out.delayMs = this.delayMs;
    out.direct = this.direct;
    out.ip = this.ip;
    out.country = this.country;
    out.countryCode = this.countryCode;
    out.city = this.city;
    out.errorKind = this.errorKind;
    out.httpStatus = this.httpStatus;
    out.reasonText = this.reasonText;
    out.locationText = this.locationText;
    out.cancelled = false;
    out.fromCache = asCached;
    out.verifiedAt = this.verifiedAt;
    return out;
  }
}

class VerifyCacheEntry {
  readonly result: NodeVerifyResult;
  readonly expiresAt: number;

  constructor(result: NodeVerifyResult, expiresAt: number) {
    this.result = result;
    this.expiresAt = expiresAt;
  }
}

class VerifyRequestReply {
  responseCode: number = 0;
  body: string = '';
}

export class NodeVerifyService {
  private static activeSeq: number = 0;
  private static running: boolean = false;
  private static activeReq: http.HttpRequest | null = null;
  private static cache: Map<string, VerifyCacheEntry> = new Map<string, VerifyCacheEntry>();

  static isRunning(): boolean {
    return NodeVerifyService.running;
  }

  /** 清空验真缓存（单测或环境强重置用）。 */
  static clearCache(): void {
    NodeVerifyService.cache.clear();
  }

  /** 按结果类别返回缓存 TTL（可用 60s / 明确失败 15s / 通道异常 0s）。 */
  static cacheTtlFor(status: string): number {
    if (status === NodeVerifyStatus.OK) {
      return VERIFY_CACHE_OK_TTL_MS;
    }
    if (status === NodeVerifyStatus.FAILED) {
      return VERIFY_CACHE_FAIL_TTL_MS;
    }
    return 0;
  }

  /** 构造缓存键：绑定订阅、配置版本、节点/分组、测速地址、连接态与物理网络代次。 */
  static buildCacheKey(profileId: string, revision: string, nodeName: string, groupName: string,
    testUrl: string, connectedSameProfile: boolean, netEpoch: string): string {
    return `${profileId}|${revision}|${nodeName}|${groupName}|${testUrl}|${connectedSameProfile ? '1' : '0'}|${netEpoch}`;
  }

  /** 读取未过期的缓存结果（命中返回带 fromCache=true 的副本，过期自动清理）。 */
  static lookupCached(key: string, now: number = Date.now()): NodeVerifyResult | null {
    const entry: VerifyCacheEntry | undefined = NodeVerifyService.cache.get(key);
    if (entry === undefined) {
      return null;
    }
    if (now >= entry.expiresAt) {
      NodeVerifyService.cache.delete(key);
      return null;
    }
    return entry.result.clone(true);
  }

  /** 写入有效验真结论缓存（仅 OK / FAILED；通道异常与已取消绝不入缓存）。 */
  static storeCached(key: string, result: NodeVerifyResult, now: number = Date.now()): void {
    const ttl: number = NodeVerifyService.cacheTtlFor(result.status);
    if (ttl <= 0 || result.cancelled) {
      return;
    }
    const stored: NodeVerifyResult = result.clone(false);
    stored.verifiedAt = now;
    if (NodeVerifyService.cache.size >= VERIFY_CACHE_MAX_ENTRIES && !NodeVerifyService.cache.has(key)) {
      const oldestKey: string | undefined = NodeVerifyService.cache.keys().next().value;
      if (oldestKey !== undefined) {
        NodeVerifyService.cache.delete(oldestKey);
      }
    }
    NodeVerifyService.cache.set(key, new VerifyCacheEntry(stored, now + ttl));
  }

  /** 当前物理网络环境标识（结合编排器网络代次 + 系统默认物理网络 ID，切 Wi-Fi/蜂窝立即失效缓存）。 */
  private static currentNetEpoch(orchestrator: ConnectionOrchestrator): string {
    let gen: number = 0;
    try {
      gen = orchestrator.networkGeneration();
    } catch (_e) {
      gen = 0;
    }
    let netId: number = 0;
    try {
      const handle = connection.getDefaultNetSync();
      if (handle !== null && handle !== undefined && handle.netId > 0) {
        netId = handle.netId;
      }
    } catch (_e) {
      netId = 0;
    }
    return `${gen}:${netId}`;
  }

  /**
   * 同步预查短时复用缓存：UI 点选节点前先查一次，命中时直接秒出结果，避免闪现转圈。
   */
  static peekCached(profileId: string, nodeName: string, groupName: string,
    testUrl: string, now: number = Date.now()): NodeVerifyResult | null {
    const effectiveProfileId: string = profileId.length > 0 ? profileId : ProfileRepository.currentId();
    if (effectiveProfileId.length === 0) {
      return null;
    }
    const revision: string = ProfileRepository.revisionOf(effectiveProfileId);
    const orchestrator = ConnectionOrchestrator.instance();
    const connectedSameProfile: boolean = orchestrator.state === ConnState.CONNECTED
      && orchestrator.appliedProfile() === effectiveProfileId;
    const key: string = NodeVerifyService.buildCacheKey(
      effectiveProfileId, revision, nodeName, groupName, testUrl,
      connectedSameProfile, NodeVerifyService.currentNetEpoch(orchestrator));
    return NodeVerifyService.lookupCached(key, now);
  }

  /** 取消当前在途验真（切节点、切订阅、退出面板、进入删除态时调用）。 */
  static cancelCurrent(): void {
    NodeVerifyService.activeSeq++;
    NodeVerifyService.running = false;
    const req = NodeVerifyService.activeReq;
    NodeVerifyService.activeReq = null;
    if (req !== null) {
      try {
        req.destroy();
      } catch (_e) {
        // 已关闭则忽略
      }
    }
  }

  /** 将 2 位 ISO 国家代码转为国旗 emoji（非合法 2 位字母返回空串）。 */
  static countryFlag(code: string): string {
    const clean: string = code.trim().toUpperCase();
    if (clean.length !== 2) {
      return '';
    }
    const c0: number = clean.charCodeAt(0);
    const c1: number = clean.charCodeAt(1);
    if (c0 < 65 || c0 > 90 || c1 < 65 || c1 > 90) {
      return '';
    }
    return String.fromCodePoint(0x1F1E6 + (c0 - 65), 0x1F1E6 + (c1 - 65));
  }

  /** 拼接简洁可读的出口地区 + IP 文案（自动去重如「香港 香港」）。 */
  static formatLocation(country: string, city: string, ip: string, countryCode: string = ''): string {
    const c: string = country.trim();
    const ct: string = city.trim();
    const addr: string = ip.trim();
    const flag: string = NodeVerifyService.countryFlag(countryCode);
    let place: string = '';
    if (c.length > 0 && ct.length > 0 && ct.toLowerCase() !== c.toLowerCase()) {
      place = `${c} ${ct}`;
    } else if (c.length > 0) {
      place = c;
    } else if (ct.length > 0) {
      place = ct;
    }
    if (flag.length > 0 && place.length > 0) {
      place = `${flag} ${place}`;
    }
    if (place.length > 0 && addr.length > 0) {
      return `${place} · ${addr}`;
    }
    if (place.length > 0) {
      return place;
    }
    return addr;
  }

  /** 将内核验真失败类型翻译为面向用户的一句话原因。 */
  static formatReason(errorKind: string, httpStatus: number): string {
    if (errorKind === 'unexpected_status') {
      return httpStatus > 0
        ? `疑似拦截页（返回 HTTP ${httpStatus}）`
        : '疑似拦截页（返回非 204）';
    }
    if (errorKind === 'timeout') {
      return '外网访问超时（5s）';
    }
    if (errorKind === 'dns') {
      return '节点域名无法解析';
    }
    if (errorKind === 'tls') {
      return 'TLS 握手失败（证书或协议异常）';
    }
    if (errorKind === 'dial') {
      return '节点服务器无法连接';
    }
    if (errorKind === 'not_found') {
      return '节点未在内核生效';
    }
    if (errorKind === 'non_outbound') {
      return '该策略项不具备外网出口';
    }
    if (errorKind === 'channel') {
      return '验证通道未就绪，请重试';
    }
    return '无法访问外网';
  }

  /** 将内核验真错误类型映射为唯一真源 `LatencyProbeKind`。 */
  static failKindFor(errorKind: string): string {
    if (errorKind === 'timeout') {
      return LatencyProbeKind.TIMEOUT;
    }
    if (errorKind === 'unexpected_status') {
      return LatencyProbeKind.UNEXPECTED_STATUS;
    }
    if (errorKind === 'dns') {
      return LatencyProbeKind.DNS_UNRESOLVED;
    }
    if (errorKind === 'not_found') {
      return LatencyProbeKind.SWITCH_FAILED;
    }
    if (errorKind === 'non_outbound') {
      return LatencyProbeKind.UNSUPPORTED;
    }
    if (errorKind === 'channel') {
      return LatencyProbeKind.CORE_NOT_READY;
    }
    return LatencyProbeKind.NETWORK_UNREACHABLE;
  }

  /** 构造 `/api/tunbox/verify-node/{name}` 请求 URL（严格透传 expectedStatus）。 */
  static buildVerifyUrl(baseUrl: string, targetName: string, testUrl: string,
    timeoutMs: number = VERIFY_PROBE_TIMEOUT_MS): string {
    let base: string = baseUrl;
    while (base.length > 0 && base.charAt(base.length - 1) === '/') {
      base = base.substring(0, base.length - 1);
    }
    const expected: string = LatencyTestUrl.expectedStatus(testUrl);
    const expectedPart: string = expected.length > 0 ? `&expected=${encodeURIComponent(expected)}` : '';
    return `${base}/api/tunbox/verify-node/${encodeURIComponent(targetName)}`
      + `?url=${encodeURIComponent(testUrl)}&timeout=${timeoutMs}${expectedPart}`;
  }

  /** 解析 `/api/tunbox/verify-node/{name}` 的 HTTP 回复为强类型结果。 */
  static parseVerifyReply(nodeName: string, targetName: string,
    httpCode: number, body: string): NodeVerifyResult {
    const out = new NodeVerifyResult();
    out.nodeName = nodeName;
    out.targetName = targetName;
    if (httpCode === 401 || httpCode === 403 || httpCode <= 0) {
      out.status = NodeVerifyStatus.CHANNEL_ERROR;
      out.errorKind = 'channel';
      out.reasonText = NodeVerifyService.formatReason('channel', 0);
      return out;
    }
    if (httpCode === 404) {
      out.status = NodeVerifyStatus.FAILED;
      out.errorKind = 'not_found';
      out.reasonText = NodeVerifyService.formatReason('not_found', 0);
      return out;
    }
    if (httpCode !== 200 || body.length === 0) {
      out.status = NodeVerifyStatus.CHANNEL_ERROR;
      out.errorKind = 'channel';
      out.reasonText = NodeVerifyService.formatReason('channel', 0);
      return out;
    }
    try {
      const doc = JSON.parse(body) as Record<string, Object>;
      const ok: boolean = doc['ok'] === true;
      if (ok) {
        const rawDelay = doc['delay'];
        const delay: number = typeof rawDelay === 'number' ? rawDelay as number : 0;
        if (!LatencyStrategy.isValidDelay(delay)) {
          out.status = NodeVerifyStatus.CHANNEL_ERROR;
          out.errorKind = 'channel';
          out.reasonText = NodeVerifyService.formatReason('channel', 0);
          return out;
        }
        out.status = NodeVerifyStatus.OK;
        out.delayMs = delay;
        out.direct = doc['direct'] === true;
        out.ip = typeof doc['ip'] === 'string' ? (doc['ip'] as string).trim() : '';
        out.country = typeof doc['country'] === 'string' ? (doc['country'] as string).trim() : '';
        out.countryCode = typeof doc['countryCode'] === 'string' ? (doc['countryCode'] as string).trim() : '';
        out.city = typeof doc['city'] === 'string' ? (doc['city'] as string).trim() : '';
        out.locationText = NodeVerifyService.formatLocation(out.country, out.city, out.ip, out.countryCode);
        return out;
      }
      const errKind: string = typeof doc['errorKind'] === 'string' ? (doc['errorKind'] as string) : 'transport';
      const rawStatus = doc['httpStatus'];
      const httpStatus: number = typeof rawStatus === 'number' ? rawStatus as number : 0;
      out.status = NodeVerifyStatus.FAILED;
      out.errorKind = errKind;
      out.httpStatus = httpStatus;
      out.reasonText = NodeVerifyService.formatReason(errKind, httpStatus);
      return out;
    } catch (_e) {
      out.status = NodeVerifyStatus.CHANNEL_ERROR;
      out.errorKind = 'channel';
      out.reasonText = NodeVerifyService.formatReason('channel', 0);
      return out;
    }
  }

  /**
   * 「试下一个」候选挑选（纯函数）：
   *  - 从当前节点之后开始环形扫描可见列表；
   *  - 跳过当前节点、本轮已试过失败的节点、不可出站策略项（REJECT/PASS）；
   *  - 第一优先级：有有效实测延迟或未测的候选；
   *  - 第二优先级：列表里其余未在本轮试过的候选（给之前超时的节点一次复测机会）。
   */
  static pickNextCandidate(candidates: ProxyNode[], currentName: string,
    triedFailed: Set<string>,
    getRecord: (node: ProxyNode) => LatencyRecord | null): ProxyNode | null {
    const n: number = candidates.length;
    if (n === 0) {
      return null;
    }
    let startIdx: number = -1;
    for (let i = 0; i < n; i++) {
      if (candidates[i].name === currentName) {
        startIdx = i;
        break;
      }
    }
    let fallback: ProxyNode | null = null;
    for (let step = 1; step <= n; step++) {
      const idx: number = (startIdx + step + n) % n;
      const cand: ProxyNode = candidates[idx];
      if (cand.name === currentName) {
        continue;
      }
      if (triedFailed.has(cand.name)) {
        continue;
      }
      if (!ProxyPanelMembers.isTestable(cand)) {
        continue;
      }
      // 跳过纯直连项，避免用户想试代理节点时跳到 DIRECT
      if (cand.proxyType.toLowerCase() === 'direct' || cand.name === 'DIRECT') {
        continue;
      }
      const rec: LatencyRecord | null = getRecord(cand);
      const knownBad: boolean = rec !== null
        && (rec.state === LatencyState.TIMEOUT || rec.state === LatencyState.FAILED);
      if (!knownBad) {
        return cand;
      }
      if (fallback === null) {
        fallback = cand;
      }
    }
    return fallback;
  }

  private static requestVerify(url: string, secret: string, seq: number): Promise<VerifyRequestReply> {
    const req = http.createHttp();
    NodeVerifyService.activeReq = req;
    const headers: Record<string, string> = {};
    headers['Accept'] = 'application/json';
    if (secret.length > 0) {
      headers['Authorization'] = `Bearer ${secret}`;
    }
    return req.request(url, {
      method: http.RequestMethod.GET,
      header: headers,
      connectTimeout: VERIFY_HTTP_TIMEOUT_MS,
      readTimeout: VERIFY_HTTP_TIMEOUT_MS,
      usingCache: false,
      usingProxy: false
    }).then((resp: http.HttpResponse): VerifyRequestReply => {
      const reply = new VerifyRequestReply();
      reply.responseCode = resp.responseCode;
      reply.body = typeof resp.result === 'string' ? resp.result as string : '';
      return reply;
    }).finally((): void => {
      if (NodeVerifyService.activeReq === req) {
        NodeVerifyService.activeReq = null;
      }
      try {
        req.destroy();
      } catch (_e) {
        // 已销毁忽略
      }
      if (seq !== NodeVerifyService.activeSeq) {
        // 已被新请求取代
      }
    });
  }

  /**
   * 对指定节点执行就地验真（严格 204 连通 + 真实出口 IP/地区）。
   * 始终单航班：调用本方法会自动中止上一次未完成的验真。
   * forceRefresh=false 时，短时间内重复点选同一节点直接复用有效缓存（可用 60s / 失败 15s）。
   */
  static async verifyNode(context: Context, profileId: string, nodeName: string,
    groupName: string = '', forceRefresh: boolean = false): Promise<NodeVerifyResult> {
    NodeVerifyService.cancelCurrent();
    const seq: number = ++NodeVerifyService.activeSeq;
    const isCurrent = (): boolean => seq === NodeVerifyService.activeSeq;
    const cancelledResult = (): NodeVerifyResult => {
      const out = new NodeVerifyResult();
      out.nodeName = nodeName;
      out.targetName = nodeName;
      out.status = NodeVerifyStatus.IDLE;
      out.cancelled = true;
      return out;
    };

    NodeVerifyService.running = true;
    let ownsIsolated: boolean = false;
    try {
      const orchestrator = ConnectionOrchestrator.instance();
      orchestrator.init(context);
      await SettingsService.init(context);
      const subs = SubscriptionService.instance();
      await subs.init(context);
      if (!isCurrent()) {
        return cancelledResult();
      }

      const effectiveProfileId: string = profileId.length > 0 ? profileId : ProfileRepository.currentId();
      if (effectiveProfileId.length === 0) {
        const err = new NodeVerifyResult();
        err.nodeName = nodeName;
        err.status = NodeVerifyStatus.CHANNEL_ERROR;
        err.errorKind = 'channel';
        err.reasonText = '当前没有可用订阅配置';
        return err;
      }

      const revision: string = ProfileRepository.revisionOf(effectiveProfileId);
      const settings = await SettingsService.load();
      if (!isCurrent()) {
        return cancelledResult();
      }

      const connectedSameProfile: boolean = orchestrator.state === ConnState.CONNECTED
        && orchestrator.appliedProfile() === effectiveProfileId;
      const globalUrl: string = BackgroundLatencyService.resolveTestUrl(settings);
      const netEpoch: string = NodeVerifyService.currentNetEpoch(orchestrator);
      const cacheKey: string = NodeVerifyService.buildCacheKey(
        effectiveProfileId, revision, nodeName, groupName, globalUrl, connectedSameProfile, netEpoch);

      if (!forceRefresh) {
        const cached: NodeVerifyResult | null = NodeVerifyService.lookupCached(cacheKey);
        if (cached !== null) {
          AppLogger.info(TAG, `verify cache hit: node=${nodeName} status=${cached.status} `
            + `delay=${cached.delayMs}ms ageMs=${Math.max(0, Date.now() - cached.verifiedAt)}`);
          return cached;
        }
      }

      const isolated: boolean = !connectedSameProfile
        && (effectiveProfileId !== ProfileRepository.currentId()
          || orchestrator.state === ConnState.CONNECTED);

      let api: ClashApiService | null = null;
      if (connectedSameProfile) {
        api = orchestrator.api;
      } else if (isolated) {
        api = await IsolatedLatencyCore.open(context,
          async (ports: IsolatedLatencyPorts, secret: string): Promise<string> =>
            orchestrator.buildIsolatedLatencyYaml(effectiveProfileId, settings,
              ports.apiPort, ports.mixedPort, ports.dnsPort, secret));
        ownsIsolated = true;
      } else {
        api = await orchestrator.ensureLatencyApi(true);
      }

      if (!isCurrent()) {
        return cancelledResult();
      }
      if (api === null) {
        const err = new NodeVerifyResult();
        err.nodeName = nodeName;
        err.status = NodeVerifyStatus.CHANNEL_ERROR;
        err.errorKind = 'channel';
        err.reasonText = orchestrator.latencyChannelError() || NodeVerifyService.formatReason('channel', 0);
        return err;
      }

      // 解析真实测速目标名与 URL（组行自动解析至当前出口，避免拿组名覆盖真实出口结论）
      const groups = subs.groupsOf(effectiveProfileId);
      let targetName: string = nodeName;
      let testUrl: string = globalUrl;
      let model = CoreCatalogService.forProfile(effectiveProfileId, revision);
      if (model === null) {
        if (isolated) {
          const rawJson = await api.proxiesJson();
          if (rawJson !== null) {
            model = CoreCatalog.parse(rawJson);
          }
        } else {
          model = await CoreCatalogService.refresh(api, false, effectiveProfileId, isCurrent);
        }
      }
      if (!isCurrent()) {
        return cancelledResult();
      }
      if (model !== null) {
        const selections = connectedSameProfile ? null
          : ProxyPanelMembers.selectionsFor(settings.proxyGroupSelections, effectiveProfileId);
        const resolved = ProxyPanelMembers.delayTarget(
          model, nodeName, groupName, globalUrl, '', groups, selections);
        if (resolved !== null && resolved.name.length > 0) {
          targetName = resolved.name;
          if (resolved.url.length > 0) {
            testUrl = resolved.url;
          }
        }
      }

      const verifyUrl: string = NodeVerifyService.buildVerifyUrl(
        api.endpointBase(), targetName, testUrl, VERIFY_PROBE_TIMEOUT_MS);
      const reply = await NodeVerifyService.requestVerify(verifyUrl, api.endpointSecret(), seq);
      if (!isCurrent()) {
        return cancelledResult();
      }

      const result = NodeVerifyService.parseVerifyReply(nodeName, targetName, reply.responseCode, reply.body);
      const doneAt: number = Date.now();
      result.verifiedAt = doneAt;
      if (result.status === NodeVerifyStatus.OK || result.status === NodeVerifyStatus.FAILED) {
        NodeVerifyService.storeCached(cacheKey, result, doneAt);
      }

      // 同步回 LatencyLiveView 与持久化，确保节点列表延迟与验真条口径一致（通道失败绝不写节点结论）
      if (result.status === NodeVerifyStatus.OK || result.status === NodeVerifyStatus.FAILED) {
        const now: number = doneAt;
        const scope = new LatencyContext(effectiveProfileId, revision, testUrl, '');
        if (result.status === NodeVerifyStatus.OK) {
          const rec = LatencyRecord.measured(targetName, result.delayMs, LatencyChannel.CORE, now);
          rec.source = 'verify';
          rec.context = scope;
          LatencyLiveView.setRecord(rec);
          LatencyLiveView.flushNow();
          await LatencyStoreBridge.ensureStore(context);
          await LatencyStoreBridge.persistConclusions([targetName], scope);
        } else {
          const failKind: string = NodeVerifyService.failKindFor(result.errorKind);
          if (LatencyProbeKind.isVerdictKind(failKind)) {
            const state: number = failKind === LatencyProbeKind.TIMEOUT
              ? LatencyState.TIMEOUT : LatencyState.FAILED;
            const rec = LatencyRecord.failed(targetName, state, now, LatencyChannel.CORE, failKind);
            rec.source = 'verify';
            rec.context = scope;
            LatencyLiveView.setRecord(rec);
            LatencyLiveView.flushNow();
            await LatencyStoreBridge.ensureStore(context);
            await LatencyStoreBridge.persistConclusions([targetName], scope);
          }
        }
      }

      AppLogger.info(TAG, `verify done: node=${nodeName} target=${targetName} status=${result.status} `
        + `delay=${result.delayMs}ms err=${result.errorKind} httpStatus=${result.httpStatus} `
        + `hasExit=${result.ip.length > 0}`);
      return result;
    } catch (e) {
      if (!isCurrent()) {
        return cancelledResult();
      }
      const msg: string = AppLogger.errText(e);
      AppLogger.warn(TAG, `verify node failed (${nodeName}): ${msg}`);
      const err = new NodeVerifyResult();
      err.nodeName = nodeName;
      err.targetName = nodeName;
      err.status = NodeVerifyStatus.CHANNEL_ERROR;
      err.errorKind = 'channel';
      err.reasonText = msg.length > 0 && msg.length <= 40 ? msg : NodeVerifyService.formatReason('channel', 0);
      return err;
    } finally {
      if (ownsIsolated) {
        await IsolatedLatencyCore.close();
      }
      if (seq === NodeVerifyService.activeSeq) {
        NodeVerifyService.running = false;
      }
    }
  }
}

// 阻止编排器在就地验真期间回收空闲无头测速核
const verifyBusyProbe = (): boolean => NodeVerifyService.isRunning();
if (!ConnectionOrchestrator.testCoreBusyProbes.includes(verifyBusyProbe)) {
  ConnectionOrchestrator.testCoreBusyProbes.push(verifyBusyProbe);
}

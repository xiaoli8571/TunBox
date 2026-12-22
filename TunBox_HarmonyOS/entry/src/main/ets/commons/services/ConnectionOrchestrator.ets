import { LatencyContext } from './LatencyState';
import { LatencyTestUrl } from '../latency/LatencyTestUrl';
/**
 * 连接编排器：管理连接状态机、VPN 能力拉起、Clash API 就绪等待
 * 移植自 upstream: TunBox_Android/lib/services/connection_orchestrator.dart
 *                packages/tunbox_shared/lib/utils/connection_intent_tracker.dart
 *                connection_transition_queue.dart / core_recovery_policy.dart
 *
 * 链路（API 26 实测形态）：
 *   connect() → 写 Mihomo YAML 到 cacheDir → startVpnExtensionAbility(want.parameters.configPath)
 *   → VpnExtensionAbility：create() 得到 TUN fd → coreBridge.attachTun + startCore
 *   → 本编排器轮询 Clash API 就绪 → selectNode → CONNECTED
 */
import { vpnExtension, webSocket } from '@kit.NetworkKit';
import { isNonRetryableStartupError, CORE_READY_WAIT_MS } from './VpnRecoveryPolicy';
import { GeoAssetManager, GeoAssetStatus, AssetMirror, AssetDownloadFn } from './GeoAssetManager';
import lazy { GeoDataInstaller } from './GeoDataInstaller';
import { OrchestratorNetChecks, RuntimePorts } from './OrchestratorNetChecks';
import { UnifiedScheduler } from './UnifiedScheduler';
import type Want from '@ohos.app.ability.Want';
import { BusinessError } from '@kit.BasicServicesKit';
import { fileIo as fs } from '@kit.CoreFileKit';
import { notificationManager } from '@kit.NotificationKit';
import { util } from '@kit.ArkTS';
import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import lazy { coreBridge } from '../../core/CoreBridge';
import { ClashApiService, KernelGroupSelection, TrafficSnapshot } from './ClashApiService';
import { KernelSelectionManager } from './KernelSelectionManager';
import { ConnectionEvents, ConnEvent, ConnListener, ReconnectReason } from './ConnectionEvents';
import { ConnectionTarget, ConnectionTargetSource, RuntimeConfigBuilder, RuntimeConfigMode, RuntimeConfigProfile } from '../config/RuntimeConfigBuilder';
import { ProfileOverrideStore } from './ProfileOverrideStore';
import { ClashConfigGenerator } from './ClashConfigGenerator';
import { ProxyPanelMembers } from '../tunbox/ProxyPanelMembers';
import { ProxyGroup } from '../models/ProxyGroup';
import { ConfigValidator } from './ConfigValidator';
import { DoHResolver } from './DoHResolver';

import { SubscriptionService } from './SubscriptionService';
import { SubscriptionRefreshStatus, SubscriptionRefreshResult } from '../models/Subscription';
import { SettingsService, ConnectionSnapshot, AppRoutingSnapshot } from './SettingsService';
import { TunBoxNotifier } from './TunBoxNotifier';
import { TaskProgressUpdater } from './TaskProgressUpdater';
import { TunnelAuthorityState, resolveAuthority, parseExtensionStatus, ExtensionStatusView, deriveUiPhase } from './TunnelAuthority';
import {
  MAX_STATE_FILE_BYTES,
  SyncReadResult, clearPrivateArtifacts, heartbeatAgeFromText, parseHeartbeatTimestamp, testConfigFileName,
  tunnelSessionConfigPath, tunnelReloadConfigPath
} from './RuntimeFilePolicy';
import { chmodPrivate, ensurePrivateDir, privateFs, removeTestConfigs, removeTunnelSessionConfigs } from './PrivateFileStore';
import { ConnState } from './connection/ConnState';
import { ConnectionStateMachine } from './connection/ConnectionStateMachine';
import { ConnectionAttempt, ConnectionAttemptClock } from './connection/ConnectionAttempt';
import {
  ReconnectAttemptOutcome, ReconnectHost, ReconnectManager, ReconnectRuntimeState, ReconnectTelemetry
} from './connection/ReconnectManager';

import { SingleFlightTestCore } from './TestCoreFlight';
import { NetworkStateWatcher, NetworkStateListener, NetTypes } from './NetworkStateWatcher';
import {
  LinkHealthReport, LinkHealthSummary, runLinkHealthCheck, summarize, repairSteps, RepairActions
} from './LinkHealthChecker';
import { OrchestratorHealthProbes, OrchestratorHealthView } from './OrchestratorHealthProbes';
import { NodeSortSnapshot, NodeLatencyRecord } from './NodeSortPersistence';
import {
  NodeCandidate, SelectorOptions, nextBestNode, failoverAllowed, LATENCY_UNTESTED, LATENCY_FAILED
} from './SmartSelector';
import { AppSettings, AutoSelectModes } from '../models/AppSettings';
import { AppRoutingPolicy, AppRoutingRuntime } from './AppRoutingPolicy';
import { ProxyNode } from '../models/ProxyNode';
import { AppDiagnostics } from '../models/PublicIpInfo';
import { AppProxyRoute } from './AppProxyRoute';
import { AppLogger } from '../utils/AppLogger';
// FlClash 同构：当前 Profile 原文（配置基底）
import { ProfileRepository } from '../tunbox/ProfileRepository';
import { TunBoxProfileBuilder } from '../tunbox/TunBoxProfileBuilder';
import { CoreCatalogService } from '../tunbox/CoreCatalogService';
import { CoreNodeBridge } from '../tunbox/CoreNodeBridge';

// 状态枚举已抽到零依赖叶子模块（避免 stateMachine ↔ orchestrator 循环依赖）；
// 这里再导出，保持既有 `import { ConnState } from '.../ConnectionOrchestrator'` 不变。
export { ConnState, GeoAssetStatus, RuntimePorts };
// 重连运行态快照已随 ReconnectManager 迁到 connection/（Phase 3）；同样再导出，
// 保证 `import { ReconnectRuntimeState } from '.../ConnectionOrchestrator'` 的调用点不改。
export { ReconnectRuntimeState, ReconnectTelemetry };

/**
 * 代理模式（规则 / 全局 / 直连）切换的落点。
 *
 * 2026-11-03 用户口径：「规则、全局、直连切换如果需要重启代理生效，就在代理连接
 * 状态下自动启动代理」。UI 按这个返回值给准确反馈，不再统一说「下次连接生效」。
 */
export enum ProxyModeApply {
  /** 已重建代理会话，新模式已通过启动校验。 */
  RESTARTED = 'restarted',
  /** 当前未连接或本次切换已被停止/更新的选择取代。 */
  DEFERRED = 'deferred'
}

/**
 * 用户手动选节点/策略组的落点。
 *
 * 同订阅在线优先走热切换（PUT /proxies + 清理旧连接，不拆 TUN、不重载规则）；
 * 仅在跨订阅或热切换无法确认时回退热重载/重连。
 */
export enum NodeSwitchOutcome {
  /** 同订阅在线热切换已确认生效（未重启内核，未重新加载规则）。 */
  HOT = 'hot',
  /** 已重建代理会话，新选择已通过启动校验。 */
  RESTARTED = 'restarted',
  /** 当前未连接或本次切换已被停止/更新的选择取代。 */
  DEFERRED = 'deferred'
}

const TAG = 'ConnectionOrchestrator';
const MIXED_PORT = 7890;
const API_PORT = 9090;
const DNS_LISTEN_PORT = 1053;
const CONFIG_FILE = 'mihomo_config.yaml';
/**
 * 最后一份「内核真的连上过」的配置快照。
 *
 * 设备侧没有可以单独跑 `-t` 的内核（core 只对外暴露 controller 通道），
 * 所以冷启动**无法**在写盘前预校验。冷启动改用等价保证：
 *   连上成功 → 快照；下次被内核拒载（parse config）→ 自动回滚到快照。
 * 效果与 FlClash 的「校验通过才替换」一致：坏配置永不永久顶掉能用的配置。
 */
const LAST_GOOD_CONFIG_FILE = 'mihomo_config.lastgood.yaml';
const START_ERROR_FILE = 'vpn_start_error.txt';
const START_OK_FILE = 'vpn_start_ok.txt';
/** 本次拉起的路由参数快照（扩展进程在 want 被系统丢弃时回退读取，见 VpnExtensionAbility） */
const START_PARAMS_FILE = 'vpn_start_params.json';
/** 扩展进程 onCreate 送达标记（识别被系统吞并的 start；与扩展侧常量同名同值） */
const LAUNCH_EPOCH_FILE = 'vpn_launch_epoch.txt';
/** 拉起后等待 onCreate epoch 出现的窗口（ms）；超时按"start 被吞"重发一次 */
const LAUNCH_EPOCH_WAIT_MS = 5000;
/**
 * epoch 轮询步长（ms）。扩展进程把 writeLaunchEpoch 作为 onCreate 的第一条语句，
 * 所以正常情况下标记几乎立刻出现 —— 步长直接等于"每次成功连接白白多付的等待上限"。
 * 原为 250ms，这里降到 30ms：文件只有十几字节，readCapped 开销可忽略，
 * 而 5s 窗口内的轮询次数（约 170 次）依然远低于系统调度噪声。
 */
const LAUNCH_EPOCH_POLL_MS = 30;
/** Extension 主导的权威运行态文件（事件驱动写入）。 */
const EXTENSION_STATUS_FILE = 'vpn_status.json';
/** 扩展进程心跳文件（扩展侧每 5s 原子覆写时间戳） */
const HEARTBEAT_FILE = 'vpn_heartbeat.txt';
/** 存活租约的原子替换临时文件（与扩展侧同名同值，清理时一并删除） */
const HEARTBEAT_TMP_FILE = 'vpn_heartbeat.txt.tmp';
/**
 * 心跳超过该时长视为**扩展进程失联**（ms）。
 *
 * 2026-10-20 自动断开整改：心跳语义从「内核活着」收敛为「扩展进程还活着」——
 * 扩展侧改为 5s 独立定时器无条件刷新（见 VpnExtensionAbility.LEASE_REFRESH_MS），
 * 且不再在探针判死时删掉心跳文件。「内核是否活着」改由 vpn_status.json 的
 * coreAlive 字段表达。两个维度混成一个信号，正是假判死的源头。
 */
const HEARTBEAT_STALE_MS = 15000;
/**
 * 连续多少次「非存活」观测才升级为内核死亡并触发自愈。
 *
 * 观测分两档：
 *  - STALE / UNKNOWN 都必须先复探真实 controller，再跨至少 6s 连续确认 3 次。
 *    锁屏可能暂停 ArkTS 的租约定时器，而原生代理仍在转发；旧心跳不是死亡证明。
 */
const CORE_DEATH_CONFIRMATIONS = 3;
const CORE_LIVENESS_POLL_MS = 3000;
const CORE_DEATH_CONFIRM_MS = (CORE_DEATH_CONFIRMATIONS - 1) * CORE_LIVENESS_POLL_MS;
/**
 * 扩展侧恢复「卡死」阈值：recovering 相位下 status 文件 ts 停更超过该时长即视为
 * 恢复编排不再前进（有界预算耗尽后的终态）。须大于扩展最大恢复退避间隔。
 */
const CORE_RECOVERY_STUCK_MS = 90000;

/** 心跳观测的三态判定结果 */
enum LivenessVerdict {
  /** 心跳新鲜：扩展进程与隧道都在 */
  ALIVE = 0,
  /** 心跳过期：刷新方失联（强证据） */
  STALE = 1,
  /** 心跳读不到：文件缺失/空/损坏（弱证据，不等于已死） */
  UNKNOWN = 2
}
/** 同一状态同步周期内复用文件探针，避免 heartbeat/start-ok 被重复同步读取。 */
const STATE_PROBE_CACHE_MS = 120;
/**
 * API readiness 快速起步并有上限退避，总超时仍由调用方 deadline 决定。
 *
 * 2026-10-19 稳定性回退：上限 150ms → 300ms（回到 0.3.3 取值）。
 * 0.4.0 曾为提速砍到 150ms，收益是「内核已就绪但未被探测到」的滞后上限减半
 * （真机 100–500ms 级），但代价是连接成功判定整体提前，把「已连接」上屏与
 * 「节点钉选/首个请求可用」之间的窗口拉大 —— 见 connect() 里 selectNode 的
 * 恢复注释。稳定性优先，故退回 300ms；后续若再提速，必须与 selectNode 的
 * await 语义一起评估，不能单独改。
 */
const READINESS_INITIAL_DELAY_MS = 40;
const READINESS_MAX_DELAY_MS = 300;
/** Two-second traffic sampling reduces /connections allocations and UI redraws. */
const TRAFFIC_POLL_INTERVAL_MS = 2000;
/** 应用退到后台后的流量轮询间隔（ms）：降低 /connections 与通知 IPC 唤醒频率，回前台立即恢复 2s */
const BG_TRAFFIC_POLL_INTERVAL_MS = 15000;
/** 运行时配置文件最大读取字节数（与扩展侧 readConfigText 8MB 上限一致，覆盖大型 JSON/YAML 配置） */
const MAX_CONFIG_READ_BYTES = 8 * 1024 * 1024;

export type SubscriptionApplyState = 'offline' | 'pending' | 'applied' | 'unconfirmed' | 'rolled-back';

/** Existing hot reload outcome, scoped to the submitted profile and tunnel session. */
class HotProfileApplyEvidence {
  profileId: string = '';
  revision: string = '';
  connectSeq: number = -1;
  generation: number = -1;
  rolledBack: boolean = false;
}

/** 从运行配置（JSON 或 YAML）解析出的本地控制器与端口元数据（ArkTS 显式类型类） */
class RuntimeEndpoint {
  public apiPort: number = 0;
  public mixedPort: number = 0;
  public dnsPort: number = 0;
  public mode: string = '';
  public leakProtectionGroupName: string = '';
}
/** 测速内核停扩展的重试次数与间隔：停失败必须重试，或至少让下次启动能正确重建 */
const TEST_CORE_STOP_ATTEMPTS = 2;
const TEST_CORE_STOP_RETRY_DELAY_MS = 300;
/** 测速内核启动失败后的负缓存冷却：只拦自动预热，避免后台反复白等一次启动窗口 */
const TEST_CORE_NEGATIVE_COOLDOWN_MS = 45000;
/**
 * 测速核「拉起前准备」的预算：DoH 预解析（RuntimeConfigBuilder.DOH_BUDGET_MS = 6s）
 * + 生成/校验配置 + 停旧扩展（600ms 宽限）+ 拉起扩展进程。真机实测合计 1~3s。
 * 这是旧的 15s 外层超时原本要覆盖的那一段（它没算内核自己的启动时间）。
 */
const TEST_CORE_LAUNCH_PREP_MS = 15000;
/**
 * 单航班外层超时 = 准备预算 + 等内核就绪的窗口。
 *
 * 2026-11-11 真机定案：旧值写死 15000，比内核单个规则集的原生下载上限（20s）还短。
 * 订阅自带 rule-providers 且本地还没缓存时，内核在合法等待，外层先到点把扩展连同
 * 内核一起销毁 → 永远「测速通道未就绪」，重试也一样。外层必须**晚于**里面的就绪
 * 窗口（CORE_READY_WAIT_MS，从内核常量派生），它只兜「准备阶段卡死」这一种情况。
 */
const TEST_CORE_FLIGHT_TIMEOUT_MS = TEST_CORE_LAUNCH_PREP_MS + CORE_READY_WAIT_MS;
/** 等内核启动超过这么久，才向界面透出「内核在加载订阅规则集」（正常启动 < 150ms） */
const CORE_START_HINT_AFTER_MS = 3000;
/**
 * 预热/测速内核的空闲回收窗口（毫秒）。
 *
 * 【2026-10-26 由 90s 放宽到 10 分钟】用户反馈「点了测速，要先『准备测速通道』
 * 好几秒才开始，别的客户端点下去就测」。真机时间线（冷通道）：点击 →
 * 读 profile 1.1MB + 合并生成配置 ~1.5s → 停旧扩展 600ms → 启扩展 ~165ms →
 * 就绪轮询 ~200ms → 预热窗口 1.0s ⇒ 约 3.5~5s 才有第一个探测。
 * 90s 的回收窗口意味着用户看完结果、翻两下页面再点一次，就要把这 5s 重付一遍。
 *
 * 代价：测速核（headless mihomo）在空闲期常驻（约 30~60MB 内存 + 一个回环端口）。
 * 这是「点下去立刻开测」必须付的成本 —— 三家桌面端内核本身就常驻，不存在
 * 「每次测速都冷启动一个内核」的行为。空闲回收仍在（不是永不回收），
 * 只是窗口改成与用户操作节奏同量级。
 */
const TEST_CORE_IDLE_RECYCLE_MS = 600000;

/** vpn_start_params.json 的落盘结构（键名与扩展侧 readStartParamsFallback 解析一致） */
class StartParamsRecord {
  public configPath: string = '';
  public appRoutingMode: string = '';
  public appRoutingNeedsReview: boolean = false;
  public appRoutingPackagesJson: string = '';
  public ts: number = 0;
}

export function nextReadinessDelayMs(currentMs: number): number {
  if (currentMs <= 0) {
    return READINESS_INITIAL_DELAY_MS;
  }
  return Math.min(currentMs * 2, READINESS_MAX_DELAY_MS);
}

/** 单个修复动作的执行结果（内部结构） */
class RepairOutcome {
  text: string = '';
  /** 是否执行了重建/重连 */
  usedReconnect: boolean = false;
  /** 是否应终止后续修复（需要用户介入） */
  stop: boolean = false;
}

/** 网络类型变化重建连的退避基准（ms）：1s/2s/4s/8s */
const RECONNECT_BASE_MS: number = 1000;
/** 退避上限（ms），可经 setReconnectBackoffMax 覆盖 */
const RECONNECT_MAX_MS: number = 8000;
/** 网络切换触发的最大重连尝试次数 */
const RECONNECT_MAX_ATTEMPTS: number = 3;

/**
 * DoH 快照（节点域名 → 固定 IP + 本次尝试解析过的域名名单）。
 *
 * 测速侧靠它区分「域名无法解析」（在名单里、却没解析出 IP）与「没试过解析」（不在名单里）——
 * 后者必须记 unknown，不能误报成解析失败。
 */
export class LatencyHostSnapshot {
  /** 小写域名 → 固定 IP（没解析出来的域名不在表里）。 */
  pins: Record<string, string> = {};
  /** 本次**实际尝试过**解析的域名（小写）。 */
  attempted: string[] = [];
  /** 预解析**查到了地址**的域名（小写；含被丢弃的 ⇒ 不能误报失败）。 */
  resolved: string[] = [];
  /** 预解析**查了但没查到地址**的域名（小写）⇒ 真·解析失败。 */
  failed: string[] = [];
}

export class ConnectionOrchestrator implements NetworkStateListener, OrchestratorHealthView {
  /**
   * 进程级单例: 每个页面必须共享同一个 orchestrator 实例。
   * 此前各页面各 new 一个, 新实例 state 永远是 DISCONNECTED —— 切换页面时
   * 主页 onPageShow 误判"未连接"触发重连, 且 connect() 每次生成新 API secret,
   * 其他页面持有的旧 secret 全部 401(延迟测试"超时"的根因)。
   */
  private static shared: ConnectionOrchestrator | null = null;

  static instance(): ConnectionOrchestrator {
    if (ConnectionOrchestrator.shared === null) {
      ConnectionOrchestrator.shared = new ConnectionOrchestrator();
    }
    return ConnectionOrchestrator.shared;
  }

  /**
   * 内核即将停止（拆隧道 / 回收测速核）前的收尾钩子。
   *
   * 记账侧（TrafficStatsStore）在此注册：内核进程一停，它那份累计计数器就随之消失，
   * 尚未落盘的增量会永久丢失。用"注册表"而不是直接 import，是为了避免与
   * TrafficStatsStore 形成循环依赖（后者已 import 本类）。
   */
  static readonly preCoreStopHooks: (() => void)[] = [];

  /** 内核（含测速核）即将停止：先让记账侧把未落盘的增量补齐并落盘。 */
  private flushTrafficAccounting(): void {
    for (const hook of ConnectionOrchestrator.preCoreStopHooks) {
      try {
        hook();
      } catch (e) {
        AppLogger.warn(TAG, `traffic flush hook failed: ${AppLogger.errText(e)}`);
      }
    }
  }

  state: ConnState = ConnState.DISCONNECTED;
  traffic: TrafficSnapshot = { uploadBytes: 0, downloadBytes: 0, uploadSpeed: 0, downloadSpeed: 0 };
  /**
   * 内核**累计**流量（仅成功轮询时更新；失败/未连接时保持上一次值）。
   *
   * 为什么单列一份：记账（TrafficStatsStore）必须拿到"只增不减"的可信累计值。
   * `traffic` 在探测失败时会被清零（UI 语义），拿它做差分会把"探测失败"误判成
   * "内核归零"，既丢量也虚高。`-1` = 本进程尚未拿到任何有效样本。
   */
  coreTotalUp: number = -1;
  coreTotalDown: number = -1;
  publicIp: string = '';
  startedAt: number = 0;
  lastError: string = '';
  api: ClashApiService = new ClashApiService();
  /** 本次连接是否启用 IPv6 入站（连接时探测, 无 IPv6 环境自动绕过） */
  ipv6Active: boolean = false;
  private monitorTimer: number = -1;
  private trafficTimer: number = -1;
  /** Prevent overlapping requests when a traffic poll is slow. */
  private trafficPollRunning: boolean = false;
  /** 应用处于后台时降频轮询流量，避免 2s 一次的 /connections 与实况窗 IPC 持续唤醒。 */
  private appInBackground: boolean = false;
  private lastBgTrafficPollAt: number = 0;

  setAppBackground(inBackground: boolean): void {
    this.appInBackground = inBackground;
    if (!inBackground) {
      this.lastBgTrafficPollAt = 0;
    }
    if (this.trafficTimer >= 0) {
      UnifiedScheduler.retime(this.trafficTimer,
        inBackground ? BG_TRAFFIC_POLL_INTERVAL_MS : TRAFFIC_POLL_INTERVAL_MS);
    }
  }
  private connectSeq: number = 0; // 进程内启动序列，仅用于取消同进程旧连接流程
  /**
   * 持久化 VPN 会话代次。每次用户连接或主动停止前递增并写入 ConnectionSnapshot；
   * 所有跨进程、延迟及异步结果必须校验此值，不能只依靠会随 UI 进程回收而丢失的 connectSeq。
   */
  private sessionGeneration: number = 0;
  /** 连接期间收到的断开意图。requestDisconnect 会立即使旧连接代际失效。 */
  private disconnectRequested: boolean = false;
  /** 重复 Form 事件复用同一停止 Promise，避免重复停止扩展和 native core。 */
  private disconnectTask: Promise<void> | null = null;
  /** 真实会话启停和热加载共用资源队列；恢复逻辑在事务释放后运行。 */
  private lifecycleWrites: Promise<void> = Promise.resolve();
  private failedConnectSeq: number = -1;
  private context: Context | null = null;
  private apiSecret: string = '';
  private stateProbeCachedAt: number = 0;
  private stateProbeStartOk: boolean = false;
  private stateProbeHeartbeatAge: number = -1;
  private lastSubs: SubscriptionService | null = null;
  private lastNode: ProxyNode | null = null;
  /**
   * 当前出口的**单一事实源**（已拆为独立管理器，2026-10-27 架构收口）。
   * UI/日志/快照只读它，禁止再各自用 preferredNode* 推出「当前节点」。
   */
  private kernelSelection: KernelSelectionManager = new KernelSelectionManager();
  /** 内核出口轮询节拍计数（每 N 次流量轮询对齐一次内核）。 */
  private exitPollTick: number = 0;
  /** 后台订阅刷新互斥（连接路径不再等待它）。 */
  private backgroundRefreshRunning: boolean = false;
  /**
   * 本次查询是否已经为「零节点」自动拉取过一次订阅。
   *
   * 全新安装的用户进应用就点连接：订阅已添加但从未拉取成功 → nodes 为空。
   * 旧实现对此毫无拦截，照样拉起 VPN 扩展，交出一份 1861 字节的空壳配置，
   * 内核 20s 不响应后报「规则集缺失请重试」——把用户引向完全错误的方向
   * （见 docs/first-connect-empty-nodes-rootcause.md）。
   * 这里自动补一次拉取；只补一次，避免无网时反复拉取把连接流程拖死。
   */
  private zeroNodeAutoRefreshDone: boolean = false;
  /** 上次连接写入配置的 DoH pin 结果 + GEOIP 判定，供热重载复用（避免重建隧道）。 */
  private lastProxyHosts: Record<string, string> = {};
  /**
   * 本次 DoH 预解析**实际尝试过**的域名名单（小写）。
   *
   * 测速侧要靠它区分「解析失败」与「根本没试过」：只有**在名单里**且没解析出 IP 的
   * 域名才算「域名无法解析」；不在名单里的一律记 unknown（不能误报）。
   */
  private lastProxyHostAttempted: string[] = [];
  /**
   * 本次预解析**查到了地址**的域名（小写）。
   *
   * 为什么单独存：`pins` 只含**被 pin 住**（写进 hosts）的域名；
   * 「查到了但因易变/劫持嫌疑被丢弃」的域名不在 pins 里，却**确实解析成功** ⇒
   * 只看 pins 会把它误判成「解析失败」。
   */
  private lastProxyHostResolved: string[] = [];
  /**
   * 本次预解析**查了但没查到地址**的域名（小写）⇒ 真·解析失败。
   *
   * 这是「域名下线」的唯一可靠判据：只有**真的查过**且失败才算；
   * 「没查过」（短 TTL 故意不 pin）绝不能算失败。
   */
  private lastProxyHostFailed: string[] = [];
  private lastGeoipReady: boolean = false;
  /** 去广告规则集文件是否已就绪（事实位；是否声明由 builder 统一决策）。 */
  private lastRuleProviderFileReady: boolean = false;
  /**
   * 真实隧道当前配置所对应的**节点集指纹**（'' = 未登记）。
   * 隧道配置同样只在连接那一刻生成一次；订阅集合变了之后隧道里就缺新节点，
   * 新节点不在内核代理表 → 测速 404 → UI「未生效」。测速取通道前用它判断
   * 隧道配置是否过期（过期就热重载，不拆隧道）。
   */
  private tunnelConfigFingerprint: string = '';
  /** 本次会话实际启用的 mihomo 端口（reservePorts 探测后更新；热重载必须复用，禁止重选）。 */
  private apiPort: number = API_PORT;
  private mixedPort: number = MIXED_PORT;
  private dnsPort: number = DNS_LISTEN_PORT;
  /** 规则/站点等变更触发的热重载在途门控（防并发重载）。 */
  private reloading: boolean = false;
  /**
   * 最近一次**生成配置时**使用的 profile id（FlClash 的「已生效 profile」）。
   *
   * 内核只有一份配置；订阅切换/刷新后若这里与 `ProfileRepository.currentId()` 不一致，
   * 说明内核里还是旧订阅的节点 —— 此时`/proxies`读到的是旧集合，
   * 测速就会出现「测的是 A 订阅、界面显示 B 订阅 → 全是 --」。
   */
  private appliedProfileId: string = '';
  /** 最近一次**生成**配置用的 profile id（还没被内核确认）。 */
  private pendingProfileId: string = '';
  private pendingProfileRevision: string = '';
  private appliedProfileRevision: string = '';
  /** Only tunnel acknowledgements, never the headless latency core. */
  private tunnelProfileSeq: number = -1;
  private tunnelProfileGeneration: number = -1;
  private hotProfileApply: HotProfileApplyEvidence | null = null;
  private lastGoodConfigSeq: number = -1;
  private lastGoodConfigFingerprint: string = '';
  /**
   * 「内核接受了一份配置」的序号：隧道起核 / 热重载 / 测速核就绪 / 热重载回滚各 +1。
   *
   * 供界面判断「内核节点目录是否可能已变」。只看 profile id 与出口名不够：同一份订阅
   * 刷新后热重载、或只改规则的热重载，id 与出口名都不变，但内核里的节点与各组的当前
   * 选择已经换了一批。
   */
  private kernelConfigSeqValue: number = 0;
  private recoveryAttempts: number = 0; // 内核恢复退避计数（对应 core_recovery_policy）
  private lastNodeName: string = '';

  // ── 第二阶段：网络切换感知 → 退避智能重连 ──────────────────────────
  private netWatcher: NetworkStateWatcher | null = null;
  /** 上一次已上报的网络类型（'' = 尚未建立基线） */
  private lastNetType: string = '';
  /** 上一次处理过的网络事件代数（防重复处理） */
  private lastNetGeneration: number = -1;
  private reconnects: ReconnectManager | null = null;

  /**
   * 连接事务时钟（2026-10-27 P0）。
   * `connectSeq` 仍管请求排队；这里管「单次连接事务是否还有效」，
   * 每个长 await 之后统一 checkpoint，旧事务不得再写状态/设置/出口。
   */
  private readonly attempts: ConnectionAttemptClock = new ConnectionAttemptClock();
  /** 最近一次用户主动断开的时间（诊断用；不影响判断，判断看 disconnectRequested）。 */
  private lastUserDisconnectAt: number = 0;

  // ── 第二阶段：链路自检 → 有限自动修复 ──────────────────────────────
  private healthReport: LinkHealthReport | null = null;
  private healthSummaryCache: LinkHealthSummary | null = null;
  private healthRepairCache: string[] = [];
  private healthRunning: boolean = false;
  private coreLossHandling: boolean = false;
  private restoreTask: Promise<string> | null = null;
  /** 异常退出后的恢复链；失败回滚只清运行资源，保留持久连接意图。 */
  private automaticRecoveryActive: boolean = false;
  /** 连续「非存活」观测票数（累计到 CORE_DEATH_CONFIRMATIONS 才升级为内核死亡）。 */
  private coreDeathStrikes: number = 0;
  private coreDeathFirstAt: number = 0;
  private coreDeathLastAt: number = 0;
  /**
   * 「心跳新鲜但内核已死」（终态黑洞）观测票（2026-10-24 P1 修复，独立于上面的
   * 心跳死亡三票）：扩展侧恢复预算（3 热恢复 + 2 重建）耗尽后 scheduleCoreRecovery/
   * scheduleTunnelRebuild 静默 no-op，TUN 因 Kill Switch 保留、租约定时器照刷 ——
   * UI 停在 CONNECTED、流量黑洞、健康自检永不触发（它只由心跳丢失唤醒）。
   * 凭 vpn_status.json 的 coreAlive=false + 本地 API 探针确认后，走既有 handleCoreLoss
   * 自愈（disconnect+connect），把黑洞变成可恢复。
   */
  private coreDownStrikes: number = 0;
  private coreDownFirstAt: number = 0;
  private coreDownLastAt: number = 0;
  private monitorGeneration: number = 0;
  private livenessPollRunning: boolean = false;
  /** 仅观察扩展的原地恢复时继续探活。主进程接手重连后由 ReconnectManager 驱动。 */
  private observingExtensionRecovery: boolean = false;
  /** 冷启动时扩展可能尚未写好配置，待其完成后再接管认证端口。 */
  private pendingControllerSnapshot: ConnectionSnapshot | null = null;
  private trafficConsecutiveFailures: number = 0;
  private verifiedTrafficFailures: number = 0;
  private inRepairConnect: boolean = false;

  // ── 第二阶段：连续失败 → 自动切换节点 ──────────────────────────────
  private failoverRunning: boolean = false;
  private lastFailoverAt: number = 0;
  private lastFailoverFrom: string = '';
  private lastFailoverTo: string = '';
  private autoSwitchReasonText: string = '';

  listeners: (() => void)[] = [];
  addListener(listener: () => void): void {
    if (this.listeners.indexOf(listener) < 0) {
      this.listeners.push(listener);
    }
  }

  removeListener(listener: () => void): void {
    const index = this.listeners.indexOf(listener);
    if (index >= 0) {
      this.listeners.splice(index, 1);
    }
  }

  notify(): void {
    for (const l of this.listeners) {
      l();
    }
  }

  /**
   * 节点集变化监听（**稳定引用**，只注册一次）。
   *
   * 2026-11-11 修：`init()` 原来每次调用都新建一个箭头函数去注册，而
   * `SubscriptionService.onNodeSetChanged` 按**引用**去重 —— 新闭包永远不相等，
   * 于是 init() 被调几次就挂上几个监听（页面进入、每次测速、卡片刷新都会调 init）。
   * 后果：一次订阅变化触发 N 次「作废测速核 + 预热」，真机日志里同一毫秒出现
   * 4 条 `latency channel: headless test core ready`、8 条 `negative cache cooling down`。
   */
  private readonly nodeSetListener: (reason: string) => void = (reason: string): void => {
    this.onSubscriptionNodeSetChanged(reason);
  };

  init(context: Context): void {
    this.context = context;
    this.invalidateStateProbeCache();
    // 第二阶段集成点①：进程级启动网络状态监听（幂等，失败静默降级）
    this.startNetworkWatch();
    // 节点集变化 → 作废测速核（幂等注册：同一回调只入队一次）
    SubscriptionService.onNodeSetChanged(this.nodeSetListener);
  }

  /**
   * 订阅集合变化后的测速核处置。
   *
   * 内核里的 mihomo 配置**只在启动那一刻**按当时的节点集生成一次；订阅导入/
   * 刷新/增删之后它就与当前节点集脱节 —— 新节点不在内核代理表里，/delay 404，
   * UI 整屏显示「未生效」（真机 2026-10-20：用户导入新订阅后测速全屏未生效，
   * 而 /version 探活照样通过 —— 「活着的内核」不等于「配置是新的」）。
   *
   * 这里做两件事：作废（下次取通道按新节点集重建）+ 后台预热（用户下一次点
   * 测速时内核既热又新，不必等一次冷启动）。真实隧道在场时一律不动：测速核
   * 与真实隧道共用同一个扩展进程，停它等于停用户的 VPN。
   */
  private onSubscriptionNodeSetChanged(reason: string): void {
    if (this.state === ConnState.CONNECTED || this.state === ConnState.CONNECTING) {
      // 真实隧道在场：测速复用隧道 controller，隧道配置的新鲜度由
      // ensureTunnelConfigFresh() 在取通道时判定（必要时热重载，不拆隧道）。
      return;
    }
    this.invalidateTestCoreForSubscriptionChange(reason)
      .then((): void => {
        this.prewarmLatencyChannel().catch((): void => {});
      })
      .catch((): void => {});
  }

  requestDisconnect(preserveRestart: boolean = false): void {
    this.automaticRecoveryActive = false;
    if (!preserveRestart) {
      this.restartRevision++;
      this.restarting = false;
      this.pendingProxyMode = '';
    }
    this.invalidateStateProbeCache();
    this.disconnectRequested = true;
    this.lastUserDisconnectAt = Date.now();
    this.connectSeq = this.connectSeq + 1;
    this.testCoreLaunchGeneration++;
    // 用户主动断开 → 作废进行中的连接事务（旧事务的所有 await 之后都会被拒）。
    this.attempts.cancelCurrent();
    // 用户主动断开 → 取消一切挂起的退避重连并复位预算（禁止重连风暴）
    this.reconnectManager().resetAttempts();
    this.reconnectManager().cancel('user-disconnect');
  }

  /**
   * 原子推进持久化会话代次并写入用户意图。调用方必须在启动或停止 Extension 前 await。
   * Preferences 本身串行落盘；本进程再保存返回的 generation，供后续异步结果门控。
   */
  private async advanceSessionIntent(desiredConnected: boolean, phase: string,
    nodeName: string, startedAt: number): Promise<number> {
    const previous = await SettingsService.loadSnapshot();
    const next = new ConnectionSnapshot();
    next.desiredConnected = desiredConnected;
    next.phase = phase;
    next.sessionGeneration = previous.sessionGeneration + 1;
    next.nodeName = nodeName;
    next.savedAt = Date.now();
    next.startedAt = startedAt;
    await SettingsService.saveSnapshot(next);
    this.sessionGeneration = next.sessionGeneration;
    return next.sessionGeneration;
  }

  /** 仅当持久化用户意图和会话代次仍属于本次连接时，异步结果才允许提交。 */
  private async isCurrentSession(generation: number, requireConnectedIntent: boolean = true): Promise<boolean> {
    try {
      const snap = await SettingsService.loadSnapshot();
      if (snap.sessionGeneration !== generation) {
        return false;
      }
      return !requireConnectedIntent || snap.desiredConnected;
    } catch (e) {
      return false;
    }
  }

  /** 同代更新快照，不覆盖用户在此期间推进的新 generation。 */
  private async updateSessionSnapshot(generation: number, desiredConnected: boolean,
    phase: string, nodeName: string, startedAt: number): Promise<boolean> {
    if (!await this.isCurrentSession(generation, false)) {
      return false;
    }
    const snap = new ConnectionSnapshot();
    snap.desiredConnected = desiredConnected;
    snap.phase = phase;
    snap.sessionGeneration = generation;
    snap.nodeName = nodeName;
    snap.savedAt = Date.now();
    snap.startedAt = startedAt;
    await SettingsService.saveSnapshot(snap);
    return true;
  }

  /**
   * 落盘"用户已断开"（desiredConnected=false），并推进会话代次。
   *
   * 与 updateSessionSnapshot 同代保护：expectedGeneration > 0 时，磁盘代次已被推进
   * （即期间有更新的连接接管）就放弃写入 —— 否则旧连接的失败回滚会把新连接刚写下
   * 的 true 覆盖掉，后台自愈就再也读不到"用户仍想连着"。
   */
  private async clearSessionIntent(expectedGeneration: number): Promise<boolean> {
    try {
      const previous = await SettingsService.loadSnapshot();
      if (expectedGeneration > 0 && previous.sessionGeneration !== expectedGeneration) {
        AppLogger.info(TAG, `skip intent clear: generation moved (${previous.sessionGeneration}`
          + ` != ${expectedGeneration}); newer session owns the state`);
        return false;
      }
      const snap = new ConnectionSnapshot();
      snap.desiredConnected = false;
      snap.phase = 'disconnected';
      snap.sessionGeneration = previous.sessionGeneration + 1;
      snap.nodeName = previous.nodeName;
      snap.savedAt = Date.now();
      snap.startedAt = 0;
      await SettingsService.saveSnapshot(snap);
      this.sessionGeneration = snap.sessionGeneration;
    } catch (e) {
      AppLogger.warn(TAG, `clear session intent failed: ${AppLogger.errText(e)}`);
    }
    return true;
  }

  /**
   * 进程被杀 / 回前台时的状态自愈入口。
   *
   * 先接管仍存活的会话；无租约且认证接口失联时，恢复上次未结束的连接。
   * 冷启动/前台/快捷宿主共用单航班与同一退避预算。失败/手动断开的快照不复活。
   */
  async restoreKilledSession(context: Context): Promise<string> {
    if (this.restoreTask !== null) { return this.restoreTask; }
    const task = this.restoreKilledSessionExclusive(context);
    this.restoreTask = task;
    try { return await task; } finally {
      if (this.restoreTask === task) { this.restoreTask = null; }
    }
  }

  private async restoreKilledSessionExclusive(context: Context): Promise<string> {
    const seq = this.connectSeq;
    try {
      await SettingsService.init(context);
      this.init(context);
      const snap = await SettingsService.loadSnapshot();
      if (!snap.desiredConnected) {
        if (this.state === ConnState.CONNECTED || this.state === ConnState.RECOVERING) {
          const view = this.extensionStatus();
          this.reconcileExternalStop('restore-no-intent',
            view.ok && view.phase === 'failed' ? view.detail : '');
        }
        return 'no-intent';
      }
      if (snap.phase !== 'connecting' && snap.phase !== 'connected' && snap.phase !== 'recovering') {
        if (this.state === ConnState.CONNECTED || this.state === ConnState.RECOVERING) {
          const view = this.extensionStatus();
          this.reconcileExternalStop(`restore-phase-${snap.phase}`,
            view.ok && view.phase === 'failed' ? view.detail : '');
        }
        AppLogger.info(TAG, `restore skipped: snapshot phase=${snap.phase}`);
        return `phase-${snap.phase}`;
      }
      if (seq !== this.connectSeq || this.disconnectRequested) { return 'session-changed'; }
      if (this.state === ConnState.CONNECTING || this.state === ConnState.RECOVERING
        || this.state === ConnState.DISCONNECTING) {
        return 'operation-in-flight';
      }
      const authority = await this.authorityState();
      const controllerReady = (authority.connected || authority.recovering)
        && await this.restoreTunnelController(snap, !authority.recovering, !authority.recovering);
      if (authority.recovering || controllerReady) {
        // UI 进程重建只接管仍在运行的会话，不调用 connect()，不刷新 startedAt。
        if (seq !== this.connectSeq || this.disconnectRequested
          || !await this.isCurrentSession(snap.sessionGeneration)) {
          return 'session-changed';
        }
        const changedSession = this.sessionGeneration !== snap.sessionGeneration;
        this.sessionGeneration = snap.sessionGeneration;
        if (changedSession || this.startedAt <= 0) { this.startedAt = snap.startedAt; }
        this.lastError = '';
        this.lastNodeName = snap.nodeName;
        this.lastSubs = SubscriptionService.instance();
        this.lastNode = this.lastSubs.nodes.find((node: ProxyNode): boolean => node.name === snap.nodeName) ?? null;
        TaskProgressUpdater.setSessionStartedAt(this.startedAt);
        if (this.state === ConnState.DISCONNECTED || this.state === ConnState.ERROR) {
          this.setState(ConnState.RECOVERING);
        }
        if (changedSession || this.monitorTimer < 0) { this.startMonitors(); }
        this.pendingControllerSnapshot = controllerReady ? null : snap;
        this.observingExtensionRecovery = authority.recovering;
        this.setState(authority.recovering ? ConnState.RECOVERING : ConnState.CONNECTED);
        this.notify();
        return authority.recovering ? 'extension-recovering' : 'already-connected';
      }
      if (seq !== this.connectSeq || this.disconnectRequested
        || !await this.isCurrentSession(snap.sessionGeneration)) { return 'session-changed'; }
      // 已有监控必须先完成间隔确认，避免唤醒后瞬时探测失败就拆正常隧道。
      if (this.state === ConnState.CONNECTED && this.monitorTimer >= 0) { return 'runtime-unconfirmed'; }
      const subs = SubscriptionService.instance();
      await subs.init(context);
      await this.restoreTunnelController(snap, false, false);
      if (seq !== this.connectSeq || this.disconnectRequested
        || !await this.isCurrentSession(snap.sessionGeneration)) { return 'session-changed'; }
      this.lastSubs = subs;
      this.lastNodeName = snap.nodeName;
      this.lastNode = this.findNodeByName(subs, snap.nodeName);
      if (this.lastNode === null) { return 'no-recovery-target'; }
      this.sessionGeneration = snap.sessionGeneration;
      this.startedAt = snap.startedAt;
      this.automaticRecoveryActive = true;
      this.setState(ConnState.RECOVERING);
      this.notify();
      await this.reconnectManager().requestAsync(ReconnectReason.CORE_KILLED_BY_SYSTEM);
      AppLogger.info(TAG, 'lost runtime with active intent; bounded recovery scheduled');
      return 'recovery-scheduled';
    } catch (e) {
      AppLogger.warn(TAG, `self-heal error: ${AppLogger.errText(e)}`);
      return 'error';
    }
  }

  isDisconnectRequested(): boolean {
    return this.disconnectRequested;
  }

  /**
   * 隧道是否存活。优先看进程内状态; 进程新起(单例状态丢失)时以扩展进程
   * 心跳文件为准 —— 供桌面快捷方式/服务卡片等无页面入口判断"已连接"。
   */
  isTunnelAlive(): boolean {
    if (this.state === ConnState.CONNECTED || this.state === ConnState.CONNECTING) {
      return true;
    }
    return this.context !== null && this.isCoreAliveByHeartbeat();
  }

  /** 心跳文件年龄；-1 = 无心跳/读取失败（对外暴露供权威状态与专项验证使用） */
  heartbeatAgeMs(): number {
    return this.readHeartbeatAge();
  }

  /** 隧道存活标记：内核成功启动后由扩展进程写入（当前复用 START_OK_FILE 语义） */
  tunnelMarkerExists(): boolean {
    return this.readStartOk();
  }

  /**
   * 权威状态：唯一真值 = 持久化用户意图(desiredConnected) ∧ 内核存活证据。
   * 卡片/通知/页面一律以此为"已连接"判据，绝不再各自依赖易漂移的进程内 state。
   * 需要 await 读取 preferences；调用方在异步上下文使用。
   */
  async authorityState(): Promise<TunnelAuthorityState> {
    let desired = false;
    let snapshot: ConnectionSnapshot | null = null;
    const seq = this.connectSeq;
    try {
      const snap = await SettingsService.loadSnapshot();
      snapshot = snap;
      desired = snap.desiredConnected;
    } catch (e) {
      desired = false;
    }
    // START_OK_FILE 仅用于启动握手，不能作为长期存活证据。
    const state = resolveAuthority(desired, await this.readHeartbeatAgeAsync(), false);
    if (state.connected) {
      const view = this.extensionStatus();
      if (view.ok && !view.coreAlive) {
        state.coreAlive = false;
        state.connected = false;
        state.recovering = this.extensionRecoveryInProgress(view);
        state.reason = state.recovering ? 'extension-recovering' : 'extension-unavailable';
      } else if (this.state === ConnState.RECOVERING) {
        // 主进程已确认失联。即使扩展刚报启动成功，也要等本会话的认证接口恢复。
        state.coreAlive = false;
        state.connected = false;
        state.reason = 'controller-unverified';
      }
    }
    // 租约可能只是锁屏时停更。先用该会话的私有端口 + AssetStore secret 认证探活。
    // 启动标记、旧 status 文件、无认证的端口响应都不作为此处的存活证明。
    if (desired && !state.coreAlive && !state.recovering && snapshot !== null && !this.disconnectRequested
      && await this.restoreTunnelController(snapshot, true)) {
      state.coreAlive = true;
      state.connected = true;
      state.reason = 'controller-alive';
    }
    if (seq !== this.connectSeq
      || !await this.isCurrentSession(snapshot === null ? -1 : snapshot.sessionGeneration, desired)) {
      return resolveAuthority(false, -1, false);
    }
    return state;
  }

  /** 把 App 自身的 HTTP 请求接入当前 mixed-port，并在发 CONNECTED 事件前确认监听已就绪。 */
  private async activateAppHttpProxy(source: string): Promise<boolean> {
    AppProxyRoute.apply(this.mixedPort);
    const ready: boolean = await AppProxyRoute.waitUntilReady(4000);
    if (!ready) {
      AppLogger.warn(TAG, `app http proxy not ready (${source}): port=${this.mixedPort}`);
    }
    return ready;
  }

  /**
   * 仅接纳绑定在 127.0.0.1 回环地址上的合法端口（1..65535）；任何非回环地址一律返回 0。
   */
  private static parseLoopbackPort(raw: string): number {
    const trimmed = raw.trim().replace(/^[\x22\x27]|[\x22\x27]$/g, '').trim();
    const m = /^127\.0\.0\.1:(\d{1,5})$/.exec(trimmed);
    if (m === null) {
      return 0;
    }
    const port = Number(m[1]);
    return Number.isFinite(port) && port > 0 && port <= 65535 ? port : 0;
  }

  /**
   * 从运行配置文件（支持 TunBoxProfileBuilder 的单行 JSON 与历史多行 YAML）提取控制器与端口。
   *
   * 2026-11-19 修复：TunBoxProfileBuilder 输出的是单行压缩 JSON，`external-controller` 常位于
   * 4KB 之后，且原多行 YAML 正则对 JSON 恒不匹配 —— 导致 UI 重启或回前台时 `restoreTunnelController`
   * 恒返回 false，误判存活隧道已死或无法接管。
   */
  private static parseRuntimeEndpointFromConfig(text: string): RuntimeEndpoint | null {
    const trimmed = text.trimStart();
    if (trimmed.length === 0) {
      return null;
    }
    if (trimmed.startsWith('{')) {
      try {
        const parsed = JSON.parse(trimmed) as Object;
        if (parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed)) {
          const map = parsed as Record<string, Object>;
          const extRaw = map['external-controller'];
          const apiPort = typeof extRaw === 'string'
            ? ConnectionOrchestrator.parseLoopbackPort(extRaw) : 0;
          if (apiPort <= 0) {
            return null;
          }
          const out = new RuntimeEndpoint();
          out.apiPort = apiPort;
          out.leakProtectionGroupName = TunBoxProfileBuilder.leakProtectionGroup(map);
          out.mode = TunBoxProfileBuilder.protectedProxyMode(map, out.leakProtectionGroupName);
          const mixedRaw = map['mixed-port'];
          const mixedNum = typeof mixedRaw === 'number' ? mixedRaw
            : (typeof mixedRaw === 'string' ? Number(mixedRaw) : 0);
          if (Number.isFinite(mixedNum) && mixedNum > 0 && mixedNum <= 65535) {
            out.mixedPort = Math.floor(mixedNum);
          }
          const dnsObj = map['dns'];
          if (dnsObj !== null && dnsObj !== undefined && typeof dnsObj === 'object' && !Array.isArray(dnsObj)) {
            const dnsMap = dnsObj as Record<string, Object>;
            const listenRaw = dnsMap['listen'];
            const dnsPort = typeof listenRaw === 'string'
              ? ConnectionOrchestrator.parseLoopbackPort(listenRaw) : 0;
            if (dnsPort > 0) {
              out.dnsPort = dnsPort;
            }
          }
          return out;
        }
      } catch (_jsonErr) {
        // JSON 解析失败（如半截文本）不回落伪造端口
        return null;
      }
      return null;
    }
    const match = /^external-controller:[ \t]*[\x22\x27]?127\.0\.0\.1:(\d{1,5})[\x22\x27]?[ \t]*\r?$/m.exec(text);
    const port = match === null ? 0 : Number(match[1]);
    if (port <= 0 || port > 65535) {
      return null;
    }
    const out = new RuntimeEndpoint();
    out.apiPort = port;
    const mode = /^mode:[ \t]*[\x22\x27]?(rule|global|direct)[\x22\x27]?[ \t]*\r?$/m.exec(text);
    if (mode !== null) {
      out.mode = mode[1];
    }
    const mixed = /^mixed-port:[ \t]*(\d{1,5})[ \t]*\r?$/m.exec(text);
    if (mixed !== null && Number(mixed[1]) > 0 && Number(mixed[1]) <= 65535) {
      out.mixedPort = Number(mixed[1]);
    }
    const dns = /^  listen:[ \t]*[\x22\x27]?127\.0\.0\.1:(\d{1,5})[\x22\x27]?[ \t]*\r?$/m.exec(text);
    if (dns !== null && Number(dns[1]) > 0 && Number(dns[1]) <= 65535) {
      out.dnsPort = Number(dns[1]);
    }
    return out;
  }

  /** 恢复真实隧道的 controller；支持 YAML 头部快速读取与 JSON 完整配置解析，凭据只从 AssetStore 获取。 */
  private async restoreTunnelController(snapshot: ConnectionSnapshot, verifyResponse: boolean,
    applyRoute: boolean = true): Promise<boolean> {
    if (this.context === null || !snapshot.desiredConnected
      || (snapshot.phase !== 'connected' && snapshot.phase !== 'recovering')
      || this.state === ConnState.CONNECTING || this.state === ConnState.DISCONNECTING
      || (this.testCoreFlight !== null && this.testCoreFlight.isActive())) {
      return false;
    }
    const seq = this.connectSeq;
    try {
      const sessionFile = tunnelSessionConfigPath(this.context.cacheDir, snapshot.sessionGeneration);
      const configFile = sessionFile.length > 0 && privateFs.exists(sessionFile)
        ? sessionFile : `${this.context.cacheDir}/${CONFIG_FILE}`;
      let raw = await privateFs.readCappedAsync(configFile, 4096);
      if (!raw.ok) {
        return false;
      }
      let endpoint = ConnectionOrchestrator.parseRuntimeEndpointFromConfig(raw.text);
      if (endpoint === null && raw.truncated) {
        const full = await privateFs.readCappedAsync(configFile, MAX_CONFIG_READ_BYTES);
        if (full.ok && !full.truncated) {
          endpoint = ConnectionOrchestrator.parseRuntimeEndpointFromConfig(full.text);
        }
      }
      if (endpoint === null || endpoint.apiPort <= 0 || endpoint.apiPort > 65535) {
        return false;
      }
      const port = endpoint.apiPort;
      const secret = await SettingsService.getApiSecret();
      if (secret.length === 0) { return false; }
      const probe = new ClashApiService();
      probe.setEndpoint(port, secret);
      if (verifyResponse && !await probe.healthProbe()) { return false; }
      if (seq !== this.connectSeq || this.disconnectRequested
        || !await this.isCurrentSession(snapshot.sessionGeneration)) {
        return false;
      }
      this.apiPort = port;
      if (endpoint.mode.length > 0) { this.runtimeProxyMode = endpoint.mode; }
      this.leakProtectionGroupName = endpoint.leakProtectionGroupName;
      if (endpoint.mixedPort > 0) { this.mixedPort = endpoint.mixedPort; }
      if (endpoint.dnsPort > 0) { this.dnsPort = endpoint.dnsPort; }
      this.apiSecret = secret;
      this.api.setEndpoint(port, secret);
      if (applyRoute) { await this.activateAppHttpProxy('restore'); }
      if (seq !== this.connectSeq || this.disconnectRequested
        || !await this.isCurrentSession(snapshot.sessionGeneration)) {
        return false;
      }
      return true;
    } catch (e) {
      AppLogger.warn(TAG, `runtime controller restore failed: ${AppLogger.errText(e)}`);
      return false;
    }
  }

  /**
   * 读取 Extension 进程写入的权威运行态（vpn_status.json）。UI 进程冷启动或被
   * 系统回收后重新打开时，直接以此还原真实 VPN 状态，无需重启隧道（对应文档
   * "打开 App → 直接显示真实 VPN 状态"）。缺文件/损坏返回 ok=false 视图。
   */
  extensionStatus(): ExtensionStatusView {
    if (this.context === null) {
      return new ExtensionStatusView();
    }
    const res: SyncReadResult = privateFs.readCapped(
      `${this.context.cacheDir}/${EXTENSION_STATUS_FILE}`, MAX_STATE_FILE_BYTES);
    const view = parseExtensionStatus(res.ok ? res.text : '');
    // UI 呈现相位：结合租约新鲜度归一（running→connected，recovering/leak-blocked 原样）。
    this.uiPhase = deriveUiPhase(view, this.isCoreAliveByHeartbeat());
    return view;
  }

  /** 最近一次从 Extension 状态还原的 UI 相位（connected/recovering/leak-blocked/...）。 */
  uiPhase: string = '';

  /**
   * 权威判定"是否已连接"。内核退出/心跳超时后立即返回 false —— 卡片随即
   * 更新为已断开（修复卡片长期停留在「已连接」的核心）。
   */
  async isAuthoritativelyConnected(): Promise<boolean> {
    const state = await this.authorityState();
    return state.connected;
  }

  private restarting: boolean = false;
  private restartRevision: number = 0;
  private runtimeProxyMode: string = '';
  private leakProtectionGroupName: string = '';
  private lastSmartGroupName: string = '';
  private pendingProxyMode: string = '';

  isRestarting(): boolean { return this.restarting; }

  /** The confirmed session mode also survives a UI process takeover via its YAML. */
  currentProxyMode(fallback: string = 'rule'): string {
    return this.state === ConnState.CONNECTED && this.runtimeProxyMode.length > 0
      ? this.runtimeProxyMode : fallback;
  }

  /** User node/group changes always rebuild the proxy session (explicit restart coordinator). */
  async reconnectWithNode(node: ProxyNode, subs: SubscriptionService, reason: string): Promise<boolean> {
    return this.restartWithSelection(node, subs, reason);
  }

  /**
   * 手动切换节点/策略组的统一入口：
   * 同订阅已连接时优先走 controller 热切换（PUT /proxies + 关闭旧连接），
   * 毫秒级生效且不拆 TUN、不重新加载规则；若点击节点前刚触发了切订阅热重载，
   * 先等待在途 ruleApplyQueue 落地或按需热重载目标订阅，再热切节点；
   * 仅在热切换不适用或失败时回退重连。
   */
  async applyNodeSelection(node: ProxyNode, subs: SubscriptionService, reason: string,
    groupName: string = '', allowGroup: boolean = false): Promise<NodeSwitchOutcome> {
    if (this.disconnectRequested && !this.restarting) {
      return NodeSwitchOutcome.DEFERRED;
    }
    this.lastSubs = subs;
    const targetName: string = node.originalName.length > 0 ? node.originalName : node.name;
    if (!this.restarting && this.state === ConnState.CONNECTED && targetName.length > 0) {
      // 若订阅页刚切过订阅卡片（activateProfile 异步挂在 ruleApplyQueue 上），
      // 先等它在途热重载落地，避免 switchNodeHot 看到旧 appliedProfileId 误拆 TUN 重连。
      try {
        await this.ruleApplyQueue;
      } catch (_e) {
        // ruleApplyQueue 已自行记录异常
      }
      if (this.disconnectRequested || this.state !== ConnState.CONNECTED || this.restarting) {
        return NodeSwitchOutcome.DEFERRED;
      }
      const targetProfile: string = node.subscriptionId.length > 0
        ? node.subscriptionId : ProfileRepository.currentId();
      if (targetProfile.length > 0 && ProfileRepository.exists(targetProfile)) {
        if (ProfileRepository.currentId() !== targetProfile
          && typeof ProfileRepository.setCurrent === 'function') {
          await ProfileRepository.setCurrent(targetProfile);
        }
        const needApply: boolean = targetProfile !== this.appliedProfileId
          || ProfileRepository.revisionOf(targetProfile) !== this.appliedProfileRevision;
        if (needApply) {
          const seqBeforeApply: number = this.connectSeq;
          const applied: boolean = await this.ensureProfileApplied(`node-pick:${reason}`);
          if (this.disconnectRequested || this.state !== ConnState.CONNECTED) {
            return NodeSwitchOutcome.DEFERRED;
          }
          const restartedInsideApply: boolean = this.connectSeq !== seqBeforeApply;
          if (applied && this.appliedProfileId === targetProfile && groupName.length === 0 && !allowGroup
            && (this.lastNodeName === targetName || this.kernelSelection.nodeName() === targetName)) {
            return restartedInsideApply ? NodeSwitchOutcome.RESTARTED : NodeSwitchOutcome.HOT;
          }
        }
      }
      const activeProfile: string = ProfileRepository.currentId();
      const sameProfile: boolean = node.subscriptionId.length === 0 || node.subscriptionId === activeProfile;
      if (sameProfile) {
        const switched: boolean = await this.switchNodeHot(targetName, node, groupName, allowGroup);
        if (switched) {
          return NodeSwitchOutcome.HOT;
        }
        if (this.disconnectRequested || this.state !== ConnState.CONNECTED) {
          return NodeSwitchOutcome.DEFERRED;
        }
      }
    }
    const restarted: boolean = await this.reconnectWithNode(node, subs, reason);
    return restarted ? NodeSwitchOutcome.RESTARTED : NodeSwitchOutcome.DEFERRED;
  }

  private smartAvailability: Map<string, boolean> = new Map<string, boolean>();

  async smartAvailableFor(subId: string, subs: SubscriptionService): Promise<boolean> {
    if (subId.length === 0) { return false; }
    if (ProfileRepository.exists(subId)) {
      const key = subId + ':' + ProfileRepository.revisionOf(subId);
      const cached = this.smartAvailability.get(key);
      if (cached !== undefined) { return cached; }
      try {
        const base = await coreBridge.getProfileBase(ProfileRepository.pathOf(subId));
        const available = TunBoxProfileBuilder.smartAvailable(base.config);
        if (this.smartAvailability.size > 30) { this.smartAvailability.clear(); }
        this.smartAvailability.set(key, available);
        return available;
      } catch (e) { return false; }
    }
    return subs.nodesOf(subId).filter((node: ProxyNode): boolean =>
      node.name !== 'DIRECT' && node.name !== 'REJECT').length >= 2;
  }

  async selectSmartSubscription(subId: string, subs: SubscriptionService): Promise<boolean> {
    if (!await this.smartAvailableFor(subId, subs)) { throw new Error('当前订阅没有可用于 Smart 自动选择的节点'); }
    if (ProfileRepository.currentId() !== subId) { await ProfileRepository.setCurrent(subId); }
    const target = subs.nodesOf(subId).find((node: ProxyNode): boolean =>
      node.name !== 'DIRECT' && node.name !== 'REJECT') ?? new ProxyNode();
    if (target.id.length === 0) {
      target.id = `profile:${subId}`;
      target.name = '订阅默认出口';
      target.subscriptionId = subId;
    }
    await SettingsService.patchSettings((settings: AppSettings): void => {
      settings.autoSelectMode = AutoSelectModes.AUTO;
      settings.preferredNodeSubscriptionId = subId;
      settings.selectedSubscriptionId = subId;
      settings.preferredNodeId = target.id.startsWith('profile:') ? '' : target.id;
      settings.preferredNodeName = target.id.startsWith('profile:') ? '' : target.name;
    });
    const revision = AppStorage.get<number>('node_switch_revision') ?? 0;
    AppStorage.setOrCreate('node_switch_revision', revision + 1);
    if (!this.restarting && this.state === ConnState.CONNECTED && !this.disconnectRequested) {
      this.lastSubs = subs;
      const sameProfile = this.appliedProfileId === subId
        && this.appliedProfileRevision === ProfileRepository.revisionOf(subId);
      if (sameProfile && this.lastSmartGroupName.length > 0) {
        const hotSmart = await this.switchSmartHot(subId, this.lastSmartGroupName);
        if (hotSmart) {
          const ipRevision = AppStorage.get<number>('public_ip_revision') ?? 0;
          AppStorage.setOrCreate('public_ip_revision', ipRevision + 1);
          return true;
        }
        if (this.disconnectRequested || this.state !== ConnState.CONNECTED) { return false; }
      }
      const reloadOutcome = await this.applyRulesChanged('smart-subscription');
      if (reloadOutcome === 'hot' || reloadOutcome === 'ad-unavailable') {
        const ipRevision = AppStorage.get<number>('public_ip_revision') ?? 0;
        AppStorage.setOrCreate('public_ip_revision', ipRevision + 1);
        return true;
      }
      if (reloadOutcome === 'pending' || this.disconnectRequested || this.state !== ConnState.CONNECTED) {
        return false;
      }
    }
    const restarted = await this.reconnectWithNode(target, subs, 'smart-subscription');
    if (restarted) {
      const ipRevision = AppStorage.get<number>('public_ip_revision') ?? 0;
      AppStorage.setOrCreate('public_ip_revision', ipRevision + 1);
    }
    return restarted;
  }

  /** Settings restarts preserve the saved strategy intent, including provider-only groups. */
  async restartIfConnected(reason: string, modeOverride: string = ''): Promise<boolean> {
    const subs: SubscriptionService = this.lastSubs !== null ? this.lastSubs : SubscriptionService.instance();
    return this.restartWithSelection(null, subs, reason, modeOverride);
  }

  /** Latest request wins; a user stop or profile change invalidates every awaiting restart. */
  private async restartWithSelection(node: ProxyNode | null, subs: SubscriptionService,
    reason: string, modeOverride: string = ''): Promise<boolean> {
    if (this.disconnectRequested && !this.restarting) { return false; }
    const request = ++this.restartRevision;
    const seq = this.connectSeq;
    const profileId = ProfileRepository.currentId();
    const profileRevision = ProfileRepository.revisionOf(profileId);
    const wasRestarting = this.restarting;
    const eligible = wasRestarting || this.state === ConnState.CONNECTED
      || this.state === ConnState.CONNECTING || this.state === ConnState.RECONNECTING
      || this.state === ConnState.RECOVERING;
    const current = (): boolean => request === this.restartRevision
      && profileId === ProfileRepository.currentId()
      && profileRevision === ProfileRepository.revisionOf(profileId);
    if (modeOverride.length > 0) { this.pendingProxyMode = modeOverride; }
    this.restarting = true;
    try {
      if (!eligible) {
        const authority = await this.authorityState();
        if (!current() || seq !== this.connectSeq || !authority.connected) { return false; }
        this.setState(ConnState.CONNECTED);
      }
      const requestedMode = this.pendingProxyMode || this.runtimeProxyMode;
      const settings = await SettingsService.load();
      if (!current() || seq !== this.connectSeq) { return false; }
      // Validate before tearing down a working tunnel.
      AppRoutingPolicy.runtime(settings.appRoutingMode, settings.includedApps,
        settings.excludedApps, settings.appRoutingNeedsReview);
      let target = node;
      if (target === null && settings.autoSelectMode !== AutoSelectModes.AUTO) {
        target = await subs.resolvePreferenceHint();
      }
      if (target === null && settings.autoSelectMode === AutoSelectModes.AUTO) {
        // Auto mode must not replay the last manual node; the Smart group chooses.
        target = new ProxyNode();
        target.id = `profile:${profileId}`;
        target.subscriptionId = profileId;
        target.name = '';
      }
      if (!current() || seq !== this.connectSeq) { return false; }
      if (target === null) {
        target = this.lastNode !== null ? this.lastNode : this.findNodeByName(subs, this.lastNodeName);
      }
      if (target === null || (target.subscriptionId.length > 0 && target.subscriptionId !== profileId)) {
        throw new Error('无法确认当前订阅的连接目标，请重新选择节点');
      }
      this.lastSubs = subs;
      const mode = requestedMode || settings.proxyMode;
      AppLogger.info(TAG, `auto-restart (${reason}): node=${target.name} mode=${mode}`);
      const closing = this.disconnect(true);
      const restartSeq = this.connectSeq;
      await closing;
      if (!current() || restartSeq !== this.connectSeq) { return false; }
      await new Promise<void>((resolve) => setTimeout(() => resolve(), 600));
      if (!current() || restartSeq !== this.connectSeq) { return false; }
      // Override is carried by this attempt, so direct can restart without being persisted.
      const connecting = this.connect(target, subs, mode);
      const startedSeq = this.connectSeq;
      const ok = await connecting;
      if (!current() || startedSeq !== this.connectSeq || this.disconnectRequested) { return false; }
      if (!ok) { throw new Error(this.lastError || '代理重启失败，请重新连接'); }
      AppLogger.info(TAG, `auto-restart (${reason}) completed`);
      return true;
    } finally {
      if (request === this.restartRevision) {
        this.restarting = false;
        this.pendingProxyMode = '';
      }
    }
  }

  /** Every online mode change rebuilds the session, including temporary direct mode. */
  async applyProxyMode(mode: string): Promise<ProxyModeApply> {
    const normalized = mode === 'global' || mode === 'direct' ? mode : 'rule';
    const restarted = await this.restartIfConnected('proxyMode=' + normalized, normalized);
    return restarted ? ProxyModeApply.RESTARTED : ProxyModeApply.DEFERRED;
  }

  /**
   * 写盘前的配置校验闸门（C23 / C23b / C23c）。
   *
   * 为什么必须有这道闸门：mihomo 用 go.yaml.in/yaml/v3 v3.0.5，`uniqueKeys` 默认开启 →
   * 同层级重复键 = TypeError → **整份配置拒载**（不是跳过那个节点）。
   * 于是「一个节点的字段写坏了」会升级成「用户的整个 VPN 起不来」——
   * 这正是用户报障原文「VPN 扩展启动异常: parse config:yaml: unmarshal errors:」的形态。
   *
   * 策略（受控降级，不是全有全无）：
   *   · 能安全降级的问题（重复键 / YAML 1.1 布尔）→ **就地降级**并记录到日志；
   *   · 降级后仍有无法降级的问题 → **保留上一份可用配置**（不覆盖磁盘）并中止本次连接，
   *     给出可行动的提示（请更新订阅后重试），而不是写出一份内核一定拒载的配置。
   *
   * @param yaml 生成的配置文本
   * @param scene 场景标签（main / hot-reload / test-core），只进日志
   * @returns 可以安全写盘的配置文本
   */
  private async prepareConfigYaml(yaml: string, scene: string): Promise<string> {
    const result = ConfigValidator.repair(yaml);
    if (result.issues.length > 0) {
      AppLogger.warn(TAG, `[config-gate/${scene}] ${result.summary()}`);
    }
    if (!result.ok) {
      const blocking = result.blocking();
      const head = blocking.length > 0
        ? `首个问题在第 ${blocking[0].line} 行（${blocking[0].key}）`
        : '存在无法自动降级的问题';
      // 关键：**不覆盖磁盘上的旧配置** —— 旧配置是用户最后一份能用的配置。
      throw new Error(`配置校验未通过（${head}）：${result.summary()}。`
        + '已保留上一份可用配置未覆盖；请更新订阅后重试，或反馈该订阅链接');
    }
    let candidate = result.text.length > 0 ? result.text : yaml;
    // 订阅原文通过校验，不代表与本地规则/覆盖合并后的引用仍然有效。
    // 原生校验器不应用配置、不建立监听，也不初始化/下载 provider。
    // 它只验证最终文档结构；Geo 文件等设备依赖仍由资源就绪检查负责。
    try {
      if (this.context !== null) {
        const config = candidate.trimStart().startsWith('{')
          ? JSON.parse(candidate) as Record<string, Object> : await coreBridge.decodeYaml(candidate);
        const suppliedGeo = config['geodata'];
        if (suppliedGeo !== null && suppliedGeo !== undefined
          && (typeof suppliedGeo !== 'object' || Array.isArray(suppliedGeo))) {
          throw new Error('geodata 必须是配置映射');
        }
        const geo: Record<string, Object> = suppliedGeo === null || suppliedGeo === undefined
          ? {} : suppliedGeo as Record<string, Object>;
        // App owns the cache destination; Meow owns rule detection, downloads
        // and reuse. Serialize it for cold start, reload, and test cores alike.
        geo['asn-path'] = `${this.context.filesDir}/GeoLite2-ASN.mmdb`;
        if (geo['mmdb-path'] === undefined || geo['mmdb-path'] === null || geo['mmdb-path'] === '') {
          geo['mmdb-path'] = `${this.context.cacheDir}/geoip.metadb`;
        }
        if (geo['geosite-path'] === undefined || geo['geosite-path'] === null || geo['geosite-path'] === '') {
          geo['geosite-path'] = `${this.context.cacheDir}/geosite.dat`;
        }
        config['geodata'] = geo;
        const candidateDns = config['dns'];
        if (candidateDns !== null && candidateDns !== undefined && typeof candidateDns === 'object'
          && !Array.isArray(candidateDns)) {
          const dns = candidateDns as Record<string, Object>;
          const proxies = new Set<string>(['DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'COMPATIBLE', 'GLOBAL']);
          for (const key of ['proxies', 'proxy-groups']) {
            const declarations = config[key];
            if (!Array.isArray(declarations)) { continue; }
            for (const item of declarations as Object[]) {
              if (item === null || typeof item !== 'object' || Array.isArray(item)) { continue; }
              const name = (item as Record<string, Object>)['name'];
              if (typeof name === 'string') { proxies.add(name); }
            }
          }
          let ignored = 0;
          const safeDecode = (rawText: string): string => {
            try { return decodeURIComponent(rawText); } catch (_e) { return rawText; }
          };
          const isBenignMihomoDnsParam = (component: string): boolean => {
            const eq = component.indexOf('=');
            if (eq <= 0) { return false; }
            const key = component.substring(0, eq).toLowerCase();
            return key === 'ecs' || key === 'ecs-override' || key === 'disable-ipv4'
              || key === 'disable-ipv6' || key === 'raw' || key === 'prefer-h3';
          };
          const migrate = (entry: Object): Object => {
            if (entry === 'system' || entry === 'dhcp://system') { return 'system://'; }
            if (typeof entry !== 'string') { return entry; }
            if (!/^(?:https|tls|quic):[/][/]/.test(entry)) {
              const hash = entry.indexOf('#');
              if (hash < 0) { return entry; }
              const tail = entry.substring(hash + 1);
              if (tail.includes('?') || (!tail.includes('&') && !tail.includes('='))) { return entry; }
              const parts = safeDecode(tail).split('&');
              let proxy = '';
              for (const component of parts) {
                if (component.length === 0) { continue; }
                if (!component.includes('=') && proxies.has(component) && proxy.length === 0) { proxy = component; continue; }
                if (component === 'skip-cert-verify=true' || component === 'skip-cert-verify=false') {
                  if (component.endsWith('true')) { ignored++; }
                  continue;
                }
                if (component === 'h3=false' || component === 'h3=true' || isBenignMihomoDnsParam(component)) { continue; }
                throw new Error('DNS 上游使用了无法安全迁移的代理标签或参数；请检查配置');
              }
              const base = entry.substring(0, hash);
              return proxy.length > 0 && proxy !== 'DIRECT' ? `${base}#${proxy}` : base;
            }
            const hash = entry.indexOf('#');
            if (hash < 0) { return entry; }
            const tail = entry.substring(hash + 1);
            // Mihomo: fragment components are a proxy name and key=value parameters.
            // Meow: an encrypted fragment is SNI; proxy and h3 use the last query section.
            // Do not touch already-canonical Meow SNI followed by its query section.
            if (tail.includes('?')) { return entry; }
            const fragment = safeDecode(tail);
            const parts = fragment.split('&');
            const params: string[] = [];
            let proxy = '';
            let h3 = '';
            let skipVerify = false;
            // A standalone dotted SNI is native Meow syntax. Once there are legacy
            // '&' parameters, Mihomo interprets every bare component as a proxy tag.
            if (parts.length === 1 && !fragment.includes('=')) {
              if (fragment.length === 0) { return entry; }
              const sni = /^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.?$/.test(fragment);
              if (sni && !proxies.has(fragment)) { return entry; }
              if (sni && fragment.includes('.') && proxies.has(fragment)) {
                throw new Error('加密 DNS 片段同时是主机名和代理名，请明确使用 ?proxy=');
              }
            }
            for (const component of parts) {
              if (component.length === 0) { continue; }
              const eq = component.indexOf('=');
              if (eq < 0 && proxies.has(component) && proxy.length === 0) { proxy = component; continue; }
              if (component === 'skip-cert-verify=true' || component === 'skip-cert-verify=false') {
                skipVerify = component.endsWith('true');
                continue;
              }
              if (component === 'h3=true' || component === 'h3=false') {
                if (entry.startsWith('https://')) { h3 = component; }
                continue;
              }
              if (isBenignMihomoDnsParam(component)) { continue; }
              throw new Error('加密 DNS 使用了无法安全迁移的代理标签或参数；请使用 Meow 的 ?proxy= 或明确的 SNI');
            }
            const base = entry.substring(0, hash);
            if (/[?&](?:proxy|h3)=/i.test(base)) {
              throw new Error('加密 DNS 同时使用了原生参数和旧版片段；配置未改写');
            }
            // The untagged Meow DNS transport bootstraps locally and opens a protected socket.
            // A named DIRECT adapter in a node policy instead fails the independent-bootstrap gate.
            if (proxy.length > 0 && proxy !== 'DIRECT') { params.push('proxy=' + encodeURIComponent(proxy)); }
            if (h3.length > 0) { params.push(h3); }
            if (skipVerify) { ignored++; }
            const sep = base.includes('?') ? '&' : '?';
            return base + (params.length > 0 ? sep + params.join('&') : '');
          };
          for (const key of ['nameserver', 'fallback', 'default-nameserver', 'proxy-server-nameserver',
            'direct-nameserver']) {
            const entries = dns[key];
            if (Array.isArray(entries)) { dns[key] = (entries as Object[]).map(migrate); }
          }
          for (const key of ['nameserver-policy', 'proxy-server-nameserver-policy']) {
            const value = dns[key];
            if (value === null || value === undefined || typeof value !== 'object' || Array.isArray(value)) { continue; }
            const policy = value as Record<string, Object>;
            for (const matcher of Object.keys(policy)) {
              const entries = policy[matcher];
              policy[matcher] = Array.isArray(entries) ? (entries as Object[]).map(migrate) : migrate(entries);
            }
          }
          if (ignored > 0) {
            AppLogger.warn(TAG, 'Meow runtime DNS: removed unsupported skip-cert-verify from '
              + ignored + ' encrypted upstream(s); TLS certificate verification remains enabled');
          }
        }
        candidate = JSON.stringify(config);
      }
      await coreBridge.prepareProfile(candidate, true);
    } catch (e) {
      throw new Error(`配置校验未通过：最终配置未通过内核检查（${AppLogger.errText(e)}）。已保留原配置`);
    }
    return candidate;
  }

  /**
   * 记下最后一份「内核接受并成功连上」的配置。
   *
   * 文档预检不能证明设备资源和真实会话已经可用，快照仍须在真实就绪之后提交。
   * 记录本次被接受的字节；正式文件提升失败时也不能误把更旧的磁盘内容记成可用版本。
   */
  private snapshotLastGoodConfig(content: string = ''): void {
    if (this.context === null) {
      return;
    }
    try {
      const src = `${this.context.cacheDir}/${CONFIG_FILE}`;
      const snapshot = content.length > 0 ? content : privateFs.readCapped(src, 8 * 1024 * 1024).text;
      if (snapshot.length === 0) { return; }
      const dst = `${this.context.cacheDir}/${LAST_GOOD_CONFIG_FILE}`;
      privateFs.writePrivate(`${dst}.tmp`, snapshot);
      fs.renameSync(`${dst}.tmp`, dst);
      chmodPrivate(dst, 0o600);
      if (this.appliedProfileId.length > 0 && this.appliedProfileRevision.length > 0) {
        this.lastGoodConfigFingerprint = ProfileRepository.fingerprint(snapshot);
        this.lastGoodConfigSeq = this.kernelConfigSeqValue;
      }
    } catch (e) {
      AppLogger.warn(TAG, `last-good snapshot failed: ${AppLogger.errText(e)}`);
    }
  }

  /**
   * 内核已接受暂存配置 → 把**这份字节**原子替换到正式配置路径。
   *
   * 2026-10-22（用户要求「冷启动也走临时文件 → 内核校验 → 成功才替换」，对齐 FlClash）：
   * 设备侧 core 没有 `-t` CLI，所以校验器就是扩展自己 —— 暂存路径交给它拉起，
   * readiness 通过（controller 真的答了）才调本方法。拒载路径不会走到这里，
   * 正式配置因此永远保持上一份「内核真的加载过」的字节。
   *
   * 原子性：先写 `${target}.tmp` 再同目录 rename（rename 在 POSIX 语义下原子），
   * 任何时刻磁盘上都有一份完整文件；写完再收权限 0600（含 API secret 与节点口令）。
   *
   * @param staged 扩展实际加载的会话文件（保留供同会话恢复，不用作热更候选）
   * @param target 正式配置路径（下一轮冷启动 / 热重载的基准）
   * @param content 已过写盘闸门的配置文本（不回读暂存文件，避免并发改写）
   */
  private acceptStagedConfig(staged: string, target: string, content: string): void {
    try {
      if (content.length === 0) {
        AppLogger.warn(TAG, 'staged config promote skipped: empty content');
        return;
      }
      const tmp = `${target}.tmp`;
      privateFs.writePrivate(tmp, content);
      fs.renameSync(tmp, target);
      chmodPrivate(target, 0o600);
      AppLogger.info(TAG, `config promoted: kernel accepted ${staged} → ${CONFIG_FILE} (${content.length} bytes)`);
    } catch (e) {
      // 提升失败不撤销已建立的连接：隧道用的是暂存文件，功能不受影响；
      // 代价只是「下次冷启动的基准配置」仍是旧的一份（并且 last-good 会照常更新）。
      AppLogger.warn(TAG, `staged config promote failed: ${AppLogger.errText(e)}`);
    }
  }

  /**
   * 冷启动验收后刷新分流回退快照，继续绑定本次会话文件。
   * 无 want 重启时仍可按持久化代次读取同一份配置与路由参数。
   */
  private syncPromotedStartParams(configPath: string, mode: string, needsReview: boolean,
    packagesJson: string): void {
    this.writeStartParamsFile(configPath, mode, needsReview, packagesJson);
    const routingSnap = new AppRoutingSnapshot();
    routingSnap.appRoutingMode = mode;
    routingSnap.appRoutingPackagesJson = packagesJson;
    routingSnap.appRoutingNeedsReview = needsReview;
    routingSnap.configPath = configPath;
    routingSnap.ts = Date.now();
    SettingsService.saveAppRoutingSnapshot(routingSnap).catch((e: Error): void => {
      AppLogger.warn(TAG, `promoted app routing snapshot persist failed: ${AppLogger.errText(e)}`);
    });
  }

  /**
   * 内核拒载（parse config）时把最后一份能连上的配置写回去，供用户下一次连接直接起。
   * @returns 是否真的回滚成功（false = 没有快照或回滚失败，调用方按原错误上报）
   */
  private restoreLastGoodConfig(): boolean {
    if (this.context === null) {
      return false;
    }
    try {
      const snapshot = `${this.context.cacheDir}/${LAST_GOOD_CONFIG_FILE}`;
      if (!privateFs.exists(snapshot)) {
        return false;
      }
      const stored = privateFs.readCapped(snapshot, 8 * 1024 * 1024);
      if (!stored.ok || stored.truncated || stored.text.length === 0) { return false; }
      const target = `${this.context.cacheDir}/${CONFIG_FILE}`;
      privateFs.writePrivate(`${target}.tmp`, stored.text);
      fs.renameSync(`${target}.tmp`, target);
      chmodPrivate(target, 0o600);
      AppLogger.warn(TAG, 'kernel rejected generated config; restored last-good snapshot');
      return true;
    } catch (e) {
      AppLogger.warn(TAG, `last-good restore failed: ${AppLogger.errText(e)}`);
      return false;
    }
  }

  /**
   * 规则/强制站点/DNS 等变更的热重载：重写当前节点的 YAML 到同一配置路径，
   * 通过 Mihomo controller 的 PUT /configs?path= 在内核内重建规则链，保持 VPN/TUN
   * 与既有连接不被拆除（对应文档"减少 TUN/Core 重建"）。仅当内核可控时生效；
   * 未确认应用时返回 false；不以重连重试坏配置，避免拆掉可用会话。
   */
  async reloadRulesHot(reason: string): Promise<boolean> {
    if (this.reloading) { return false; }
    const seq = this.connectSeq;
    const generation = this.sessionGeneration;
    const task = this.lifecycleWrites.then((): Promise<boolean> => {
      if (!this.isRuleSessionCurrent(seq, generation)) { return Promise.resolve(false); }
      return this.reloadRulesHotExclusive(reason);
    });
    this.lifecycleWrites = task.then((): void => {}, (): void => {});
    return task;
  }

  private async reloadRulesHotExclusive(reason: string): Promise<boolean> {
    const subs = this.lastSubs;
    const node = this.lastNode;
    if (this.state !== ConnState.CONNECTED || subs === null || node === null || this.context === null) {
      return false;
    }
    if (this.reloading) {
      return false;
    }
    this.reloading = true;
    const seq = this.connectSeq;
    const generation = this.sessionGeneration;
    let receipt: HotProfileApplyEvidence | null = null;
    let stagedPath: string = '';
    try {
      const settings: AppSettings = await SettingsService.load();
      if (this.leakProtectionGroupName.length > 0 || settings.dnsLeakProtectionEnabled
        || settings.webRtcLeakProtectionEnabled) {
        settings.proxyMode = this.currentProxyMode(settings.proxyMode);
      }
      let target = node;
      const requestedProfile = ProfileRepository.currentId();
      const profileChanged = requestedProfile.length > 0 && requestedProfile !== this.appliedProfileId;
      if (profileChanged) {
        // 切机场热重载：优先恢复该订阅记住的首选节点，其次本订阅兜底节点；
        // 若订阅是 provider-only（本地节点表为空），退回 profile 占位符交由内核默认组处理。
        let preferred: ProxyNode | null = null;
        try {
          preferred = await subs.resolvePreferenceHint();
        } catch (_e) {
          preferred = null;
        }
        if (preferred === null || preferred.subscriptionId !== requestedProfile) {
          const byId = subs.findNode(settings.preferredNodeId);
          preferred = byId !== null && byId.subscriptionId === requestedProfile ? byId : null;
        }
        const fallback = subs.fallbackConnectionNode();
        if (preferred !== null) {
          target = preferred;
        } else if (fallback !== null && fallback.subscriptionId === requestedProfile) {
          target = fallback;
        } else {
          const scopedNodes = subs.nodesOf(requestedProfile);
          const firstReal = scopedNodes.find((n: ProxyNode): boolean =>
            n.name.length > 0 && n.name !== 'DIRECT' && n.name !== 'REJECT');
          if (firstReal !== undefined) {
            target = firstReal;
          } else if (fallback !== null) {
            target = fallback;
          } else {
            const placeholder = new ProxyNode();
            placeholder.id = `profile:${requestedProfile}`;
            placeholder.name = '';
            placeholder.subscriptionId = requestedProfile;
            target = placeholder;
          }
        }
      }
      const ruleProviderFileReady = this.isRuleProviderReady();
      // 凭据回填收敛在 hydrateAndBuildProfile（生成配置的唯一入口）。
      // 唯一配置生成入口：热重载与隧道/测速核走同一条生成路径（决策一处、事实同源）。
      const hotPorts = new RuntimePorts();
      hotPorts.apiPort = this.apiPort;
      hotPorts.mixedPort = this.mixedPort;
      hotPorts.dnsPort = this.dnsPort;
      if (profileChanged) {
        const scopedNodes = subs.nodesOf(requestedProfile);
        if (scopedNodes.length > 0) {
          try {
            // budgetMs = 0：仅复用已缓存/落盘的 DoH pin，零网络等待；未命中域名交内核 DNS 解析。
            this.lastProxyHosts = await RuntimeConfigBuilder.resolveSharedHosts(scopedNodes, [], 0);
          } catch (_e) {
            // 保持既有 lastProxyHosts 兜底
          }
        }
      }
      const hotProfile = await this.hydrateAndBuildProfile(subs, settings, target.name, hotPorts, this.apiSecret,
        this.lastProxyHosts, this.lastGeoipReady, ruleProviderFileReady);
      const submittedId = this.pendingProfileId;
      const submittedRevision = this.pendingProfileRevision;
      receipt = new HotProfileApplyEvidence();
      receipt.profileId = submittedId;
      receipt.revision = submittedRevision;
      receipt.connectSeq = seq;
      receipt.generation = generation;
      const hotBuilt = await RuntimeConfigBuilder.buildRuntimeConfig(hotProfile, RuntimeConfigMode.TUNNEL);
      // effectiveNodeName 是手动分支的叶子；Smart 必须使用本次生成的真实组名（可能带重名后缀）。
      const smartName = hotBuilt.smartGroupName ?? '';
      const previousTarget = this.kernelSelection.current();
      const previousGroup = this.kernelSelection.groupName();
      const previousName = this.lastNodeName;
      const previousAuto = previousTarget !== null && previousTarget.source === ConnectionTargetSource.AUTO;
      const entryGroup = settings.proxyMode === 'global' ? 'GLOBAL' : (hotBuilt.ruleGroupName ?? '');
      const smartChange = previousAuto || smartName.length > 0;
      const profileScoped = smartChange || profileChanged;
      const sameRevision = (): boolean => submittedId.length === 0 || submittedRevision.length === 0
        || ProfileRepository.revisionOf(submittedId) === submittedRevision;
      // 逐跳检查用现有的订阅变更通知；只有发生持久化时才重读当前订阅，避免每次探测都读大文件。
      let checkedRevision = profileScoped ? (AppStorage.get<number>('subscription_revision') ?? 0) : 0;
      const current = (): boolean => {
        if (!this.isRuleSessionCurrent(seq, generation)) { return false; }
        if (!profileScoped) { return true; }
        if (ProfileRepository.currentId() !== requestedProfile || this.pendingProfileId !== submittedId
          || this.pendingProfileRevision !== submittedRevision) { return false; }
        const published = AppStorage.get<number>('subscription_revision') ?? 0;
        if (published !== checkedRevision) {
          if (!sameRevision()) { return false; }
          checkedRevision = published;
        }
        return true;
      };
      // 写入/提交边界再核对实际内容，也覆盖原文已换但 persist 尚未发通知的窗口。
      const profileCurrent = (): boolean => current() && (!profileScoped || sameRevision());
      const hotEffectiveName: string = (hotBuilt.effectiveNodeName ?? '').length > 0
        ? hotBuilt.effectiveNodeName : target.name;
      const hotEffectiveNode: ProxyNode | null =
        (hotProfile.nodes ?? []).find((n: ProxyNode): boolean => n.name === hotEffectiveName) ?? null;
      const hotPinNode: ProxyNode = hotEffectiveNode !== null ? hotEffectiveNode : target;
      if (!this.isRuleSessionCurrent(seq, generation)) {
        return false;
      }
      const yaml = hotBuilt.yaml;
      // 写盘前闸门：坏配置绝不落盘（内核对重复键是整份拒载）
      const safeYaml = await this.prepareConfigYaml(yaml, 'hot-reload');
      if (!profileCurrent()) { return false; }
      const configPath = `${this.context.cacheDir}/${CONFIG_FILE}`;
      const sessionPath = tunnelSessionConfigPath(this.context.cacheDir, generation);
      if (sessionPath.length === 0) { return false; }
      const lastGoodPath = `${this.context.cacheDir}/${LAST_GOOD_CONFIG_FILE}`;
      const rollbackPath = privateFs.exists(sessionPath) ? sessionPath
        : (privateFs.exists(lastGoodPath) ? lastGoodPath : configPath);
      ensurePrivateDir(this.context.cacheDir);
      // 热更专用候选：未验收前，扩展始终能读取本会话上一份配置。
      stagedPath = tunnelReloadConfigPath(sessionPath);
      privateFs.writePrivate(stagedPath, safeYaml);
      chmodPrivate(stagedPath, 0o600);
      const hadConfirmedTunnel = this.isRuleSessionCurrent(this.tunnelProfileSeq, this.tunnelProfileGeneration);
      const priorConfigSeq = this.kernelConfigSeqValue;
      this.hotProfileApply = receipt;
      // A PUT in flight makes the previous running revision uncertain.
      this.tunnelProfileSeq = -1;
      const reloaded = await this.api.reloadFromPath(stagedPath);
      if (!profileCurrent()) {
        return false;
      }
      if (!reloaded) {
        // HTTP 超时也会返回 false，不能据此宣称内核一定没有应用。
        AppLogger.warn(TAG, `[hot-reload] candidate not confirmed; accepted file kept (${reason})`);
        return false;
      }
      // 热重载会重置 select 组；选点确认前不能提交新的 Profile 身份或磁盘基准。
      const useProfileDefault = hotEffectiveName === target.name && target.id.startsWith('profile:');
      const ruleTarget = settings.proxyMode === 'rule' && hotBuilt.ruleGroupName === '' && smartName.length === 0;
      const manualGroup = ruleTarget ? '' : (entryGroup.length > 0 ? entryGroup : previousGroup);
      if (profileChanged && !ruleTarget && smartName.length === 0 && submittedId.length > 0) {
        await CoreCatalogService.restoreGroupSelections(this.api, submittedId,
          settings.proxyGroupSelections, profileCurrent);
        if (!profileCurrent()) { return false; }
      }
      let confirmedExitName: string = hotEffectiveName;
      let pinned = ruleTarget ? (hotEffectiveName === target.name
        && await this.api.confirmRuleTarget(hotEffectiveName, profileCurrent))
        : smartName.length > 0 ? await this.api.selectSmartInGroup(entryGroup, smartName, current)
          : (useProfileDefault || await this.api.selectNode(hotEffectiveName, manualGroup, current));
      if (!pinned && profileChanged && !ruleTarget && smartName.length === 0 && manualGroup.length > 0) {
        const picked: string | null = await this.api.selectLeafFromKernelGroup(manualGroup);
        if (picked !== null && picked.length > 0) {
          confirmedExitName = picked;
          pinned = true;
        }
      }
      if (!profileCurrent()) { return false; }
      let promoted = false;
      if (pinned) {
        try {
          // 这是同一会话唯一的恢复来源。原子替换前仍可读旧配置。
          fs.renameSync(stagedPath, sessionPath);
          stagedPath = '';
          promoted = true;
        } catch (promoteError) {
          AppLogger.warn(TAG, `[hot-reload] recovery config promotion failed: ${AppLogger.errText(promoteError)}`);
        }
      }
      if (!promoted) {
        const knownPrevious = hadConfirmedTunnel && (rollbackPath === sessionPath || rollbackPath === lastGoodPath)
          && this.hasKnownLastGoodConfig(rollbackPath, priorConfigSeq);
        const restored = await this.api.reloadFromPath(rollbackPath);
        // 回滚成功同样是「内核换了一份配置」（暂存配置已被它加载过，各组选择已重置）。
        if (!profileCurrent()) { return false; }
        let selectionRestored = false;
        if (restored) {
          this.kernelConfigSeqValue++;
          if (previousTarget !== null && previousAuto) {
            selectionRestored = await this.api.selectSmartInGroup(previousTarget.groupName, previousTarget.nodeName, current);
          } else if (previousTarget !== null && previousGroup.length === 0) {
            selectionRestored = await this.api.confirmRuleTarget(previousTarget.nodeName, profileCurrent);
          } else if (!smartChange || previousTarget !== null) {
            selectionRestored = await this.api.selectNode(previousTarget !== null ? previousTarget.nodeName : previousName,
              previousGroup, current);
          }
          if (selectionRestored && this.leakProtectionGroupName.length > 0) {
            await this.syncLeakProtectionExit(this.leakProtectionGroupName,
              previousTarget !== null ? previousTarget.nodeName : previousName, profileCurrent);
          }
          if (knownPrevious && selectionRestored && profileCurrent()) {
            this.lastGoodConfigSeq = this.kernelConfigSeqValue;
            this.tunnelProfileSeq = seq;
            this.tunnelProfileGeneration = generation;
            receipt.rolledBack = true;
          }
        }
        AppLogger.warn(TAG, `[hot-reload] selection or recovery promotion failed; rollback config=${restored} selection=${selectionRestored}`);
        return false;
      }
      this.confirmProfileApplied('hot-reload');
      if (!this.hasAppliedProfileRevision(submittedId, submittedRevision)) { this.tunnelProfileSeq = -1; }
      // 兼容正式路径的读取者；恢复不依赖这份副本写入成功。
      this.acceptStagedConfig(sessionPath, configPath, safeYaml);
      // 隧道配置已按当前节点集重写 → 登记新指纹（测速前的过期判定用）
      this.tunnelConfigFingerprint = SubscriptionService.nodeSetFingerprint(subs.nodes);
      this.lastRuleProviderFileReady = ruleProviderFileReady;
      this.lastSmartGroupName = smartName;
      this.lastNode = hotPinNode;
      this.lastNodeName = smartName.length > 0 ? smartName : confirmedExitName;
      if (smartChange || ruleTarget || profileChanged) {
        if (smartName.length > 0 || ruleTarget || !useProfileDefault) {
          const selGroup = smartName.length > 0 ? entryGroup : manualGroup;
          const selSource = smartName.length > 0 ? ConnectionTargetSource.AUTO
            : (ruleTarget ? ConnectionTargetSource.YAML : ConnectionTargetSource.USER);
          this.kernelSelection.set(new ConnectionTarget(selGroup, this.lastNodeName,
            selSource, submittedId, Date.now(), submittedRevision, generation));
        } else {
          const liveSel = manualGroup.length > 0 ? await this.api.readKernelSelection(manualGroup) : null;
          if (!profileCurrent()) { return false; }
          if (liveSel !== null && liveSel.now.length > 0) {
            this.lastNodeName = liveSel.now;
            this.kernelSelection.set(new ConnectionTarget(liveSel.group.length > 0 ? liveSel.group : manualGroup,
              liveSel.now, ConnectionTargetSource.KERNEL, submittedId, Date.now(), submittedRevision, generation));
          } else {
            this.kernelSelection.clear(); // provider 默认入口被接受，但尚未确认具体出口。
          }
        }
      }
      this.leakProtectionGroupName = hotBuilt.leakProtectionGroupName;
      if (this.leakProtectionGroupName.length > 0) {
        const selected = !ruleTarget && smartName.length === 0 ? await this.api.readKernelSelection(manualGroup) : null;
        const protectedExit = ruleTarget ? confirmedExitName : (smartName.length > 0 ? smartName : (selected === null ? '' : selected.now));
        await this.syncLeakProtectionExit(this.leakProtectionGroupName, protectedExit, profileCurrent);
        if (!profileCurrent()) { return false; }
      }
      if (profileChanged || smartChange) {
        await this.api.closeAllConnections();
        if (!profileCurrent()) { return false; }
      }
      this.snapshotLastGoodConfig(safeYaml);
      await this.updateSessionSnapshot(generation, true, 'connected', this.lastNodeName, this.startedAt);
      if (!current()) { return false; }
      if (profileChanged) {
        ConnectionEvents.emit(ConnEvent.exit(this.kernelSelection.groupName(), this.lastNodeName));
        const nodeRev: number = AppStorage.get<number>('node_switch_revision') ?? 0;
        AppStorage.setOrCreate('node_switch_revision', nodeRev + 1);
        const ipRev: number = AppStorage.get<number>('public_ip_revision') ?? 0;
        AppStorage.setOrCreate('public_ip_revision', ipRev + 1);
      }
      // mode 已在本次最终 YAML 中，不额外发送一个可能迟到的异步模式更新。
      AppLogger.info(TAG, `[hot-reload] rules applied without TUN rebuild (${reason})`);
      this.notify();
      return true;
    } catch (e) {
      if (receipt !== null && this.isRuleSessionCurrent(seq, generation)) { this.hotProfileApply = receipt; }
      AppLogger.warn(TAG, `[hot-reload] exception: ${AppLogger.errText(e)} (${reason})`);
      return false;
    } finally {
      if (stagedPath.length > 0) {
        try { fs.unlinkSync(stagedPath); } catch (e) { /* candidate already gone */ }
      }
      this.reloading = false;
    }
  }

  /**
   * 运行中直接切换节点/策略组：通过 controller PUT /proxies + DELETE /connections 热切换，
   * 保持 VPN/TUN/Core 与已加载规则不变。仅在当前已连接且属于当前生效订阅时生效；
   * 否则返回 false 由调用方回退重连。
   */
  async switchNodeHot(nodeName: string, candidate: ProxyNode | null = null,
    groupName: string = '', allowGroup: boolean = false): Promise<boolean> {
    const seq = this.connectSeq;
    const generation = this.sessionGeneration;
    const profileId = ProfileRepository.currentId();
    const revision = ProfileRepository.revisionOf(profileId);
    const current = (): boolean => this.isRuleSessionCurrent(seq, generation)
      && profileId === ProfileRepository.currentId() && profileId === this.appliedProfileId
      && revision === this.appliedProfileRevision && revision === ProfileRepository.revisionOf(profileId);
    const task = this.lifecycleWrites.then(async (): Promise<boolean> => {
      if (!current() || nodeName.length === 0) { return false; }
      const node = candidate ?? (this.lastSubs !== null ? this.findNodeByName(this.lastSubs, nodeName) : null);
      if (node === null || (node.subscriptionId.length > 0 && node.subscriptionId !== profileId)) { return false; }
      const primaryGroup = this.runtimeProxyMode === 'global' ? 'GLOBAL' : this.kernelSelection.groupName();
      const targetGroup = this.runtimeProxyMode === 'global'
        ? 'GLOBAL'
        : (groupName.length > 0 ? groupName : primaryGroup);
      if (targetGroup.length === 0) { return false; }
      const isPrimaryGroup = primaryGroup.length === 0 || targetGroup === primaryGroup;
      const snapshot = await SettingsService.loadSnapshot();
      if (!current() || !await this.api.selectNodeInGroup(targetGroup, nodeName, current)
        || !current()) { return false; }
      // PUT acceptance alone is insufficient (an automatic group may still use
      // another exit). Only a confirmed live exit may become the Home name.
      const selection = await this.api.readKernelSelection(targetGroup);
      if (!current() || selection === null) { return false; }
      if (allowGroup) {
        const directNow = await this.api.groupSelection(targetGroup);
        if (!current() || directNow !== nodeName || (!selection.nowIsLeaf && !selection.dynamic)) {
          return false;
        }
      } else {
        if (!selection.nowIsLeaf || selection.now !== nodeName) { return false; }
      }
      const confirmedExit = selection.now.length > 0 ? selection.now : nodeName;
      if (isPrimaryGroup && this.leakProtectionGroupName.length > 0) {
        await this.syncLeakProtectionExit(this.leakProtectionGroupName, confirmedExit, current);
        if (!current()) { return false; }
      }
      // 关闭旧活动连接，确保浏览器/App 长连接立即迁移到新节点（无需重启 TUN 或重载规则）。
      await this.api.closeAllConnections();
      if (!current()) { return false; }
      CoreCatalogService.noteGroupSelection(profileId, targetGroup, nodeName);
      if (isPrimaryGroup) {
        this.lastNode = node;
        this.lastNodeName = confirmedExit;
        const confirmedGroup = selection.group.length > 0 ? selection.group : targetGroup;
        const targetSource = allowGroup && selection.dynamic
          ? ConnectionTargetSource.AUTO : ConnectionTargetSource.USER;
        this.kernelSelection.set(new ConnectionTarget(confirmedGroup, confirmedExit,
          targetSource, profileId, Date.now(), revision, generation));
        ConnectionEvents.emit(ConnEvent.exit(confirmedGroup, confirmedExit));
        try {
          await SettingsService.patchActiveSnapshot(snapshot.sessionGeneration, confirmedExit, this.startedAt);
        } catch (e) {
          AppLogger.warn(TAG, `switchNodeHot snapshot save failed: ${AppLogger.errText(e)}`);
        }
      } else {
        await this.refreshExitFromKernel();
      }
      if (!current()) { return false; }
      this.notify();
      AppLogger.info(TAG, `node hot-switched to ${nodeName} (exit=${confirmedExit}, group=${targetGroup}, no TUN rebuild)`);
      return true;
    });
    this.lifecycleWrites = task.then((): void => {}, (): void => {});
    return task;
  }

  /**
   * 运行中切回本订阅已注入的 Smart 自动选择组（不拆 TUN、不重载规则）。
   * 仅在当前配置已包含 smartGroupName 且回读验证 Smart 自动态成功时返回 true。
   */
  private async switchSmartHot(profileId: string, smartGroupName: string): Promise<boolean> {
    const seq = this.connectSeq;
    const generation = this.sessionGeneration;
    const revision = ProfileRepository.revisionOf(profileId);
    const current = (): boolean => this.isRuleSessionCurrent(seq, generation)
      && profileId === ProfileRepository.currentId() && profileId === this.appliedProfileId
      && revision === this.appliedProfileRevision && revision === ProfileRepository.revisionOf(profileId);
    const task = this.lifecycleWrites.then(async (): Promise<boolean> => {
      if (!current() || smartGroupName.length === 0) { return false; }
      const entryGroup = this.runtimeProxyMode === 'global' ? 'GLOBAL' : this.kernelSelection.groupName();
      if (entryGroup.length === 0) { return false; }
      const snapshot = await SettingsService.loadSnapshot();
      if (!current() || !await this.api.selectSmartInGroup(entryGroup, smartGroupName, current)
        || !current()) { return false; }
      if (this.leakProtectionGroupName.length > 0) {
        await this.syncLeakProtectionExit(this.leakProtectionGroupName, smartGroupName, current);
        if (!current()) { return false; }
      }
      await this.api.closeAllConnections();
      if (!current()) { return false; }
      this.lastNodeName = smartGroupName;
      this.kernelSelection.set(new ConnectionTarget(entryGroup, smartGroupName,
        ConnectionTargetSource.AUTO, profileId, Date.now(), revision, generation));
      CoreCatalogService.noteGroupSelection(profileId, entryGroup, smartGroupName);
      ConnectionEvents.emit(ConnEvent.exit(entryGroup, smartGroupName));
      try {
        await SettingsService.patchActiveSnapshot(snapshot.sessionGeneration, smartGroupName, this.startedAt);
      } catch (e) {
        AppLogger.warn(TAG, `switchSmartHot snapshot save failed: ${AppLogger.errText(e)}`);
      }
      if (!current()) { return false; }
      this.notify();
      AppLogger.info(TAG, `smart hot-switched to ${smartGroupName} (group=${entryGroup}, no TUN rebuild)`);
      return true;
    });
    this.lifecycleWrites = task.then((): void => {}, (): void => {});
    return task;
  }

  /**
   * 在指定策略组内选择成员：分组一/二/三各自保留自己的出口。
   *
   * 只写「该订阅 + 该组」这一条选择，不改全局首选节点、不改自动选路模式、
   * 不重建隧道。已连接时内核立刻改组内出口并回读确认；未连接时只落盘，
   * 下次连接由 restoreGroupSelections 回放。
   * @returns true=在线已确认；false=仅保存，下次连接生效
   */
  async selectGroupMember(profileId: string, groupName: string, memberName: string,
    groupType: string): Promise<boolean> {
    if (profileId.length === 0 || groupName.length === 0 || memberName.length === 0) {
      throw new Error('分组选择参数不完整');
    }
    if (!ProxyPanelMembers.canSelect(groupType)) {
      throw new Error('该分组类型不支持单独选择：' + groupType);
    }
    await SettingsService.patchSettings((s: AppSettings): void => {
      s.proxyGroupSelections = ProxyPanelMembers.remember(
        s.proxyGroupSelections, profileId, groupName, memberName);
    });
    const seq = this.connectSeq;
    const generation = this.sessionGeneration;
    const live = this.state === ConnState.CONNECTED && !this.disconnectRequested
      && ProfileRepository.currentId() === profileId && this.appliedProfile() === profileId;
    if (!live) { return false; }
    const current = (): boolean => this.isRuleSessionCurrent(seq, generation)
      && ProfileRepository.currentId() === profileId && this.appliedProfile() === profileId;
    const written = await this.api.selectProxyInGroup(groupName, memberName);
    if (!current()) { throw new Error('连接会话已变化，分组选择未确认'); }
    if (!written) { throw new Error('分组选择未生效：' + groupName + ' -> ' + memberName); }
    const now = await this.api.groupSelection(groupName);
    if (!current()) { throw new Error('连接会话已变化，分组选择未确认'); }
    if (now === null || now !== memberName) {
      throw new Error('分组选择未能确认：' + groupName + ' -> ' + memberName);
    }
    CoreCatalogService.noteGroupSelection(profileId, groupName, memberName);
    if (this.leakProtectionGroupName.length > 0 && groupName !== this.leakProtectionGroupName) {
      await this.refreshExitFromKernel();
    }
    this.notify();
    AppLogger.info(TAG, 'group member selected: ' + groupName + ' -> ' + memberName
      + ' (profile=' + profileId + ')');
    return true;
  }

  /**
   * 规则变更统一入口：优先热重载，失败回退完整重连（保证最终生效）。
   * 应用排除/白名单（包名级）变更仍需重建 TUN，不走此路径。
   * @returns hot / reconnect / none；ad-unavailable=需手动下载规则集；pending=另一热更进行中
   */
  /**
   * 确保「内核里的配置」就是 `ProfileRepository.currentId()` 指向的那份。
   *
   * 订阅导入/切换后必须调一次再测速：否则内核仍是旧订阅的节点，
   * `/proxies` 返回旧集合，测速结果对不上界面（用户报障：新订阅测速全是 `--`）。
   * 已连接时走热重载（不断线）；未连接时下次起内核自然用新配置。
   */
  /** 当前**内核里真正生效**的 profile id（空串 = 还没生成过配置）。 */
  appliedProfile(): string {
    return this.appliedProfileId;
  }

  /** Read-only identity of the profile revision acknowledged by the core. */
  hasAppliedProfileRevision(profileId: string, revision: string): boolean {
    return profileId.length > 0 && revision.length > 0 && this.appliedProfileId === profileId
      && this.appliedProfileRevision === revision;
  }

  /** 内核接受配置的序号（见 `kernelConfigSeqValue`）；只增不减，变了说明节点目录可能已变。 */
  kernelConfigSeq(): number {
    return this.kernelConfigSeqValue;
  }

  subscriptionApplyState(profileId: string, revision: string): SubscriptionApplyState {
    if (profileId.length === 0 || revision.length === 0) { return 'unconfirmed'; }
    if (this.state === ConnState.DISCONNECTED) { return 'offline'; }
    if (this.disconnectRequested || this.state === ConnState.DISCONNECTING || this.state === ConnState.ERROR) {
      return 'unconfirmed';
    }
    if (this.state !== ConnState.CONNECTED) { return 'pending'; }
    const confirmed = this.isRuleSessionCurrent(this.tunnelProfileSeq, this.tunnelProfileGeneration);
    if (confirmed && this.hasAppliedProfileRevision(profileId, revision)) { return 'applied'; }
    const receipt = this.hotProfileApply;
    if (receipt !== null && receipt.profileId === profileId && receipt.revision === revision
      && this.isRuleSessionCurrent(receipt.connectSeq, receipt.generation)) {
      return confirmed && receipt.rolledBack ? 'rolled-back' : 'unconfirmed';
    }
    return confirmed ? 'pending' : 'unconfirmed';
  }

  private hasKnownLastGoodConfig(path: string, configSeq: number): boolean {
    if (this.lastGoodConfigSeq !== configSeq || this.lastGoodConfigFingerprint.length === 0) { return false; }
    try {
      const prior = privateFs.readCapped(path, MAX_CONFIG_READ_BYTES);
      return prior.ok && !prior.truncated && prior.text.length > 0
        && ProfileRepository.fingerprint(prior.text) === this.lastGoodConfigFingerprint;
    } catch (_error) { return false; }
  }

  /**
   * 内核确认配置生效时调用（connect readiness / reloadFromPath 成功 / 测速核 ready）。
   *
   * 为什么不能"生成即生效"：`buildRuntimeProfile` 只是产出文本，内核可能还在加载，
   * 也可能整份拒载。提前把 applied 改掉，UI 就会用旧内核目录渲染新订阅
   * （用户实锤：来回切订阅后节点串到别的订阅下面）。
   */
  private confirmProfileApplied(stage: string): void {
    // 先记序号再判空：内核已经换了配置这件事，不取决于我们手里有没有待确认的 profile id。
    this.kernelConfigSeqValue++;
    this.hotProfileApply = null;
    const tunnel = stage === 'tunnel' || stage === 'hot-reload';
    const known = tunnel && this.pendingProfileId.length > 0 && this.pendingProfileRevision.length > 0;
    this.tunnelProfileSeq = known ? this.connectSeq : -1;
    this.tunnelProfileGeneration = known ? this.sessionGeneration : -1;
    if (this.pendingProfileId.length === 0) {
      return;
    }
    AppLogger.info(TAG, `profile applied: ${this.appliedProfileId || '<none>'} -> ${this.pendingProfileId} (${stage})`);
    this.appliedProfileId = this.pendingProfileId;
    this.appliedProfileRevision = this.pendingProfileRevision;
  }

  async ensureProfileApplied(reason: string): Promise<boolean> {
    const current = ProfileRepository.currentId();
    if (current.length === 0 || !ProfileRepository.exists(current)) {
      return false;
    }
    if (this.appliedProfileId === current
      && this.appliedProfileRevision === ProfileRepository.revisionOf(current)) {
      return true;
    }
    if (this.state !== ConnState.CONNECTED && this.state !== ConnState.CONNECTING) {
      // 未连接：没有真实隧道，但**测速核可能还在跑旧配置** —— 必须作废它，
      // 否则 `/proxies` 还是旧订阅的节点（用户报障：新订阅测速后节点全是 `--`）。
      await this.invalidateTestCoreForSubscriptionChange(`profile:${reason}`);
      // 不在这里改 applied：等测速核/隧道真的按新 profile 起来后由 confirmProfileApplied 落定。
      return true;
    }
    // ── 切订阅优先热重载（PUT /configs），不再默认拆建 TUN ──────────────────
    // reloadRulesHotExclusive 现已完整收敛目标节点、分组恢复、kernelSelection、防泄露同步
    // 与旧连接清理（DELETE /connections），且 rule-providers 跨订阅共享本地缓存 + 有界抓取时限。
    // 只有跨订阅热重载明确失败（apply-failed）时才回退完整重连，同订阅编辑失败仍保持旧会话。
    const profileSwitched: boolean = this.appliedProfileId.length > 0 && current !== this.appliedProfileId;
    if (this.restarting) {
      return false;
    }
    AppLogger.info(TAG, `profile changed (${this.appliedProfileId} -> ${current}); hot reload for ${reason}`);
    const result = await this.applyRulesChanged(reason);
    const ok = result === 'hot' || result === 'reconnect' || result === 'ad-unavailable';
    if (ok) {
      return true;
    }
    if (profileSwitched && result === 'apply-failed' && !this.restarting
      && this.state === ConnState.CONNECTED && !this.disconnectRequested) {
      AppLogger.warn(TAG, `profile switch hot reload failed (${this.appliedProfileId} -> ${current}); `
        + `falling back to full reconnect (${reason})`);
      return this.reconnectForProfileSwitch(current, reason);
    }
    return false;
  }

  /**
   * 保留供诊断与兼容调用：切订阅现已统一优先走 PUT /configs 热重载，
   * 仅在热重载失败时由 ensureProfileApplied 回退到 reconnectForProfileSwitch。
   */
  private async shouldFullReconnectOnProfileSwitch(_profileId: string): Promise<boolean> {
    return false;
  }

  /**
   * 自动选择模式下切换订阅：按新订阅重新拨号（完整 disconnect + connect）。
   *
   * 目标节点必须属于**新 profile**：跨订阅旧偏好会让重连钉到新配置里不存在的名字，
   * 表现为「选择未生效」——与 SubscriptionPage.enableAutoSelect 的取舍一致。
   * smart 组本身不是可拨号目标，仍需一个真实节点做初始拨号。
   */
  private async reconnectForProfileSwitch(profileId: string, reason: string): Promise<boolean> {
    const subs: SubscriptionService = this.lastSubs !== null
      ? this.lastSubs : SubscriptionService.instance();
    let target: ProxyNode | null = null;
    try {
      const preferred = await subs.resolvePreferenceHint();
      target = preferred !== null && preferred.subscriptionId === profileId ? preferred : null;
    } catch (e) {
      target = null;
    }
    if (target === null) {
      const fallback = subs.fallbackConnectionNode();
      target = fallback !== null && fallback.subscriptionId === profileId ? fallback : null;
    }
    if (target === null) {
      return false;
    }
    AppLogger.info(TAG, `auto-select profile switch: full reconnect (${reason}) target=${target.name}`);
    return this.reconnectWithNode(target, subs, `profile-switch:${reason}`);
  }

  async applyRulesChanged(reason: string): Promise<string> {
    const seq = this.connectSeq;
    const generation = this.sessionGeneration;
    const task = this.ruleApplyQueue.then((): Promise<string> =>
      this.applyRulesChangedNow(reason, seq, generation));
    this.ruleApplyQueue = task.catch((e: Object): string => {
      AppLogger.warn(TAG, `apply rules failed: ${AppLogger.errText(e)}`);
      return 'none';
    });
    return task;
  }

  private ruleApplyQueue: Promise<string> = Promise.resolve('none');

  private isRuleSessionCurrent(seq: number, generation: number): boolean {
    return this.state === ConnState.CONNECTED && !this.disconnectRequested
      && seq === this.connectSeq && generation === this.sessionGeneration;
  }

  private async applyRulesChangedNow(reason: string, seq: number, generation: number): Promise<string> {
    if (!this.isRuleSessionCurrent(seq, generation)) {
      return 'none';
    }
    const settings = await SettingsService.load();
    if (!this.isRuleSessionCurrent(seq, generation)) {
      return 'none';
    }
    // 资产仅由手动下载/内置副本来源；缺文件也要应用其余规则，并移除旧 provider。
    // 去广告是独立开关（2026-10-23 用户口径）：这里只看 hyperAdRulesEnabled，
    // 不能因为「规则引擎关着」就把去广告判定成不可用。
    const adUnavailable = settings.hyperAdRulesEnabled && !this.isRuleProviderReady();
    if (this.reloading) {
      return 'pending';
    }
    const hot = await this.reloadRulesHot(reason);
    if (!this.isRuleSessionCurrent(seq, generation)) {
      return 'none';
    }
    if (hot) {
      return adUnavailable ? 'ad-unavailable' : 'hot';
    }
    // 坏配置、资源错误和控制器暂时不可用均不能通过拆掉现有会话来重试。
    // 真正的会话失效由存活监控按独立证据和用户意图处理。
    return 'apply-failed';
  }

  // ══════════════════════════════════════════════════════════════════
  // 网络切换：App 仅观测；活动会话由 Extension 独占处理
  // ══════════════════════════════════════════════════════════════════

  /** 启动网络状态监听（幂等）。register 失败只降级，不影响主流程。 */
  startNetworkWatch(): void {
    if (this.context === null) {
      return;
    }
    if (this.netWatcher === null) {
      this.netWatcher = new NetworkStateWatcher();
    }
    // addListener 幂等（watcher 内部按引用去重），确保 stop 后再 start 仍能收到回调
    this.netWatcher.addListener(this);
    if (!this.netWatcher.isSubscribed()) {
      const ok = this.netWatcher.start(this.context);
      // 建立基线：首个事件（prev=''）只记录不触发重连
      this.lastNetType = this.netWatcher.networkType();
      this.lastNetGeneration = this.netWatcher.generation();
      AppLogger.info(TAG, `[reconnect] network watcher start=${ok} subscribed=${this.netWatcher.isSubscribed()} type=${this.lastNetType}`);
    }
  }

  /** 停止网络状态监听并彻底解绑 */
  stopNetworkWatch(): void {
    if (this.netWatcher !== null) {
      this.netWatcher.stop();
    }
    this.reconnectManager().cancel('watch-stopped');
  }

  /** 退避上限可配（ms）；重连状态归 ReconnectManager，这里只转发配置 */
  setReconnectBackoffMax(ms: number): void {
    this.reconnectManager().setMaxDelay(ms > 0 ? ms : RECONNECT_MAX_MS);
  }

  /**
   * NetworkStateListener 回调。
   * 只对「物理网络类型」之间的真实切换做响应；UNKNOWN（多为本应用自身 TUN 承载）
   * 一律忽略，避免 VPN 起来后自触发重连风暴。
   */
  onNetworkTypeChanged(netType: string, generation: number): void {
    try {
      if (generation <= this.lastNetGeneration) {
        return; // 同一代际重复回调，忽略
      }
      this.lastNetGeneration = generation;
      const prev = this.lastNetType;
      this.lastNetType = netType;
      AppLogger.info(TAG, `[reconnect] net change gen=${generation} ${prev.length === 0 ? '(init)' : prev} -> ${netType}`);
      if (netType === NetTypes.NONE) {
        this.reconnectManager().cancel('network-lost');
        AppLogger.info(TAG, '[reconnect] network lost; wait for recovery (no reconnect)');
        return;
      }
      if (this.automaticRecoveryActive && !this.disconnectRequested && this.isPhysicalNetType(netType)) {
        this.reconnectManager().request(ReconnectReason.NETWORK_RESTORED);
        return;
      }
      if (!this.isPhysicalNetType(netType) || !this.isPhysicalNetType(prev)) {
        AppLogger.info(TAG, `[reconnect] ignore non-physical transition ${prev} -> ${netType}`);
        return;
      }
      if (prev.length === 0) {
        AppLogger.info(TAG, '[reconnect] baseline recorded, no action');
        return;
      }
      if (prev === netType) {
        return;
      }
      // Running-session network changes belong exclusively to the VPN extension.
      // App observation is informational: never tear down a healthy/recovering TUN.
      // Extension death is handled separately by the liveness/intent recovery path.
      this.reconnectManager().cancel('extension-network-authority');
      this.notify();
    } catch (e) {
      AppLogger.warn(TAG, `[reconnect] listener error: ${AppLogger.errText(e)}`);
    }
  }

  private isPhysicalNetType(t: string): boolean {
    return t === NetTypes.NONE || t === NetTypes.WIFI
      || t === NetTypes.CELLULAR || t === NetTypes.ETHERNET;
  }

  /**
   * 重连管理器（Phase 3）：重连的**全部状态**（定时器 / 尝试计数 / 退避预算 / 原因）
   * 都归 `ReconnectManager` 所有。编排器这里只做一次装配，并提供只读能力。
   *
   * 为什么用「懒装配 + 宿主回调」而不是把字段留在本类：
   *   ① 宿主能力（意图、代数、单航班、网络）全是编排器的私有状态，用箭头闭包注入
   *      可以避免为此新增一批 public getter（对外 API 表面最小）；
   *   ② 管理器在第一次需要时才创建，避免字段初始化阶段就依赖 `this` 的其它字段。
   */
  private reconnectManager(): ReconnectManager {
    let manager = this.reconnects;
    if (manager === null) {
      const host = new ReconnectHost();
      host.wantsConnected = (): Promise<boolean> => this.isUserIntentConnected();
      host.userDisconnected = (): boolean => this.disconnectRequested;
      host.networkDown = (): boolean => this.lastNetType === NetTypes.NONE;
      host.connectInFlight = (): boolean => this.state === ConnState.CONNECTING;
      host.hasEndpoint = (): boolean => this.lastSubs !== null && this.lastNodeName.length > 0;
      host.sessionGeneration = (): number => this.connectSeq;
      host.networkType = (): string => this.currentNetworkType();
      host.networkGeneration = (): number => this.networkGeneration();
      host.watcherSubscribed = (): boolean => this.isNetworkWatcherSubscribed();
      host.runAttempt = (reason: string): Promise<ReconnectAttemptOutcome> =>
        this.runReconnectAttempt(reason);
      host.onChanged = (): void => {
        this.notify();
      };
      host.onGiveUp = (message: string): void => {
        const generation = this.sessionGeneration;
        this.automaticRecoveryActive = false;
        this.setState(ConnState.DISCONNECTED);
        this.lastError = this.lastError.length > 0 ? `自动恢复失败，已停止重试：${this.lastError}` : message;
        this.updateSessionSnapshot(generation, true, 'failed', this.lastNodeName, 0)
          .catch((e: Object): void => AppLogger.warn(TAG, `recovery stop snapshot failed: ${AppLogger.errText(e)}`));
        this.notify();
      };
      manager = new ReconnectManager(host, RECONNECT_BASE_MS, RECONNECT_MAX_MS,
        RECONNECT_MAX_ATTEMPTS);
      this.reconnects = manager;
    }
    return manager;
  }

  /**
   * 真正执行一次重连尝试（由 `ReconnectManager` 在退避到点后调用）。
   *
   * 这里只做编排器才能做的事：取上一次端点、找节点、`connect()`，以及**代数判定**
   * （`connectSeq` 变了 ⇒ 本次尝试已被新事务取代，旧链路必须停，绝不排重试）。
   */
  private async runReconnectAttempt(reason: string): Promise<ReconnectAttemptOutcome> {
    const seq = this.connectSeq;
    const snapshot = await SettingsService.loadSnapshot();
    if (seq !== this.connectSeq || this.disconnectRequested || !snapshot.desiredConnected
      || snapshot.sessionGeneration !== this.sessionGeneration) { return ReconnectAttemptOutcome.SUPERSEDED; }
    // 退避期间扩展可能已恢复。再认证一次，避免重复启动把活隧道拆掉。
    const authority = await this.authorityState();
    if (authority.recovering) {
      // 排队期间扩展已经开始恢复，交还监控，避免两边同时拆建隧道。
      if (seq !== this.connectSeq || this.disconnectRequested
        || !await this.isCurrentSession(snapshot.sessionGeneration)) { return ReconnectAttemptOutcome.SUPERSEDED; }
      this.automaticRecoveryActive = false;
      this.startMonitors();
      this.observingExtensionRecovery = true;
      this.pendingControllerSnapshot = snapshot;
      this.setState(ConnState.RECOVERING);
      return ReconnectAttemptOutcome.SUPERSEDED;
    }
    const responsive = authority.connected
      && (authority.reason === 'controller-alive' || await this.api.healthProbe());
    if (seq !== this.connectSeq || this.disconnectRequested
      || !await this.isCurrentSession(snapshot.sessionGeneration)) { return ReconnectAttemptOutcome.SUPERSEDED; }
    if (responsive) {
      this.automaticRecoveryActive = false;
      this.lastError = '';
      TaskProgressUpdater.setSessionStartedAt(this.startedAt);
      this.setState(ConnState.CONNECTED);
      this.startMonitors();
      this.notify();
      return ReconnectAttemptOutcome.SUCCESS;
    }
    const subs = this.lastSubs;
    if (subs === null || this.lastNodeName.length === 0) {
      AppLogger.warn(TAG, '[reconnect] no previous endpoint; abort');
      return ReconnectAttemptOutcome.SUPERSEDED;
    }
    const node = this.findNodeByName(subs, this.lastNodeName);
    if (node === null) {
      AppLogger.warn(TAG, '[reconnect] node not found; abort');
      return ReconnectAttemptOutcome.FAILED;
    }
    const attemptSeq = this.connectSeq + 1;
    this.automaticRecoveryActive = true;
    const ok = await this.connect(node, subs);
    if (attemptSeq !== this.connectSeq) {
      // 期间又开了新事务（用户手动连接 / 切订阅）⇒ 本次尝试的结论无效。
      return ReconnectAttemptOutcome.SUPERSEDED;
    }
    if (ok) {
      return ReconnectAttemptOutcome.SUCCESS;
    }
    if (!this.disconnectRequested && isNonRetryableStartupError(this.lastError)) {
      return ReconnectAttemptOutcome.STOPPED;
    }
    return this.disconnectRequested ? ReconnectAttemptOutcome.SUPERSEDED
      : ReconnectAttemptOutcome.FAILED;
  }

  /** 始终读持久化意图，避免另一 Ability 已停止后仍凭进程内 RECOVERING 复活。 */
  private async isUserIntentConnected(): Promise<boolean> {
    if (this.disconnectRequested) {
      return false;
    }
    try {
      const snap = await SettingsService.loadSnapshot();
      return snap.desiredConnected && (snap.phase === 'connecting'
        || snap.phase === 'connected' || snap.phase === 'recovering');
    } catch (e) {
      return false;
    }
  }

  // ── 只读访问器（供第三轮 UI 读取，无副作用） ──────────────────────

  /** 当前网络类型（watcher 视图） */
  currentNetworkType(): string {
    return this.netWatcher === null ? NetTypes.UNKNOWN : this.netWatcher.networkType();
  }

  /** 网络事件代数 */
  networkGeneration(): number {
    return this.netWatcher === null ? 0 : this.netWatcher.generation();
  }

  /** 网络监听是否已订阅 */
  isNetworkWatcherSubscribed(): boolean {
    return this.netWatcher !== null && this.netWatcher.isSubscribed();
  }

  /** 重连运行态快照（重连状态全部归 ReconnectManager） */
  reconnectState(): ReconnectRuntimeState {
    return this.reconnectManager().snapshot(this.state === ConnState.CONNECTING);
  }

  // ══════════════════════════════════════════════════════════════════
  // 第二阶段集成点②：链路自检 → 有限自动修复（自检报告缓存供 UI）
  // ══════════════════════════════════════════════════════════════════

  /** 最近一次自检报告（可读，供 UI）；从未自检为 null */
  lastHealthReport(): LinkHealthReport | null {
    return this.healthReport;
  }

  /** 最近一次自检汇总 */
  lastHealthSummary(): LinkHealthSummary | null {
    return this.healthSummaryCache;
  }

  /** 最近一次自检推导出的修复动作序列 */
  healthRepairStepsLast(): string[] {
    return this.healthRepairCache.slice();
  }

  /** 是否正在执行自检/修复 */
  isHealthCheckRunning(): boolean {
    return this.healthRunning;
  }

  /**
   * 自检 + 有限修复一条龙。
   * 顺序：先跑一次自检 → 缓存报告 → 按 repairSteps(受 healthRepairMaxSteps 限制)
   * 顺序执行修复 → 重新自检一次；仍失败则以明确原因结束，不再盲目重试。
   * @returns 最终是否恢复为已连接
   */
  private async runHealthSelfCheckAndRepair(reason: string): Promise<boolean> {
    const seq = this.connectSeq;
    const primaryError = this.lastError;
    if (this.healthRunning) {
      AppLogger.info(TAG, `[health] already running; skip (${reason})`);
      return this.state === ConnState.CONNECTED;
    }
    let settings: AppSettings;
    try {
      settings = await SettingsService.load();
    } catch (e) {
      settings = new AppSettings();
    }
    if (!settings.healthCheckEnabled) {
      AppLogger.info(TAG, `[health] disabled by settings; skip (${reason})`);
      return false;
    }
    if (seq !== this.connectSeq || this.disconnectRequested) { return false; }
    this.healthRunning = true;
    try {
      AppLogger.info(TAG, `[health] self-check start (reason=${reason})`);
      const report = await runLinkHealthCheck(new OrchestratorHealthProbes(this));
      if (seq !== this.connectSeq || this.disconnectRequested) { return false; }
      this.healthReport = report;
      const summary = summarize(report);
      this.healthSummaryCache = summary;
      AppLogger.info(TAG, `[health] report overall=${summary.overall} pass=${summary.passCount} fail=${summary.failCount} skip=${summary.skipCount} firstFail=${summary.firstFailId}`);
      this.notify();

      const steps = repairSteps(report, settings.healthRepairMaxSteps);
      this.healthRepairCache = steps;
      AppLogger.info(TAG, `[health] repair steps(max=${settings.healthRepairMaxSteps})=${steps.length === 0 ? '(none)' : steps.join(' > ')}`);
      let reconnectUsed = false;
      for (const step of steps) {
        if (this.disconnectRequested) {
          AppLogger.info(TAG, '[health] user disconnected; abort repair chain');
          break;
        }
        const r = await this.executeRepair(step, reconnectUsed);
        if (seq !== this.connectSeq || this.disconnectRequested) {
          return this.state === ConnState.CONNECTED && !this.disconnectRequested;
        }
        if (r.usedReconnect) {
          reconnectUsed = true;
        }
        AppLogger.info(TAG, `[health] repair ${step}: ${r.text}`);
        if (r.stop) {
          AppLogger.warn(TAG, `[health] repair halted: ${r.text}`);
          break;
        }
      }

      // 修复后重新自检一次
      const report2 = await runLinkHealthCheck(new OrchestratorHealthProbes(this));
      if (seq !== this.connectSeq || this.disconnectRequested) { return false; }
      this.healthReport = report2;
      const summary2 = summarize(report2);
      this.healthSummaryCache = summary2;
      AppLogger.info(TAG, `[health] recheck overall=${summary2.overall} pass=${summary2.passCount} fail=${summary2.failCount} skip=${summary2.skipCount}`);
      this.notify();
      if (this.state === ConnState.CONNECTED) {
        AppLogger.info(TAG, '[health] degraded but connected; treat as recovered');
        return true;
      }
      const diagnosticError = summary2.failCount > 0
        ? `链路自检未通过（${summary2.firstFailLabel}：${summary2.firstFailDetail}）`
        : '链路自检未通过（存在无法判定项），已停止自动重试';
      // 诊断是补充证据，不能用心跳/下游失败覆盖最早的配置、授权或启动错误。
      this.lastError = primaryError.length > 0 ? primaryError : diagnosticError;
      AppLogger.warn(TAG, `[health] diagnostic: ${diagnosticError}; primary=${primaryError}`);
      AppLogger.warn(TAG, `[health] still broken after repair: ${this.lastError}`);
      return false;
    } catch (e) {
      AppLogger.warn(TAG, `[health] self-check failed: ${AppLogger.errText(e)}`);
      return false;
    } finally {
      this.healthRunning = false;
    }
  }

  /** 执行单个修复动作（有限、有序；重建类动作全链路最多一次） */
  private async executeRepair(action: string, reconnectUsed: boolean): Promise<RepairOutcome> {
    const r = new RepairOutcome();
    switch (action) {
      case RepairActions.REFRESH_SUBSCRIPTION: {
        const subs = this.lastSubs;
        if (subs === null) {
          r.text = '无订阅可刷新';
          r.stop = true;
          return r;
        }
        let okCount = 0;
        let failedCount = 0;
        const failedStatuses: string[] = [];
        for (const s of subs.subscriptions) {
          try {
            const result = await subs.refreshSubscription(s.id);
            if (result.status === SubscriptionRefreshStatus.OK
              || result.status === SubscriptionRefreshStatus.NOT_MODIFIED) {
              okCount = okCount + 1;
            } else {
              failedCount = failedCount + 1;
              failedStatuses.push(result.status);
              AppLogger.warn(TAG, `[health] refresh ${s.name} failed: ${result.status} ${result.message}`);
            }
          } catch (e) {
            failedCount = failedCount + 1;
            failedStatuses.push('exception');
            AppLogger.warn(TAG, `[health] refresh ${s.name} failed: ${AppLogger.errText(e)}`);
          }
        }
        const details = failedStatuses.length > 0 ? `，失败 ${failedCount}（${failedStatuses.join('/')}）` : '';
        r.text = `已刷新 ${okCount}/${subs.subscriptions.length} 个订阅${details}`;
        return r;
      }
      case RepairActions.RESELECT_NODE: {
        const switched = await this.tryFailover('health-reselect');
        r.text = switched ? '已切换到备用节点' : '未找到更优节点，保持当前节点';
        r.usedReconnect = switched;
        return r;
      }
      case RepairActions.REBUILD_TUN:
      case RepairActions.RESTART_CORE:
      case RepairActions.RESTART_CLASH_API: {
        if (reconnectUsed) {
          r.text = '本次已执行过重建，跳过多余重启（避免重连风暴）';
          return r;
        }
        const done = await this.repairReconnect();
        r.text = done ? '已重建隧道并重连' : '重建隧道失败';
        r.usedReconnect = true;
        if (!done) {
          r.stop = true;
        }
        return r;
      }
      case RepairActions.RECONCILE_INTENT: {
        const snap = await SettingsService.loadSnapshot();
        // 启动成功标记不是存活证据；无租约不能抹掉用户尚待恢复的连接意图。
        const alive = this.isCoreAliveByHeartbeat();
        const patched = alive && !this.disconnectRequested
          && await SettingsService.patchActiveSnapshot(snap.sessionGeneration,
            this.lastNodeName, this.startedAt, true);
        r.text = patched ? '已对齐同一会话的运行状态' : '保留用户意图：无有效运行证据或会话已变更';
        return r;
      }
      case RepairActions.FIX_DNS:
        r.text = 'DNS 由内核内置处理，已随隧道重建生效';
        return r;
      case RepairActions.CHECK_UPLINK:
        r.text = '上层物理网络受限，本地修复无法解决，请检查运营商/路由';
        return r;
      case RepairActions.GRANT_VPN_PERMISSION:
        r.text = '需要用户在系统弹窗中授予 VPN 权限，停止自动修复';
        r.stop = true;
        return r;
      case RepairActions.ENABLE_NOTIFICATIONS:
        r.text = '需要用户开启通知权限，停止自动修复';
        r.stop = true;
        return r;
      default:
        r.text = `未知修复动作(${action})，忽略`;
        return r;
    }
  }

  /** 重建隧道（有限一次）：断开 → 等待 → 用上次节点重连 */
  private async repairReconnect(): Promise<boolean> {
    const subs = this.lastSubs;
    if (subs === null || this.lastNodeName.length === 0) {
      return false;
    }
    if (this.state === ConnState.CONNECTING) {
      return false; // 单航班
    }
    const node = this.findNodeByName(subs, this.lastNodeName);
    if (node === null) {
      return false;
    }
    this.inRepairConnect = true;
    try {
      // connectExclusive 已负责停旧扩展；不要把修复当成用户断开，更不能在
      // disconnect→sleep 之间忽略用户的新停止操作。
      return await this.connect(node, subs);
    } catch (e) {
      AppLogger.warn(TAG, `[health] repairReconnect failed: ${AppLogger.errText(e)}`);
      return false;
    } finally {
      this.inRepairConnect = false;
    }
  }

  /** 内核死亡入口（监控循环调用）：有界，单航班 */
  private handleCoreLoss(): void {
    this.handleCoreLossAsync();
  }

  private async handleCoreLossAsync(): Promise<void> {
    if (this.coreLossHandling || this.disconnectRequested) { return; }
    this.coreLossHandling = true;
    const seq = this.connectSeq;
    try {
      const snapshot = await SettingsService.loadSnapshot();
      if (seq !== this.connectSeq || this.disconnectRequested || !snapshot.desiredConnected
        || snapshot.sessionGeneration !== this.sessionGeneration) { return; }
      // 监控已用心跳、认证 API 和间隔投票确认失联。直接进入统一恢复预算，
      // 无需先跑 DNS/出口等依赖已退出内核的探针，也不以健康检查开关控制自愈。
      this.automaticRecoveryActive = true;
      this.setState(ConnState.RECOVERING);
      this.lastError = '代理进程无响应，正在自动恢复';
      this.notify();
      await this.reconnectManager().requestAsync(ReconnectReason.CORE_KILLED_BY_SYSTEM);
    } catch (e) {
      AppLogger.warn(TAG, `core loss recovery failed: ${AppLogger.errText(e)}`);
    } finally {
      this.coreLossHandling = false;
    }
  }

  // ══════════════════════════════════════════════════════════════════
  // 第二阶段集成点③：节点统计 + 连续失败 → 自动切换节点
  // ══════════════════════════════════════════════════════════════════

  /** 自动切换原因（最近一次，供 UI/通知展示）；空 = 从未切换 */
  autoSwitchReason(): string {
    return this.autoSwitchReasonText;
  }

  lastFailoverFromName(): string {
    return this.lastFailoverFrom;
  }

  lastFailoverToName(): string {
    return this.lastFailoverTo;
  }

  private findNodeByName(subs: SubscriptionService, name: string): ProxyNode | null {
    for (const n of subs.nodes) {
      if (n.name === name) {
        return n;
      }
    }
    // FlClash 同构（2026-10-22）：节点名以内核为准。订阅原文里的节点可能不在
    // App 解析表里（新协议 / 信息条目 / 被解析器丢弃）—— 此时用内核目录里的同名
    // 节点构造一个只读影子（配置由原文决定，节点对象只提供名字与延迟）。
    const model = CoreCatalogService.current();
    if (model !== null) {
      const entry = model.byName[name];
      if (entry !== undefined && !entry.isGroup) {
        return CoreNodeBridge.toProxyNode(entry);
      }
    }
    return subs.fallbackConnectionNode();
  }

  /** 连接成功：复位该节点连续失败计数（复用 NodeSortPersistence 快照记录） */
  private async recordNodeSuccess(name: string): Promise<void> {
    await this.updateNodeStats(name, true);
  }

  /** 连接失败：累加该节点连续失败计数 */
  private async recordNodeFailure(name: string): Promise<void> {
    await this.updateNodeStats(name, false);
  }

  private latencySortScope(): string {
    const profileId = ProfileRepository.currentId();
    const settings = SettingsService.peek() ?? new AppSettings();
    return new LatencyContext(profileId, ProfileRepository.revisionOf(profileId),
      LatencyTestUrl.effective(settings.testLatencyUrl)).key('');
  }

  /**
   * 更新节点统计并落盘（复用 AppSettings.nodeSortSnapshot = NodeSortSnapshot JSON）。
   * @returns 该节点更新后的连续失败次数
   */
  private async updateNodeStats(name: string, ok: boolean): Promise<number> {
    if (name.length === 0) {
      return 0;
    }
    try {
      const settings = await SettingsService.load();
      // 读也走分片视图（不再直接读整单里的旧字段 —— 那又是一份真源，审计 F2 / ND07）。
      let snap = NodeSortSnapshot.fromJsonText(await SettingsService.loadNodeSortSnapshot(this.latencySortScope()));
      if (snap === null) {
        snap = new NodeSortSnapshot();
      }
      snap.retainScope(this.latencySortScope());
      let rec = snap.recordFor(name);
      if (rec === null) {
        rec = new NodeLatencyRecord();
        rec.name = name;
        rec.latency = LATENCY_UNTESTED;
        snap.records.push(rec);
      }
      if (ok) {
        rec.failCount = 0;
        rec.lastOk = true;
        // 只清理**旧版自动切换记账**留下的失败标记（latency=-1 且没有失败分类）：
        // 那不是测速结论，节点既然连上了就不该再顶着「超时」。
        // 真实的测速失败（带失败分类）保留 —— 它是一次真实结论，由 UI 按新鲜度展示。
        if (rec.latency < 0 && rec.failKind.length === 0) {
          rec.latency = LATENCY_UNTESTED; // 由后续测速填充
        }
      } else {
        rec.failCount = rec.failCount + 1;
        rec.lastOk = false;
        // ⚠ **不要**在这里写 `rec.latency = LATENCY_FAILED`（2026-10-20 真机反馈修复）：
        // 「一次连接失败」是**自动切换的记账**，不是「测速结论」。
        // 旧实现把两者写进同一个字段，后果是：
        //   ① 节点的**真实测速延迟被抹掉**；
        //   ② 冷启动恢复快照时，这条 -1 被渲染成一颗新鲜的红「超时」——
        //      用户看到的正是「刚打开软件还没测速就显示超时，测完发现节点是好的」。
        // 失败记账走 failCount / lastOk（选点评分照旧，见 candidateFromRecord），
        // 测速结论只由测速批次写。
      }
      // 字段级写入（F2 根因修复 + ND07 写者唯一）：
      // 连接记账（failCount / lastOk）只写**记账分片**，
      // 测速结论（latency / failKind / testedAt）由测速批次写**测速分片** ——
      // 两者互不覆盖；整单 save() 会把对方刚写的结论盖回旧值（审计 F2）。
      await SettingsService.saveNodeSortStats(snap.toJsonText());
      AppLogger.info(TAG, `[failover] node stat ${name}: ok=${ok} consecutiveFailures=${rec.failCount}`);
      return rec.failCount;
    } catch (e) {
      AppLogger.warn(TAG, `[failover] update node stats failed: ${AppLogger.errText(e)}`);
      return 0;
    }
  }

  private candidateFromRecord(name: string, snap: NodeSortSnapshot | null): NodeCandidate {
    const rec = snap === null ? null : snap.recordFor(name);
    if (rec === null) {
      return NodeCandidate.make(name, LATENCY_UNTESTED);
    }
    // 评分用的**有效延迟**：失败记账优先（与旧实现同口径 —— 旧实现是把
    // `rec.latency` 直接覆写成 -1，现在改成在这里派生，快照里的测速结论不再被污染）：
    //   · 有失败记账（failCount>0 且上次失败）→ 按失败计分；
    //   · 上次成功但没有有效测速结论 → 按未测计分；
    //   · 其余 → 用真实测速延迟。
    let effective: number = rec.latency;
    if (rec.failCount > 0 && !rec.lastOk) {
      effective = LATENCY_FAILED;
    } else if (rec.lastOk && rec.latency < 0) {
      effective = LATENCY_UNTESTED;
    }
    return NodeCandidate.fromStats(name, effective, rec.failCount, rec.lastOk, 0, 0);
  }

  private buildCandidates(subs: SubscriptionService, snap: NodeSortSnapshot | null): NodeCandidate[] {
    const list: NodeCandidate[] = [];
    for (const n of subs.nodes) {
      if (ClashConfigGenerator.proxyYamlLine(n).length === 0) {
        continue; // 仅有效节点参与评分
      }
      list.push(this.candidateFromRecord(n.name, snap));
    }
    return list;
  }

  /**
   * 连续失败达阈值 → 按 SmartSelector 选点并切换（受 failoverEnabled /
   * autoSelectMode=auto / 冷却 / 单航班约束）。切换后通知卡片与通知。
   * @returns 是否成功切换到并连上新的节点
   */
  private async tryFailover(trigger: string): Promise<boolean> {
    if (this.failoverRunning) {
      AppLogger.info(TAG, `[failover] already running; skip (${trigger})`);
      return false;
    }
    if (this.disconnectRequested) {
      AppLogger.info(TAG, `[failover] user-disconnected; skip (${trigger})`);
      return false;
    }
    const subs = this.lastSubs;
    if (subs === null || subs.nodes.length === 0) {
      return false;
    }
    let settings: AppSettings;
    try {
      settings = await SettingsService.load();
    } catch (e) {
      return false;
    }
    if (!settings.failoverEnabled) {
      AppLogger.info(TAG, `[failover] disabled by settings; skip (${trigger})`);
      return false;
    }
    if (settings.autoSelectMode !== AutoSelectModes.AUTO) {
      AppLogger.info(TAG, `[failover] autoSelectMode=manual (用户固定节点); skip (${trigger})`);
      return false;
    }
    if (settings.preferredNodeSubscriptionId === this.appliedProfile()) {
      return false;
    }
    if (this.state === ConnState.CONNECTING) {
      AppLogger.info(TAG, `[failover] connect in flight; skip (${trigger})`); // 单航班
      return false;
    }
    const now = Date.now();
    const cooldownMs = settings.failoverCooldownSec * 1000;
    if (this.lastFailoverAt > 0 && now - this.lastFailoverAt < cooldownMs) {
      AppLogger.info(TAG, `[failover] cooldown active ${now - this.lastFailoverAt}ms < ${cooldownMs}ms; skip (${trigger})`);
      return false;
    }
    const snap = NodeSortSnapshot.fromJsonText(await SettingsService.loadNodeSortSnapshot(this.latencySortScope()));
    if (snap !== null) { snap.retainScope(this.latencySortScope()); }
    const opts = new SelectorOptions();
    opts.failThreshold = settings.failoverFailureThreshold;
    opts.cooldownMs = cooldownMs;
    opts.autoSwitch = true;
    const cur = this.lastNodeName.length > 0 ? this.candidateFromRecord(this.lastNodeName, snap) : null;
    const fails = cur === null ? settings.failoverFailureThreshold : cur.consecutiveFailures;
    if (cur !== null && !failoverAllowed(cur, fails, now, opts)) {
      AppLogger.info(TAG, `[failover] not allowed (fails=${fails}, threshold=${opts.failThreshold}); skip (${trigger})`);
      return false;
    }
    const list = this.buildCandidates(subs, snap);
    const next = nextBestNode(cur, list, now, opts);
    if (next === null) {
      AppLogger.info(TAG, `[failover] no better eligible node; keep current (${trigger})`);
      return false;
    }
    this.lastFailoverFrom = this.lastNodeName;
    this.lastFailoverTo = next.name;
    this.lastFailoverAt = now;
    this.autoSwitchReasonText = `节点「${this.lastNodeName}」连续失败 ${fails} 次，自动切换至「${next.name}」`;
    AppLogger.info(TAG, `[failover] ${this.autoSwitchReasonText} (trigger=${trigger})`);
    // 通知卡片/通知状态
    this.notify();
    try {
      TaskProgressUpdater.updateLive(this.notifyNodeText(next.name),
        `↓ 0 B/s  ↑ 0 B/s`, this.connDurationText());
    } catch (e) {
      AppLogger.warn(TAG, `[failover] notify update failed: ${AppLogger.errText(e)}`);
    }
    const node = this.findNodeByName(subs, next.name);
    if (node === null) {
      return false;
    }
    this.failoverRunning = true;
    try {
      this.reconnectManager().resetAttempts();
      this.reconnectManager().cancel('failover-switch');
      const ok = await this.connect(node, subs);
      AppLogger.info(TAG, `[failover] switch to ${next.name} result=${ok}`);
      return ok;
    } finally {
      this.failoverRunning = false;
    }
  }

  // ══════════════════════════════════════════════════════════════════
  // OrchestratorHealthView：向链路自检探针暴露只读运行态
  // ══════════════════════════════════════════════════════════════════

  hasSubscriptions(): boolean {
    return this.lastSubs !== null && this.lastSubs.subscriptions.length > 0;
  }

  subsNodeCount(): number {
    return this.lastSubs === null ? 0 : this.lastSubs.nodes.length;
  }

  currentNodeName(): string {
    return this.lastNodeName;
  }

  /**
   * 展示用「当前连接节点」名称 —— **主页启动按钮与订阅页顶部概览卡共用这一个方法**，
   * 两处显示必然是同一节点（2026-10-25 用户要求：接口完全一致，不许各写一套）。
   *
   * 在线时以当前 profile 的内核出口为准；未取得在线出口时读当前订阅保存的选择意图。
   * Smart 意图显示「♻️ 自动选择」，其启动候选不作为手动选择展示。
   * 手动意图依次查已保存组/节点、provider 目录和本地偏好，最后取可用节点兜底。
   */
  /** 订阅连接事件（状态/流量/出口）。返回 token，页面 aboutToDisappear 时退订。 */
  subscribeConnEvents(listener: ConnListener): number {
    return ConnectionEvents.subscribe(listener);
  }

  unsubscribeConnEvents(token: number): void {
    ConnectionEvents.unsubscribe(token);
  }

  /**
   * 状态写入的**唯一入口**（2026-10-27）：赋值 + 变化时推送事件。
   *
   * 直接写 `this.state = X` 会让订阅方收不到变化，退化成轮询 ——
   * 因此所有转换必须走这里（门禁 pc9 会检查）。
   */
  private setState(next: ConnState): void {
    if (this.state === next) { return; }
    if (!this.stateTransitionAllowed(next)) { return; }
    this.state = next;
    // 双通道：① 既有 listeners（HomePage 等）② 新事件总线（带载荷，供后续去轮询）
    this.notify();
    ConnectionEvents.emit(ConnEvent.state(next, this.startedAt));
  }

  /**
   * 状态迁移门禁（与 `setState` 分开只为让「赋值 + 推送」保持单入口且可读）。
   *
   * ① 用户主动断开后的「复活屏障」：迟到的网络/恢复回调不得把状态推回连接态；
   * ② 合法迁移动表：表外迁移直接拒绝并记录（不再允许任何代码随手赋值）。
   */
  private stateTransitionAllowed(next: ConnState): boolean {
    if (this.disconnectRequested && ConnectionStateMachine.blockedByUserDisconnect(true, next)) {
      AppLogger.warn(TAG, `state transition blocked after user disconnect: `
        + `${this.state} -> ${next}`);
      return false;
    }
    const violation: string | null = ConnectionStateMachine.explain(this.state, next);
    if (violation !== null) {
      AppLogger.warn(TAG, `${violation}（已拒绝；当前=${this.state}）`);
      return false;
    }
    return true;
  }

  /**
   * 「当前出口节点名」的统一读取口（2026-10-27，P1 命名收口）。
   *
   * 与旧的 `displayNodeName(preferredNodeId, autoSelectMode)` 的差别：
   * 调用方**不再传偏好相关参数** —— 偏好只是缓存，由本方法内部按优先级降级，
   * 接口本身就不给"用偏好决定当前节点"留口子。
   */
  getCurrentNodeName(): string {
    const s: AppSettings | null = SettingsService.peek();
    const autoMode: string = s !== null ? s.autoSelectMode : '';
    const preferredId: string = s !== null ? s.preferredNodeId : '';
    return this.displayNodeName(preferredId, autoMode);
  }

  /** 当前连接目标（组 + 节点 + 来源）；未确认过返回 null。 */
  getCurrentConnectionTarget(): ConnectionTarget | null {
    return this.kernelSelection.current();
  }

  /** Only an applied concrete target can provide a named proxy for IP probing. */
  confirmedExitIpv6Node(): string {
    if (this.state !== ConnState.CONNECTED || this.runtimeProxyMode === 'direct'
      || this.hotProfileApply !== null || this.tunnelProfileSeq !== this.connectSeq) { return ''; }
    const target = this.kernelSelection.current();
    return target === null || target.profileId !== ProfileRepository.currentId() || target.profileId !== this.appliedProfileId
      || target.source === ConnectionTargetSource.AUTO ? '' : target.nodeName;
  }

  /** @deprecated 用 getCurrentNodeName()；保留只为兼容既有调用点。 */
  displayNodeName(preferredNodeId: string, autoSelectMode: string): string {
    // ① 已连接：**只认内核真源**（连接期间由 refreshExitFromKernel 与 /proxies 对齐）。
    //    「界面显示香港、实际走新加坡」从显示层消失的关键一步（2026-10-27 架构收口）：
    //    已连接时 preferredNode* 无权决定「当前是什么节点」。
    //
    // ② 未连接：**必须读用户意图**（偏好缓存）。原因：内核出口只有在连接/切换发生时
    //    才会更新；用户刚在节点页手选了一个节点、还没连接时，内核里仍是上一个出口。
    //    2026-10-27 真机回归：这里不看状态一律先读内核，导致「手选节点后，主页按钮和
    //    订阅页顶部仍显示上次那个节点，连接后才变」——本函数因此按状态分流。
    const svc = SubscriptionService.instance();
    const liveName: string = this.kernelSelection.nodeName();
    const liveTarget = this.kernelSelection.current();
    if (this.state === ConnState.CONNECTED && liveName.length > 0
      && liveTarget !== null && liveTarget.profileId === ProfileRepository.currentId()) {
      return liveName;
    }
    const peeked = SettingsService.peek();
    // Smart 保存的 preferredNode 只是启动候选，不能把它显示成用户的手动选择。
    // 未取得当前配置的在线出口时先展示已保存的选择意图；在线真出口仍由上面的分支优先返回。
    if (autoSelectMode === AutoSelectModes.AUTO && peeked !== null
      && peeked.preferredNodeSubscriptionId === ProfileRepository.currentId()) {
      return ClashConfigGenerator.SMART_GROUP_NAME;
    }
    const preferredName: string = peeked !== null ? peeked.preferredNodeName : '';
    if (this.state !== ConnState.CONNECTED && peeked !== null
      && peeked.preferredNodeSubscriptionId === ProfileRepository.currentId()
      && svc.groupsOf(ProfileRepository.currentId()).some((group): boolean => group.name === preferredName)) {
      return preferredName;
    }
    const catalog = CoreCatalogService.current();
    if (this.state !== ConnState.CONNECTED && peeked !== null && preferredName.length > 0
      && peeked.preferredNodeSubscriptionId === ProfileRepository.currentId()
      && CoreCatalogService.profileIdOfSnapshot() === ProfileRepository.currentId()
      && catalog !== null && catalog.findNode(preferredName) !== null) {
      return preferredName;
    }
    const preferred = svc.resolveUserPreference(preferredNodeId, preferredName);
    if (preferred !== null) {
      return preferred.name;
    }
    const fallback = svc.fallbackConnectionNode();
    if (fallback !== null) {
      return fallback.name;
    }
    return '';
  }

  /**
   * 用内核真源刷新「当前出口」（2026-10-27，显示层不再依赖偏好）。
   *
   * 连接期间周期调用：用户在内核里换了出口（通知栏/组内自动切换/其它入口），
   * 或自动模式优选到了别的节点，这里把当前出口与偏好缓存一起对齐；
   * UI 下一次渲染（`displayNodeName`）读到的就是事实，而不是旧偏好。
   */
  async refreshExitFromKernel(groupName: string = ''): Promise<void> {
    if (this.state !== ConnState.CONNECTED || this.api === null) {
      return;
    }
    const profileId = ProfileRepository.currentId();
    const seq = this.connectSeq;
    const generation = this.sessionGeneration;
    const current = (): boolean => this.isRuleSessionCurrent(seq, generation)
      && profileId === ProfileRepository.currentId() && profileId === this.appliedProfile();
    try {
      const target = this.kernelSelection.current();
      if (this.runtimeProxyMode === 'rule' && target !== null && target.groupName.length === 0) { return; }
      const changed = await this.kernelSelection.syncFromKernel(this.api,
        groupName.length > 0 ? groupName : this.kernelSelection.groupName(), profileId, current);
      if (changed === null || !current()) { return; }
      await this.syncLeakProtectionExit(this.leakProtectionGroupName, changed.nodeName, current);
      if (!current()) { return; }
      this.lastNodeName = changed.nodeName;
      AppLogger.info(TAG, `exit changed on kernel: ${changed.label()}`);
      ConnectionEvents.emit(ConnEvent.exit(changed.groupName, changed.nodeName));
      await this.selfHealPreferredNode(changed.nodeName, [], '');
    } catch (e) {
      AppLogger.warn(TAG, `refresh exit from kernel failed: ${AppLogger.errText(e)}`);
    }
  }

  /** 让保护组跟随已确认的出口；没有获准的出口时保持 REJECT。 */
  private async syncLeakProtectionExit(group: string, nodeName: string,
    current: () => boolean): Promise<void> {
    if (group.length === 0 || !current()) { return; }
    const selection = await this.api.readKernelSelection(group);
    if (!current()) { return; }
    const member = selection !== null && selection.group === group && selection.members.includes(nodeName)
      ? nodeName : 'REJECT';
    if (!await this.api.applyGroupSelection(group, member) && current()) {
      // 例如 provider 恰好移除了节点；不允许回落到其他代理或 DIRECT。
      if (member !== 'REJECT') { await this.api.applyGroupSelection(group, 'REJECT'); }
      AppLogger.warn(TAG, '防泄露出口未能切换至本次选择');
    }
  }

  /**
   * 「出口组 → 当前节点」的统一展示值（2026-10-27 架构收口）。
   * 例如 `吹雪云 → 🇭🇰香港•移联01`；尚未成功连接过则返回空串，由调用方回退到
   * preferredNode* 推导的「上次选择」。主页若要显示"组"，只读这一个方法。
   */
  connectionTargetLabel(): string {
    return this.kernelSelection.label();
  }

  /**
   * 内核真相的当前出口节点名：从规则面 PROXY 组（表里没有 PROXY 则 GLOBAL）沿
   * `now` 链下钻到叶子（PROXY → ♻️ 自动选择 → 具体节点），最多三层。
   * 返回 '' = 内核不可达 / 表里两个组都没有。
   * 供「当前连接节点」类展示用 —— lastNodeName 是连接时**请求**的节点，
   * 自动(smart)模式下内核实际选中的节点可能不同（0.6.3 用户实锤：订阅页
   * 显示「未选择」/上一次手动节点，而内核实际走的是智能优选的另一个节点）。
   */
  async resolveLiveNodeName(): Promise<string> {
    if (this.api === null) {
      AppLogger.info(TAG, 'resolveLiveNodeName: no api channel');
      return '';
    }
    const target = this.kernelSelection.current();
    if (this.runtimeProxyMode === 'rule' && target !== null && target.groupName.length === 0) {
      const current = (): boolean => this.state === ConnState.CONNECTED && this.kernelSelection.current() === target;
      return await this.api.confirmRuleTarget(target.nodeName, current) ? target.nodeName : '';
    }
    const json = await this.api.proxiesJson();
    if (json === null) {
      AppLogger.info(TAG, 'resolveLiveNodeName: /proxies unavailable');
      return '';
    }
    try {
      const parsed = JSON.parse(json) as Record<string, Object>;
      const table = parsed['proxies'] as Record<string, Object>;
      if (table === undefined || table === null) { return ''; }
      // 入口优先级：PROXY → GLOBAL（smart 组兜底已删除，R6/§5.4）。
      const hasProxy = table['PROXY'] !== undefined;
      const hasGlobal = table['GLOBAL'] !== undefined;
      if (!hasProxy && !hasGlobal) {
        AppLogger.info(TAG, 'resolveLiveNodeName: no PROXY/GLOBAL group in table');
        return '';
      }
      const name = hasProxy ? 'PROXY' : 'GLOBAL';
      let cursor = name;
      for (let depth = 0; depth < 3; depth++) {
        const entry = table[cursor] as Record<string, Object>;
        if (entry === undefined || entry === null) {
          return depth === 0 ? '' : cursor;
        }
        const now = entry['now'];
        if (typeof now !== 'string' || now.length === 0 || now === cursor) { return cursor; }
        const next = table[now] as Record<string, Object>;
        const type = (next !== undefined && next !== null && typeof next['type'] === 'string')
          ? next['type'] as string : '';
        if (type === 'Selector' || type === 'URLTest' || type === 'Fallback' || type === 'Smart') {
          cursor = now;
          continue;
        }
        return now;
      }
      return cursor;
    } catch (e) {
      return '';
    }
  }

  isCurrentNodeValid(): boolean {
    return this.lastNode !== null && ClashConfigGenerator.proxyYamlLine(this.lastNode).length > 0;
  }

  isHeartbeatAlive(): boolean {
    return this.isCoreAliveByHeartbeat();
  }

  isTunnelMarkerPresent(): boolean {
    return this.readStartOk();
  }

  async isDesiredConnected(): Promise<boolean> {
    try {
      const snap = await SettingsService.loadSnapshot();
      return snap.desiredConnected === true;
    } catch (e) {
      return false;
    }
  }

  async isIntentConsistent(): Promise<boolean> {
    const desired = await this.isDesiredConnected();
    const alive = this.isCoreAliveByHeartbeat() || (desired && await this.checkClashApiReachable());
    return desired === alive;
  }

  startErrorText(): string {
    return this.lastError.length > 0 ? this.lastError : this.readStartError();
  }

  isIpv6Enabled(): boolean {
    return this.ipv6Active;
  }

  async checkClashApiReachable(): Promise<boolean> {
    try {
      return await this.api.healthProbe();
    } catch (e) {
      return false;
    }
  }

  async checkDnsResolvable(): Promise<boolean> {
    return OrchestratorNetChecks.checkDnsResolvable();
  }

  async checkIpv6Resolvable(): Promise<boolean> {
    return OrchestratorNetChecks.checkIpv6Resolvable();
  }

  async checkEgressReachable(): Promise<boolean> {
    return OrchestratorNetChecks.checkEgressReachable();
  }

  /** 读取 VPN Extension 进程回写的启动错误（跨进程文件通道） */
  private readStartError(): string {
    if (this.context === null) {
      return '';
    }
    // fd 释放与长度上限统一由 privateFs.readCapped 保证（finally closeSync）
    const res: SyncReadResult = privateFs.readCapped(
      `${this.context.cacheDir}/${START_ERROR_FILE}`, MAX_STATE_FILE_BYTES);
    return res.ok ? res.text.trim() : '';
  }

  private clearStartError(clearStatus: boolean = true): void {
    if (this.context === null) {
      return;
    }
    try {
      fs.unlinkSync(`${this.context.cacheDir}/${START_ERROR_FILE}`);
    } catch (e) {
      // 文件不存在属正常
    }
    try {
      fs.unlinkSync(`${this.context.cacheDir}/${START_OK_FILE}`);
    } catch (e) {
      // 文件不存在属正常
    }
    // Extension 权威态与心跳租约同属隧道生命周期，启动前/断开时一并清除，
    // 防止 UI 冷启动读到上一会话的陈旧 running 而误判为已连接；
    // 连接成功时传入 clearStatus=false，保留扩展刚发布的运行态快照。
    if (clearStatus) {
      try {
        fs.unlinkSync(`${this.context.cacheDir}/${EXTENSION_STATUS_FILE}`);
      } catch (e) {
        // 文件不存在属正常
      }
    }
    // 拉起送达标记随启动生命周期复位（判定本身按时间戳过滤，清盘只为留痕干净）
    try {
      fs.unlinkSync(`${this.context.cacheDir}/${LAUNCH_EPOCH_FILE}`);
    } catch (e) {
      // 文件不存在属正常
    }
  }

  /**
   * 把本次隧道路由参数快照写入共享文件，供扩展进程在 want.parameters 被系统
   * 丢弃时回退（真机实证 2026-09-19：新装首连经授权弹窗重建扩展 want →
   * 防泄漏门禁误杀首连）。文件只含模式/包名/复核标记，无凭据；仍按 0600 写，
   * 且带 configPath+ts 双校验绑定本次拉起。写失败不阻断连接 —— 参数完整的
   * want 本身就是主通道，扩展侧另有同指纹的 UI 重试兜底。
   */
  private writeStartParamsFile(configPath: string, mode: string, needsReview: boolean,
    packagesJson: string): void {
    if (this.context === null) {
      return;
    }
    try {
      // arkts-no-untyped-obj-literals：落盘结构用显式类声明（字段名即 JSON 键）
      const rec = new StartParamsRecord();
      rec.configPath = configPath;
      rec.appRoutingMode = mode;
      rec.appRoutingNeedsReview = needsReview;
      rec.appRoutingPackagesJson = packagesJson;
      rec.ts = Date.now();
      privateFs.writePrivate(`${this.context.cacheDir}/${START_PARAMS_FILE}`, JSON.stringify(rec));
    } catch (e) {
      AppLogger.warn(TAG, `start params snapshot failed: ${AppLogger.errText(e)}`);
    }
  }

  /**
   * 轮询扩展进程 onCreate 落下的 epoch 标记；出现 ≥floorTs 的时间戳即确认本次
   * 拉起送达。stop→start 在旧进程退出未完成时被系统吞并没有任何错误可查
   * （VpnExtensionAbility 只有 onCreate，存活进程不回调），只能靠这个正向信号。
   */
  private async awaitLaunchEpoch(floorTs: number): Promise<boolean> {
    if (this.context === null) {
      return false;
    }
    const deadline = Date.now() + LAUNCH_EPOCH_WAIT_MS;
    while (true) {
      const res: SyncReadResult = privateFs.readCapped(
        `${this.context.cacheDir}/${LAUNCH_EPOCH_FILE}`, MAX_STATE_FILE_BYTES);
      if (res.ok) {
        const epoch = Number(res.text.trim());
        if (Number.isFinite(epoch) && epoch >= floorTs) {
          return true;
        }
      }
      const remainingMs = deadline - Date.now();
      if (remainingMs <= 0) { return false; }
      await new Promise<void>((resolve) => setTimeout(() => resolve(), Math.min(LAUNCH_EPOCH_POLL_MS, remainingMs)));
    }
  }

  private invalidateStateProbeCache(): void {
    this.stateProbeCachedAt = 0;
    this.stateProbeStartOk = false;
    this.stateProbeHeartbeatAge = -1;
  }

  /** 允许的跨进程心跳微小前倾容忍窗（ms）：覆盖异步读盘期间扩展刚刷新租约与 NTP 回调 */
  private static readonly HEARTBEAT_FUTURE_TOLERANCE_MS: number = 5000;

  private normalizeHeartbeatAge(text: string, nowMs: number): number {
    const age = heartbeatAgeFromText(text, nowMs);
    if (age >= 0) {
      return age;
    }
    const ts = parseHeartbeatTimestamp(text);
    if (ts > 0 && ts > nowMs && ts - nowMs <= ConnectionOrchestrator.HEARTBEAT_FUTURE_TOLERANCE_MS) {
      return 0;
    }
    return -1;
  }

  /**
   * 同步刷新探针缓存（**仅限同步上下文**，如 readStartOk 的既有调用点）。
   *
   * 2026-10-19 保活整改（真机取证 THREAD_BLOCK_3S，pid 4616 主线程卡 3 秒）：
   * 本函数内含 fs.statSync + 同步读文件，每次都是主线程阻塞 IO。原实现被
   * 3 秒存活监控定时器每轮直接调用（缓存仅 120ms，等于每轮必刷），
   * 主线程因此被反复阻塞 —— 自愈/重连逻辑跑在主线程上，一卡就整个失效。
   * 监控循环已改走 refreshStateProbeCacheAsync()，本函数只保留给同步调用点。
   */
  private refreshStateProbeCache(nowMs: number): void {
    if (this.context === null) {
      this.invalidateStateProbeCache();
      return;
    }
    if (this.stateProbeCachedAt > 0 && nowMs - this.stateProbeCachedAt < STATE_PROBE_CACHE_MS) {
      return;
    }
    try {
      fs.statSync(`${this.context.cacheDir}/${START_OK_FILE}`);
      this.stateProbeStartOk = true;
    } catch (e) {
      this.stateProbeStartOk = false;
    }
    const res: SyncReadResult = privateFs.readCapped(
      `${this.context.cacheDir}/${HEARTBEAT_FILE}`, MAX_STATE_FILE_BYTES);
    this.stateProbeHeartbeatAge = res.ok ? this.normalizeHeartbeatAge(res.text, nowMs) : -1;
    this.stateProbeCachedAt = nowMs;
  }

  /**
   * 异步刷新探针缓存（监控定时器等异步上下文专用）。
   * 用 promise 版 stat/read 把阻塞 IO 让出主线程，避免 THREAD_BLOCK_3S。
   */
  private async refreshStateProbeCacheAsync(nowMs: number): Promise<void> {
    if (this.context === null) {
      this.invalidateStateProbeCache();
      return;
    }
    if (this.stateProbeCachedAt > 0 && nowMs - this.stateProbeCachedAt < STATE_PROBE_CACHE_MS) {
      return;
    }
    // 先占位时间戳，避免同一事件循环内并发重入重复读盘
    this.stateProbeCachedAt = nowMs;
    const startOkPath = `${this.context.cacheDir}/${START_OK_FILE}`;
    const heartbeatPath = `${this.context.cacheDir}/${HEARTBEAT_FILE}`;
    try {
      await fs.stat(startOkPath);
      this.stateProbeStartOk = true;
    } catch (e) {
      this.stateProbeStartOk = false;
    }
    try {
      const text = await privateFs.readCappedAsync(heartbeatPath, MAX_STATE_FILE_BYTES);
      const sampleNow = Date.now();
      this.stateProbeHeartbeatAge = text.ok ? this.normalizeHeartbeatAge(text.text, sampleNow) : -1;
      this.stateProbeCachedAt = sampleNow;
    } catch (e) {
      this.stateProbeHeartbeatAge = -1;
    }
  }

  /** 异步版心跳年龄（供监控循环使用，不阻塞主线程） */
  private async readHeartbeatAgeAsync(): Promise<number> {
    const nowMs = Date.now();
    await this.refreshStateProbeCacheAsync(nowMs);
    if (this.stateProbeHeartbeatAge < 0) {
      return -1;
    }
    return this.stateProbeHeartbeatAge + Math.max(0, Date.now() - this.stateProbeCachedAt);
  }

  /**
   * 异步版存活三态判定（监控循环用）。
   *
   * 2026-10-20 自动断开整改：旧实现只返回 true/false，把「心跳读不到」与
   * 「心跳过期」压成同一个 false，UI 于是把一次读失败当成分身死亡直接拆隧道。
   * 现在区分三态：
   *  - ALIVE   心跳新鲜
   *  - STALE   心跳过期（强证据：刷新方失联）
   *  - UNKNOWN 心跳读不到（弱证据：可能只是读失败，或文件刚被清理）
   */
  private async probeLivenessAsync(): Promise<LivenessVerdict> {
    const age = await this.readHeartbeatAgeAsync();
    if (age < 0) {
      return LivenessVerdict.UNKNOWN;
    }
    return age < HEARTBEAT_STALE_MS ? LivenessVerdict.ALIVE : LivenessVerdict.STALE;
  }

  /** 扩展进程是否已回写启动成功标记；同一同步周期复用短时探针缓存。 */
  private readStartOk(): boolean {
    this.refreshStateProbeCache(Date.now());
    return this.stateProbeStartOk;
  }

  private readTunnelStartOk(configPath: string, launchFloorTs: number): boolean {
    const slash = configPath.lastIndexOf('/');
    const res = privateFs.readCapped(`${configPath.substring(0, slash)}/${START_OK_FILE}`, MAX_STATE_FILE_BYTES);
    if (!res.ok || res.truncated) { return false; }
    const parts = res.text.trim().split('\n');
    const ts = Number(parts[1]);
    return parts.length === 2 && parts[0] === configPath.substring(slash + 1)
      && Number.isFinite(ts) && ts >= launchFloorTs;
  }

  /** 读取扩展进程心跳距今毫秒数；-1 = 无心跳/读取失败 */
  private readHeartbeatAge(): number {
    const nowMs = Date.now();
    this.refreshStateProbeCache(nowMs);
    if (this.stateProbeHeartbeatAge < 0) {
      return -1;
    }
    return this.stateProbeHeartbeatAge + Math.max(0, nowMs - this.stateProbeCachedAt);
  }

  /** 内核存活判定：扩展进程心跳新鲜即存活（UI 进程的 coreBridge 实例与扩展进程无关，不可用） */
  private isCoreAliveByHeartbeat(): boolean {
    const age = this.readHeartbeatAge();
    return age >= 0 && age < HEARTBEAT_STALE_MS;
  }

  /** headless 测速内核: 未连接时预启动真实协议栈做端到端测速（真实状态看 testCoreFlight） */
  private testCoreSecret: string = '';
  /**
   * 测速核**实际**使用的 api 端口（可能与隧道核不同 —— 测速核用自己探测的端口，
   * 不写回共享字段，审计 F1）。客户端 setEndpoint 必须用这个端口。
   */
  private testCoreApiPort: number = 0;
  /** 单航班状态机：并发启动只生效一次，超时可取消，启停不互损 */
  private testCoreFlight: SingleFlightTestCore | null = null;
  /**
   * 启动失败后的负缓存截止时间戳（ms）。0 = 无冷却。
   * 内核确实拉不起来时自动预热不能反复白等一次启动窗口；冷却期内直接返回
   * false，页面按既有约定降级成「端口可达」，绝不冒充代理延迟。
   */
  private testCoreNegativeUntil: number = 0;
  /**
   * 测速核当前配置所对应的**节点集指纹**（'' = 未登记 / 无有效配置）。
   * 复用测速核前必须比对：探活只能证明 controller 活着，证明不了「配置里含有
   * 当前这些节点」（真机 2026-10-20：导入新订阅后 /version 200，但 /delay 全
   * 404 → UI 整屏「未生效」）。指纹口径见 SubscriptionService.nodeSetFingerprint。
   */
  private testCoreNodeFingerprint: string = '';
  /** 超时/停止后，即使 DoH 或原生校验晚到，也不能继续拉起共享扩展。 */
  private testCoreLaunchGeneration: number = 0;

  /** 懒建状态机（依赖 this.context，调用前须已 init） */
  private getTestCoreFlight(): SingleFlightTestCore {
    if (this.testCoreFlight === null) {
      this.testCoreFlight = new SingleFlightTestCore({
        startFn: (): Promise<boolean> => this.launchTestCore(),
        cancelFn: (): Promise<void> => this.teardownTestCore(),
        timeoutMs: TEST_CORE_FLIGHT_TIMEOUT_MS
      });
    }
    return this.testCoreFlight;
  }

  /**
   * 单飞状态机是否自认 ACTIVE（**仅进程内状态**，不代表 controller 可用）。
   * 生产判定必须用 verifyTestCoreChannel() / isTestCoreServing()：ACTIVE 只说明
   * 「本进程里曾经启动成功过」，与扩展进程是否还在、跑的是哪份配置/secret 无关。
   * 二次进入节点页全部 /delay 非 200 的根因就是只信了这个布尔量。
   */
  isTestCoreActive(): boolean {
    return this.testCoreFlight !== null && this.testCoreFlight.isActive();
  }

  /**
   * 测速内核通道真实可用判据（四者一致才算就绪）：
   *   1) 本进程持有本班次的测速 secret；
   *   2) endpoint 端口 = 测速核自己的 api 端口（不与隧道核共用）；
   *   3) endpoint secret = 本班次 secret；
   *   4) 真实探测 GET /version 返回 200（进程存活 + secret 被内核接受）。
   */
  async verifyTestCoreChannel(): Promise<boolean> {
    if (this.testCoreSecret.length === 0) {
      return false;
    }
    if (this.testCoreApiPort <= 0 || this.api.currentPort() !== this.testCoreApiPort
      || !this.api.hasSecret(this.testCoreSecret)) {
      AppLogger.warn(TAG, 'test core channel verify failed: endpoint port/secret mismatch');
      return false;
    }
    const probe = await this.api.probeController(1500);
    if (!probe.secretAccepted) {
      AppLogger.warn(TAG, `test core channel verify failed: reachable=${probe.reachable} `
        + `code=${probe.httpCode} detail=${probe.detail}`);
      return false;
    }
    return true;
  }

  /** 测速内核是否正在服务（状态机 ACTIVE + 通道真实可用） */
  async isTestCoreServing(): Promise<boolean> {
    if (this.testCoreFlight === null || !this.testCoreFlight.isActive()) {
      return false;
    }
    return this.verifyTestCoreChannel();
  }

  /** 启动失败负缓存是否生效（页面据此直接走「端口可达」降级，不白等启动超时） */
  isTestCoreNegativeCached(): boolean {
    return Date.now() < this.testCoreNegativeUntil;
  }

  /**
   * 为延迟测试提供一个**带全部真实节点**的 controller 句柄（延迟测试重做的唯一入口）。
   *
   * 为什么需要它：mihomo 的探测直接 `p.DialContext` 到出站适配器、绕过 TUN，
   * 所以只要内核已加载就能测出真实代理延迟 —— 与 VPN 是否连接无关。于是有两条
   * 路径，优先复用已存在的内核，避免任何多余的启动：
   *
   *  1. **已连接**：隧道内核就在 `apiPort` 且带着全部节点（实测 106 节点 / 16 组）
   *     → 直接返回 `this.api`，零额外启动、零额外内存。
   *  2. **未连接**：复用既有的 headless 测速内核（无 TUN、独立 secret），
   *     它解析配置是毫秒级。
   *
   * 两条都不可用时返回 **null** —— 调用方必须据此走「离线粗略通道」或明确提示，
   * **绝不能把 null 当成"全部节点超时"**（旧实现的 143 节点全超时就是这么来的）。
   */
  async ensureLatencyApi(manual: boolean = false): Promise<ClashApiService | null> {
    // 1) 真实隧道优先：它已经带着完整节点表，且是唯一权威的运行时配置
    if (this.state === ConnState.CONNECTED || this.state === ConnState.CONNECTING) {
      if (await this.api.healthProbe()) {
        // 隧道配置新鲜度（2026-10-20）：订阅集合变了以后隧道配置里缺新节点，
        // 新节点不在内核代理表 → 测速 /delay 404 → UI「未生效」。热重载把当前
        // 节点集重新写进内核（不拆隧道、不掉线）。
        await this.ensureTunnelConfigFresh();
        AppLogger.info(TAG, 'latency channel: reusing connected tunnel controller');
        return this.api;
      }
      AppLogger.warn(TAG, 'latency channel: tunnel state is CONNECTED but controller is unresponsive');
    }
    // 2) 未连接：尝试 headless 测速内核（复用既有 ensureTestCore，含负缓存与安全门禁）
    //    订阅来源优先用本次会话连接过的，其次用全局单例 —— 冷启动后用户可能一次都
    //    没连接过（lastSubs 为 null），此时仍应能测速，否则未连接测速会退化成离线粗略值。
    const subs: SubscriptionService = this.lastSubs !== null
      ? this.lastSubs : SubscriptionService.instance();
    if (this.context !== null && (subs.nodes.length > 0 || subs.hasUsableProfile())) {
      try {
        const ready = await this.ensureTestCore(subs, await this.lastSettingsForLatency(), manual);
        if (ready) {
          AppLogger.info(TAG, 'latency channel: headless test core ready');
          // 本次 controller 已通过真实凭证验证；TCP 测速无需旧 HTTP 连接池的固定预热补偿。
          // 每一次取通道都把回收窗口往后推 90s：否则「进页面预热」挂的那次回收
          // 可能在用户随后发起的一批测速**进行中**触发 → 把正在服务的测速核停掉，
          // 整批中止。回收窗口应当从「最后一次使用」起算。
          this.scheduleTestCoreRecycle(TEST_CORE_IDLE_RECYCLE_MS);
          return this.api;
        }
      } catch (e) {
        AppLogger.warn(TAG, `latency channel: ensureTestCore failed: ${AppLogger.errText(e)}`);
      }
    } else {
      AppLogger.info(TAG, `latency channel: headless core not attempted `
        + `(context=${this.context !== null} nodes=${subs.nodes.length})`);
    }
    AppLogger.info(TAG, 'latency channel: no core available (offline fallback applies)');
    return null;
  }


  /**
   * 预热测速通道（**不发起任何探测**，只让内核进入可服务状态）。
   *
   * ## 为什么需要它（真机取证 2026-10-20）
   *
   * 用户反馈「点了测速以后，等几秒钟才开始测速」。实测时间线（未连接场景）：
   *
   *   tap → ensureLatencyApi() → ensureTestCore() → DoH 预解析 133 个域名（~850ms）
   *        → 生成/写配置（~55ms）→ 停旧扩展（+600ms 固定等待）→ 启扩展进程（~165ms）
   *        → 内核就绪轮询（~190ms）→ **固定预热 1500ms** → 才发出第一个探测
   *
   * 也就是说用户点下去后要等 ~3s 才看到第一个结果 —— 而这些准备**与用户意图无关**，
   * 完全可以提前做完。预热把这段准备挪到「进入订阅页 / 节点选择页」时后台进行，
   * 用户点「测速」时通道已经热好 → **秒开**。
   *
   * ## 安全边界
   *
   *  - 已连接/连接中 → 复用真实隧道 controller，无需预热（ensureLatencyApi 内已判）；
   *  - 编排器忙（连接中/断开中/恢复中）或真实隧道是权威 → ensureTestCore 内部的安全门禁会拒绝启动；
   *  - 预热**不产生任何网络探测**，不写延迟结论，不动排序快照；
   *  - 预热成功后必须挂回收，否则内核会一直常驻（与批测后的回收同窗口）。
   */
  async prewarmLatencyChannel(): Promise<boolean> {
    try {
      const api = await this.ensureLatencyApi();
      if (api === null) {
        AppLogger.info(TAG, 'latency channel prewarm: no core available');
        return false;
      }
      // 预热本身没有批次跑完 → 引擎的「批后回收」不会被挂上，这里补挂一次，
      // 否则内核会常驻到进程结束（空转发、占端口）。
      this.scheduleTestCoreRecycle(TEST_CORE_IDLE_RECYCLE_MS);
      AppLogger.info(TAG, 'latency channel prewarmed');
      return true;
    } catch (e) {
      AppLogger.warn(TAG, `latency channel prewarm failed: ${AppLogger.errText(e)}`);
      return false;
    }
  }

  /**
   * 批测中途通道失联时的自愈：重新下发内核凭证并复探。
   *
   * 为什么需要它（真机实证）：一次 106 节点的批测跑到 53 个时隧道内核重启
   * （扩展进程 PID 变更、external-controller 的 secret 随之失效），其后所有
   * `/delay` 全部连接异常 —— 旧实现把这一片异常盖章成"节点失败"，用户看到
   * 半张列表变红。现在引擎连续失联时会调这里救一次。
   *
   * 凭证来源用**既有的权威通道**：`SettingsService.getApiSecret()`（系统加密
   * AssetStore，connect() 每次生成并落盘）+ `applyRealTunnelEndpoint()`（内含
   * "测速内核正在服务时不得覆盖"的保护）。不要自己去解析 yaml —— secret 的
   * 权威存储是 AssetStore，配置文件只是它的下游产物。
   *
   * @returns 是否恢复成功（重新下发后复探通过）
   */
  async refreshLatencyEndpoint(api: ClashApiService): Promise<boolean> {
    try {
      const secret = await SettingsService.getApiSecret();
      if (secret.length === 0) {
        AppLogger.warn(TAG, 'latency channel recovery: no stored api secret');
        return false;
      }
      const seq = this.connectSeq;
      const applied = await this.applyRealTunnelEndpoint(secret);
      if (seq !== this.connectSeq) { return false; }
      if (!applied) {
        // 测速内核正在服务（未连接场景）：那它用的就是本进程持有的测速 secret
        if (this.testCoreSecret.length > 0) {
          // 测速核的端口**不与隧道核共用**（审计 F1 / F9）：这里下发的是测速核
          // 自己的端口，否则会对着隧道端口发测速 secret ⇒ 整批「内核未就绪」。
          const corePort = this.testCoreApiPort > 0 ? this.testCoreApiPort : this.apiPort;
          api.setEndpoint(corePort, this.testCoreSecret);
        } else {
          return false;
        }
      }
      if (await api.healthProbe() && seq === this.connectSeq) {
        AppLogger.info(TAG, 'latency channel recovered: endpoint re-issued and probe passed');
        return true;
      }
      AppLogger.warn(TAG, 'latency channel recovery: endpoint re-issued but probe still failed');
      return false;
    } catch (e) {
      AppLogger.warn(TAG, `latency channel recovery failed: ${AppLogger.errText(e)}`);
      return false;
    }
  }

  /** 取当前设置（延迟测试路径用；读盘失败回落默认值，不阻断测速） */
  private async lastSettingsForLatency(): Promise<AppSettings> {
    try {
      return await SettingsService.load();
    } catch (e) {
      return new AppSettings();
    }
  }

  /**
   * 零节点时补一次订阅拉取（每个会话只补一次）。
   *
   * 为什么放在连接漏斗里而不是各调用方：连连接口有 9 个调用点（主页、节点页、
   * 快捷方式、卡片、故障切换、自检修复…），逐个加护栏必然漏。漏斗内部拦一次，
   * 任何入口都拦得住 —— 且这里能拿到最权威的 nodes 视图。
   */
  private async autoRefreshForZeroNodes(subs: SubscriptionService): Promise<void> {
    if (this.zeroNodeAutoRefreshDone) {
      return;
    }
    this.zeroNodeAutoRefreshDone = true;
    const enabled = subs.subscriptions.filter((s) => s.enabled);
    if (enabled.length === 0) {
      AppLogger.warn(TAG, 'zero nodes and no enabled subscription; nothing to auto-refresh');
      return;
    }
    AppLogger.info(TAG, `zero nodes on connect; auto-refreshing ${enabled.length} subscription(s)`);
    for (const s of enabled) {
      try {
        const result = await subs.refreshSubscription(s.id);
        if (result.status !== SubscriptionRefreshStatus.OK
          && result.status !== SubscriptionRefreshStatus.NOT_MODIFIED) {
          AppLogger.warn(TAG, `zero-node auto refresh ${s.name} failed: ${result.status} ${result.message}`);
        }
      } catch (e) {
        AppLogger.warn(TAG, `zero-node auto refresh ${s.name} threw: ${AppLogger.errText(e)}`);
      }
    }
    AppLogger.info(TAG, `zero-node auto refresh done: nodes=${subs.nodes.length}`);
  }

  /**
   * 确保 headless 测速内核在跑。并发调用共享同一航班：
   * 只有第一次真正走 stop→start，其余复用同一 Promise，
   * 避免「后到的启动把先到的扩展停掉」的互相 stop。
   */
  async ensureTestCore(subs: SubscriptionService, settings: AppSettings, manual: boolean = false): Promise<boolean> {
    if (this.context === null || (subs.nodes.length === 0 && !subs.hasUsableProfile())) {
      return false;
    }
    const flight = this.getTestCoreFlight();
    if (flight.isActive()) {
      // 配置新鲜度闸门（2026-10-20 整改）：内核代理表必须与当前节点集一致。
      // **探活证明不了配置是新的**：/version 照样 200，但配置里没有新节点时
      // /delay 全 404 → UI「未生效」（真机：导入新订阅后测速整屏未生效）。
      // 不一致就重建（配置按当前节点集重新生成），再谈探活。
      const staleConfig: boolean = this.testCoreNodeFingerprint.length > 0
        && (this.testCoreNodeFingerprint !== SubscriptionService.nodeSetFingerprint(subs.nodes)
          || this.appliedProfileId !== ProfileRepository.currentId()
          || this.appliedProfileRevision !== ProfileRepository.revisionOf(ProfileRepository.currentId())
          || this.testCoreSettings?.ipv6Enabled !== settings.ipv6Enabled
          || this.testCoreSettings?.dnsOverrideEnabled !== settings.dnsOverrideEnabled
          || this.testCoreSettings?.yamlOverride !== settings.yamlOverride);
      if (staleConfig) {
        AppLogger.info(TAG, 'test core config is stale; rebuilding test core');
        await this.stopTestCore();
      } else {
        // 就绪判据 = controller 实际可用（端口 + secret + 真实 /version 探测），
        // 不能只看进程内状态机 ACTIVE：内核已死或 secret 被别的路径覆盖时，
        // 旧实现直接 return true，导致整批 /delay 非 200（真机 143 节点全超时）。
        if (await this.verifyTestCoreChannel()) {
          this.testCoreNegativeUntil = 0;
          return true;
        }
        // 通道可能只是被覆盖了 secret：先用本班次 secret 重新下发并复探一次
        if (this.testCoreSecret.length > 0) {
          // 测速核的端口不与隧道核共用：优先用本班次记录的测速核端口 ✓
          const corePort = this.testCoreApiPort > 0 ? this.testCoreApiPort : this.apiPort;
          this.api.setEndpoint(corePort, this.testCoreSecret);
          if (await this.verifyTestCoreChannel()) {
            AppLogger.info(TAG, 'test core channel recovered by re-issuing endpoint secret');
            this.testCoreNegativeUntil = 0;
            return true;
          }
        }
        AppLogger.warn(TAG,
          'test core marked ACTIVE but controller unusable; tearing down and relaunching');
        await this.stopTestCore();
      }
    }
    // 安全门禁（防「互相 stop」）：headless 测速内核的启动流程第一步就是
    // stopVpnExtensionAbility —— 若此刻真实隧道正在建立/已连接/恢复中，那一步
    // 会把用户正在用的 VPN 直接停掉。不能只信任调用方传入的进程内 state
    // （新进程 state 恒为 DISCONNECTED），必须用权威判据再复判一次。
    if (this.state === ConnState.CONNECTING || this.state === ConnState.CONNECTED
      || this.state === ConnState.DISCONNECTING || this.state === ConnState.RECOVERING) {
      AppLogger.info(TAG, `ensureTestCore skipped: orchestrator busy (state=${this.state})`);
      return false;
    }
    try {
      const authority = await this.authorityState();
      if (authority.connected || authority.recovering) {
        AppLogger.info(TAG, `ensureTestCore skipped: real tunnel is authoritative (${authority.reason})`);
        return false;
      }
      const snapshot = await SettingsService.loadSnapshot();
      if (snapshot.desiredConnected
        && ['connecting', 'connected', 'recovering'].includes(snapshot.phase)) {
        // 冷启动暂未确认存活时，也不能让预热测速核 stop 掉可能仍在转发的真实隧道。
        if (!manual || snapshot.phase !== 'connected' || Date.now() - snapshot.savedAt < 30000) {
          AppLogger.info(TAG, 'ensureTestCore skipped: real session intent is still active/unconfirmed');
          return false;
        }
        // Only an explicit test may recover an abandoned upgrade session.
        // Never stop a responding controller, including one rejecting our secret.
        if (!await this.restoreTunnelController(snapshot, false)) { return false; }
        const probe = await this.api.probeController(1000);
        if (probe.reachable) { return false; }
        await new Promise<void>((resolve) => setTimeout(resolve, 250));
        const confirmed = await this.authorityState();
        if (confirmed.coreAlive || confirmed.recovering || !await this.isCurrentSession(snapshot.sessionGeneration)
          || this.state !== ConnState.DISCONNECTED) { return false; }
        AppLogger.info(TAG, 'manual delay: abandoned session has no controller; starting headless core');
      }
    } catch (error) {
      // 读不到持久化意图时按「未连接」继续：不能因一次读盘失败就永久禁用测速内核。
      AppLogger.warn(TAG,
        `ensureTestCore authority probe failed: ${AppLogger.errText(error)}`);
    }
    // The cool-down only throttles automatic prewarm. A test the user asked for
    // always gets a real start attempt: one failed start must not turn the next
    // 45s of taps into "channel not ready" without trying.
    if (!manual && this.isTestCoreNegativeCached()) {
      AppLogger.info(TAG, 'ensureTestCore skipped: negative cache cooling down');
      return false;
    }
    this.testCoreSubs = subs;
    this.testCoreSettings = settings;
    const started = await flight.ensure();
    if (started) {
      this.testCoreNegativeUntil = 0;
    } else {
      this.testCoreNegativeUntil = Date.now() + TEST_CORE_NEGATIVE_COOLDOWN_MS;
      AppLogger.warn(TAG,
        `ensureTestCore failed; negative cache ${TEST_CORE_NEGATIVE_COOLDOWN_MS}ms`);
    }
    return started;
  }

  /** 本次航班的输入（启动时才读取，避免并发覆盖） */
  private testCoreSubs: SubscriptionService | null = null;
  private testCoreSettings: AppSettings | null = null;
  private testCoreStartError: string = '';

  latencyChannelError(): string {
    return this.testCoreStartError;
  }

  /** 正在等内核启动的起点（0 = 没在等）；与 coreStartProviders 一起决定要不要透出提示 */
  private coreStartWaitSince: number = 0;
  /** 本次启动的配置里，内核要在启动期加载的 provider 数（订阅自带的规则集/节点集） */
  private coreStartProviders: number = 0;
  private coreStartHintAnnounced: boolean = false;
  /** 等待令牌：只有发起本次等待的一方能结束它（测速核与隧道的启动可能先后交叠） */
  private coreStartWaitToken: number = 0;

  /**
   * 内核启动偏慢时给界面的一句话（空串 = 没有需要说的）。
   *
   * 内核启动时会同步加载订阅自带的 provider，本地没缓存就要联网拉，每个最多等 20s
   * （内核常量）。这段时间应用没有卡死，只是在等内核 —— 必须说出来，否则用户会以为
   * 点了没反应（其他客户端在这里显示的是「正在加载」）。
   */
  startupHint(): string {
    if (this.coreStartWaitSince <= 0 || this.coreStartProviders <= 0) {
      return '';
    }
    const waited = Date.now() - this.coreStartWaitSince;
    // 上界防呆：任何等待都不会超过就绪窗口；超过说明等待已结束，提示不得常驻。
    if (waited < CORE_START_HINT_AFTER_MS || waited > CORE_READY_WAIT_MS + 5000) {
      return '';
    }
    return `内核正在加载订阅规则集（${this.coreStartProviders} 个），首次较慢…`;
  }

  private beginCoreStartWait(providers: number): number {
    this.coreStartWaitSince = Date.now();
    this.coreStartProviders = providers > 0 ? providers : 0;
    this.coreStartHintAnnounced = false;
    this.coreStartWaitToken = this.coreStartWaitToken + 1;
    return this.coreStartWaitToken;
  }

  /** 就绪轮询里每圈调一次：提示从无到有的那一刻通知界面一次（不重复刷） */
  private announceCoreStartHint(token: number): void {
    if (token !== this.coreStartWaitToken || this.coreStartHintAnnounced
      || this.startupHint().length === 0) {
      return;
    }
    this.coreStartHintAnnounced = true;
    AppLogger.info(TAG, `core start is slow: kernel still loading ${this.coreStartProviders} provider(s) `
      + `after ${Date.now() - this.coreStartWaitSince}ms`);
    this.notify();
  }

  private endCoreStartWait(token: number): void {
    if (token !== this.coreStartWaitToken || this.coreStartWaitSince <= 0) {
      return;
    }
    const announced = this.coreStartHintAnnounced;
    this.coreStartWaitSince = 0;
    this.coreStartProviders = 0;
    this.coreStartHintAnnounced = false;
    if (announced) {
      this.notify();
    }
  }

  /** 内核日志流（/logs WebSocket）：测速诊断用，随 teardown 释放 */
  private coreLogSocket: webSocket.WebSocket | null = null;

  /**
   * 订阅内核日志流并转发进 AppLogger（hilog 可远程排查拨号失败原因）。
   *
   * @param port 内核 controller 的**实际**端口。测速核用的是自己探测的端口
   *   （pickPorts 会刻意避开隧道端口 this.apiPort），不能用共享字段 —— 旧实现连的是
   *   this.apiPort，那个端口上根本没有内核，于是每次都在「测速内核就绪」后立刻报
   *   一条消息为空的 `core log stream error`，内核日志一行也拿不到（2026-11-11 真机）。
   */
  private startCoreLogStream(port: number, secret: string): void {
    if (this.coreLogSocket !== null || port <= 0) {
      return;
    }
    try {
      const ws = webSocket.createWebSocket();
      ws.on('message', (err: BusinessError, value: string | ArrayBuffer) => {
        if (err) {
          return;
        }
        const text = typeof value === 'string'
          ? value
          : util.TextDecoder.create('utf-8').decodeToString(new Uint8Array(value));
        AppLogger.info('CoreLog', text);
      });
      ws.on('close', () => {
        if (this.coreLogSocket === ws) {
          this.coreLogSocket = null;
        }
      });
      ws.on('error', (err: BusinessError) => {
        // errText 带上错误码：系统 WebSocket 的错误对象经常只有 code 没有 message
        AppLogger.warn(TAG, `core log stream error: port=${port} ${AppLogger.errText(err)}`);
        if (this.coreLogSocket === ws) {
          this.coreLogSocket = null;
        }
      });
      ws.connect(`ws://127.0.0.1:${port}/logs?token=${encodeURIComponent(secret)}`, (err: BusinessError) => {
        if (err) {
          AppLogger.warn(TAG, `core log stream connect failed: port=${port} ${AppLogger.errText(err)}`);
          if (this.coreLogSocket === ws) {
            this.coreLogSocket = null;
          }
        }
      });
      this.coreLogSocket = ws;
    } catch (e) {
      AppLogger.warn(TAG, `core log stream start failed: ${AppLogger.errText(e)}`);
    }
  }

  private stopCoreLogStream(): void {
    const ws = this.coreLogSocket;
    this.coreLogSocket = null;
    if (ws !== null) {
      try {
        ws.off('message');
        ws.off('close');
        ws.off('error');
        ws.close();
      } catch (e) {
        // 已断开属正常
      }
    }
  }

  /**
   * DoH 快照（只读）：节点域名 → 固定 IP，以及本次**尝试过**的域名名单。
   *
   * 测速侧据此判定「域名无法解析」（dns_unresolved）与「没试过解析」（unknown）的区别：
   * 只有在 attempted 里、且 pins 里查不到的域名才算解析失败。
   */
  hostSnapshot(): LatencyHostSnapshot {
    const snap = new LatencyHostSnapshot();
    snap.pins = this.lastProxyHosts;
    snap.attempted = this.lastProxyHostAttempted;
    snap.resolved = this.lastProxyHostResolved;
    snap.failed = this.lastProxyHostFailed;
    return snap;
  }
  /**
   * 生成配置前把节点凭据回填到内存。
   *
   * 导入/刷新订阅后，凭据会被封存进加密层并**清掉内存明文**
   * （SubscriptionService.sealPlaintext），而回填（initNodes）只在 App 启动
   * 与备份恢复时做。同一会话里紧接着生成配置时，那些节点会因「缺凭据」被
   * 生成器整条跳过 → 节点不在内核代理表 → 测速显示「未生效」、连接也找不到
   * 该节点（真机 2026-10-20）。
   */
  private async hydrateNodeCredentials(subs: SubscriptionService): Promise<void> {
    try {
      await subs.initNodes(subs.nodes);
    } catch (e) {
      AppLogger.warn(TAG, `node credential hydrate failed: ${AppLogger.errText(e)}`);
    }
  }


  /** 真正的启动动作（由状态机单次调用） */
  private async launchTestCore(): Promise<boolean> {
    this.testCoreStartError = '';
    const subs = this.testCoreSubs;
    const settings = this.testCoreSettings;
    if (this.context === null || subs === null || settings === null) {
      return false;
    }
    const generation = ++this.testCoreLaunchGeneration;
    const seq = this.connectSeq;
    // 0 = 还没开始等内核（finally 里对 0 是空操作）
    let startWaitToken: number = 0;
    try {

      let hosts: Record<string, string> = {};
      try {
        // hosts 的**唯一来源**是 RuntimeConfigBuilder.resolveSharedHosts（审计 F10 / ND11）：
        // 隧道与测速核共用同一次 DoH 解析 ⇒ 同一域名在两份 YAML 里钉到同一个 IP，
        // 不会再出现「同一节点隧道里能用、测速核里 pin 不上」。
        const profileNodes = ProfileRepository.exists(ProfileRepository.currentId()) ? [] : ProfileRepository.currentId().length > 0
          ? subs.nodesOf(ProfileRepository.currentId()) : subs.nodes;
        const testPriority: string[] = profileNodes.length > 0 && profileNodes[0].server.length > 0
          ? [profileNodes[0].server] : [];
        hosts = await RuntimeConfigBuilder.resolveSharedHosts(profileNodes, testPriority);
      } catch (e) {
        AppLogger.warn(TAG, `test-core DoH pre-resolve failed: ${AppLogger.errText(e)}`);
      }
      if (!this.isCurrentTestCoreLaunch(generation, seq)) { return false; }
      // 与隧道**共用同一份「节点域名 → 固定 IP」状态**：隧道建立时已经解析成功的
      // 域名直接复用（lastProxyHosts）。隧道里能连上的节点，测速核必须也能连上 ——
      // 两边各自解析 = 同一节点在两条路径上表现不同（真机 2026-10-20：DoH 在当前
      // 网络不通时测速核 pin 不到 → 运行期回退明文 DNS → 全部 503 失败）。
      const sharedHostKeys: string[] = ProfileRepository.exists(ProfileRepository.currentId())
        ? [] : Object.keys(this.lastProxyHosts);
      for (const k of sharedHostKeys) {
        if (hosts[k] === undefined) {
          hosts[k] = this.lastProxyHosts[k];
        }
      }
      // ⚠ 这两个集合**必须来自 DoH 的过程报告**，不能用「入参域名表」：
      //   attempted = **真的查过**的域名（查了没查到 ⇒ 真·解析失败）；
      //   resolved = 查到了地址的域名（含后来被丢弃的 ⇒ 不能误报失败）。
      // 用入参域名表会把「故意不查的短 TTL 域名」算成解析失败（假 dns_unresolved）。
      const dohReport = DoHResolver.lastReport;
      this.lastProxyHostAttempted = dohReport.queried.concat(dohReport.failed);
      this.lastProxyHostResolved = dohReport.resolved.slice(0);
      this.lastProxyHostFailed = dohReport.failed.slice(0);
      const testDomainCount = RuntimeConfigBuilder.proxyServerDomains(subs.nodes).length;
      AppLogger.info(TAG, `test-core proxy hosts: ${Object.keys(hosts).length}/${testDomainCount} `
        + `(shared from tunnel: ${sharedHostKeys.length})`);
      this.testCoreSecret = `ssr-test-${Date.now().toString(36)}-${Math.floor(Math.random() * 0x7FFFFFFF).toString(36)}`;
      // 端口探测：其他 mihomo 系应用（NekoBox 等）可能占用默认 9090/7890/1053
      // 测速核用**自己探测的**端口，且**不写回**共享端口字段（审计 F1）：
      // 写回会让隧道 YAML 里的端口与客户端 setEndpoint 用的端口对不上。
      const testPorts = await this.pickPorts(this.apiPort);
      if (!this.isCurrentTestCoreLaunch(generation, seq)) { return false; }
      // 测速核保留 profile 的真实策略组（含 Smart），不合成自动选择组。
      // 凭据回填收敛在 hydrateAndBuildProfile（生成配置的唯一入口）。
      // 唯一配置生成入口：测速核与隧道共用同一份事实与同一处决策，
      // 选中的节点也一致（审计 F6：旧实现测速核写死 subs.nodes[0]）。
      const currentProfileId = ProfileRepository.currentId();
      const testSelectedNode = currentProfileId.length > 0 && ProfileRepository.exists(currentProfileId)
        ? (this.appliedProfileId === currentProfileId
          && subs.nodesOf(currentProfileId).some((n: ProxyNode): boolean => n.name === this.lastNodeName)
          ? this.lastNodeName : '')
        : this.lastNodeName;
      const testProfile = await this.hydrateAndBuildProfile(subs, settings, testSelectedNode, testPorts,
        this.testCoreSecret, hosts, this.isGeoipReady(), this.isRuleProviderReady());
      const testBuilt = await RuntimeConfigBuilder.buildRuntimeConfig(testProfile, RuntimeConfigMode.TEST);
      if (!this.isCurrentTestCoreLaunch(generation, seq)) { return false; }
      const yaml = testBuilt.yaml;
      // 登记「这份配置对应哪个节点集」：复用测速核前要比对，不一致就重建。
      this.testCoreNodeFingerprint = SubscriptionService.nodeSetFingerprint(subs.nodes);
      // 每次启动用**自己的**配置文件名（时间 + 启动代次 + 随机数；冷启动后代次会归 1，
      // 所以必须带时间）。共用固定文件名时，正在退出的旧扩展会把这份刚写好的配置
      // 当成「自己的临时配置」删掉 → 新扩展 `config file missing`
      // （2026-11-11 真机：刚测完速 → 冷启动 → 再点测速必失败）。见 testConfigFileName。
      const configName = testConfigFileName(`${Date.now().toString(36)}-${generation}-`
        + Math.floor(Math.random() * 0xFFFFFF).toString(36));
      const configPath = `${this.context.cacheDir}/${configName}`;
      // 最小权限私有目录 + 0600 文件（含 api secret 与节点口令）
      ensurePrivateDir(this.context.cacheDir);
      // 写盘前闸门：测速核用的是同一套生成器，坏配置同样会让内核整份拒载
      const preparedConfig = await this.prepareConfigYaml(yaml, 'test-core');
      if (!this.isCurrentTestCoreLaunch(generation, seq)) { return false; }
      privateFs.writePrivate(configPath, preparedConfig);
      const extWasRunning: boolean = this.isCoreAliveByHeartbeat() || this.readStartOk();
      this.clearStartError();
      const stopWant: Want = {
        bundleName: 'com.tunbox.client',
        abilityName: 'VpnExtensionAbility'
      };
      // 停旧扩展。**只在扩展确实在跑时**才等它真正退出：
      // stop 在没有扩展时也可能返回成功，不能据此强加 600ms 等待。
      // 用停机前的心跳/启动标记判断是否真的需要退出宽限期。
      try {
        await vpnExtension.stopVpnExtensionAbility(stopWant);
      } catch (e) {
        // 未运行属正常
      }
      if (extWasRunning) {
        await new Promise<void>((resolve) => setTimeout(() => resolve(), 600));
      } else {
        AppLogger.info(TAG, 'test core: no running extension to tear down; skip 600ms exit grace');
      }
      if (!this.isCurrentTestCoreLaunch(generation, seq)) { return false; }
      const launchParams: Record<string, string | number> = {};
      launchParams['configPath'] = configPath;
      launchParams['headless'] = 1;
      const want: Want = {
        bundleName: 'com.tunbox.client',
        abilityName: 'VpnExtensionAbility',
        parameters: launchParams
      };
      // 扩展是**独立进程**，它读的是磁盘上的设置：拉起前强制刷一次，避免防抖窗口未落盘。
      await SettingsService.flushNow();
      await vpnExtension.startVpnExtensionAbility(want);
      if (!this.isCurrentTestCoreLaunch(generation, seq)) { return false; }
      this.invalidateStateProbeCache();
      this.testCoreApiPort = testPorts.apiPort;
      this.api.setEndpoint(this.testCoreApiPort, this.testCoreSecret);
      // 就绪窗口从内核原生时限派生（CORE_READY_WAIT_MS）：内核启动期要同步加载订阅
      // 自带的 provider，每个最多等 20s。窗口必须长于扩展内的 startCore 硬超时，
      // 让扩展先把真实原因写回来；这里的通用超时只做最后兜底。
      const deadline = Date.now() + CORE_READY_WAIT_MS;
      startWaitToken = this.beginCoreStartWait(testBuilt.providerCount ?? 0);
      let readinessDelayMs = 0;
      while (Date.now() < deadline) {
        if (!this.isCurrentTestCoreLaunch(generation, seq)) { return false; }
        this.announceCoreStartHint(startWaitToken);
        const extErr = this.readStartError();
        if (extErr.length > 0) {
          throw new Error(ConnectionOrchestrator.testCoreStartFailure(extErr));
        }
        const probe = this.readStartOk() ? await this.api.probeController(1000) : null;
        if (probe !== null && probe.reachable && (probe.httpCode === 401 || probe.httpCode === 403)) {
          throw new Error(`测速端口 ${this.testCoreApiPort} 已被其他内核占用，请重试`);
        }
        if (probe !== null && probe.secretAccepted) {
          if (!this.isCurrentTestCoreLaunch(generation, seq)) { return false; }
          AppLogger.info(TAG, 'headless test core ready');
          // 以前各次启动留下的测速配置（含旧版固定文件名）到这里才清：里面有 secret 与节点口令。
          // 不能在写完新配置时就清 —— 上一次启动的扩展可能还没读到它自己那份
          //（刚被拉起、还没进 onCreate），提前删掉会让它报 config file missing，
          // 那条错误又会被本次启动的轮询读到。本次的配置留着，由扩展退出时自己删。
          removeTestConfigs(this.context.cacheDir, configName);
          this.confirmProfileApplied('test-core');
          // 挂载内核日志流: 拨号失败的真实原因(DNS/握手/路由)只在内核日志里,
          // API 的 503 响应体是固定文案。转发进 AppLogger → hilog 可远程排查。
          this.startCoreLogStream(this.testCoreApiPort, this.testCoreSecret);
          return true;
        }
        readinessDelayMs = nextReadinessDelayMs(readinessDelayMs);
        const remainingMs = deadline - Date.now();
        if (remainingMs > 0) {
          await new Promise<void>((resolve) =>
            setTimeout(() => resolve(), Math.min(readinessDelayMs, remainingMs)));
        }
      }
      const finalError = this.readStartError();
      if (finalError.length > 0) {
        throw new Error(ConnectionOrchestrator.testCoreStartFailure(finalError));
      }
      throw new Error(`测速内核就绪超时(${Math.round(CORE_READY_WAIT_MS / 1000)}s)`);
    } catch (e) {
      this.testCoreStartError = AppLogger.errText(e);
      AppLogger.warn(TAG, `ensureTestCore failed: ${this.testCoreStartError}`);
      return false;
    } finally {
      this.endCoreStartWait(startWaitToken);
    }
  }

  /**
   * 扩展回写的启动错误 → 给用户看的一句话。
   * 扩展那边已经带了「测速内核启动失败:」前缀，这里不再套第二层
   * （原来界面上是「测速内核启动失败: 测速内核启动失败: …」）。
   */
  private static testCoreStartFailure(extErr: string): string {
    return extErr.indexOf('测速内核启动失败') === 0 ? extErr : `测速内核启动失败: ${extErr}`;
  }

  private isCurrentTestCoreLaunch(generation: number, seq: number): boolean {
    return generation === this.testCoreLaunchGeneration && seq === this.connectSeq;
  }

  /**
   * 释放测速内核：停扩展 + 删除测速配置（含 secret）+ 抹掉内存 secret。
   * 扩展未运行时 stopVpnExtensionAbility 抛错属正常，配置删除逐文件独立容错。
   */
  private async teardownTestCore(): Promise<void> {
    this.testCoreLaunchGeneration++;
    this.stopCoreLogStream();
    const stopWant: Want = {
      bundleName: 'com.tunbox.client',
      abilityName: 'VpnExtensionAbility'
    };
    let stopped = false;
    for (let attempt = 1; attempt <= TEST_CORE_STOP_ATTEMPTS && !stopped; attempt++) {
      try {
        await vpnExtension.stopVpnExtensionAbility(stopWant);
        stopped = true;
      } catch (e) {
        AppLogger.warn(TAG, `stopTestCore attempt ${attempt}/${TEST_CORE_STOP_ATTEMPTS} failed: `
          + (AppLogger.errText(e)));
        if (attempt < TEST_CORE_STOP_ATTEMPTS) {
          await new Promise<void>((resolve) =>
            setTimeout(() => resolve(), TEST_CORE_STOP_RETRY_DELAY_MS));
        }
      }
    }
    if (!stopped) {
      // 停失败不能只吞日志：下次启动的第一步就是 stop + 覆盖测速配置（含新
      // secret），因此扩展会被正确重建而不是复用旧配置，这里如实记录即可。
      AppLogger.warn(TAG,
        'stopTestCore: extension stop failed after retries; next launch rebuilds it');
    }
    this.resetTestCoreChannelState();
  }

  /**
   * 显式复位测速通道的全部本地状态：清 secret、清 endpoint、清单飞状态、清启动
   * 失败负缓存、删残余测速配置与隧道状态文件。
   * stopTestCore / teardownTestCore 之后必须走这里，否则页面级 testCoreOk 与真实
   * 通道脱钩，二次进入页面会继续按「内核就绪」走 CHANNEL_KERNEL 而全部失败。
   */
  resetTestCoreChannelState(): void {
    this.testCoreSecret = '';
    this.api.setEndpoint(this.apiPort, '');
    this.testCoreNegativeUntil = 0;
    this.testCoreNodeFingerprint = '';
    this.invalidateStateProbeCache();
    this.clearTestCoreArtifacts();
    if (this.testCoreFlight !== null) {
      this.testCoreFlight.resetIdle();
    }
  }

  /**
   * 页面进入时同步「真实隧道」controller 凭证。
   *
   * 必须拒绝在 headless 测速内核仍在服务时覆盖：两者共用 9090 端口，但 secret
   * 完全不同（测速内核每次随机生成）。旧实现无条件 setEndpoint(9090, 真实secret)
   * 会让内核侧所有 /delay 返回 401 → UI 全显超时，且不重启应用就一直错。
   * @returns 是否真的写入了真实隧道凭证
   */
  async applyRealTunnelEndpoint(realSecret: string): Promise<boolean> {
    if (this.state === ConnState.CONNECTED || this.state === ConnState.CONNECTING) {
      if (this.apiSecret.length === 0) { return false; }
      this.api.setEndpoint(this.apiPort, this.apiSecret);
      return true;
    }
    const seq = this.connectSeq;
    const state = this.state;
    if (await this.isTestCoreServing()) {
      AppLogger.info(TAG, 'skip real-tunnel endpoint override: headless test core is serving');
      return false;
    }
    if (seq !== this.connectSeq || this.state !== state || realSecret.length === 0) { return false; }
    this.api.setEndpoint(this.apiPort, realSecret);
    return true;
  }

  /**
   * 真实隧道接管扩展进程后，测速内核的进程内状态全部失效（同一扩展、不同配置与
   * secret）。必须显式复位，否则下次测速会因状态机仍 ACTIVE 而跳过重建。
   */
  invalidateTestCoreAfterRealTunnel(): void {
    this.testCoreLaunchGeneration++;
    this.testCoreNegativeUntil = 0;
    this.testCoreSecret = '';
    this.testCoreNodeFingerprint = '';
    if (this.testCoreFlight !== null) {
      this.testCoreFlight.resetIdle();
    }
  }

  /**
   * 真实隧道的配置新鲜度：订阅集合变了以后，隧道配置里缺新节点。
   *
   * 热重载（PUT /configs?path=）按当前节点集重写内核配置，不拆隧道、不掉线；
   * 失败**不重连**（连接是用户资产），只记日志：此时新节点会显示「未生效」，
   * 下一次热重载或用户重连后恢复。
   */
  private async ensureTunnelConfigFresh(): Promise<void> {
    if (this.state !== ConnState.CONNECTED) {
      return;
    }
    const subs: SubscriptionService = this.lastSubs !== null
      ? this.lastSubs : SubscriptionService.instance();
    if ((subs.nodes.length === 0 && !subs.hasUsableProfile()) || this.tunnelConfigFingerprint.length === 0) {
      return;
    }
    if (this.tunnelConfigFingerprint === SubscriptionService.nodeSetFingerprint(subs.nodes)
      && this.appliedProfileRevision === ProfileRepository.revisionOf(ProfileRepository.currentId())) {
      return;
    }
    AppLogger.info(TAG, 'tunnel config is stale (node set changed); hot reloading');
    const ok = await this.reloadRulesHot('node-set-changed');
    if (ok) {
      AppLogger.info(TAG, 'tunnel config refreshed with current node set');
    } else {
      AppLogger.warn(TAG, 'tunnel config refresh failed; new nodes may show as not effective');
    }
  }

  /**
   * 订阅增删/刷新后作废测速核。
   *
   * 内核里的配置与新节点集不再对应时，继续复用会让新节点全部「未生效」
   * （真机 2026-10-20：导入新订阅后测速整屏未生效，/version 探活却通过）。
   * 作废后下一次取通道会按当前节点集重建；调用方可紧接着预热一次，让用户
   * 下一次点测速时内核既是热的、配置也是新的。
   *
   * 真实隧道在场时不动：测速核与真实隧道共用同一个扩展进程，停它等于停 VPN。
   */
  async invalidateTestCoreForSubscriptionChange(reason: string): Promise<void> {
    if (this.state === ConnState.CONNECTED || this.state === ConnState.CONNECTING) {
      return;
    }
    if (this.testCoreFlight === null || !this.testCoreFlight.isActive()) {
      this.testCoreNodeFingerprint = '';
      return;
    }
    AppLogger.info(TAG, `test core invalidated by subscription change (${reason})`);
    await this.stopTestCore();
  }

  /** 单独抽出便于验证：删除测速配置 + 隧道状态文件，逐文件独立容错 */
  clearTestCoreArtifacts(): string[] {
    if (this.context === null) {
      return [];
    }
    const removed = clearPrivateArtifacts(this.context.cacheDir, privateFs);
    // 测速配置每次启动一个文件名：固定名清理覆盖不到，按模式再扫一遍
    return removed.concat(removeTestConfigs(this.context.cacheDir));
  }

  async stopTestCore(): Promise<void> {
    if (this.testCoreFlight === null) {
      // 状态机未建但可能有残留配置（进程重启后），仍然完整复位一次
      this.resetTestCoreChannelState();
      return;
    }
    // 测速核与真实隧道共用同一个 VpnExtensionAbility 进程：停测速核会连带停扩展，
    // 先 flush，避免隧道那份尚未落盘的累计增量随进程消失。
    this.flushTrafficAccounting();
    await this.testCoreFlight.stop();
    // 状态机只负责状态位；secret / endpoint / 负缓存 / 单飞复位统一在这里显式清零
    this.testCoreNegativeUntil = 0;
    this.testCoreNodeFingerprint = '';
    if (this.testCoreFlight.isActive()) {
      AppLogger.warn(TAG, 'stopTestCore: flight still ACTIVE after stop(); forcing idle');
      this.testCoreFlight.resetIdle();
    }
  }

  /**
   * 待回收定时器句柄（-1 = 无挂起回收）。
   * 测速内核在「连续多次测速 / 节点页来回切换」之间必须复用：重建一次要
   * DoH 预解析 + 停旧扩展 + 600ms 等待 + 启新扩展 + 健康轮询（秒级），
   * 用户感受就是「每点一次测速先卡一两秒」。所以离开测速场景时不立即回收，
   * 而是挂一个宽限回收；期间再次进入测速会 cancel 掉它（继续用同一内核）。
   */
  private testCoreIdleTimer: number = -1;

  /**
   * 「测速是否在跑」探针注册表（引擎侧注册，避免静态循环依赖：
   * LatencyEngine/TunBoxLatencyService 都依赖本类，本类不能反向 import 它们）。
   * 回收定时器到点时若任一探针报忙，本轮回收顺延——否则 600 节点的批
   * （引擎预算 ~138s）会在第 90s 被自己停核，剩余节点成片盖章超时。
   */
  static readonly testCoreBusyProbes: (() => boolean)[] = [];

  /** 挂起「延迟回收测速内核」；重复调用只保留最后一次。 */
  scheduleTestCoreRecycle(delayMs: number): void {
    // 安全闸（延迟测试重做新增）：测速内核与真实隧道**共用同一个 VpnExtensionAbility
    // 进程**，stopTestCore 的第一步就是 stopVpnExtensionAbility —— 若此刻用户正在用
    // VPN，这一次回收会把用户的隧道直接停掉。旧实现只在页面离开时挂回收，且调用点
    // 都绕着"已连接"走；现在回收由 LatencyEngine 在每批测速后统一挂起，因此必须在这里
    // 硬性拦住「连接中/已连接/断开中/恢复中」四种状态，任何调用方都不得把用户的隧道回收掉。
    if (this.state === ConnState.CONNECTED || this.state === ConnState.CONNECTING
      || this.state === ConnState.DISCONNECTING || this.state === ConnState.RECOVERING) {
      AppLogger.info(TAG, `test core recycle skipped: orchestrator busy (state=${this.state})`);
      return;
    }
    this.cancelTestCoreRecycle();
    this.testCoreIdleTimer = setTimeout((): void => {
      this.testCoreIdleTimer = -1;
      // 批次进行中不回收：到点时引擎仍在跑 ⇒ 顺延一个完整窗口再查。
      // （批次的单节点请求不再经过 ensureLatencyApi，取通道时挂的那次 90s
      // 无法被批次自身续期 —— 引擎预算对 600 节点约 138s，远超 90s。）
      for (const probe of ConnectionOrchestrator.testCoreBusyProbes) {
        if (probe()) {
          AppLogger.info(TAG, 'test core recycle deferred: latency batch still running');
          this.scheduleTestCoreRecycle(delayMs);
          return;
        }
      }
      // 定时器回调必须收敛异步异常，避免未处理的 Promise rejection 干扰后台进程。
      this.stopTestCore().catch((e: Object): void => {
        AppLogger.warn(TAG,
          `delayed test core recycle failed: ${AppLogger.errText(e)}`);
      });
    }, delayMs);
  }

  /** 取消挂起的回收（真实连接 / 重新进入测速场景时调用）。 */
  cancelTestCoreRecycle(): void {
    if (this.testCoreIdleTimer >= 0) {
      clearTimeout(this.testCoreIdleTimer);
      this.testCoreIdleTimer = -1;
    }
  }

  /**
   * 构造运行配置输入（IR）。
   *
   * 隧道与测速核**共用同一份事实**（节点集 / 设置 / 代理组 / 订阅规则 / DoH 快照 /
   * 三个就绪标志），差异只有 mode 决定的 tun.enable、端口与 secret。
   * 决策（ruleProviderReady / selectedNode / useGeoip）全部在
   * RuntimeConfigBuilder.decideRuntimeOptions 一处做（审计 F5 / F6 / F11）。
   */
  /**
   * 生成配置前的**唯一入口**：先回填凭据，再建事实（profile）。
   *
   * 为什么必须是唯一入口：凭据封存/回填散在多处时，某条路径漏了回填 ⇒
   * 生成器按「缺凭据」把节点整条跳过 ⇒ 节点不在内核代理表 ⇒
   * 测速/连接都找不到节点（真机 2026-10-20：34/34 秒败）。
   * 收敛到一处之后，「配置里没有节点」这件事只可能来自这一处。
   */
  /**
   * 后台刷新订阅（**不阻塞连接**，2026-10-27）。
   *
   * 为什么必须后台：冷启动点连接时若节点表尚未就绪，旧实现会串行刷新全部订阅并 await，
   * 死订阅还要吃满 3 次重试 —— 实测把「立即连接」拖到 11~12s，而等 2s 再点只要 0.7s。
   * 现在连接只用现成节点（或 profile 原文接管）先连上，刷新在后台跑，失败的订阅
   * 记入待补拉，由连接成功后的 self-heal 补。
   */
  private refreshSubscriptionsInBackground(subs: SubscriptionService): void {
    if (this.backgroundRefreshRunning) { return; }
    this.backgroundRefreshRunning = true;
    const run = async (): Promise<void> => {
      // 串行：并发写订阅仓会互相打断（凭据规范化较重），这里要的是不阻塞而非更快。
      for (const s of subs.subscriptions) {
        try {
          const r: SubscriptionRefreshResult = await subs.refreshSubscription(s.id);
          if (r.status !== SubscriptionRefreshStatus.OK
            && r.status !== SubscriptionRefreshStatus.NOT_MODIFIED) {
            AppLogger.warn(TAG, `background refresh ${s.name}: ${r.status} ${r.message}`);
            if (r.status === SubscriptionRefreshStatus.NETWORK_ERROR) {
              subs.markNetworkFetchFailure(s.id);
            }
          }
        } catch (e) {
          AppLogger.warn(TAG, `background refresh ${s.name} failed: ${AppLogger.errText(e)}`);
        }
      }
    };
    run().then((): void => {
      this.backgroundRefreshRunning = false;
    }, (e: Error): void => {
      this.backgroundRefreshRunning = false;
      AppLogger.warn(TAG, `background refresh chain failed: ${AppLogger.errText(e)}`);
    });
  }

  /** Build an inactive profile through the same generator, without changing
   * currentId, applied/pending stamps, live endpoint or Extension lifecycle. */
  async buildIsolatedLatencyYaml(profileId: string, settings: AppSettings,
    apiPort: number, mixedPort: number, dnsPort: number, secret: string): Promise<string> {
    if (!ProfileRepository.exists(profileId)) { throw new Error('该订阅的配置文件不可用'); }
    const ports = new RuntimePorts();
    ports.apiPort = apiPort; ports.mixedPort = mixedPort; ports.dnsPort = dnsPort;
    const subs = SubscriptionService.instance();
    const hosts: Record<string, string> = {};
    const profile = await this.hydrateAndBuildProfile(subs, settings, '', ports, secret, hosts,
      this.isGeoipReady(), this.isRuleProviderReady(), profileId);
    const result = await RuntimeConfigBuilder.buildRuntimeConfig(profile, RuntimeConfigMode.TEST);
    return this.prepareConfigYaml(result.yaml, 'isolated-test');
  }

  private async hydrateAndBuildProfile(subs: SubscriptionService, settings: AppSettings,
    selectedNodeName: string, ports: RuntimePorts, secret: string,
    proxyHosts: Record<string, string>,
    geoipReady: boolean, ruleProviderFileReady: boolean, isolatedProfileId: string = ''): Promise<RuntimeConfigProfile> {
    // 冷启动时凭据引导在后台跑（列表先上屏）；这里把它等齐再生成配置 ——
    // 生成配置/测速是唯一真正需要凭据的入口。
    await subs.ensureCredentials();
    await this.hydrateNodeCredentials(subs);
    return this.buildRuntimeProfile(subs, settings, selectedNodeName, ports, secret,
      proxyHosts, geoipReady, ruleProviderFileReady, isolatedProfileId);
  }
  private async buildRuntimeProfile(subs: SubscriptionService, settings: AppSettings,
    selectedNodeName: string, ports: RuntimePorts, secret: string,
    proxyHosts: Record<string, string>,
    geoipReady: boolean, ruleProviderFileReady: boolean, isolatedProfileId: string = ''): Promise<RuntimeConfigProfile> {
    const profile = new RuntimeConfigProfile();
    profile.nodes = isolatedProfileId.length > 0 ? subs.nodesOf(isolatedProfileId) : subs.nodes;
    profile.settings = settings;
    profile.proxyGroups = isolatedProfileId.length > 0 ? subs.groupsOf(isolatedProfileId) : subs.proxyGroups;
    profile.subscriptionRules = subs.subscriptionRulesLines();
    profile.subscriptionRuleProviders = subs.subscriptionRuleProvidersBlock();
    // 订阅自带 DNS 上游：机场入口域名的真实 IP 只在自家私有 DoH 里，
    // 丢掉 → 公共 DNS 给出 CF/WAF 前置 IP → 该订阅节点全部超时（2026-10-20 定案）。
    profile.subscriptionDnsUpstreams = subs.subscriptionDnsUpstreams();
    profile.subscriptionDnsPolicies = subs.subscriptionDnsPolicies();
    profile.selectedNodeName = selectedNodeName;
    profile.mixedPort = ports.mixedPort;
    profile.apiPort = ports.apiPort;
    profile.dnsPort = ports.dnsPort;
    profile.apiSecret = secret;
    profile.geoipReady = geoipReady;
    profile.ruleProviderFileReady = ruleProviderFileReady;
    profile.proxyHosts = proxyHosts;
    // ── FlClash 同构：当前 Profile 的订阅原文（配置基底）───────────────────
    // 当前 profile 未设置时回落第一个启用订阅的 id（旧数据：升级后第一次连接也能用）。
    // 原文缺失（未迁移/写盘失败）→ 空串 → builder 保持旧的 overlay 全量生成。
    let profileId = isolatedProfileId.length > 0 ? isolatedProfileId : ProfileRepository.currentId();
    if (isolatedProfileId.length === 0 && (profileId.length === 0 || !ProfileRepository.exists(profileId))) {
      // 回落顺序：当前 profile 失效 → 第一个**已落盘**的启用订阅（有 profile 文件才能当基底）
      for (const candidate of subs.subscriptions) {
        if (candidate.enabled && ProfileRepository.exists(candidate.id)) {
          profileId = candidate.id;
          break;
        }
      }
    }
    if (profileId.length > 0) {
      const sourceYaml = ProfileRepository.read(profileId);
      if (isolatedProfileId.length === 0) { this.pendingProfileRevision = ProfileRepository.fingerprint(sourceYaml); }
      profile.profileId = profileId;
      profile.profileYaml = sourceYaml.length > 0 ? await ProfileRepository.prepare(sourceYaml) : '';
      if (profile.profileYaml.length === 0) {
        // 文件读不出来（被删/写盘中断）：**不要**把它当配置基底，也不要把
        // applied 记成它 —— 否则界面会认为内核里是这份 profile，
        // 实际跑的是「全部订阅合并」的兜底配置（节点全串）。
        throw new Error('当前订阅的配置文件无法读取，请重新导入或更新该订阅');
      }
      // Native profiles are independent documents, never overlays of every
      // enabled subscription. DNS/provider names from another profile can make
      // otherwise valid nodes fail or bind to the wrong provider.
      profile.nodes = subs.nodesOf(profileId);
      profile.proxyGroups = subs.groupsOf(profileId);
      profile.subscriptionRules = [];
      profile.subscriptionRuleProviders = '';
      profile.subscriptionDnsUpstreams = [];
      profile.subscriptionDnsPolicies = [];
    }
    if (isolatedProfileId.length === 0) { this.pendingProfileId = profileId; }
    // 每 profile 覆盖层：与 FlClash Profile.overrides 同语义（只作用于本 profile）。
    // 未初始化/没有覆盖时返回空串，builder 回落全局 yamlOverride。
    profile.overrideYaml = ProfileOverrideStore.effective(profileId, '');
    AppLogger.info(TAG, `profile base: id=${profileId.length > 0 ? profileId : '<none>'} `
      + `bytes=${profile.profileYaml.length} exists=${profileId.length > 0 ? ProfileRepository.exists(profileId) : false}`);
    return profile;
  }

  /**
   * 为一次内核会话选端口三元组：**不写任何共享字段**。
   *
   * 测速核必须用自己的一套端口：旧实现里测速核的端口探测会写回共享的
   * this.apiPort / this.mixedPort / this.dnsPort，导致测速核换了端口后，
   * 隧道那份 YAML 里的端口与客户端 setEndpoint 用的端口对不上（审计 F1）。
   *
   * @param excludeApiPort 需要避开的 api 端口（正在运行的隧道核）；-1 = 不避让。
   */
  private async pickPorts(excludeApiPort: number): Promise<RuntimePorts> {
    return OrchestratorNetChecks.pickPorts(this.apiPort, this.mixedPort, this.dnsPort, excludeApiPort);
  }

  /**
   * 为即将启动的内核选定端口三元组（API/混合代理/DNS 监听）。
   * 依次尝试候选组，三端口全部空闲才采用；全部被占则保持默认（行为与旧版一致，
   * 由 API 就绪检查给出明确错误）。必须在停止测速核之后、写配置之前调用；
   * 热重载严禁调用（必须复用运行中内核的端口）。
   */
  private async reservePorts(): Promise<void> {
    const picked = await this.pickPorts(-1);
    this.apiPort = picked.apiPort;
    this.mixedPort = picked.mixedPort;
    this.dnsPort = picked.dnsPort;
    if (picked.apiPort !== API_PORT) {
      AppLogger.warn(TAG, `default ports busy; shifted to api=${this.apiPort} mixed=${this.mixedPort} dns=${this.dnsPort}`);
    }
  }

  async connect(node: ProxyNode, subs: SubscriptionService, modeOverride: string = ''): Promise<boolean> {
    // 先登记意图再等待任何异步读取，用户停止可以使排队请求立即失效。
    this.disconnectRequested = false;
    const seq = ++this.connectSeq;
    // 连接事务：带上「这次连的是哪份配置的哪个版本」。之后每个长 await 后
    // 都用 attempt.checkpoint() 判断是否还该继续（旧事务不得再写任何状态）。
    const startProfileId: string = ProfileRepository.currentId();
    const attempt: ConnectionAttempt = this.attempts.begin(startProfileId,
      ProfileRepository.revisionOf(startProfileId), 'connect');
    const task = this.lifecycleWrites.then((): Promise<boolean> => {
      if (seq !== this.connectSeq || this.disconnectRequested) { return Promise.resolve(false); }
      return this.connectExclusive(node, subs, seq, attempt, modeOverride);
    });
    this.lifecycleWrites = task.then((): void => {}, (): void => {});
    const connected = await task;
    if (seq !== this.connectSeq || this.disconnectRequested) { return false; }
    if (connected) { return true; }
    if (this.failedConnectSeq !== seq) { return false; }
    // 修复可能再次调用 disconnect/connect，必须在资源队列释放后执行。
    const configRejected = this.lastError.indexOf('配置校验未通过') >= 0;
    const nested = this.inRepairConnect || this.failoverRunning || this.automaticRecoveryActive;
    if (!configRejected && !isNonRetryableStartupError(this.lastError) && !nested && !this.healthRunning) {
      const recovered = await this.runHealthSelfCheckAndRepair('connect-failed');
      if (recovered) { return true; }
      if (seq !== this.connectSeq || this.disconnectRequested) { return false; }
      return await this.tryFailover('connect-failed');
    }
    return false;
  }

  private async connectExclusive(node: ProxyNode, subs: SubscriptionService, seq: number,
    attempt: ConnectionAttempt, modeOverride: string = ''): Promise<boolean> {
    this.failedConnectSeq = -1;
    // 策略拒绝不是网络故障：在任何状态变化/拆隧道/修复与故障切换前退出。
    let settings: AppSettings;
    let appRouting: AppRoutingRuntime;
    try {
      settings = await SettingsService.load();
      if (seq !== this.connectSeq || this.disconnectRequested) { return false; }
      if (modeOverride === 'rule' || modeOverride === 'global' || modeOverride === 'direct') {
        settings.proxyMode = modeOverride;
      }
      appRouting = AppRoutingPolicy.runtime(settings.appRoutingMode, settings.includedApps,
        settings.excludedApps, settings.appRoutingNeedsReview);
    } catch (e) {
      if (seq !== this.connectSeq || this.disconnectRequested) { return false; }
      this.lastError = AppLogger.errText(e);
      this.notify();
      return false;
    }

    // 性能（2026-10-17 启动速度）：secret 读盘提前发起，与下面的节点检查/意图落盘/
    // 旧隧道拆除并行推进 —— 串行等于白等一次 preferences 往返；await 仍在原语义位置。
    const secretTask: Promise<string> = SettingsService.getApiSecret()
      .catch((e: Object): string => {
        AppLogger.warn(TAG, `api secret read failed: ${AppLogger.errText(e)}`);
        return '';
      });
    const connectT0 = Date.now();
    let tPrep = 0;
    let tPrelaunch = 0;
    let tLaunch = 0;
    let tReady = 0;

    // ── 冷启动 hydration 竞态保护（2026-10-17 真机日志实证）─────────────────
    // 完全退出重进后 ~1.4s 内点连接：SubscriptionService 的进程级 hydrate
    // （凭据迁移 + 节点回填，真机实测 +1133ms 才完成）尚未结束 → subs.nodes
    // 为空或节点尚缺凭据/原始 YAML → 误入下方「零节点/无有效节点」分支，
    // 串行重拉全部订阅（此刻无隧道、订阅域名直连 15s 超时 × 重试）→
    // connect timing prep 实测 38s；同进程第二次连接仅 0.6s。
    // init() 进程内记忆化：已完成立即返回、进行中等待完成、失败放行
    // 走下方既有校验与报错，不改变任何语义，只是不再抢跑。
    if (this.context !== null) {
      try {
        await subs.init(this.context);
      } catch (e) {
        AppLogger.warn(TAG, `subs hydration wait failed: ${AppLogger.errText(e)}`);
      }
    }
    if (!attempt.checkpoint(this.attempts.currentGeneration())
      || seq !== this.connectSeq || this.disconnectRequested) { return false; }

    // ── 硬门禁：一个节点都没有时，绝不拉起 VPN 扩展 ─────────────────────────
    // 全新安装的典型路径：订阅已添加但尚未拉取成功 → subs.nodes 为空。
    // 旧实现不做拦截，直接生成一份 1861 字节的空壳配置拉起扩展，内核在
    // 「没有任何可用 outbound」的启动路径上一直无响应直到 CORE_START_TIMEOUT_MS，
    // 最终抛「内核启动超时」，再被 VpnRecoveryPolicy 翻译成
    // 「卡在联网下载，请等 10 秒后再点一次连接」—— 真机实证该文案是误判，
    // 用户被指向完全无关的方向，而且重试必然同样失败（订阅仍是空的）。
    // 正确做法：先自动补一次订阅拉取，仍为空就明确报错并立刻返回，
    // 不进入 CONNECTING、不写配置、不拉起扩展、不占用 20s。
    if (subs.nodes.length === 0 && !subs.hasUsableProfile()) {
      await this.autoRefreshForZeroNodes(subs);
      if (!attempt.checkpoint(this.attempts.currentGeneration())
        || seq !== this.connectSeq || this.disconnectRequested) { return false; }
      if (subs.nodes.length === 0 && !subs.hasUsableProfile()) {
        this.setState(ConnState.DISCONNECTED);
        this.lastError = '没有可用节点：请先到主页「订阅」里添加订阅并点击刷新，等节点列表出现后再连接';
        this.notify();
        AppLogger.warn(TAG, 'connect refused: zero nodes available '
          + '(subscription empty or never fetched); VPN extension NOT launched');
        return false;
      }
    }

    const stateBeforeConnect: ConnState = this.state;
    AppProxyRoute.clear();
    this.setState(ConnState.CONNECTING);
    this.lastError = '';
    this.lastSubs = subs;
    this.lastNodeName = node.name;
    this.notify();
    // 【P2-11 修复】try 从这里开始：state 已置 CONNECTING，下面的 stopTestCore /
    // advanceSessionIntent（preferences IO 可 reject）任一抛异常都必须走统一回滚
    // （disconnectInternal + 置回 DISCONNECTED），否则状态永久卡在 CONNECTING，
    // 后续所有按 state 门禁的逻辑持续误判「orchestrator busy」。
    let intentGeneration: number = 0;
    let controllerStartupFailed = false;
    try {
    // 先作废并等待测速启动/清理结算，再把共享扩展交给真实隧道。
    this.cancelTestCoreRecycle();
    this.testCoreLaunchGeneration++;
    const hadActiveTestCore: boolean = this.testCoreFlight !== null
      && (this.testCoreFlight.isActive() || this.testCoreFlight.isStarting());
    if (this.testCoreFlight !== null) { await this.stopTestCore(); }
    if (seq !== this.connectSeq || this.disconnectRequested) { return false; }

    // 真实连接会重启扩展进程, headless 测速内核随之失效；同时必须取消
    // 挂起的「回收测速内核」定时器 —— 否则它会在真实隧道起来之后再执行
    // stopVpnExtensionAbility，把用户正在用的 VPN 停掉。
    this.cancelTestCoreRecycle();
    // 真实连接会重建扩展进程（同一 9090 端口换成隧道配置 + 真实 secret）：
    // 测速内核的进程内状态与本班次 secret 在此刻全部作废。
    this.invalidateTestCoreAfterRealTunnel();
    // 记录**本次连接开始前**的状态：后面判断"是否真有旧隧道需要拆除并等待其退出"
    // 必须用它 —— 此刻 this.state 已/即将被 CONNECTING 覆盖，且编译器会把它
    // 窄化成常量，直接比较会被判为恒不成立。

    // ── 用户意图必须**先于**拉起落盘 ───────────────────────────────
    // 后台保活自愈的基石：整个建连过程有 30s 就绪窗口 + 系统授权弹窗，
    // 这期间进程随时可能被系统回收。原来只在 state=CONNECTED 之后才写
    // desiredConnected，一旦在这段窗口里被杀，磁盘上的意图仍是 false ——
    // 冷启动/回前台时无从判断"用户本来是想连着的"，只能让用户手动再点一次。
    // 写入点前移后：任何时刻被杀，磁盘上的意图都是诚实的。
    intentGeneration = await this.advanceSessionIntent(true, 'connecting', node.name, 0);
    if (seq !== this.connectSeq || this.disconnectRequested) {
      await this.clearSessionIntent(intentGeneration);
      return false;
    }

    if (this.context === null) {
        throw new Error('orchestrator 未初始化（init(context) 缺失）');
      }
      // 节点有效性检查：旧版本持久化的节点缺 rawYaml 且非 ss/ssr 字段不完整时无法生成配置。
      // 自动降级到第一个可用节点；全部无效时自动刷新一次订阅（修复升级后旧数据不可用）。
      // FlClash 同构（2026-10-22）：节点来自内核 `/proxies`（影子节点 `core:<name>`）时，
      // 配置由订阅原文决定，App 侧不需要「能序列化成 YAML」——名字在内核里就是有效节点。
      // 旧判据会把影子节点判成无效并回落到 subs.nodes[0]（真机实测：点了香港Z09、连的是 hy2台湾）。
      // 【2026-10-27 冷启动 12s 定案】凭据引导在后台跑（冷启动 +980ms 才就绪），而这里
      // 的有效性判据依赖 `proxyYamlLine()` —— 凭据没回填时它对每个节点都返回空串，
      // 于是「刚点连接」被误判成「没有任何有效节点」，接着串行刷新订阅（死订阅还要
      // 重试 3×700ms），实测把立即连接拖到 11~12s；等 2s 再点则只要 0.7s。
      // 修法：先在**这里**等凭据就绪（幂等，后面的 hydrateAndBuildProfile 再调是 no-op），
      // 再做有效性判定。代价 0：这笔等待本来就在连接路径上，只是提前了。
      await subs.ensureCredentials();
      const profileExists: boolean = ProfileRepository.exists(ProfileRepository.currentId());
      const isValidNode = (n: ProxyNode): boolean =>
        CoreNodeBridge.isShadow(n) || n.id.startsWith('profile:')
          || ClashConfigGenerator.proxyYamlLine(n).length > 0
          // 原文接管（FlClash 同构）时 nodes 由 profile 原文决定，App 侧能否序列化
          // 与「能否连上」无关 —— 拿序列化能力判有效性会制造假阴性。
          || profileExists;
      let target: ProxyNode = node;
      if (!isValidNode(target)) {
        const firstValid = subs.nodes.find((n) => isValidNode(n)) ?? null;
        if (firstValid !== null) {
          target = firstValid;
          AppLogger.warn(TAG, `preferred node invalid; fall back to ${target.name}`);
        } else {
          AppLogger.warn(TAG, 'no valid node config; refreshing subscriptions in background');
          // 【2026-10-27】连接路径**绝不等待**订阅刷新：实测死订阅的 3 次重试就能把
          // 「立即连接」拖到 11~12s，而用户等 2s 再点只要 0.7s —— 差别全在这里。
          // 现在只做两件事：① 后台串行刷新（不 await，成功后自愈）；② 最多等 1200ms
          // 拿现成节点，超时就继续（配置由 profile 原文接管，不依赖订阅刷新）。
          this.refreshSubscriptionsInBackground(subs);
          const waitDeadline = Date.now() + 1200;
          let retry: ProxyNode | null = subs.nodes.find((n) => isValidNode(n)) ?? null;
          while (retry === null && Date.now() < waitDeadline) {
            await new Promise<void>((resolve) => setTimeout((): void => resolve(), 120));
            retry = subs.nodes.find((n) => isValidNode(n)) ?? null;
          }
          if (retry === null) {
            // 仍然没有可序列化节点：只要 profile 原文在，目标节点依旧有效（见上面注释）。
            if (profileExists) {
              AppLogger.warn(TAG, 'still no serializable node; continuing with profile takeover');
              retry = target;
            } else {
              throw new Error('订阅节点配置无效：请到主页「订阅」里点击刷新，确认节点已成功导入后再连接');
            }
          }
          target = retry;
        }
      }
      this.lastNodeName = target.name;
      this.lastNode = target;

      // API secret 保持稳定(首次生成后复用): 每次重连都换 secret 会让其他页面
      // 持有的旧 secret 全部 401, 延迟测试/节点切换集体失败(表现全是"超时")。
      const savedSecret = await secretTask;
      if (seq !== this.connectSeq || this.disconnectRequested) {
        await this.clearSessionIntent(intentGeneration);
        return false;
      }
      if (savedSecret.length > 0) {
        this.apiSecret = savedSecret;
      } else {
        const random = cryptoFramework.createRandom();
        const randomBlob = await random.generateRandom(24);
        let randomHex = '';
        for (const value of randomBlob.data) {
          randomHex += value.toString(16).padStart(2, '0');
        }
        this.apiSecret = `ssr-${randomHex}`;
        await SettingsService.setApiSecret(this.apiSecret);
      }

      // 测速内核已在推进真实连接意图前结算，后续旧测速收尾不能再停止新隧道。
      // 关键：扩展进程存活时再次 startVpnExtensionAbility 只会累加 startId，
      // 系统不会重新回调 onCreate（TUN/内核启动逻辑不会重放）。
      // 因此每次连接前先停掉既有 VPN 扩展（触发 onDestroy → 内核停止），
      // 等待进程退出后重新拉起，保证新配置/新节点真正生效。
      // 注意: 停旧隧道也必须在任何「本机出网能力」探测之前 —— 隧道存活时默认路由
      // （v4 0.0.0.0/0、双栈时还有 ::/0）指向隧道自身，探测会测到隧道而不是物理承载。
      try {
        const stopWant: Want = {
          bundleName: 'com.tunbox.client',
          abilityName: 'VpnExtensionAbility'
        };
        await vpnExtension.stopVpnExtensionAbility(stopWant);
      } catch (e) {
        // 未运行时停止会报错，属正常
      }
      // 等待旧扩展进程真正退出，否则紧接着的 start 会被系统静默吞并
      // （真机实证：无 onCreate、无错误，readiness 只能干等 30s）。
      // **仅在确有旧隧道时才等**：没东西可停时 stop 立即返回，这 400ms 纯属白等 ——
      // 冷启动首连因此白付 400ms。判据：进入本次连接前的状态 + 权威心跳租约。
      // 注意必须用**进入前捕获的状态**：`this.state` 在本函数开头已被赋成
      // CONNECTING，若在此处直接比较，编译器会把它窄化成常量并判定比较恒不成立。
      const hadLiveTunnel = stateBeforeConnect === ConnState.CONNECTED
        || stateBeforeConnect === ConnState.RECOVERING
        || stateBeforeConnect === ConnState.DISCONNECTING
        || hadActiveTestCore
        || this.isCoreAliveByHeartbeat();
      if (hadLiveTunnel) {
        await new Promise<void>((resolve) => setTimeout(() => resolve(), 400));
      } else {
        AppLogger.info(TAG, 'no live tunnel to tear down; skip 400ms extension-exit grace');
      }
      removeTunnelSessionConfigs(this.context.cacheDir, intentGeneration - 1);
      tPrep = Date.now() - connectT0;

      // geoip.metadb 缺失/损坏时优先按需从随包压缩资产补齐（启动期延后解压不阻塞冷启），
      // 仍不可用时再降级生成（不含 GEOIP 规则、不含 dns.fallback），避免内核联网卡死。
      if (this.context !== null && !this.isGeoipReady()) {
        try {
          await GeoDataInstaller.ensure(this.context);
        } catch (_e) {
          // 降级分支在下方统一处理
        }
      }
      const geoipReady = this.isGeoipReady();
      if (!geoipReady) {
        AppLogger.info(TAG, 'geoip.metadb missing/invalid; generate config without GEOIP rule or dns.fallback');
      }

      // hyper-adrules(去广告) 是 type: http 的 rule-provider：本地文件缺失时内核会在
      // TunBoxStart() 内同步联网拉取并阻塞启动协程（不返回、不报错 → 扩展 30s 静默）。
      // 与 GEOIP 同策略：文件未就绪就不声明该 provider，后台补齐后下次连接生效。
      //
      // 2026-10-23 产品口径变更：
      //  ① 去广告是**独立开关**（只判 hyperAdRulesEnabled），不再要求「启用规则路由引擎」；
      //  ② 规则集随安装包内置（rawfile → cacheDir/ruleset），开箱即用、不依赖首次联网；
      //  ③ 仍未就绪时不阻塞连接：配置不带 RULE-SET，连接成功后台补一份。
      const adRulesOn = settings.hyperAdRulesEnabled;
      const ruleProviderFileReady = this.isRuleProviderReady();
      if (adRulesOn && !ruleProviderFileReady) {
        AppLogger.info(TAG, 'ruleset/hyper_adrules_ads.mrs missing; generate config without RULE-SET');
        this.downloadRuleProviderAsset('auto').catch((e: Object): void => {
          AppLogger.warn(TAG, `hyper-adrules background download error: ${e}`);
        });
      } else if (!adRulesOn) {
        AppLogger.info(TAG, 'ad-block rules disabled; skipping hyper-adrules ruleset provisioning');
      }

      // ── 代理服务器域名防投毒解析(UI 进程, 此刻 VPN 未起、网络干净) ──
      // 明文 UDP DNS 会往代理域名的应答里追加假记录, 内核拨假地址全线超时。
      // 用 DoH 预解析所有节点入口域名(与权威应答验证一致), 结果写进 YAML hosts:,
      // 内核直接命中真实 IP。带缓存 + 6s 全局预算 + 失败二轮重试。
      //
      // 性能：DoH 结果已跨进程落盘(DoHResolver.ensureLoaded)，第二次起的连接通常
      // 全部命中缓存，这一步直接归零；真正要联网的只有新增/过期的域名。
      // 并且把**本次要连的节点**排在最前解析，预算再紧也先把它 pin 住 ——
      // 连不上当前节点的代价远高于漏 pin 几个备用节点。

      // IPv6 双栈（设置页开关，默认关）：这里只做「记录意图」，真正落地的两处分别是
      //   ① YAML：RuntimeConfigBuilder 把 settings.ipv6Enabled 传给生成器（ipv6 / dns.ipv6
      //      两行同开同关；DNS 段是 redir-host，AAAA 走真实上游）；
      //   ② TUN：VpnExtensionAbility 读**同一份 YAML 的 ipv6 行**决定是否装 v6 地址与 ::/0。
      // 之所以不在这里额外下发 want 参数：TUN 与内核必须同源，YAML 已经是唯一真源，
      // 多一条 want 通道就多一个「两处不一致 ⇒ v6 黑洞/泄漏」的机会。
      // ipv6Active 仅供诊断/健康探针展示真实意图，不再参与任何下发决策。
      this.ipv6Active = settings.ipv6Enabled === true;
      const priorityDomains: string[] = (target.server.length > 0) ? [target.server] : [];
      // 端口探测提前发起，与下面的 DoH 预解析并行推进：两者互不依赖
      // （端口探测只 bind/close 本地回环，DoH 只发 HTTPS 查询），
      // 串行等于白等——端口探测最坏 9 组 socket 往返，DoH 最坏吃满 6s 预算。
      const portsTask: Promise<void> = this.reservePorts().catch((e: Object): void => {
        // reservePorts 内部已逐候选容错；这里只是不让异常变成游离的未处理拒绝
        AppLogger.warn(TAG, `reservePorts rejected: ${AppLogger.errText(e)}`);
      });
      // 过期 pin 的刷新刻意放在**隧道建立之前**，而不是连接成功之后：
      // 放到连接后就是"隧道已起、UI 进程却还在对 doh.pub / alidns 裸发查询"，
      // 等于在刚建好的防泄露链路上又开一个明文的洞。放这里既保持网络干净，
      // 又与 resolveMany 并行推进，不额外占用启动时间。
      let proxyHosts: Record<string, string> = {};
      // 2026-10-19 稳定性回退：预算恢复为固定 6000ms（0.3.3 口径）。
      //
      // 0.4.0 曾在「目标域名已 pin」时把预算收紧到 1500ms，收益是首连少等最多 4.5s；
      // 但代价是**备用节点域名几乎必然解析不到** → 不进 YAML `hosts:` → 内核运行期
      // 退回 proxy-server-nameserver 现解析 → 切节点/故障切换时可能拿到被污染的 IP。
      // 稳定性优先：所有节点域名一律给足 6s，宁可首连慢一点，也不留"某些节点不通"的坑。
      // （注意：DoHResolver 内部对短 TTL 域名不再 pin，那部分见该文件头注释。）
      try {
        // 同上：hosts 唯一来源 = RuntimeConfigBuilder.resolveSharedHosts（ND11）。
        const resolutionNodes = ProfileRepository.exists(ProfileRepository.currentId()) ? []
          : (target.subscriptionId.length > 0 ? subs.nodesOf(target.subscriptionId) : subs.nodes);
        proxyHosts = await RuntimeConfigBuilder.resolveSharedHosts(resolutionNodes, priorityDomains);
        const tunnelReport = DoHResolver.lastReport;
        this.lastProxyHostAttempted = tunnelReport.queried.concat(tunnelReport.failed);
        this.lastProxyHostResolved = tunnelReport.resolved.slice(0);
        this.lastProxyHostFailed = tunnelReport.failed.slice(0);
      } catch (e) {
        proxyHosts = {};
        AppLogger.warn(TAG, `proxy-server DoH pre-resolution failed: ${AppLogger.errText(e)}`);
      }
      // 域名清单来自唯一实现（RuntimeConfigBuilder.proxyServerDomains）——
      // 隧道与测速核用的是同一份清单，不能各算各的。
      const serverDomains: string[] = ProfileRepository.exists(ProfileRepository.currentId()) ? []
        : RuntimeConfigBuilder.proxyServerDomains(subs.nodes);
      AppLogger.info(TAG, `DoH pinned ${Object.keys(proxyHosts).length}/${serverDomains.length} proxy servers`);
      const unpinnedDomains: string[] = [];
      for (const d of serverDomains) {
        if (proxyHosts[d.toLowerCase()] === undefined) {
          unpinnedDomains.push(d);
        }
      }
      if (unpinnedDomains.length > 0) {
        // 未 pin 的域名运行期回退 proxy-server-nameserver(明文 UDP, 有被投毒风险),
        // 点名记录便于排查"个别节点不通"类问题。
        AppLogger.warn(TAG, `unpinned servers: ${unpinnedDomains.slice(0, 12).join(', ')}`);
      }

      // 端口探测：测速核已在此前停止；若其他 VPN 应用占用默认端口则整体换组。
      // 与 DoH 预解析**并行**：两者互不依赖（端口探测只 bind/close 本地回环，
      // DoH 只发 HTTPS 查询），串行等于白等两段。
      await portsTask;
      if (seq !== this.connectSeq || this.disconnectRequested) {
        await this.disconnectInternal(intentGeneration, this.automaticRecoveryActive);
        return false;
      }
      tPrelaunch = Date.now() - connectT0;
      // Meow Smart 由最终订阅策略启用，在真实连接中学习，不依赖模型文件。
      const configGenT0 = Date.now();
      // 凭据回填收敛在 hydrateAndBuildProfile（生成配置的唯一入口）。
      // 唯一配置生成入口：隧道与测速核共用同一份事实与同一处决策。
      const tunnelPorts = new RuntimePorts();
      tunnelPorts.apiPort = this.apiPort;
      tunnelPorts.mixedPort = this.mixedPort;
      tunnelPorts.dnsPort = this.dnsPort;
      const tunnelProfile = await this.hydrateAndBuildProfile(subs, settings, target.name, tunnelPorts, this.apiSecret,
        proxyHosts, geoipReady, ruleProviderFileReady);
      const built = await RuntimeConfigBuilder.buildRuntimeConfig(tunnelProfile, RuntimeConfigMode.TUNNEL);
      // 配置构建含 DoH 刷新/合并/校验，是连接中最长的一步之一：用户可能已停止，
      // 或订阅已被刷新（revision 变了）—— 旧事务不得把旧配置推到内核上。
      if (!attempt.checkpoint(this.attempts.currentGeneration())
        || seq !== this.connectSeq || this.disconnectRequested) { return false; }
      const yaml = built.yaml;
      // ── 冷启动「节点选择未生效」根治（2026-10-27 用户报障）───────────────
      // `target` 来自 App 侧节点表（可能是上次落盘的旧名字），而最终 YAML 的
      // PROXY 组由「validNodes 过滤 + 订阅原文接管」决定，未必包含它。旧代码仍拿
      // `target.name` 去 PUT /proxies → 必然 400 → 整个连接失败，用户只能手动重新
      // 测速/刷新后再连一次。这里改用构建结果里的 `effectiveNodeName`（最终 YAML
      // PROXY 组首成员）钉选，并把偏好自愈成它，下一次冷启动不再踩同一个旧名字。
      const effectiveName: string = (built.effectiveNodeName ?? '').length > 0
        ? built.effectiveNodeName : target.name;
      const effectiveNode: ProxyNode | null =
        (tunnelProfile.nodes ?? []).find((n: ProxyNode): boolean => n.name === effectiveName) ?? null;
      const pinNode: ProxyNode = effectiveNode !== null ? effectiveNode : target;
      if (built.smartGroupName.length === 0 && effectiveName !== target.name && !built.pinMatched
        && settings.autoSelectMode === AutoSelectModes.AUTO) {
        AppLogger.warn(TAG, `pin target "${target.name}" missing from final PROXY group; `
          + `pinning "${effectiveName}" instead`);
        this.lastNode = pinNode;
        this.lastNodeName = effectiveName;
        try {
          await SettingsService.patchSettings((p: AppSettings): void => {
            p.preferredNodeId = effectiveNode !== null ? effectiveNode.id : '';
            p.preferredNodeName = effectiveName;
            p.preferredNodeSubscriptionId = effectiveNode !== null
              ? effectiveNode.subscriptionId : target.subscriptionId;
            p.preferredNodeNamesBySubscription = AppSettings.rememberPreferredNodeName(
              p.preferredNodeNamesBySubscription,
              effectiveNode !== null ? effectiveNode.subscriptionId : target.subscriptionId,
              effectiveName);
          });
        } catch (e) {
          AppLogger.warn(TAG, `self-heal preferred node failed: ${AppLogger.errText(e)}`);
        }
      }
      AppLogger.info(TAG, `config generated: ${Date.now() - configGenT0}ms (${yaml.length} bytes)`);
      // 登记「隧道配置对应哪个节点集」：测速取通道前用它判断隧道配置是否过期
      // （订阅集合变了 → 隧道配置缺新节点 → 测速 404「未生效」）。
      this.tunnelConfigFingerprint = SubscriptionService.nodeSetFingerprint(subs.nodes);
      // 缓存本次连接的配置输入，供规则/站点热重载复用（不重跑 DoH、不重建隧道）。
      this.lastProxyHosts = proxyHosts;
      // 注意：lastProxyHostAttempted / Resolved / Failed 在上面由 DoH 过程报告赋值，
      // 这里**不再**用入参域名表覆盖 —— 用域名表会把「故意没查的短 TTL 域名」
      // 误报成解析失败（假 dns_unresolved）。
      this.lastGeoipReady = geoipReady;
      this.lastRuleProviderFileReady = ruleProviderFileReady;
      const configPath = `${this.context.cacheDir}/${CONFIG_FILE}`;
      // 含 API secret 与节点口令：最小权限目录(0700) + 文件(0600)，fd 由 writePrivate 兜底关闭
      ensurePrivateDir(this.context.cacheDir);
      // ── 冷启动也「写暂存 → 内核校验 → 成功才替换」（2026-10-22，对齐 FlClash）──
      // 设备侧 core 没有 `-t` CLI，但**扩展自己就是校验器**：把暂存路径交给它拉起，
      // 内核能加载（readiness 通过）才把这份字节原子替换到正式配置路径。
      // 这样「拿最后一份能用的配置去赌」的窗口消失：拒载时正式配置一个字节都没动。
      // 写盘前闸门（C23）仍在前面：内核对 yaml 重复键是整份拒载，能拦就早拦，
      // 不通过 → 不写任何文件、直接中止本次连接并给可行动提示。
      const stagedConfigPath = tunnelSessionConfigPath(this.context.cacheDir, intentGeneration);
      if (stagedConfigPath.length === 0) { throw new Error('缺少 VPN 会话配置代次'); }
      // 闸门产物（可能已按受控降级修过）留在变量里：内核确认接受后要原样提升为正式配置，
      // 重新读盘既多一次 IO 也可能读到被并发改写的版本。
      const preparedConfig = await this.prepareConfigYaml(yaml, 'main');
      if (seq !== this.connectSeq || this.disconnectRequested) {
        await this.disconnectInternal(intentGeneration, this.automaticRecoveryActive);
        return false;
      }
      privateFs.writePrivate(stagedConfigPath, preparedConfig);
      chmodPrivate(stagedConfigPath, 0o600);
      AppLogger.info(TAG, `config staged: ${stagedConfigPath} (${yaml.length} bytes)`);
      this.clearStartError();
      // want 可能被系统丢弃（新装首连授权弹窗链路，真机实证 2026-09-19）——
      // 把本次分流三元组同步落盘，扩展侧丢参时按 configPath+新鲜度回退读取。
      // 这里必须记**暂存路径**：那才是扩展实际加载的文件。
      const packagesJson = JSON.stringify(appRouting.packages);
      this.writeStartParamsFile(stagedConfigPath, appRouting.mode, appRouting.needsReview, packagesJson);
      // 再落一份到 preferences：cacheDir 那份只认 3 分钟内，进程被回收后由系统
      // 重新拉起扩展时几乎必然过期 → 扩展硬拒绝恢复，隧道再也起不来。
      // preferences 与扩展进程同沙箱同库，这条是不限时长的恢复来源。
      const routingSnap = new AppRoutingSnapshot();
      routingSnap.appRoutingMode = appRouting.mode;
      routingSnap.appRoutingPackagesJson = packagesJson;
      routingSnap.appRoutingNeedsReview = appRouting.needsReview;
      routingSnap.configPath = stagedConfigPath;
      routingSnap.ts = Date.now();
      SettingsService.saveAppRoutingSnapshot(routingSnap).catch((e: Error): void => {
        AppLogger.warn(TAG, `app routing snapshot persist failed: ${AppLogger.errText(e)}`);
      });

      // 拉起 VPN 能力（首次会弹系统 VPN 授权框）；TUN 建立 + 内核启动都在扩展进程完成。
      // 扩展进程写出失败原因或本次配置的就绪回执。UI 收到回执后再验证控制接口。
      // IPv6 双栈**不走** want：扩展进程读的是这份已落盘的 YAML
      // （readTunFlagsFromConfig 解析 `ipv6:`），保证 TUN 与内核同源。
      // DNS 恒接管，不需要任何开关下发（生成器恒写 enable/dns-hijack）。
      // 传明确模式及单一激活名单；JSON 保留包名边界，不再通过 CSV 猜测模式。
      const vpnParams: Record<string, string | number | boolean> = {};
      vpnParams['configPath'] = stagedConfigPath;
      vpnParams['appRoutingMode'] = appRouting.mode;
      vpnParams['appRoutingNeedsReview'] = appRouting.needsReview;
      vpnParams['appRoutingPackagesJson'] = packagesJson;
      const want: Want = {
        bundleName: 'com.tunbox.client',
        abilityName: 'VpnExtensionAbility',
        parameters: vpnParams
      };
      // 授权弹窗无响应时仍沿用原有启动时限。每次发起前复核意图，阻止迟到的重试复活 VPN。
      let launchFloorTs = 0;
      const launchExtension = async (timeoutMessage: string): Promise<boolean> => {
        let timer = -1;
        try {
          return await Promise.race([
            (async (): Promise<boolean> => {
              await SettingsService.flushNow();
              if (!await this.isCurrentSession(intentGeneration) || seq !== this.connectSeq
                || this.disconnectRequested || timer < 0) { return false; }
              launchFloorTs = Date.now();
              await vpnExtension.startVpnExtensionAbility(want);
              return true;
            })(),
            new Promise<boolean>((_resolve, reject) => {
              timer = setTimeout(() => reject(new Error(timeoutMessage)), 15000);
            })
          ]);
        } finally {
          if (timer >= 0) { clearTimeout(timer); }
          timer = -1;
        }
      };
      if (!await launchExtension('VPN 扩展拉起超时（15s）：系统授权弹窗未完成或扩展无法启动，请重试')) {
        await this.disconnectInternal(intentGeneration, this.automaticRecoveryActive);
        return false;
      }
      // 送达确认：旧扩展退出窗口可能吞掉系统启动请求。沿用一次重发。
      if (!await this.awaitLaunchEpoch(launchFloorTs)) {
        if (!await this.isCurrentSession(intentGeneration) || seq !== this.connectSeq || this.disconnectRequested) {
          await this.disconnectInternal(intentGeneration, this.automaticRecoveryActive);
          return false;
        }
        AppLogger.warn(TAG, 'launch epoch missing (start swallowed by system exit window?); re-launching once');
        try {
          await vpnExtension.stopVpnExtensionAbility({ bundleName: 'com.tunbox.client',
            abilityName: 'VpnExtensionAbility' });
        } catch (stopError) {
          // 未运行时停止报错属正常
        }
        await new Promise<void>((resolve) => setTimeout(() => resolve(), 600));
        if (!await this.isCurrentSession(intentGeneration) || seq !== this.connectSeq || this.disconnectRequested) {
          await this.disconnectInternal(intentGeneration, this.automaticRecoveryActive);
          return false;
        }
        this.clearStartError();
        if (!await launchExtension('VPN 扩展重试拉起超时（15s）')) {
          await this.disconnectInternal(intentGeneration, this.automaticRecoveryActive);
          return false;
        }
        if (!await this.awaitLaunchEpoch(launchFloorTs)) {
          throw new Error('VPN 扩展进程未接收本次拉起（系统竞态，已自动重发一次仍无响应），请稍等几秒后再点连接');
        }
      }
      tLaunch = Date.now() - connectT0;

      this.api.resetTrafficBaseline();
      const startupApi = new ClashApiService();
      startupApi.setEndpoint(tunnelProfile.apiPort, tunnelProfile.apiSecret);
      // 就绪窗口从内核原生时限派生（旧值写死 30s）：订阅自带 provider 时内核启动期
      // 要同步加载两段（节点集 → 规则集），每段最多等 20s；扩展内 startCore 的硬超时
      // 同源（CORE_START_TIMEOUT_MS）且更短，真实失败原因会先于这里的兜底文案到达。
      const deadline = Date.now() + CORE_READY_WAIT_MS;
      const startWaitToken: number = this.beginCoreStartWait(built.providerCount ?? 0);
      let readinessDelayMs = 0;
      let launchRetryDone = false;
      try {
        while (true) {
          if (seq !== this.connectSeq || this.disconnectRequested) {
            await this.disconnectInternal(intentGeneration, this.automaticRecoveryActive);
            return false;
          }
          const expired = Date.now() >= deadline;
          this.announceCoreStartHint(startWaitToken);
          // 1) 失败信号优先：扩展进程回写的错误
          const extErr = this.readStartError();
          if (extErr.length > 0) {
            if (extErr.indexOf('应用分流参数缺失或冲突') >= 0 && !launchRetryDone && !expired) {
              if (!await this.isCurrentSession(intentGeneration) || seq !== this.connectSeq || this.disconnectRequested) {
                await this.disconnectInternal(intentGeneration, this.automaticRecoveryActive);
                return false;
              }
              // want 被系统整体丢弃且参数回退文件也不可用 —— 静默重跑一次完整
              // stop → 快照 → start：第二次要么参数完整抵达, 要么落盘文件已可用。
              // 属系统竞态, 与节点质量无关: 不计失败、不惊动用户。
              launchRetryDone = true;
              AppLogger.warn(TAG, 'extension lost want params (system restart path); retrying stop→start once');
              try {
                const retryStop: Want = {
                  bundleName: 'com.tunbox.client',
                  abilityName: 'VpnExtensionAbility'
                };
                await vpnExtension.stopVpnExtensionAbility(retryStop);
              } catch (stopError) {
                // 扩展未运行时停止报错属正常
              }
              await new Promise<void>((resolve) => setTimeout(() => resolve(), 600));
              if (!await this.isCurrentSession(intentGeneration) || seq !== this.connectSeq || this.disconnectRequested) {
                await this.disconnectInternal(intentGeneration, this.automaticRecoveryActive);
                return false;
              }
              this.writeStartParamsFile(stagedConfigPath, appRouting.mode, appRouting.needsReview, packagesJson);
              this.clearStartError();
              if (!await launchExtension('VPN 扩展重试拉起超时（15s）')) {
                await this.disconnectInternal(intentGeneration, this.automaticRecoveryActive);
                return false;
              }
              continue;
            }
            throw new Error(`Clash 内核启动失败: ${extErr}`);
          }
          // 锁屏期间 UI 的定时器可能暂停。窗口结束后也要用本次凭据核实真实结果。
          if (expired || this.readTunnelStartOk(stagedConfigPath, launchFloorTs)) {
            const probe = await startupApi.probeController();
            if (!await this.isCurrentSession(intentGeneration) || seq !== this.connectSeq || this.disconnectRequested) {
              await this.disconnectInternal(intentGeneration, this.automaticRecoveryActive);
              return false;
            }
            const finalError = this.readStartError();
            if (finalError.length > 0) { throw new Error(`Clash 内核启动失败: ${finalError}`); }
            const coreStarted = this.readTunnelStartOk(stagedConfigPath, launchFloorTs);
            if (coreStarted && probe.secretAccepted) {
              this.api.setEndpoint(tunnelProfile.apiPort, tunnelProfile.apiSecret);
              if (expired) {
                AppLogger.info(TAG, `controller ready after wait: generation=${intentGeneration} port=${probe.port}`);
              }
              break;
            }
            const authRejected = probe.httpCode === 401 || probe.httpCode === 403;
            if (expired || (coreStarted && authRejected)) {
              controllerStartupFailed = true;
              AppLogger.warn(TAG, `controller startup failed: generation=${intentGeneration} port=${probe.port} `
                + `readyMarker=${coreStarted} http=${probe.httpCode} transportCode=${probe.transportCode} `
                + `elapsedMs=${Date.now() - launchFloorTs}`);
              if (authRejected) {
                const detail = coreStarted ? '' : '，请检查本地端口是否被其他代理服务占用';
                throw new Error(`本地控制接口拒绝认证（端口 ${probe.port}，HTTP ${probe.httpCode}）${detail}`);
              }
              if (!coreStarted) {
                throw new Error(`VPN 扩展未确认本次内核启动（等待 ${Math.round(CORE_READY_WAIT_MS / 1000)} 秒）`);
              }
              if (probe.reachable) {
                throw new Error(`本地控制接口返回异常（端口 ${probe.port}，HTTP ${probe.httpCode}）`);
              }
              throw new Error(`内核已启动，本地控制接口未响应（端口 ${probe.port}）`);
            }
          }
          readinessDelayMs = nextReadinessDelayMs(readinessDelayMs);
          const remainingMs = deadline - Date.now();
          if (remainingMs > 0) {
            await new Promise<void>((resolve) =>
              setTimeout(() => resolve(), Math.min(readinessDelayMs, remainingMs)));
          }
        }
      } catch (startError) {
        // 内核拒载（parse config / unmarshal）⇒ 落盘这份配置是坏的。
        // 回滚到最后一份真正连上过的配置，用户下一次点连接就能起来，
        // 而不是每次都被同一份坏配置挡住（内核对坏配置是整份拒载）。
        const errorText = AppLogger.errText(startError);
        // 规则集坏文件自愈（2026-10-23）：配置文本本身没问题、但 rule-provider 文件
        // 解不开时，内核同样整份拒载。这类失败必须**隔离坏文件**而不是回滚配置，
        // 否则回滚后的配置依旧引用同一个坏 .mrs，用户会一直连不上（用户实测：
        // 手动更新去广告规则后必失败，删掉规则集就正常）。
        if (this.looksLikeRuleSetFailure(errorText)) {
          const outcome = this.healRuleSet('kernel rejected rule-provider');
          if (outcome === 'restored') {
            throw new Error(`${errorText}\n已回滚到上一份可用去广告规则集，再点一次连接即可。`);
          }
          if (outcome === 'quarantined') {
            throw new Error(`${errorText}\n已自动隔离损坏的去广告规则集，再点一次连接即可`
              + '（本次不带去广告规则；可在「设置 → 数据与规则」重新更新）。');
          }
        }
        if (errorText.indexOf('parse config') >= 0 || errorText.indexOf('unmarshal') >= 0) {
          if (this.restoreLastGoodConfig()) {
            throw new Error(`${errorText}\n已自动回滚到上一份可用配置，再点一次连接即可。`);
          }
        }
        throw new Error(errorText);
      } finally {
        this.endCoreStartWait(startWaitToken);
      }
      tReady = Date.now() - connectT0;
      this.confirmProfileApplied('tunnel');
      // 内核已经成功吃到这份配置（含 rule-provider）→ 当前规则集记为 last-good，
      // 供下次更新到坏文件时回滚（见 healRuleSet / snapshotRuleSetGood）。
      this.snapshotRuleSetGood();

      // ── 节点钉选：**必须**在 state=CONNECTED 之前完成（2026-10-19 稳定性回退）──
      //
      // 0.4.0 曾把这段改成「先上屏已连接、再 fire-and-forget 补钉选」，理由是省掉
      // PUT /proxies 的 100–500ms 内核往返。但 YAML 里开着 `store-selections: true`
      // （ClashConfigGenerator 的 experimental 段），内核冷启动会**恢复上次持久化的
      // 组选点**，而不是用配置里 unshift 到首位的目标节点。于是「已连接」上屏到钉选
      // 真正生效之间存在一个 100–500ms 的窗口，窗口内新建的连接走的是**上一次选过的
      // 节点**（可能已失效/已被用户换掉）—— 真机表现就是「连上了但代理不生效、公网
      // IP 查不到、个别用户整条链路不通」，且只在选点与上次不同时才复现。
      //
      // 现在的语义（与 0.3.3 一致，另加读回校验）：
      //   ① await 钉选 → ② 读回 PROXY 组 `now` 确认真的生效 → ③ 才置 CONNECTED。
      //
      // ⚠ 钉选失败**只 warn、不抛错**（严格对齐 0.3.3）：
      //   曾经考虑「钉选失败就抛错，别让连接假装成功」，但那会引入**新的失败面**：
      //   `generate()` 会把被丢弃的非法节点过滤掉（validNodes），此时 target 可能
      //   根本不在 PROXY 组里 → PUT 必然 400 → 用户从"能连但慢"变成"完全连不上"。
      //   用户的要求是「任何场景都不能出现启动代理不可用」，所以宁可保留 0.3.3 的
      //   宽松语义：钉选失败 = 内核按配置里 PROXY 组首个成员（=本次目标节点）走，
      //   这正是我们生成 YAML 时 unshift 保证的顺序。读回日志用于事后定位。
      // smart 组钉选已删除（R6，§5.4）：FlClash 固定上游无 smart 组注入，
      // 自动模式不再把出口钉到「自动选择」组，按用户所选精确名钉选。
      const startupGroupName: string = settings.proxyMode === 'global' ? 'GLOBAL' : built.ruleGroupName;
      const pinTargetName: string = effectiveName;
      // A provider-only profile can start with its own default group policy.
      // Explicit user picks must be confirmed through the actual group graph.
      // 只有「目标本来就是 profile 伪节点且没有被改名」时才跳过钉选。
      // 钉选阶段硬预算（2026-10-27 二次修）：任何一条兜底路径都不得把用户按在
      // 「正在连接」上爬几分钟。实测旧实现这里会空转 134s。
      const pinT0: number = Date.now();
      // 钉选阶段开始前再过一道事务门禁：用户可能刚刚停止/切了节点。
      if (!attempt.checkpoint(this.attempts.currentGeneration())
        || seq !== this.connectSeq || this.disconnectRequested) { return false; }
      const PIN_PHASE_BUDGET_MS: number = 12000;
      // ── 内核优先（2026-10-27 架构收口，用户报障定案）────────────────────
      // `profile.store-selected: true` 已开、设备 cache.db 也在 ⇒ 内核**本来就把每个
      // 组的当前选择持久化了**。旧实现却每次冷启动拿 `settings.preferredNodeName`
      // 去覆盖它：换机场后那个名字属于旧订阅（真机 `新加坡01aws`）→ 覆盖必然失败 →
      // 134s 空转 →「节点选择未生效」。现在按 FlClash 口径，优先级：
      //   ① 用户偏好**严格命中**主组叶子成员 → 钉它（保留用户意图）；
      //   ② 主组 `now` 是合法叶子 → **直接采用，不 PUT**（这就是上次的真实出口）；
      //   ③ 都不成立 → 才走 resolvePinTarget（地区自愈）/ 内核叶子兜底。
      const kernelSel: KernelGroupSelection | null =
        await this.api.readKernelSelection(startupGroupName);
      const selectionCurrent = (): boolean => attempt.checkpoint(this.attempts.currentGeneration())
        && seq === this.connectSeq && !this.disconnectRequested;
      // Restore inner selectors before applying the current explicit intent.
      // Replaying them after a global leaf pin can restore a conflicting parent.
      // smart 组钉选已删除（R6/§5.4）：这里不再有 pinSmartGroup 前置条件。
      {
        await CoreCatalogService.restoreGroupSelections(this.api, attempt.profileId,
          settings.proxyGroupSelections, selectionCurrent);
      }
      if (!selectionCurrent()) { return false; }
      // 用户意图是否**真的落在本次配置里**（精确/归一化命中，见 RuntimeConfigResult.pinMatched）。
      // 地区自愈 / 组内首叶子都是替身，不算意图落地。
      // 2026-10-28 用户报障定案：未连接时在同一订阅里改选节点，连上却用回「切订阅时
      // 第一个选的节点」—— 根因就是这里：旧代码**逐字节**比较内核成员名，差一个 emoji
      // 就判 userPickValid=false，于是走进「认内核旧出口」分支，把用户刚选的节点抛了。
      const intentLive: boolean = built.pinMatched && target.name.length > 0;
      let userPickValid: boolean = false;
      // PUT 必须发**内核里的真实名字**（App 侧名字可能与内核对不上，差 emoji/空格）。
      let kernelPickName: string = '';
      if (kernelSel !== null) {
        kernelPickName = RuntimeConfigBuilder.kernelLeafFor(kernelSel.leafMembers,
          intentLive ? target.name : effectiveName);
        userPickValid = kernelPickName.length > 0;
      }
      let finalNodeName: string = effectiveName;
      let fallbackNode: ProxyNode | null = null;
      let pinned: boolean = false;
      const ruleTarget = startupGroupName.length === 0 && settings.proxyMode === 'rule' && built.smartGroupName.length === 0;
      if (ruleTarget) {
        finalNodeName = target.id.startsWith('profile:') ? effectiveName : target.name;
        pinned = await this.api.confirmRuleTarget(finalNodeName, selectionCurrent);
        if (!selectionCurrent()) { return false; }
        if (!pinned) { throw new Error(`节点选择未生效：${finalNodeName}，未能确认内核规则出口`); }
      }
      if (built.smartGroupName.length > 0) {
        pinned = await this.api.selectSmartInGroup(startupGroupName, built.smartGroupName, selectionCurrent,
          Math.max(0, PIN_PHASE_BUDGET_MS - (Date.now() - pinT0)));
        if (!selectionCurrent()) { return false; }
        if (!pinned) { throw new Error('智能选择未生效，请检查本订阅的节点或 provider 是否已加载'); }
        // selectSmartInGroup 已从同一份最终目录确认入口、未固定的组及真实候选。
        finalNodeName = built.smartGroupName;
        AppLogger.info(TAG, `smart selected: group="${built.smartGroupName}" parent="${startupGroupName}"`);
      }
      const explicitPick: boolean = settings.autoSelectMode !== AutoSelectModes.AUTO
        && !target.id.startsWith('profile:');
      const profileDefault: boolean = target.id.startsWith('profile:');
      if (!pinned && (explicitPick || profileDefault)) {
        // Static YAML cannot list provider leaves. Validate the actual requested
        // group/leaf in the running kernel, without substituting Direct or an old exit.
        const requestedName: string = profileDefault ? startupGroupName
          : (built.pinMatched ? effectiveName : target.name);
        pinned = await this.api.selectNodeInGroup(startupGroupName, requestedName, selectionCurrent,
          Math.max(0, PIN_PHASE_BUDGET_MS - (Date.now() - pinT0)));
        if (!selectionCurrent()) { return false; }
        if (!pinned) { throw new Error(`节点选择未生效：${target.name}，请检查订阅节点是否已加载`); }
        const confirmed = await this.api.readKernelSelection(startupGroupName);
        if (!selectionCurrent()) { return false; }
        if (confirmed === null || (!confirmed.nowIsLeaf && !confirmed.dynamic)) {
          throw new Error(`节点选择未生效：${target.name}，未能确认实际出口`);
        }
        finalNodeName = confirmed.now;
      }
      if (!pinned && userPickValid) {
        pinned = await this.api.selectNodeInGroup(startupGroupName, kernelPickName, selectionCurrent);
        if (pinned) { finalNodeName = kernelPickName; }
      }
      if (!pinned && (effectiveName === target.name && target.id.startsWith('profile:'))) {
        pinned = true;
      }
      // 显式钉选（本次配置里的目标节点）优先于内核旧状态：用户刚选的必须赢。
      if (!pinned && pinTargetName.length > 0) {
        pinned = await this.api.selectNodeInGroup(startupGroupName, pinTargetName, selectionCurrent);
        if (pinned) { finalNodeName = pinTargetName; }
      }
      // 只有**没有可用用户意图**时，才认内核既有出口（store-selected 持久化的上次选择）。
      // 有意图却因为名字差异落不下去时，诚实地用配置里的目标 + 日志，不得拿旧出口顶替。
      let adoptedByKernel: boolean = false;
      if (!pinned && !intentLive && kernelSel !== null && kernelSel.nowIsLeaf) {
        pinned = true;
        adoptedByKernel = true;
        finalNodeName = kernelSel.now;
        AppLogger.info(TAG, `pin adopted kernel selection: group="${kernelSel.group}" `
          + `now="${kernelSel.now}" (skipped PUT)`);
      }
      if (adoptedByKernel && target.name.length === 0) {
        // 没有任何用户偏好时才把内核出口记成偏好；有偏好却落不下去的场合必须保留
        // 用户选择，否则节点页的勾选会被默默改掉（用户会以为 App 在跟他抢控制权）。
        await this.selfHealPreferredNode(finalNodeName, tunnelProfile.nodes ?? [],
          target.subscriptionId);
      }
      // provider-only 订阅：文本里的组只有内部占位符，真实成员由内核 `use: provider`
      // 运行时注入，文本无法预知。此时按当前订阅的节点表逐个试钉（只限同一订阅，
      // 绝不跨订阅猜），成功即自愈偏好。
      const candidates: ProxyNode[] = target.subscriptionId.length > 0
        ? subs.nodesOf(target.subscriptionId) : tunnelProfile.nodes;
      if (!pinned && candidates.length > 0) {
        let attempted: number = 0;
        for (const cand of candidates) {
          if (attempted >= 8 || Date.now() - pinT0 >= PIN_PHASE_BUDGET_MS) { break; }
          if (cand.name.length === 0 || cand.name === pinTargetName
            || cand.name.startsWith('__') || cand.id.startsWith('profile:')
            || cand.server.length === 0
            || cand.name.includes('剩余') || cand.name.includes('到期')) {
            continue;
          }
          attempted++;
          if (await this.api.selectNodeInGroup(startupGroupName, cand.name, selectionCurrent)) {
            pinned = true;
            finalNodeName = cand.name;
            fallbackNode = cand;
            break;
          }
        }
        if (pinned && fallbackNode !== null) {
          AppLogger.warn(TAG, `pin "${pinTargetName}" failed; auto-pinned "${finalNodeName}" `
            + `from current subscription instead`);
          this.lastNode = fallbackNode;
          this.lastNodeName = finalNodeName;
          // 只有用户本就没选（intentLive=false）时才把这枚兵子记成偏好；
          // 用户明确选了却钉不上，保留他的选择，下次刷新/重连再试（不默默改勾选）。
          if (!intentLive) {
            try {
              await SettingsService.patchSettings((p: AppSettings): void => {
                p.preferredNodeId = fallbackNode !== null ? fallbackNode.id : '';
                p.preferredNodeName = finalNodeName;
                p.preferredNodeSubscriptionId = fallbackNode !== null
                  ? fallbackNode.subscriptionId : target.subscriptionId;
                p.preferredNodeNamesBySubscription = AppSettings.rememberPreferredNodeName(
                  p.preferredNodeNamesBySubscription,
                  fallbackNode !== null ? fallbackNode.subscriptionId : target.subscriptionId,
                  finalNodeName);
              });
            } catch (e) {
              AppLogger.warn(TAG, `self-heal fallback node failed: ${AppLogger.errText(e)}`);
            }
          }
        }
      }
      if (!pinned && Date.now() - pinT0 < PIN_PHASE_BUDGET_MS) {
        AppLogger.warn(TAG, `pin failed for ${pinTargetName}; retrying before fail-fast`);
        const retryDelays: number[] = [500, 1000, 1500];
        for (const delayMs of retryDelays) {
          if (Date.now() - pinT0 >= PIN_PHASE_BUDGET_MS) { break; }
          await new Promise<void>((resolve) => setTimeout((): void => resolve(), delayMs));
          if (await this.api.selectNodeInGroup(startupGroupName, pinTargetName, selectionCurrent)) {
            pinned = true;
            break;
          }
        }
      }

      if (!pinned && Date.now() - pinT0 < PIN_PHASE_BUDGET_MS) {
        // ── 冷启动竞态容错（2026-10-27 二次修，真机实测 21:08:52→21:10:37）──────
        // 旧实现拿 **App 侧节点表**逐个试钉：换机场/机场改名后那份表全是**旧订阅的
        // 名字**，每个候选还要吃满 3s 收敛窗口 —— 实测 47 个候选 ≈ 134s 静默空转，
        // 用户看到的就是「一直正在连接」，最后才报「节点选择未生效」。
        // 现在只走两条快路，整段受 PIN_PHASE_BUDGET_MS 约束，且逐次可追：
        //   ① 最终 YAML 认定的节点（buildRuntimeConfig 已按地区关键词自愈过）；
        //   ② 内核 /proxies 里该策略组真实存在的第一个叶子节点（唯一事实源）。
        const yamlFirst: string = built.effectiveNodeName ?? '';
        if (yamlFirst.length > 0 && yamlFirst !== pinTargetName
          && Date.now() - pinT0 < PIN_PHASE_BUDGET_MS) {
          if (await this.api.selectNodeInGroup(startupGroupName, yamlFirst, selectionCurrent)) {
            pinned = true;
            finalNodeName = yamlFirst;
            AppLogger.warn(TAG, `pin fallback: yaml-first "${yamlFirst}" accepted`);
          }
        }
        if (!pinned && Date.now() - pinT0 < PIN_PHASE_BUDGET_MS) {
          const kernelPick: string | null = await this.api.selectLeafFromKernelGroup(startupGroupName);
          if (kernelPick !== null) {
            pinned = true;
            finalNodeName = kernelPick;
            AppLogger.warn(TAG, `pin fallback: kernel pick "${kernelPick}" accepted`);
          }
        }
        if (pinned) {
          // 落到的节点与用户偏好不一致时必须自愈偏好，否则下次冷启动再踩同一个死名字。
          await this.selfHealPreferredNode(finalNodeName, tunnelProfile.nodes ?? [],
            target.subscriptionId);
        } else {
          AppLogger.warn(TAG, `pin fallback exhausted in ${Date.now() - pinT0}ms `
            + `(node="${pinTargetName}" group="${startupGroupName}")`);
        }
      }

      if (!pinned) {
        // 最后一道闸（唯一判定点）：链路其实已经可用时**绝不能**判失败。
        // 重新问一次内核 —— 只要放弃钉选的这段时间里内核已落到某个叶子节点，
        // 就认它并把偏好回写成内核真相；否则才 fail-fast（b9.no-fake-success 契约）。
        const recheck: KernelGroupSelection | null =
          await this.api.readKernelSelection(startupGroupName);
        if (recheck !== null && recheck.nowIsLeaf) {
          pinned = true;
          adoptedByKernel = true;
          finalNodeName = recheck.now;
          AppLogger.warn(TAG, `pin "${pinTargetName}" gave up but kernel already routes via `
            + `"${recheck.now}" (group="${recheck.group}"); adopting it`);
          await this.selfHealPreferredNode(finalNodeName, tunnelProfile.nodes ?? [],
            target.subscriptionId);
        } else {
          AppLogger.error(TAG, `pin failed for "${pinTargetName}" `
            + `(group="${startupGroupName}" elapsed=${Date.now() - pinT0}ms)`);
          throw new Error(`节点选择未生效：${pinTargetName}，未将本次连接标记为成功`);
        }
      }

      // A panel member may itself be a strategy group. Restore its scoped selector
      // choice after legacy leaf pinning, so reconnect cannot silently replace it.
      if (!ruleTarget && !explicitPick && settings.autoSelectMode !== AutoSelectModes.AUTO) {
        const restored = await CoreCatalogService.restoreGroupSelections(this.api, attempt.profileId,
          settings.proxyGroupSelections, (): boolean =>
            attempt.checkpoint(this.attempts.currentGeneration()) && seq === this.connectSeq
              && !this.disconnectRequested);
        if (restored > 0) {
          const selection = await this.api.readKernelSelection(startupGroupName);
          if (selection !== null && selection.now.length > 0) {
            finalNodeName = selection.now;
            adoptedByKernel = true;
          }
        }
      }

      // ── 单一事实源：本次连接目标（组 + 节点 + 来源）──────────────────────
      // 之后 UI/日志/快照一律读它，不再各自维护「显示节点」与「连接节点」两套状态。
      // 2026-10-27：节点名来自内核回读收敛（finalNodeName），来源用枚举，
      // 并带上 profileRevision + generation —— 迟到的旧事务写回可被直接丢弃。
      const chosenSource: ConnectionTargetSource = built.smartGroupName.length > 0 ? ConnectionTargetSource.AUTO
        : (adoptedByKernel ? ConnectionTargetSource.KERNEL
          : (finalNodeName === target.name ? ConnectionTargetSource.USER : ConnectionTargetSource.YAML));
      this.kernelSelection.set(new ConnectionTarget(startupGroupName, finalNodeName,
        chosenSource, attempt.profileId, Date.now(),
        this.pendingProfileRevision, attempt.generation));
      ConnectionEvents.emit(ConnEvent.exit(startupGroupName, finalNodeName));
      AppLogger.info(TAG, `connection target: ${this.kernelSelection.label()} `
        + `source=${chosenSource} ${attempt.label()}`);

      // 提交前的最后一道事务门禁：任何旧事务/用户停止都在这里出局。
      if (!attempt.checkpoint(this.attempts.currentGeneration()) || seq !== this.connectSeq
        || this.disconnectRequested) {
        await this.disconnectInternal(intentGeneration, this.automaticRecoveryActive);
        return false; // 已被更新的连接请求/用户停止取代
      }

      // 连接成功事件会同步通知数据页；必须先把 App HTTP 请求接入 mixed-port 并探测就绪，
      // 否则订阅方在事件回调里立刻查询出口 IP 时，usingProxy 会是 false，绕过代理。
      if (built.leakProtectionGroupName.length > 0) {
        await this.syncLeakProtectionExit(built.leakProtectionGroupName, finalNodeName, selectionCurrent);
      }
      await this.activateAppHttpProxy('connect');
      if (!await this.isCurrentSession(intentGeneration) || !attempt.checkpoint(this.attempts.currentGeneration())
        || seq !== this.connectSeq || this.disconnectRequested) {
        await this.disconnectInternal(intentGeneration, this.automaticRecoveryActive);
        return false;
      }
      this.runtimeProxyMode = settings.proxyMode;
      this.startedAt = Date.now();
      this.leakProtectionGroupName = built.leakProtectionGroupName;
      this.lastSmartGroupName = built.smartGroupName ?? '';
      this.recoveryAttempts = 0;
      this.automaticRecoveryActive = false;
      this.clearStartError(false); // 连接成功，清掉启动标记文件（保留扩展刚发布的权威状态 vpn_status.json）
      // 内核已接受本次配置 ⇒ 才把暂存文件提升为**正式配置**（2026-10-22 冷启动口径）：
      // 写 `${configPath}.tmp` 再 rename（同目录 rename 原子），任何时刻磁盘上都有一份完整文件；
      // 拒载路径从来不走到这里 ⇒ 正式配置保持上一份能用的字节。
      this.acceptStagedConfig(stagedConfigPath, configPath, preparedConfig);
      // 本次配置已被内核接受并真的连上 → 留作 last-good，供未来拒载时回滚。
      this.snapshotLastGoodConfig(preparedConfig);
      this.syncPromotedStartParams(stagedConfigPath, appRouting.mode, appRouting.needsReview, packagesJson);
      // 重连成功 → 取消挂起的退避定时器并复位尝试计数（禁止重连风暴）
      this.reconnectManager().resetAttempts();
      this.reconnectManager().cancel('connected');
      // 连接快照先升格为 connected 再对外置 CONNECTED 与启监控，避免首轮监控读到旧 phase=connecting。
      // 同代写入：期间若用户已推进新代次（又点了断开或连接）则放弃写入 —— 绝不用旧结果覆盖更新的用户意图。
      const committed = await this.updateSessionSnapshot(intentGeneration, true, 'connected',
        finalNodeName, this.startedAt);
      if (!committed) {
        AppLogger.warn(TAG, 'session generation moved on during connect; snapshot not overwritten');
      }
      if (!await this.isCurrentSession(intentGeneration) || !attempt.checkpoint(this.attempts.currentGeneration())
        || seq !== this.connectSeq || this.disconnectRequested) {
        await this.disconnectInternal(intentGeneration, this.automaticRecoveryActive);
        return false;
      }
      TaskProgressUpdater.setSessionStartedAt(this.startedAt);
      this.setState(ConnState.CONNECTED);
      attempt.complete();
      this.startMonitors();
      this.notify();
      AppLogger.info(TAG, `connect timing: prep=${tPrep}ms prelaunch=${tPrelaunch}ms`
        + ` launch=${tLaunch}ms ready=${tReady}ms pinned=${Date.now() - connectT0}ms`
        + ` total=${Date.now() - connectT0}ms`);
      // 集成点③：连接成功 → 复位该节点连续失败统计（复用 NodeSortPersistence 记录结构）
      await this.recordNodeSuccess(finalNodeName);
      if (seq !== this.connectSeq || this.disconnectRequested) {
        await this.disconnectInternal(intentGeneration, this.automaticRecoveryActive);
        return false;
      }
      // 通知权限**每次连接都复核**（用户可能刚在系统设置里打开/关闭；只在未授予
      // 且本进程还没弹过时才弹一次系统框）。复核通过后立即补发首帧。
      // 旧行为是「先 cancel 掉 id-1001，再等 1s 流量轮询重建」——轮询未跑起来
      // （监控启动失败 / 进程被冻结）时通知栏就只剩系统长时任务卡：没有速率、
      // 没有运行时长（2026-10-30 用户反馈「很多用户只有一条通知」的根因之一）。
      TunBoxNotifier.ensurePermission(this.context).then((granted: boolean): void => {
        if (!granted) {
          // 通知不可用：不补帧（发了也是 1600004），等用户开通后下次连接恢复
          AppLogger.warn(TAG, 'notification unavailable; speed card not published on connect');
          return;
        }
        TaskProgressUpdater.updateLive(this.notifyNodeText(finalNodeName),
          '↓ 0 B/s  ↑ 0 B/s', this.connDurationText(), true);
      }).catch((e: Object): void => {
        AppLogger.warn(TAG, `ensure notification permission failed: ${AppLogger.errText(e)}`);
      });
      this.notify();
      AppLogger.info(TAG, `connected to node ${finalNodeName}`);
      // 隧道就绪时 App HTTP 代理已在 CONNECTED 事件发出前挂好（见上方），
      // 避免 IP 查询先于 apply() 启动而从物理网卡直连。
      // P0-2 订阅自救：连接成功 → 隧道已可用（拉订阅天然走 VPN 出网），
      // 把此前网络性拉取失败（被阻断面板）的订阅自动补拉一次。只记日志不弹 UI：
      // 这是无感修复，失败也不影响本次连接结果（advice 已在原失败时提示过用户）。
      this.retryPendingSubscriptionFetches(subs);
      if (!geoipReady) {
        // 后台补齐 geoip.metadb（多镜像）, 下次连接即可启用 GEOIP 直连规则
        this.downloadGeoipInBackground(settings.assetSource);
      }
      return true;
    } catch (e) {
      const errorMessage = AppLogger.errText(e);
      try {
        await this.disconnectInternal(intentGeneration, this.automaticRecoveryActive);
      } catch (cleanupError) {
        AppLogger.warn(TAG, `connect rollback failed: ${AppLogger.errText(cleanupError)}`);
      }
      if (seq !== this.connectSeq || this.disconnectRequested) { return false; }
      this.setState(this.automaticRecoveryActive ? ConnState.RECOVERING : ConnState.DISCONNECTED);
      this.startedAt = 0;
      TaskProgressUpdater.setSessionStartedAt(0);
      this.ipv6Active = false;
      this.traffic = { uploadBytes: 0, downloadBytes: 0, uploadSpeed: 0, downloadSpeed: 0 };
      this.api.resetTrafficBaseline();
      this.api.setEndpoint(this.apiPort, '');
      this.lastError = errorMessage;
      this.notify();
      AppLogger.error(TAG, `connect failed: ${errorMessage}`);
      // 本地控制链路失败由既有连接恢复预算处理，不计入节点质量，也不触发换节点。
      if (controllerStartupFailed) { return false; }
      // 集成点③：连接失败 → 累加节点连续失败统计（复用 NodeSortPersistence 记录结构）
      // want 丢参 / start 被系统竞态吞没 / 内核启动期联网下载阻塞均属拉起环节系统问题
      // （与节点质量无关），不惩罚节点 —— 否则会把可用节点误标失败并触发无谓换节点。
      // 配置校验未通过同理：**换节点也救不了**（同一份订阅生成的配置一样坏），
      // 所以既不记节点失败，也不做健康自检/换节点 —— 否则会拿着同一份坏配置反复重连。
      const configRejected = errorMessage.indexOf('配置校验未通过') >= 0;
      if (!configRejected &&
        errorMessage.indexOf('应用分流参数缺失或冲突') < 0 &&
        errorMessage.indexOf('VPN 扩展进程未接收本次拉起') < 0 &&
        errorMessage.indexOf('内核启动超时') < 0) {
        await this.recordNodeFailure(this.lastNodeName);
      }
      this.failedConnectSeq = seq;
      return false;
    }
  }

  /**
   * 把「这次实际钉上的节点」写回偏好，避免下次冷启动继续拿旧名字撞墙
   * （2026-10-27 二次修：换机场后 preferredNodeName 是旧订阅的 `新加坡01aws`，
   *  最终 YAML 里只有 `🇸🇬新加坡•移联01` —— 不自愈就会永久复现「节点选择未生效」）。
   */
  private async selfHealPreferredNode(nodeName: string, nodes: ProxyNode[],
    fallbackSubId: string): Promise<void> {
    const service = SubscriptionService.instance();
    let matched: ProxyNode | null = null;
    for (const n of nodes) {
      if (n.name === nodeName) { matched = n; break; }
    }
    if (matched === null) {
      // 节点表没带全（例如内核回报了别的订阅里的出口）时按名再查一次。
      // 先按「当前 profile」作用域查找，避免把别家订阅的同名节点当成本次偏好。
      const scoped = service.resolveUserPreference('', nodeName);
      matched = scoped !== null ? scoped : service.nodeByNameCurrent(nodeName);
    }
    this.lastNode = matched;
    this.lastNodeName = nodeName;
    const subId: string = matched !== null ? matched.subscriptionId
      : (fallbackSubId.length > 0 ? fallbackSubId : ProfileRepository.currentId());
    try {
      await SettingsService.patchSettings((p: AppSettings): void => {
        // A strategy's changing live exit is display state, not a new manual
        // intent. Flattening the saved group here would pin one leaf next boot.
        if (p.autoSelectMode === AutoSelectModes.MANUAL && p.preferredNodeSubscriptionId === subId
          && service.groupsOf(subId).some((group: ProxyGroup): boolean => group.name === p.preferredNodeName)) { return; }
        // 2026-10-27 真机回归修复：matched=null 时**不得清空 preferredNodeId**。
        // id 只是快速索引，名称才是跨刷新稳定锚；清空 id 会让节点页的
        // 「已选」复选框变空，而内核实际仍走该节点（用户看到的就是“没勾选却连着它”）。
        if (matched !== null) {
          p.preferredNodeId = matched.id;
        }
        p.preferredNodeName = nodeName;
        if (subId.length > 0) {
          p.preferredNodeSubscriptionId = subId;
          p.preferredNodeNamesBySubscription = AppSettings.rememberPreferredNodeName(
            p.preferredNodeNamesBySubscription, subId, nodeName);
        }
      });
    } catch (e) {
      AppLogger.warn(TAG, `self-heal preferred node failed: ${AppLogger.errText(e)}`);
    }
  }

  /**
   * P0-2 订阅自救：连接成功后补拉此前网络性失败的订阅（fire-and-forget）。
   *
   * 只取 SubscriptionService.pendingNetworkRetry 中仍在 TTL 内的 id，
   * 走既有 refreshSubscription（304/ETag/诊断语义零改动），结果只写日志。
   * 延迟 3s 启动：给 readiness 轮询/流量监控留出稳定的隧道建立窗口，
   * 避免与首包探测抢带宽造成误判。
   */
  private retryPendingSubscriptionFetches(subs: SubscriptionService): void {
    setTimeout((): void => {
      try {
        const ids = subs.takePendingNetworkRetries();
        if (ids.length === 0) {
          return;
        }
        AppLogger.info(TAG, `subscription self-heal after connect: ${ids.length} pending`);
        for (const id of ids) {
          subs.refreshSubscription(id)
            .then((result): void => {
              AppLogger.info(TAG, `self-heal refresh ${id}: status=${result.status} `
                + `nodes=${result.nodeCount}`);
            })
            .catch((e: Object): void => {
              AppLogger.warn(TAG, `self-heal refresh ${id} failed: ${String(e)}`);
            });
        }
      } catch (e) {
        AppLogger.warn(TAG, `subscription self-heal error: ${String(e)}`);
      }
    }, 3000);
  }

  disconnect(preserveRestart: boolean = false): Promise<void> {
    this.requestDisconnect(preserveRestart);
    if (this.disconnectTask !== null) {
      return this.disconnectTask;
    }
    const task = this.lifecycleWrites.then((): Promise<void> => this.disconnectExclusive());
    this.lifecycleWrites = task.then((): void => {}, (): void => {});
    this.disconnectTask = task;
    const clear = (): void => {
      if (this.disconnectTask === task) {
        this.disconnectTask = null;
      }
    };
    task.then(clear, clear);
    return task;
  }

  private async disconnectExclusive(): Promise<void> {
    // 2026-10-20 自动断开整改：修复期重连（repairReconnect）里的"断开"只是
    // 重建隧道的一步，不该把 UI 落成"已断开"——那会让用户以为掉线，卡片也会在
    // 重连窗口里闪断。修复全程保持 RECOVERING。
    // 2026-10-27：改走 setState（唯一写入口），否则订阅方收不到事件，UI 会滞后。
    this.setState(this.inRepairConnect ? ConnState.RECOVERING : ConnState.DISCONNECTING);
    await this.disconnectInternal();
    this.setState(this.inRepairConnect ? ConnState.RECOVERING : ConnState.DISCONNECTED);
    this.startedAt = 0;
    TaskProgressUpdater.setSessionStartedAt(0);
    this.traffic = { uploadBytes: 0, downloadBytes: 0, uploadSpeed: 0, downloadSpeed: 0 };
    this.api.resetTrafficBaseline();
    this.disconnectRequested = false;
    this.notify();
    AppLogger.info(TAG, this.inRepairConnect ? 'repair-disconnected (kept RECOVERING)' : 'disconnected');
  }

  private readonly geoAssets: GeoAssetManager = new GeoAssetManager();

  private readonly assetTransport: AssetDownloadFn = (mirrors: AssetMirror[], destPath: string,
    minSize: number, validate: (buf: ArrayBuffer) => boolean, source: string,
    what: string): Promise<boolean> => this.downloadAsset(mirrors, destPath, minSize, validate, source, what);

  private async downloadAsset(mirrors: AssetMirror[], destPath: string, minSize: number,
    validate: (buf: ArrayBuffer) => boolean, source: string, what: string): Promise<boolean> {
    return GeoAssetManager.downloadAsset(mirrors, destPath, minSize, validate, source, what);
  }

  private async downloadGeoipAsset(source: string): Promise<boolean> {
    return this.geoAssets.downloadGeoipAsset(this.context, source, this.assetTransport);
  }

  private downloadGeoipInBackground(source: string = 'auto'): void {
    this.downloadGeoipAsset(source).then((ok: boolean): void => {
      if (!ok) {
        AppLogger.warn(TAG, 'geoip.metadb download failed from all mirrors; will retry on next connect');
      }
    }).catch((e: Object): void => {
      AppLogger.warn(TAG, `geoip download task error: ${e}`);
    });
  }

  private isGeoipReady(): boolean {
    return GeoAssetManager.isGeoipReady(this.context);
  }

  private isRuleProviderReady(): boolean {
    return GeoAssetManager.isRuleProviderReady(this.context);
  }

  private seedRuleSetFromRawfile(): boolean {
    return GeoAssetManager.seedRuleSetFromRawfile(this.context);
  }

  private looksLikeRuleSetFailure(errorText: string): boolean {
    return GeoAssetManager.looksLikeRuleSetFailure(this.context, errorText);
  }

  private ruleSetFileExists(): boolean {
    return GeoAssetManager.ruleSetFileExists(this.context);
  }

  private ruleSetFileOk(): boolean {
    return GeoAssetManager.ruleSetFileOk(this.context);
  }

  private healRuleSet(reason: string): string {
    return GeoAssetManager.healRuleSet(this.context, reason);
  }

  private snapshotRuleSetGood(): void {
    GeoAssetManager.snapshotRuleSetGood(this.context);
  }

  geoAssetStatuses(): GeoAssetStatus[] {
    return GeoAssetManager.geoAssetStatuses(this.context);
  }

  /**
   * 手动更新 geo 资产（设置页触发，可等待）。
   * @returns '' = 成功；非空 = 用户可读的失败原因
   */
  async refreshGeoAsset(id: string, source: string): Promise<string> {
    if (this.context === null) {
      return '应用尚未初始化完成';
    }
    const seq = this.connectSeq;
    const generation = this.sessionGeneration;
    let ok = false;
    if (id === 'geoip') {
      ok = await this.downloadGeoipAsset(source);
    } else if (id === 'ruleset') {
      ok = await this.downloadRuleProviderAsset(source);
    } else {
      return '未知的数据项';
    }
    if (ok && id === 'ruleset' && this.isRuleSessionCurrent(seq, generation)) {
      await this.applyRulesChanged('ruleset-updated');
    }
    return ok ? '' : '全部下载源均失败，请稍后重试或切换下载源';
  }

  /**
   * 删除可按需重下的资产（去广告规则集）。
   * @returns '' = 成功；非空 = 用户可读的失败原因
   */
  deleteGeoAsset(id: string): string {
    if (this.context === null) {
      return '应用尚未初始化完成';
    }
    try {
      if (id === 'ruleset') {
        GeoAssetManager.deleteRuleset(this.context);
        this.lastRuleProviderFileReady = false;
        AppLogger.info(TAG, 'ad-block ruleset deleted; next rules reload drops RULE-SET');
        return '';
      }
      return '该数据项不支持删除（删掉会导致内核无法启动）';
    } catch (e) {
      return `删除失败：${AppLogger.errText(e)}`;
    }
  }

  private async downloadRuleProviderAsset(source: string): Promise<boolean> {
    return this.geoAssets.downloadRuleProviderAsset(this.context, source, this.assetTransport);
  }

  /**
   * 真实断开（拆隧道 + 清工件 + 落盘"用户已断开"）。
   *
   * @param expectedGeneration >0 时仅回收本次启动，最新会话接管后只收敛本地状态。
   */
  private async disconnectInternal(expectedGeneration: number = 0, preserveIntent: boolean = false): Promise<void> {
    const retiredGeneration = expectedGeneration > 0 ? expectedGeneration : this.sessionGeneration;
    const ownsTunnel = preserveIntent && expectedGeneration > 0
      ? await this.updateSessionSnapshot(expectedGeneration, true, 'recovering', this.lastNodeName, 0)
      : await this.clearSessionIntent(expectedGeneration);
    if (!ownsTunnel) {
      this.reconcileExternalStop('startup-cleanup-superseded');
      return;
    }
    const teardownGeneration = this.sessionGeneration;
    this.invalidateStateProbeCache();
    this.stopMonitors();
    TaskProgressUpdater.setSessionStartedAt(0);
    // 隧道要没了：立刻撤销 App 级 HTTP 代理，否则后续请求全打到空端口
    AppProxyRoute.clear();
    // 测速内核与真实隧道互斥：断开/回滚路径一并回收单航班状态机（含配置清理）
    if (this.testCoreFlight !== null) {
      try {
        await this.testCoreFlight.stop();
      } catch (e) {
        AppLogger.warn(TAG, `test core stop during disconnect failed: ${AppLogger.errText(e)}`);
      }
    }
    // 内核一停，它的累计计数器就没了：先把当前增量补记并落盘，否则这段流量永久丢失。
    this.flushTrafficAccounting();
    try {
      await coreBridge.stopCore();
    } catch (e) {
      AppLogger.warn(TAG, `stopCore error: ${e}`);
    }
    if (this.context === null) { return; }
    if (expectedGeneration > 0 && !await this.isCurrentSession(teardownGeneration, false)) {
      this.reconcileExternalStop('startup-cleanup-superseded');
      return;
    }
    try {
      const want: Want = {
        bundleName: 'com.tunbox.client',
        abilityName: 'VpnExtensionAbility'
      };
      await vpnExtension.stopVpnExtensionAbility(want);
    } catch (e) {
      AppLogger.warn(TAG, `stopVpnExtensionAbility error: ${e}`);
    }
    if (expectedGeneration > 0 && !await this.isCurrentSession(teardownGeneration, false)) {
      this.reconcileExternalStop('startup-cleanup-superseded');
      return;
    }
    // 立即清理心跳/启动标记文件: 否则断开后 15s 内心跳文件仍是"新鲜"的,
    // isTunnelAlive() 会把"已断开"误判为"还活着" —— 真机实证: 卡片连续
    // 开关两次后就再也启动不了(每次都被误判 alive 而走 disconnect 分支)。
    this.clearTunnelMarkers();
    // 凭据清理：主配置 + 测速配置（内含 API secret / 节点口令）随隧道一并删除。
    // 逐文件独立容错: 任一文件不存在或删除失败都不阻断其余文件。
    const removed = clearPrivateArtifacts(this.context.cacheDir, privateFs)
      .concat(removeTestConfigs(this.context.cacheDir));
    if (!preserveIntent) { removed.push(...removeTunnelSessionConfigs(this.context.cacheDir, retiredGeneration)); }
    this.apiSecret = '';
    AppLogger.info(TAG, `runtime artifacts cleared: ${removed.join(',')}`);
  }

  private clearTunnelMarkers(): void {
    this.invalidateStateProbeCache();
    if (this.context === null) {
      return;
    }
    const dir = this.context.cacheDir;
    for (const f of [HEARTBEAT_FILE, HEARTBEAT_TMP_FILE, START_OK_FILE, START_ERROR_FILE]) {
      try {
        fs.unlinkSync(`${dir}/${f}`);
      } catch (e) {
        // 文件不存在属正常
      }
    }
  }

  /** 存活监控 + 流量轮询 + 常驻通知（对应 CoreLivenessMonitor / VpnTrafficTracker / NotificationUpdatePolicy） */
  private startMonitors(): void {
    this.stopMonitors();
    const generation = this.monitorGeneration;
    this.monitorTimer = UnifiedScheduler.every(() => {
      this.pollRuntimeLiveness(generation).catch((e: Error): void => {
        AppLogger.warn(TAG, `liveness probe failed: ${AppLogger.errText(e)}`);
      });
    }, CORE_LIVENESS_POLL_MS);
    this.trafficTimer = UnifiedScheduler.every(() => {
      if (this.trafficPollRunning || this.state !== ConnState.CONNECTED) {
        return;
      }
      if (this.appInBackground) {
        const bgNow = Date.now();
        if (this.lastBgTrafficPollAt > 0 && bgNow - this.lastBgTrafficPollAt < BG_TRAFFIC_POLL_INTERVAL_MS) {
          return;
        }
        this.lastBgTrafficPollAt = bgNow;
      }
      this.trafficPollRunning = true;
      const seq = this.connectSeq;
      this.api.traffic().then((t: TrafficSnapshot | null) => {
        if (!this.isCurrentMonitor(generation, seq) || this.observingExtensionRecovery) { return; }
        if (t !== null) {
          this.trafficConsecutiveFailures = 0;
          this.verifiedTrafficFailures = 0;
          this.traffic = t;
          // 只有成功样本才推进累计基线；失败时保留上次值，供记账跨进程/跨后台对齐
          this.coreTotalUp = t.uploadBytes;
          this.coreTotalDown = t.downloadBytes;
        } else {
          this.noteTrafficFailure(generation);
          // 探测失败：保留总量、只把速率清零（卡片不跳 0，记账不受影响）
          this.traffic = {
            uploadBytes: this.traffic.uploadBytes,
            downloadBytes: this.traffic.downloadBytes,
            uploadSpeed: 0,
            downloadSpeed: 0
          };
        }
        const snap: TrafficSnapshot = this.traffic;
        ConnectionEvents.emit(ConnEvent.traffic(snap.uploadSpeed, snap.downloadSpeed,
          snap.uploadBytes, snap.downloadBytes));
        if (this.state === ConnState.CONNECTED) {
          this.exitPollTick++;
          if (this.exitPollTick % 5 === 0) {
            this.refreshExitFromKernel().catch((e: Error): void => {
              AppLogger.warn(TAG, `exit poll failed: ${AppLogger.errText(e)}`);
            });
          }
          TaskProgressUpdater.updateLive(
            this.notifyNodeText(this.lastNodeName.length > 0 ? this.lastNodeName : '已连接'),
            // 2026-10-19：实况通知单行宽度有限，速率串用紧凑写法（去掉多余空格），
            // 配合 TaskProgressUpdater 里「只放速率、不放时长」的改动，避免被截断。
            `↓${this.formatSpeed(snap.downloadSpeed)} ↑${this.formatSpeed(snap.uploadSpeed)}`,
            this.connDurationText());
        }
        this.notify();
      }, (e: Object): void => {
        if (this.isCurrentMonitor(generation, seq) && !this.observingExtensionRecovery) {
          this.noteTrafficFailure(generation);
          AppLogger.warn(TAG, `traffic poll failed: ${AppLogger.errText(e)}`);
        }
      }).catch((e: Object): void => {
        AppLogger.warn(TAG, `traffic update failed: ${AppLogger.errText(e)}`);
      }).finally(() => {
        if (generation === this.monitorGeneration) { this.trafficPollRunning = false; }
      });
    }, this.appInBackground ? BG_TRAFFIC_POLL_INTERVAL_MS : TRAFFIC_POLL_INTERVAL_MS);
  }

  private noteTrafficFailure(generation: number): void {
    this.trafficConsecutiveFailures++;
    if (this.trafficConsecutiveFailures === 2) {
      this.pollRuntimeLiveness(generation).catch((e: Error): void => {
        AppLogger.warn(TAG, `accelerated liveness probe failed: ${AppLogger.errText(e)}`);
      });
    }
  }

  private extensionRecoveryInProgress(view: ExtensionStatusView): boolean {
    const age = Date.now() - view.ts;
    return view.ok && view.phase === 'recovering' && age >= 0 && age <= CORE_RECOVERY_STUCK_MS;
  }

  private async probeMonitoredController(): Promise<boolean> {
    const pending = this.pendingControllerSnapshot;
    if (pending === null) { return await this.api.healthProbe(); }
    const ready = await this.restoreTunnelController(pending, true, false);
    if (ready && this.pendingControllerSnapshot === pending) { this.pendingControllerSnapshot = null; }
    return ready;
  }

  private monitoringRuntime(): boolean {
    return this.state === ConnState.CONNECTED
      || (this.state === ConnState.RECOVERING && this.observingExtensionRecovery);
  }

  /** 慢探针不得并发投票；旧监控/旧会话的晚到结果不得修复新会话。 */
  private async pollRuntimeLiveness(generation: number): Promise<void> {
    if (generation !== this.monitorGeneration || this.livenessPollRunning
      || !this.monitoringRuntime() || this.disconnectRequested) {
      return;
    }
    this.livenessPollRunning = true;
    const seq = this.connectSeq;
    try {
      let verdict = await this.probeLivenessAsync();
      if (!this.isCurrentMonitor(generation, seq)) { return; }
      let controllerAlive = false;
      if (verdict !== LivenessVerdict.ALIVE) {
        // 锁屏时进程心跳可能停更。控制接口可用或探测期间补写心跳都可消除疑点。
        controllerAlive = await this.probeMonitoredController();
        if (!this.isCurrentMonitor(generation, seq)) { return; }
        if (controllerAlive) {
          verdict = LivenessVerdict.ALIVE;
        } else {
          this.invalidateStateProbeCache();
          verdict = await this.probeLivenessAsync();
          if (!this.isCurrentMonitor(generation, seq)) { return; }
        }
      }
      if (verdict === LivenessVerdict.ALIVE) {
        this.resetCoreDeathConfirmation();
        const view = this.extensionStatus();
        const terminalExtPhase = view.ok && !view.coreAlive
          && (view.phase === 'failed' || view.phase === 'stopped');
        if (this.extensionRecoveryInProgress(view) && !controllerAlive) {
          this.resetCoreDownConfirmation();
          if (!view.coreAlive && !this.observingExtensionRecovery) {
            this.observingExtensionRecovery = true;
            this.setState(ConnState.RECOVERING);
          }
          return;
        }
        // 心跳只证明扩展在运行。连续的流量请求失败需独立验证，不能被正常心跳清零。
        const coreReportedDown = view.ok && !view.coreAlive;
        const trafficSuspect = this.trafficConsecutiveFailures >= 2
          && this.trafficConsecutiveFailures > this.verifiedTrafficFailures;
        if (!coreReportedDown && !trafficSuspect && !this.observingExtensionRecovery) {
          this.resetCoreDownConfirmation();
          return;
        }
        const coreApiAlive = controllerAlive || await this.probeMonitoredController();
        if (!this.isCurrentMonitor(generation, seq)) { return; }
        if (coreApiAlive) {
          this.resetCoreDownConfirmation();
          // 同一批失败已有控制接口正证据，等下一个失败样本再复核，避免每 3s 重查。
          this.verifiedTrafficFailures = this.trafficConsecutiveFailures;
          if (this.observingExtensionRecovery) {
            const active = await this.isCurrentSession(this.sessionGeneration);
            if (!this.isCurrentMonitor(generation, seq)) { return; }
            if (!active) {
              this.reconcileExternalStop('extension-recovery-session-ended');
              return;
            }
            if (!AppProxyRoute.isReady()) {
              await this.activateAppHttpProxy('extension-recovered');
              if (!this.isCurrentMonitor(generation, seq)) { return; }
              const stillActive = await this.isCurrentSession(this.sessionGeneration);
              if (!this.isCurrentMonitor(generation, seq)) { return; }
              if (!stillActive) {
                this.reconcileExternalStop('extension-recovery-route-session-ended');
                return;
              }
            }
            this.observingExtensionRecovery = false;
            this.setState(ConnState.CONNECTED);
          }
          return;
        }
        // 流量请求可能已在本次异步探测期间恢复。
        if (!coreReportedDown && !this.observingExtensionRecovery && this.trafficConsecutiveFailures < 2) {
          this.resetCoreDownConfirmation();
          return;
        }
        if (terminalExtPhase) {
          const snap = await SettingsService.loadSnapshot();
          if (!this.isCurrentMonitor(generation, seq)) { return; }
          if (!snap.desiredConnected || snap.phase === 'failed' || snap.phase === 'disconnected') {
            this.reconcileExternalStop(`extension-terminal-${view.phase}`,
              view.phase === 'failed' ? view.detail : '');
            return;
          }
        }
        const downNow = Date.now();
        if (this.coreDownStrikes > 0 && downNow - this.coreDownLastAt < CORE_LIVENESS_POLL_MS) {
          return;
        }
        if (this.coreDownStrikes === 0) { this.coreDownFirstAt = downNow; }
        this.coreDownLastAt = downNow;
        this.coreDownStrikes++;
        if (this.coreDownStrikes < CORE_DEATH_CONFIRMATIONS
          || downNow - this.coreDownFirstAt < CORE_DEATH_CONFIRM_MS) {
          AppLogger.warn(TAG, `extension alive but core down (${view.phase}); `
            + `strikes=${this.coreDownStrikes}/${CORE_DEATH_CONFIRMATIONS}`);
          return;
        }
        this.resetCoreDownConfirmation();
        if (!this.isCurrentMonitor(generation, seq)) {
          this.resetCoreDeathConfirmation();
          return;
        }
        if (!await this.isCurrentSession(this.sessionGeneration)) {
          if (!this.isCurrentMonitor(generation, seq)) {
            this.resetCoreDeathConfirmation();
            return;
          }
          this.reconcileExternalStop('blackhole-session-ended',
            view.ok && view.phase === 'failed' ? view.detail : '');
          return;
        }
        if (!this.isCurrentMonitor(generation, seq)) { return; }
        this.observingExtensionRecovery = false;
        this.setState(ConnState.RECOVERING);
        this.notify();
        AppLogger.warn(TAG, 'local controller unavailable after spaced checks; escalating to reconnect');
        this.handleCoreLoss();
        return;
      }
      this.resetCoreDownConfirmation();
      const now = Date.now();
      if (this.coreDeathStrikes > 0 && now - this.coreDeathLastAt < CORE_LIVENESS_POLL_MS) {
        return; // 解锁后的积压定时器不能在同一瞬间投满三票。
      }
      if (this.coreDeathStrikes === 0) { this.coreDeathFirstAt = now; }
      this.coreDeathLastAt = now;
      this.coreDeathStrikes++;
      if (this.coreDeathStrikes < CORE_DEATH_CONFIRMATIONS
        || now - this.coreDeathFirstAt < CORE_DEATH_CONFIRM_MS) {
        AppLogger.info(TAG, `runtime unconfirmed (${verdict}); `
          + `strikes=${this.coreDeathStrikes}/${CORE_DEATH_CONFIRMATIONS}`);
        return;
      }
      // 最后再核对持久化意图；用户或扩展进程可能已从另一进程停止/终止了 VPN。
      // 注意：此时已跨 6s 连续 3 次确认心跳与控制接口皆死，若持久化会话已结束或换代，
      // 必须同步将本进程状态收敛到 DISCONNECTED 并清理 AppProxyRoute，绝不可只清计数
      // 而让 UI 永远卡在「已连接 + 没网」的死循环。
      if (!this.isCurrentMonitor(generation, seq)) {
        this.resetCoreDeathConfirmation();
        return;
      }
      if (!await this.isCurrentSession(this.sessionGeneration)) {
        if (!this.isCurrentMonitor(generation, seq)) {
          this.resetCoreDeathConfirmation();
          return;
        }
        const extView = this.extensionStatus();
        this.reconcileExternalStop('liveness-session-ended',
          extView.ok && extView.phase === 'failed' ? extView.detail : '');
        return;
      }
      if (!this.isCurrentMonitor(generation, seq)) { return; }
      this.resetCoreDeathConfirmation();
      this.observingExtensionRecovery = false;
      this.setState(ConnState.RECOVERING);
      this.notify();
      AppLogger.warn(TAG, 'runtime unresponsive: lease and authenticated controller '
        + `failed ${CORE_DEATH_CONFIRMATIONS} spaced checks; escalating to health self-check`);
      this.handleCoreLoss();
    } finally {
      if (generation === this.monitorGeneration) { this.livenessPollRunning = false; }
    }
  }

  /**
   * 跨进程会话已终结（另一 Ability 断开、扩展终态失败或会话已换代且旧核已死）时的本地收敛：
   * 停监控、清 App HTTP 代理路由（防止 App 流量继续打向死端口导致“没网”）、推 DISCONNECTED 事件。
   * 不覆写持久化快照（writes=0），也不触发旧会话自动修复（losses=0）。
   */
  private reconcileExternalStop(reason: string, errorMessage: string = ''): void {
    this.stopMonitors();
    this.reconnectManager().cancel('external-stop');
    this.automaticRecoveryActive = false;
    AppProxyRoute.clear();
    if (typeof this.api.resetTrafficBaseline === 'function') {
      this.api.resetTrafficBaseline();
    }
    this.traffic = { uploadBytes: 0, downloadBytes: 0, uploadSpeed: 0, downloadSpeed: 0 };
    this.startedAt = 0;
    TaskProgressUpdater.setSessionStartedAt(0);
    if (errorMessage.length > 0) {
      this.lastError = errorMessage;
    }
    AppLogger.info(TAG, `reconciled local state to DISCONNECTED (${reason})`
      + (errorMessage.length > 0 ? `: ${errorMessage}` : ''));
    this.setState(ConnState.DISCONNECTED);
    this.notify();
  }

  private isCurrentMonitor(generation: number, seq: number): boolean {
    return generation === this.monitorGeneration && seq === this.connectSeq
      && this.monitoringRuntime() && !this.disconnectRequested;
  }

  private resetCoreDownConfirmation(): void {
    this.coreDownStrikes = 0;
    this.coreDownFirstAt = 0;
    this.coreDownLastAt = 0;
  }

  private resetCoreDeathConfirmation(): void {
    this.coreDeathStrikes = 0;
    this.coreDeathFirstAt = 0;
    this.coreDeathLastAt = 0;
  }

  private stopMonitors(): void {
    this.monitorGeneration++;
    this.livenessPollRunning = false;
    this.observingExtensionRecovery = false;
    this.pendingControllerSnapshot = null;
    this.trafficConsecutiveFailures = 0;
    this.verifiedTrafficFailures = 0;
    this.lastBgTrafficPollAt = 0;
    this.resetCoreDownConfirmation();
    this.resetCoreDeathConfirmation();
    if (this.monitorTimer >= 0) {
      UnifiedScheduler.clear(this.monitorTimer);
      this.monitorTimer = -1;
    }
    if (this.trafficTimer >= 0) {
      UnifiedScheduler.clear(this.trafficTimer);
      this.trafficTimer = -1;
    }
    this.trafficPollRunning = false;
  }

  async diagnostics(): Promise<AppDiagnostics> {
    const d = new AppDiagnostics();
    d.coreRunning = this.state === ConnState.CONNECTED;
    d.vpnActive = this.state === ConnState.CONNECTED;
    d.clashApiReachable = await this.api.healthProbe();
    d.clashApiPort = this.apiPort;
    d.startedAt = this.startedAt;
    d.uptimeSeconds = this.startedAt > 0 ? Math.floor((Date.now() - this.startedAt) / 1000) : 0;
    d.lastError = this.lastError;
    d.connectionState = String(this.state);
    d.currentNode = this.lastNodeName;
    d.uploadSpeed = this.traffic.uploadSpeed;
    d.downloadSpeed = this.traffic.downloadSpeed;
    d.uploadBytes = this.traffic.uploadBytes;
    d.downloadBytes = this.traffic.downloadBytes;
    return d;
  }

  formatSpeed(bytesPerSecond: number): string {
    return OrchestratorNetChecks.formatSpeed(bytesPerSecond);
  }

  private connDurationText(): string {
    return OrchestratorNetChecks.connDurationText(this.startedAt);
  }

  private notifyNodeText(name: string): string {
    return OrchestratorNetChecks.notifyNodeText(name);
  }

  formatBytes(total: number): string {
    return OrchestratorNetChecks.formatBytes(total);
  }
}

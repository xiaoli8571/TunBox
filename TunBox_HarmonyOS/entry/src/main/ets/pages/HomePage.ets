/** 首页。节点与延迟、地图与电源、实时速率、模式切换和订阅列表。 */
import { router, promptAction } from '@kit.ArkUI';
import { UnifiedScheduler } from '../commons/services/UnifiedScheduler';
import { ConnEvent, ConnEventKind, ConnListener } from '../commons/services/ConnectionEvents';
import { window } from '@kit.ArkUI';
import { TunBoxColors, TunBoxGeometry, TunBoxMotion, TunBoxPing } from '../theme/TunBoxTokens';
import { TunBoxTextColors } from '../theme/TextColors';
import { TopNavBar } from '../components/TopNavBar';
import { CelestialPowerOrb } from '../components/CelestialPowerOrb';
import { HeroWorldBackdrop } from '../components/HeroWorldBackdrop';
import { WorldMapData } from '../components/WorldMapData';
import { SubscriptionSection } from '../components/SubscriptionSection';
import lazy { TrafficStatsStore } from '../commons/services/TrafficStatsStore';
import { TabLifecycleBridge } from '../commons/utils/TabLifecycleBridge';
import { ConnectionOrchestrator, ConnState, ProxyModeApply } from '../commons/services/ConnectionOrchestrator';
import { SubscriptionService } from '../commons/services/SubscriptionService';
import { SettingsService } from '../commons/services/SettingsService';
import { NodeCountryPolicy, PublicIpService } from '../commons/services/PublicIpService';
import { PublicIpInfo, AppDiagnostics } from '../commons/models/PublicIpInfo';
import { AppSettings } from '../commons/models/AppSettings';
import { LatencyStoreBridge } from '../commons/services/LatencyStoreBridge';
import { LatencyContext, LatencyPolicy, LatencyRecord } from '../commons/services/LatencyState';
import { BackgroundLatencyService } from '../commons/services/BackgroundLatencyService';
import { ProfileRepository } from '../commons/tunbox/ProfileRepository';
import { CoreCatalogService } from '../commons/tunbox/CoreCatalogService';
import { ProxyPanelMembers } from '../commons/tunbox/ProxyPanelMembers';
import { NodeVerifyService } from '../commons/services/NodeVerifyService';
import { FormStateSync } from '../commons/services/FormStateSync';
import { UiGuardian } from '../commons/services/UiGuardian';
import { DiagnosticsSheet } from '../widgets/DiagnosticsSheet';
import { AppLogger } from '../commons/utils/AppLogger';
import { ThemeService } from '../theme/ThemeService';
import { ProxyNode } from '../commons/models/ProxyNode';
import { NodeProtocolPolicy, NodeSortSnapshot } from '../commons/services/NodeSortPersistence';

const TAG = 'HomePage';

@Component
export struct HomePage {
  @Prop wideLayout: boolean = false;
  /**
   * 节点切换版本号：主页订阅区块选完节点后自增，用来**立刻**刷新顶部卡片的节点名
   * （2026-10-28 用户报障：选完节点要等启动后才更新）。
   */
  @StorageLink('node_switch_revision') @Watch('onNodeSwitched') nodeSwitchRevision: number = 0;

  @StorageProp('subscription_revision') @Watch('onSubscriptionChanged') subscriptionRevision: number = 0;

  @State isConnected: boolean = false;
  @State isConnecting: boolean = false;
  /** 回到前台时先核验扩展和本地控制接口。 */
  @State connectionVerificationPending: boolean = false;
  @State recovering: boolean = false;
  /** 真实启动事务仍在准备或建连；不作为代理已就绪的依据。 */
  @State pendingStart: boolean = false;
  @State pendingStop: boolean = false;
  /** 页面准备阶段也必须可取消，避免订阅/节点查询晚到后重新启动。 */
  private startRequestSeq: number = 0;
  /**
   * 仅当存在订阅且节点表仍在刷新/补齐时显示「节点加载中…」；
   * 初始默认 false，避免全新安装无订阅时首页长时间停留在加载占位态（影响 AGC 启动加载完成时延）。
   */
  @State nodesLoading: boolean = false;
  /** 用户已在加载中点了启动：节点就绪后自动补一次连接（再点一次取消） */
  @State pendingConnectAfterNodes: boolean = false;
  private nodeWatchTimer: number = -1;
  @State errorMessage: string = '';
  /**
   * 内核启动偏慢时的一句说明（空 = 不显示）。来源唯一：orchestrator.startupHint()。
   * 订阅自带规则集时内核启动期要联网加载，可能几十秒 —— 不说出来用户会以为卡死。
   */
  @State startHint: string = '';
  @State publicIp: string = '';
  @State publicIpCountryCode: string = '';
  @State publicIpLocation: string = '';
  @State publicIpRefreshing: boolean = false;
  @State publicIpError: string = '';
  /** 驾驶舱实时轻遥测（完全由 ConnEvent / LatencyStoreBridge 推送，零额外定时器） */
  @State upSpeed: number = 0;
  @State downSpeed: number = 0;
  @State uptimeText: string = '';
  @State nodeLatency: LatencyRecord | null = null;
  @State latencyKey: string = '';
  @State pendingLatencyKey: string = '';
  private latencyProfile: string = '';
  private latencyRevision: string = '';
  private latencyGroup: string = '';
  private latencyConfig: number = -1;
  private sessionStartedAt: number = 0;
  /** 卡片内侧可用宽度，横竖屏按同一比例给地图和电源分配空间。 */
  @State heroWidth: number = 316;
  /**
   * 公网 IP 查询代次（2026-10-19 稳定性）。
   * 每次 refreshPublicIp 自增；回调只在「自己仍是最新一次」时写 UI。
   * 详见 refreshPublicIp 的注释 —— 这是 0.4.0「取不到公网 IP」的直接修复。
   */
  private ipQuerySeq: number = 0;
  /**
   * 自动重连后的出口 IP 补齐定时器（2026-10-28）。
   * 详见 schedulePublicIpRecover 的注释 —— 修「换订阅/换节点自动重连后 IP 不显示」。
   */
  private ipRecoverTimer: number = -1;
  private ipRecoverTries: number = 0;
  @State currentNodeName: string = '';
  @State showDiagnostics: boolean = false;
  @State diagData: AppDiagnostics | null = null;
  @State proxyMode: string = 'rule';
  private proxyModeRequest: number = 0;
  @StorageLink('theme_revision') themeRevision: number = 0;
  @StorageLink('public_ip_revision') @Watch('onPublicIpRevision') publicIpRevision: number = 0;
  @StorageLink('vpn_request_seq') @Watch('onVpnRequest') vpnRequestSeq: number = 0;
  private pageReady: boolean = false;
  private bootstrapTask: Promise<void> | null = null;
  private pageMounted: boolean = false;
  /** 宿主（MainPage）「重新展示」通知桥：替代 @Entry 页面的 onPageShow（见 TabLifecycleBridge） */
  shownBridge?: TabLifecycleBridge;
  private orchestrator: ConnectionOrchestrator = ConnectionOrchestrator.instance();
  private subs: SubscriptionService = SubscriptionService.instance();
  private settings: AppSettings = new AppSettings();
  private readonly connectionListener: () => void = (): void => {
    this.applyOrchestratorState();
    this.startHint = this.orchestrator.startupHint();
  };
  /** 类型化事件订阅（2026-10-27）：速率/出口/状态都走推送，页面不再自采样。 */
  private connEventsToken: number = -1;
  private readonly onConnEvent: ConnListener = (e: ConnEvent): void => {
    if (!this.pageMounted) { return; }
    if (e.kind === ConnEventKind.TRAFFIC) {
      if (!this.isConnected) { return; }
      AppStorage.setOrCreate('mini_conn_up', e.upSpeed);
      AppStorage.setOrCreate('mini_conn_down', e.downSpeed);
      this.upSpeed = e.upSpeed;
      this.downSpeed = e.downSpeed;
      if (this.sessionStartedAt <= 0 && this.orchestrator.startedAt > 0) {
        this.sessionStartedAt = this.orchestrator.startedAt;
      }
      if (this.sessionStartedAt > 0) {
        this.uptimeText = this.formatUptime(this.sessionStartedAt);
      }
      return;
    }
    if (e.kind === ConnEventKind.EXIT) {
      this.refreshDisplayNode();
      return;
    }
    // STATE：对齐整屏状态（含守护注册、miniBar、按钮态、会话起始时间）
    this.sessionStartedAt = e.state === ConnState.CONNECTED ? e.startedAt : 0;
    this.uptimeText = this.sessionStartedAt > 0 ? this.formatUptime(this.sessionStartedAt) : '';
    this.applyOrchestratorState();
  };
  private listenerBound: boolean = false;
  private latencyBound: boolean = false;
  private readonly latencyListener: () => void = (): void => {
    if (this.pageMounted) {
      this.syncNodeLatency();
    }
  };
  /** 节点集变化监听（稳定引用，便于 aboutToDisappear 退订）。 */
  private readonly nodeSetListener: (reason: string) => void = (reason: string): void => {
    if (this.pageMounted && this.hasUsableNodes()) {
      this.onNodesBecameReady();
    }
  };

  aboutToAppear(): void {
    this.pageMounted = true;
    // 连接状态监听先于磁盘初始化绑定，避免恢复 UI 的异步窗口丢失状态变化。
    if (!this.listenerBound) {
      this.listenerBound = true;
      this.orchestrator.addListener(this.connectionListener);
      this.connEventsToken = this.orchestrator.subscribeConnEvents(this.onConnEvent);
    }
    if (!this.latencyBound) {
      this.latencyBound = true;
      LatencyStoreBridge.addListener(this.latencyListener);
    }
    if (this.shownBridge !== undefined) {
      this.shownBridge.setShowHandler((): void => { this.refreshForShown(); });
    }
    this.bootstrap();
  }

  /** 宿主通知的「重新展示」：已初始化时仅刷新轻量运行态。 */
  refreshForShown(): void {
    if (!this.pageReady) {
      this.bootstrap();
      return;
    }
    this.latencyProfile = '';
    this.applyOrchestratorState();
  }

  aboutToDisappear(): void {
    this.invalidatePublicIpQueries();
    this.pageMounted = false;
    this.pendingLatencyKey = '';
    this.latencyProfile = '';
    this.pageReady = false;
    this.stopNodeReadinessWatch();
    if (this.pendingConnectAfterNodes) {
      this.pendingConnectAfterNodes = false;
      this.startRequestSeq++;
      UiGuardian.releaseIfOwned(getContext(this) as Context).catch((): void => {});
      AppStorage.setOrCreate('tb_ui_home_connect_pending', false);
      this.syncMiniConnectionState();
    }
    this.stopPublicIpRecover();
    SubscriptionService.offNodeSetChanged(this.nodeSetListener);
    if (this.shownBridge !== undefined) {
      this.shownBridge.setShowHandler(null);
    }
    if (this.connEventsToken >= 0) {
      this.orchestrator.unsubscribeConnEvents(this.connEventsToken);
      this.connEventsToken = -1;
    }
    if (this.listenerBound) {
      this.orchestrator.removeListener(this.connectionListener);
      this.listenerBound = false;
    }
    if (this.latencyBound) {
      this.latencyBound = false;
      LatencyStoreBridge.removeListener(this.latencyListener);
    }
  }

  private knownNodeNames(): string[] {
    return this.subs.nodes.map((n: ProxyNode): string => n.name);
  }


  private applyOrchestratorState(): void {
    // 卡片/快捷方式在页面准备期间发来停止，也必须作废尚未调用 connect 的启动。
    if (this.orchestrator.state === ConnState.DISCONNECTING
      && (this.pendingConnectAfterNodes || this.pendingStart)) {
      this.startRequestSeq++;
      this.pendingConnectAfterNodes = false;
      this.pendingStart = false;
      AppStorage.setOrCreate('tb_ui_home_connect_pending', false);
      this.stopNodeReadinessWatch();
      this.syncMiniConnectionState();
    }
    const wasConnected: boolean = this.isConnected;
    const wasVerifying = this.connectionVerificationPending;
    const wasRecovering = this.recovering;
    this.connectionVerificationPending = this.orchestrator.isConnectionVerificationPending();
    this.recovering = this.orchestrator.state === ConnState.RECOVERING;
    this.isConnected = this.orchestrator.state === ConnState.CONNECTED && !this.connectionVerificationPending;
    // 连接状态翻转时作废在飞的 IP 查询（2026-10-19 稳定性）：
    // 出口从「本机宽带」变成「代理」或反过来，旧查询的结论对新状态无意义；
    // 若让它晚到并写 UI，就会出现「刚连上显示的还是直连 IP / 刚断开显示代理 IP」。
    // 代次递增后，旧回调的结果会被 refreshPublicIp 直接丢弃。
    // 核验期间隐藏旧出口。原会话核验通过可直接复用，避免每次切回前台都访问公网。
    const sameSession = wasVerifying && this.isConnected && this.sessionStartedAt > 0
      && this.sessionStartedAt === this.orchestrator.startedAt;
    if (wasConnected !== this.isConnected || (wasVerifying && !this.connectionVerificationPending)) {
      this.invalidatePublicIpQueries();
      if (!this.connectionVerificationPending && !sameSession) {
        this.publicIp = '';
        this.publicIpCountryCode = '';
        this.publicIpLocation = '';
      }
      this.publicIpError = '';
      this.stopPublicIpRecover();
      if (!this.isConnected) {
        this.upSpeed = 0;
        this.downSpeed = 0;
        AppStorage.setOrCreate('mini_conn_up', 0);
        AppStorage.setOrCreate('mini_conn_down', 0);
        this.uptimeText = '';
        if (!this.connectionVerificationPending) { this.sessionStartedAt = 0; }
      }
    }
    // 自动重连（切订阅/切节点）落到 CONNECTED 后补查一次出口 IP：
    // 重连窗口内发起的那次查询必然打在未就绪的隧道上，不补查就一直空着。
    if (!wasConnected && this.isConnected) {
      this.schedulePublicIpRecover();
    }
    if (this.isConnected) {
      if (this.orchestrator.traffic !== undefined) {
        this.upSpeed = this.orchestrator.traffic.uploadSpeed;
        this.downSpeed = this.orchestrator.traffic.downloadSpeed;
      }
      if (this.orchestrator.startedAt > 0) {
        this.sessionStartedAt = this.orchestrator.startedAt;
        this.uptimeText = this.formatUptime(this.sessionStartedAt);
      }
    }
    // App 内手动连接路径的会话守护：连接成功注册 dataTransfer 连续任务（防杀），
    // 断开/失败释放。幂等，状态重复同步不会重复注册/释放。
    // 2026-10-19 保活整改：RECOVERING（内核被系统回收后的自愈/重连窗口）**不释放**。
    // 真机取证：原实现一旦进入非 CONNECTED 就 release，导致 VPN 进程被
    // LowMemoryKill 回收后守护立即撤销，后台彻底失去驻留凭证、再也拉不回来
    // （必须用户手动重进 App）。用户意图仍为连接时必须保持守护。
    if ((this.isConnected || this.recovering) && !this.pendingStop
      && (!UiGuardian.isRegistered() || (!wasConnected && !wasRecovering))) {
      const orchestrator = this.orchestrator;
      UiGuardian.engage(getContext(this) as Context,
        (): Promise<boolean> => orchestrator.shouldKeepSessionGuard()).catch((): void => {});
    } else if (!this.isConnected && !this.connectionVerificationPending && !this.pendingStart && !this.pendingConnectAfterNodes
      && (UiGuardian.isRegistered() || UiGuardian.isWatching() || UiGuardian.hasTask())
      && this.orchestrator.state !== ConnState.CONNECTING
      && this.orchestrator.state !== ConnState.DISCONNECTING
      && this.orchestrator.state !== ConnState.RECOVERING) {
      UiGuardian.release().catch((): void => {});
    }
    this.isConnecting = this.orchestrator.state === ConnState.CONNECTING
      || this.orchestrator.state === ConnState.DISCONNECTING
      || this.orchestrator.state === ConnState.RECOVERING
      || this.connectionVerificationPending;
    this.syncMiniConnectionState();
    this.errorMessage = this.orchestrator.lastError;
    this.refreshDisplayNode();
  }

  private syncMiniConnectionState(): void {
    AppStorage.setOrCreate('mini_conn_connected', this.isConnected && !this.pendingStop);
    AppStorage.setOrCreate('mini_conn_connecting', this.pendingStop || this.isConnecting
      || (!this.isConnected && (this.pendingStart || this.pendingConnectAfterNodes)));
    AppStorage.setOrCreate('mini_conn_node', this.orchestrator.currentNodeName());
  }

  /** 订阅区块切换节点后刷新卡片节点名（无需等连接） */
  onNodeSwitched(): void {
    if (this.nodeSwitchRevision <= 0) {
      return;
    }
    this.refreshDisplayNode();
  }

  // 即使只改了分组或测速地址、节点名未变，也不能沿用旧订阅的结论。
  onSubscriptionChanged(): void {
    this.latencyProfile = '';
    if (this.pageReady && this.pageMounted) { this.refreshDisplayNode(); }
  }

  private async toggleTheme(): Promise<void> {
    await ThemeService.toggle();
    const mainWindow = AppStorage.get<window.Window>('main_window');
    if (mainWindow !== undefined) {
      await ThemeService.syncSystemBars(mainWindow);
    }
  }

  private bootstrap(): Promise<void> {
    if (this.bootstrapTask !== null) { return this.bootstrapTask; }
    const task: Promise<void> = this.bootstrapImpl();
    this.bootstrapTask = task;
    task.finally((): void => {
      if (this.bootstrapTask === task) { this.bootstrapTask = null; }
    }).catch((): void => {});
    return task;
  }

  private async bootstrapImpl(): Promise<void> {
    const ctx = getContext(this) as Context;
    this.orchestrator.init(ctx);
    if (!this.listenerBound) {
      this.listenerBound = true;
      this.orchestrator.addListener(this.connectionListener);
    }
    await SettingsService.init(ctx);
    await this.subs.init(ctx);
    this.settings = await SettingsService.load();
    // 冷启动兜底：把当前订阅上次手动选的节点还原成生效偏好。
    // 否则「切到别家订阅再切回来」时全局偏好仍指向别家节点，首页/连接会掉到
    // 该订阅第一个节点（用户感知为随机选点）。
    await this.subs.restoreRememberedNodeForCurrentProfile();
    this.settings = await SettingsService.load();
    this.proxyMode = this.orchestrator.currentProxyMode(this.settings.proxyMode);
    // 冷启动节点就绪看门狗：仅在已配置订阅但节点表暂空时显示「节点加载中…」。
    this.startNodeReadinessWatch();
    this.applyOrchestratorState();
    this.pageReady = true;
    // 数据页流量记账不阻塞首页首屏就绪（延后到 pageReady 之后异步初始化）。
    TrafficStatsStore.init(ctx).then((): void => {
      TrafficStatsStore.startAccounting();
    }).catch((): void => {});
    // ── 测速结论恢复：**新真源**（LatencyStore，字段级落盘）────────────
    //
    // 旧形态是「进程内 Map」+「落盘 nodeSortSnapshot」两份源，冷启动时旧快照能把
    // 进程内更新的结论盖掉（用户：刚测出来是好的，重启后又变超时）。
    // 现在落盘结论只认 LatencyStore，恢复遵守「无记录或更新才覆盖」。
    //
    // 旧快照降级为**一次性迁移源**：老装机升级后第一次启动时把里面的结论搬进
    // 新仓（字段级），此后一律走新仓。
    await LatencyStoreBridge.ensureStore(ctx);
    const restored: string[] = await LatencyStoreBridge.restoreFromStore();
    if (restored.length === 0) {
      const latencySnapshot = NodeSortSnapshot.fromJsonText(this.settings.nodeSortSnapshot);
      if (latencySnapshot !== null) {
        const legacyNames: string[] = [];
        for (const rec of latencySnapshot.records) {
          if (rec.latency !== -2) {
            // 恢复**上一轮**的结论：必须带失败分类与真实时间戳。
            // 2026-10-20 真机反馈「刚打开软件还没测速就显示超时，测完发现节点是好的」
            // ——旧写法 `LatencyStoreBridge.set(rec.name, rec.latency)` 丢掉分类、
            // 并用 Date.now() 盖时间戳，把旧失败伪装成本次刚测出来的红「超时」。
            LatencyStoreBridge.restore(rec.name, rec.latency, rec.failKind, latencySnapshot.testedAt);
            legacyNames.push(rec.name);
          }
        }
        // 一次性迁移进新仓：迁移后旧快照不再是真源
        await LatencyStoreBridge.persistConclusions(legacyNames);
      }
    }
    LatencyStoreBridge.flushNow();
    // 会话接管由编排器统一校验代次；页面不得用异步读到的旧快照改写连接态。
    await this.orchestrator.restoreKilledSession(ctx);
    if (!this.pageMounted) { return; }
    this.proxyMode = this.orchestrator.currentProxyMode(this.settings.proxyMode);
    // 不在冷启动阶段查询公网 IP。直连查询没有用户价值，还会与首连的 DNS/TLS
    // 和节点握手竞争网络资源；连接成功后由 toggleConnection() 单独刷新隧道出口。
    // ── 冷启 DoH 预热：2026-10-19 **已移除**（稳定性回退）────────────────────
    //
    // 0.4.0 在这里加过一段 fire-and-forget 的 `DoHResolver.resolveMany(全部节点域名,
    // 6000, priority)`：16 个 worker 并发发 HTTPS 到 doh.pub / alidns，预算 6s。
    // 目的是把首连的 DoH 等待挪到「开应用的空闲时间」。实测/复盘后确认它有害：
    //   ① 它与上面那次**公网 IP 查询**必然重叠（预热预算 6s > ip-api 连接超时 5s），
    //      在移动数据/弱网/多订阅（实测 111 节点 → 58 个唯一域名）下把 ip-api 的
    //      连接握手挤到超时；ip-api 失败无重试，随后就被下一次成功结果之外的
    //      失败结果覆盖成「获取失败」。
    //   ② 预热产物大部分被「短 TTL 不 pin」策略丢弃（见 DoHResolver 文件头），
    //      实际收益远小于设计预期。
    //   ③ 每次回到首页（未连接时）都会重跑，弱网下形成持续后台流量。
    // 稳定性优先：预热整体删除，首连的 DoH 等待回到连接路径内（预算已恢复 6000ms，
    // 与 0.3.3 一致）。若将来要恢复预热，必须满足：延后到首屏之后 ≥3s、worker ≤4、
    // 只预热当前订阅、且与公网 IP 查询串行。
    if (!this.pageMounted) { return; }
    this.applyOrchestratorState();
    this.pageReady = true;
    this.consumeVpnRequest();
  }

  onPublicIpRevision(): void {
    if (!this.pageReady) {
      return;
    }
    // 切换订阅时即使新旧节点同名，也要重新绑定该订阅的延迟。
    this.refreshDisplayNode();
    // 2026-10-28 用户报障：自动重连后启动按钮上不再显示公网 IP，必须手动断开重连才恢复。
    // 旧实现在 publicIpRefreshing 为真时直接 return，把这次刷新意图**丢掉**；
    // 而自动重连时正好有一次查询在飞是常态 → revision 被吞，IP 区从此空白。
    // 现在照常发起（代次自增会作废在飞那次），失败/空结果由 schedulePublicIpRecover 兜底。
    this.stopPublicIpRecover();
    this.publicIp = '';
    this.publicIpCountryCode = '';
    this.publicIpLocation = '';
    this.refreshPublicIp('node-switched', true).catch((): void => {});
    this.schedulePublicIpRecover();
  }

  /**
   * 重连完成后的出口 IP 补齐（2026-10-28 用户报障）。
   *
   * 现象：连接状态下换订阅 / 换节点会触发自动重连，重连完成后启动按钮上的公网 IP
   * 不再显示，必须手动断开再连接才恢复。
   *
   * 原因链：
   *   ① 换订阅 / 换节点会 bump public_ip_revision → 本页清空 publicIp 并立刻查询；
   *   ② 那一刻隧道正在拆建（reconnectWithNode = disconnect → 600ms → connect），
   *      `AppProxyRoute.isReady()` 为 false，查询只能走直连或被直接失败；
   *   ③ 状态翻回 CONNECTED 之后**没有任何补查** → IP 区一直是空的。
   *
   * 现在：仅当「已连接 + IP 为空」时，按 1.2s 间隔补查，最多 5 次。
   * 已有查询在飞时先让位（不叠请求）；拿到 IP 立即停。
   */
  private schedulePublicIpRecover(): void {
    if (!this.pageMounted || !this.isConnected || this.publicIp.length > 0) {
      return;
    }
    if (this.ipRecoverTimer >= 0 || this.ipRecoverTries >= 5) {
      return;
    }
    this.ipRecoverTimer = setTimeout((): void => {
      this.ipRecoverTimer = -1;
      if (!this.pageMounted || !this.isConnected || this.publicIp.length > 0) {
        return;
      }
      if (this.publicIpRefreshing) {
        this.schedulePublicIpRecover();
        return;
      }
      this.ipRecoverTries = this.ipRecoverTries + 1;
      this.refreshPublicIp('reconnect-recover', false)
        .then((): void => { this.schedulePublicIpRecover(); })
        .catch((): void => { this.schedulePublicIpRecover(); });
    }, 1200);
  }

  private stopPublicIpRecover(): void {
    if (this.ipRecoverTimer >= 0) {
      clearTimeout(this.ipRecoverTimer);
      this.ipRecoverTimer = -1;
    }
    this.ipRecoverTries = 0;
  }

  onVpnRequest(): void {
    this.consumeVpnRequest();
  }

  private consumeVpnRequest(): void {
    if (!this.pageReady) {
      return;
    }
    const mode = AppStorage.get<string>('vpn_request_mode') ?? '';
    if (mode.length === 0) {
      return;
    }
    AppStorage.setOrCreate('vpn_request_mode', '');
    // 外部请求（卡片/快捷方式）= 显式用户操作：清除"用户主动停止后台任务"的抑制态
    UiGuardian.clearExternalCancelSuppression();
    if (mode === 'start') {
      this.startConnectionIfNeeded();
    } else if (mode === 'toggle') {
      this.toggleConnection();
    }
  }

  /** 连接入口的订阅就绪等待（冷启动 ~1.4s 内点连接时进程级 hydrate 可能未完成，
   *  提前解析节点会误报「暂无可用节点」；init 进程内记忆化，已加载立即返回） */
  private async awaitSubsReady(): Promise<void> {
    try {
      await this.subs.init(getContext(this) as Context);
    } catch (e) {
      AppLogger.warn(TAG, `subs hydration wait failed: ${AppLogger.errText(e)}`);
    }
  }

  /** 是否已经有可连接的节点集合（真实节点表或可用 profile 兜底） */
  private hasUsableNodes(): boolean {
    return this.subs.nodes.length > 0 || this.subs.hasUsableProfile();
  }

  /**
   * 冷启动节点就绪看门狗：最多等 20s，期间按钮显示「节点加载中…」。
   *
   * 订阅 auto-refresh 是后台并行的，没有回调能直接告诉首页「节点表已填充」；
   * 用 400ms 轮询比「等固定 2s」稳：就绪即放行，慢网也不会过早报空。
   * 就绪时若用户已经在加载中点了启动（pendingConnectAfterNodes），自动补连一次。
   */
  private startNodeReadinessWatch(): void {
    this.stopNodeReadinessWatch();
    // 已连接：无论节点表是否为空都不该把按钮打回「节点加载中」。
    if (this.isConnected || this.orchestrator.state === ConnState.CONNECTED) {
      this.nodesLoading = false;
      return;
    }
    if (this.hasUsableNodes()) {
      this.nodesLoading = false;
      return;
    }
    // 全新安装或未配置任何订阅：不存在待加载的节点，立即结束加载态，避免 20s 占位。
    if (Array.isArray(this.subs.subscriptions) && this.subs.subscriptions.length === 0) {
      this.nodesLoading = false;
      return;
    }
    this.nodesLoading = true;
    const deadline: number = Date.now() + 20000;
    SubscriptionService.onNodeSetChanged(this.nodeSetListener);
    this.nodeWatchTimer = UnifiedScheduler.every((): void => {
      if (this.hasUsableNodes()) {
        this.onNodesBecameReady();
        return;
      }
      if (Date.now() >= deadline) {
        this.nodesLoading = false;
        this.stopNodeReadinessWatch();
        if (this.pendingConnectAfterNodes) {
          this.pendingConnectAfterNodes = false;
          this.startRequestSeq++;
          UiGuardian.releaseIfOwned(getContext(this) as Context).catch((): void => {});
          AppStorage.setOrCreate('tb_ui_home_connect_pending', false);
          this.syncMiniConnectionState();
          promptAction.showToast({ message: '节点加载超时，请到主页「订阅」里刷新后再连接' });
        }
      }
    }, 400);
  }

  /** 节点就绪：停看门狗 + 若用户在加载中点了启动则补连一次。 */
  private onNodesBecameReady(): void {
    this.nodesLoading = false;
    this.stopNodeReadinessWatch();
    if (this.pendingConnectAfterNodes) {
      this.pendingConnectAfterNodes = false;
      this.syncMiniConnectionState();
      // 继续原启动事务，不能再 toggle（第二次点击可能已取消，或已有真实连接）。
      this.completeConnectionStart(this.startRequestSeq);
    }
  }

  private stopNodeReadinessWatch(): void {
    if (this.nodeWatchTimer >= 0) {
      UnifiedScheduler.clear(this.nodeWatchTimer);
      this.nodeWatchTimer = -1;
    }
  }

  private async startConnectionIfNeeded(): Promise<void> {
    // 显式用户操作（快捷方式 start）：清除长时任务抑制态
    UiGuardian.clearExternalCancelSuppression();
    if (this.isConnecting || this.isConnected || this.pendingStart || this.pendingStop
      || this.pendingConnectAfterNodes) {
      return;
    }
    const request: number = ++this.startRequestSeq;
    // 点击立即显示正在连接，内核就绪后再显示已连接。
    this.pendingStart = true;
    AppStorage.setOrCreate('tb_ui_home_connect_pending', true);
    this.syncMiniConnectionState();
    this.errorMessage = '';
    this.invalidatePublicIpQueries();
    this.publicIp = '';
    this.publicIpCountryCode = '';
    this.publicIpLocation = '';
    this.publicIpError = '';
    this.stopPublicIpRecover();
    AppLogger.info(TAG, `start feedback: connecting request=${request}`);
    const guardianContext = getContext(this) as Context;
    const orchestrator = this.orchestrator;
    UiGuardian.engage(guardianContext, async (): Promise<boolean> => {
      if (request !== this.startRequestSeq || this.pendingStop) { return false; }
      return this.pendingConnectAfterNodes || this.pendingStart || await orchestrator.shouldKeepSessionGuard();
    }).catch((e: Object): void => {
      AppLogger.warn(TAG, `early background task registration failed: ${AppLogger.errText(e)}`);
    });
    // 冷启动快捷启动：节点未就绪时排队，就绪后由看门狗补连（不报节点未生效）。
    if (this.nodesLoading) {
      this.pendingConnectAfterNodes = true;
      this.pendingStart = false;
      this.startNodeReadinessWatch();
      if (this.nodesLoading) { return; }
      this.pendingConnectAfterNodes = false;
    }
    await this.completeConnectionStart(request);
  }

  private async completeConnectionStart(request: number): Promise<void> {
    if (request !== this.startRequestSeq) { return; }
    this.pendingStart = true;
    try {
      await this.awaitSubsReady();
      if (request !== this.startRequestSeq || this.isConnecting || this.isConnected) {
        return;
      }
      const node = await this.selectedNode();
      if (request !== this.startRequestSeq || this.isConnecting || this.isConnected) { return; }
      const context = getContext(this) as Context;
      if (node === null) {
        await FormStateSync.publish(context, FormStateSync.noNode());
        if (request !== this.startRequestSeq) { return; }
        promptAction.showToast({ message: '暂无可用节点，请先在主页「订阅」里添加并刷新' });
        return;
      }
      await FormStateSync.publish(context, FormStateSync.connecting(node.name));
      if (request !== this.startRequestSeq) { return; }
      const ok = await this.orchestrator.connect(node, this.subs);
      if (request !== this.startRequestSeq) { return; }
      const recovering = this.orchestrator.state === ConnState.RECOVERING
        || this.orchestrator.isConnectionVerificationPending();
      await FormStateSync.publish(context, recovering ? FormStateSync.recovering(node.name)
        : (ok && this.isConnected ? FormStateSync.connected(node.name) : FormStateSync.failed(node.name)));
      if (request !== this.startRequestSeq) { return; }
      if (recovering) { return; }
      if (ok && this.isConnected) {
        this.invalidatePublicIpQueries();
        this.refreshPublicIp('after-connect', true);
      } else if (this.orchestrator.lastError.length > 0) {
        promptAction.showToast({ message: this.orchestrator.lastError });
      }
    } catch (e) {
      if (request !== this.startRequestSeq) { return; }
      this.errorMessage = this.orchestrator.lastError || `启动失败：${AppLogger.errText(e)}`;
      promptAction.showToast({ message: this.errorMessage });
      AppLogger.warn(TAG, this.errorMessage);
    } finally {
      if (request === this.startRequestSeq) {
        this.pendingStart = false;
        if (this.orchestrator.state === ConnState.DISCONNECTED || this.orchestrator.state === ConnState.ERROR) {
          UiGuardian.releaseIfOwned(getContext(this) as Context).catch((): void => {});
        }
        AppStorage.setOrCreate('tb_ui_home_connect_pending', false);
        this.syncMiniConnectionState();
      }
    }
  }

  private async selectedNode(): Promise<ProxyNode | null> {
    // 作用域化 + 重锚：切订阅后的旧偏好不再当连接目标；刷新导致 id 漂移时按名自愈
    const preferred = await this.subs.resolvePreferenceHint();
    return preferred !== null ? preferred : this.subs.fallbackConnectionNode();
  }

  private refreshDisplayNode(): void {
    // 与订阅页顶部概览卡共用同一条取值路径（orchestrator.displayNodeName），
    // 两处显示必然一致。旧实现在这里各算一套，订阅页那份按连接状态分叉 →
    // 未连接时显示「未选择」，与主页按钮不一致（2026-10-25 用户实锤）。
    // 统一读取口（2026-10-27）：不再传偏好参数，真源在内核侧。
    this.currentNodeName = this.orchestrator.getCurrentNodeName();
    if (this.pageMounted) { this.syncNodeLatency(); }
  }


  private refreshDiagnostics(): void {
    this.orchestrator.diagnostics().then((d: AppDiagnostics) => {
      this.diagData = d;
    }).catch(() => {
      this.diagData = null;
    });
  }

  /**
   * 查询并刷新首页公网 IP。
   *
   * ## 2026-10-19 稳定性加固（0.4.0「取不到公网 IP」的直接修复）
   *
   * 旧实现的三个缺陷，任何一个都会让 UI 停在「获取失败」且不自愈：
   *   ① **没有请求代次**：两个并发调用各自 `await` 后无条件写 `publicIp`/
   *      `publicIpError`。启动期那次「直连」查询（此时还没隧道，弱网下最长 5s+8s）
   *      晚于连接后那次「走隧道」的成功查询返回时，会把已经显示的正确 IP
   *      **清空成红字**。0.3.3 因为连接慢、两次查询不重叠所以没暴露；0.4.0 把连接
   *      提速 0.3–1.5s 后必然重叠 → 这就是"部分用户、0.4 才有"的根因。
   *   ② **失败就清空**：`this.publicIp = ''` 让一次瞬时失败抹掉上一次的可用结果。
   *   ③ **`publicIpRefreshing` 可能永久为 true**：`PublicIpService.query()` 若在
   *      建连阶段同步抛异常（旧实现 `http.createHttp()` 在 try 之外），标志位再也
   *      复位不了，IP 区一直转圈。
   *
   * 现在的语义：
   *   · 每次调用取一个**递增代次**；只有「自己仍是最新一次调用」时才允许写 UI，
   *     过期结果直接丢弃（不覆盖新结果、不重置刷新标志）；
   *   · 失败时**保留上一次成功的 IP**（只在从未成功过时才显示错误文案），
   *     并在错误文案里区分「还没连上/查询失败」，避免误导；
   *   · `try/finally` 保证刷新标志一定复位；
   *   · 所有触发点都带 trigger 名字，日志可定位是谁发起的。
   *
   * @param trigger 触发来源，仅用于日志
   * @param clearBefore true 时先清空旧值（用户主动换节点/断开后重查的场景）
   */
  private async refreshPublicIp(trigger: string = 'manual', clearBefore: boolean = false): Promise<void> {
    const seq = ++this.ipQuerySeq;
    if (clearBefore) {
      this.publicIp = '';
      this.publicIpCountryCode = '';
      this.publicIpLocation = '';
    }
    const state = this.orchestrator.state;
    if (this.orchestrator.isConnectionVerificationPending()
      || (state !== ConnState.CONNECTED && state !== ConnState.DISCONNECTED && state !== ConnState.ERROR)) {
      this.publicIpRefreshing = false;
      this.publicIpError = '';
      return; // 拆建/恢复中不查询本机直连出口，CONNECTED 事件负责补查。
    }
    this.publicIpRefreshing = true;
    this.publicIpError = '';
    try {
      const node = state === ConnState.CONNECTED ? this.orchestrator.confirmedExitIpv6Node() : '';
      const config = this.orchestrator.kernelConfigSeq();
      const revision = this.publicIpRevision;
      const current = (): boolean => this.pageMounted && seq === this.ipQuerySeq && this.orchestrator.state === state
        && this.orchestrator.kernelConfigSeq() === config && this.publicIpRevision === revision
        && (state !== ConnState.CONNECTED || this.orchestrator.confirmedExitIpv6Node() === node);
      const info: PublicIpInfo = await PublicIpService.query(trigger, state === ConnState.CONNECTED, current,
        node.length > 0 ? { key: `${config}:${revision}:${node}`,
          query: (): Promise<string> => this.orchestrator.api.queryExitIpv6(node) } : undefined,
        (address: string): void => {
          if (address !== this.publicIp) {
            this.publicIp = address;
            this.publicIpCountryCode = '';
            this.publicIpLocation = '';
          }
        });
      if (!current()) { return; }
      if (seq !== this.ipQuerySeq) {
        // 已有更新的一次查询在跑：本结果作废，绝不覆盖（这就是旧版的核心 bug）
        return;
      }
      if (!this.pageMounted || this.orchestrator.state !== state) { return; }
      if (info.ip.length > 0) {
        this.publicIp = info.ip;
        this.publicIpCountryCode = info.countryCode;
        this.publicIpLocation = NodeVerifyService.formatLocation(info.country, info.city, '', info.countryCode);
        this.publicIpError = '';
      } else {
        // 保留上一次成功的值；只有从来没有成功过才显示失败文案。
        if (this.publicIp.length === 0) {
          // 已连接却连「主端点 + 备用端点」都拿不到 IP —— 这不是显示问题，
          // 而是**隧道可能没有可用出口**（节点失效 / 选点没生效 / DNS 被污染）。
          // 文案要指向可行动的操作（换节点/重试），而不是让用户以为只是"没显示出来"。
          // 注意：ip-api 被限流时也可能走到这里，所以措辞用「可能」而非断言。
          this.publicIpError = this.isConnected
            ? '未取到出口 IP，点击重试或更换节点'
            : '未连接，点击重试';
        }
      }
    } catch (e) {
      if (seq === this.ipQuerySeq) {
        AppLogger.warn('HomePage', `refreshPublicIp(${trigger}) threw: ${AppLogger.errText(e)}`);
        if (this.publicIp.length === 0) {
          this.publicIpError = this.isConnected
            ? '未取到出口 IP，点击重试或更换节点'
            : '未连接，点击重试';
        }
      }
    } finally {
      if (seq === this.ipQuerySeq) {
        this.publicIpRefreshing = false;
      }
    }
  }

  /**
   * 作废所有在飞的 IP 查询（连接状态切换时调用）。
   *
   * 为什么需要：连接成功后，启动期那次「直连出口」的查询结果已经**没有意义**
   * （它测的是本机宽带出口，不是代理出口）。只靠代次丢弃也能避免覆盖，但让它在
   * 隧道建好后继续占用连接/带宽、还可能撞上 ip-api 的按出口限流，得不偿失。
   * 递增代次后，那次调用的结果会被 `refreshPublicIp` 直接丢弃。
   */
  private invalidatePublicIpQueries(): void {
    this.ipQuerySeq = this.ipQuerySeq + 1;
    this.publicIpRefreshing = false;
  }

  private async toggleConnection(): Promise<void> {
    // 显式用户操作（电源按钮/卡片 toggle）：清除长时任务抑制态
    UiGuardian.clearExternalCancelSuppression();
    if (this.pendingStop || this.orchestrator.state === ConnState.DISCONNECTING) { return; }
    if (this.isConnected || this.isConnecting || this.pendingStart
      || this.pendingConnectAfterNodes || this.orchestrator.isRestarting()) {
      await this.stopConnectionFromUser();
      return;
    }
    await this.startConnectionIfNeeded();
  }

  private async stopConnectionFromUser(): Promise<void> {
    const request: number = ++this.startRequestSeq;
    this.pendingConnectAfterNodes = false;
    this.pendingStart = false;
    AppStorage.setOrCreate('tb_ui_home_connect_pending', false);
    this.pendingStop = true;
    this.syncMiniConnectionState();
    this.stopNodeReadinessWatch();
    this.invalidatePublicIpQueries();
    this.publicIp = '';
    this.publicIpCountryCode = '';
    this.publicIpLocation = '';
    this.publicIpError = '';
    this.stopPublicIpRecover();
    const context = getContext(this) as Context;
    const nodeName: string = this.currentNodeName;
    // 立即撤销编排器事务/自愈意图，不能等节点查询或卡片写盘才发断开。
    const stopTask: Promise<void> = this.orchestrator.disconnect();
    FormStateSync.publish(context, FormStateSync.disconnecting(nodeName)).catch((): void => {});
    try {
      await stopTask;
      if (request !== this.startRequestSeq) { return; }
      await FormStateSync.publish(context,
        nodeName.length > 0 ? FormStateSync.disconnected(nodeName) : FormStateSync.noNode());
    } catch (e) {
      if (request !== this.startRequestSeq) { return; }
      this.errorMessage = `断开失败：${AppLogger.errText(e)}`;
      promptAction.showToast({ message: this.errorMessage });
    } finally {
      if (request === this.startRequestSeq) {
        this.pendingStop = false;
        this.syncMiniConnectionState();
      }
    }
  }

  private async applyProxyMode(mode: string): Promise<void> {
    if (mode === this.proxyMode) { return; }
    const request = ++this.proxyModeRequest;
    this.proxyMode = mode;
    this.settings.proxyMode = mode;
    const label = mode === 'global' ? '全局模式' : (mode === 'direct' ? '直连模式（不保存）' : '规则模式');
    try {
      // 直连只用于本次会话；由编排器把临时模式带进重启配置，不写入磁盘。
      if (mode !== 'direct') {
        await SettingsService.patchSettings((s: AppSettings): void => { s.proxyMode = mode; });
      }
      if (request !== this.proxyModeRequest) { return; }
      const outcome = await this.orchestrator.applyProxyMode(mode);
      if (request !== this.proxyModeRequest) { return; }
      promptAction.showToast({ message: outcome === ProxyModeApply.RESTARTED
        ? `已切换${label}，代理已重启` : `已选择${label}` });
      if (outcome === ProxyModeApply.RESTARTED) {
        this.invalidatePublicIpQueries();
        this.refreshPublicIp('after-mode-change', true);
      }
    } catch (e) {
      if (request !== this.proxyModeRequest) { return; }
      AppLogger.warn(TAG, `apply proxy mode failed: ${AppLogger.errText(e)}`);
      this.proxyMode = this.orchestrator.currentProxyMode((await SettingsService.load()).proxyMode);
      promptAction.showToast({ message: `切换${label}失败，请重试` });
    }
  }

  /** 代理模式三段分段器：胶囊外容器（#FFFFFF/半透白，内边距 4vp，圆角 999vp）+ 浅蓝高亮选中态 */
  @Builder
  ProxyModeButton(mode: string, label: string) {
    Row() {
      Text(label)
        .fontSize(12.5)
        .fontWeight(this.proxyMode === mode ? FontWeight.Bold : FontWeight.Medium)
        .fontColor(this.proxyMode === mode
          ? TunBoxTextColors.accentBlueFor(this.themeRevision)
          : TunBoxTextColors.secondaryFor(this.themeRevision))
        .maxLines(1)
    }
    .layoutWeight(1)
    .height('100%')
    .justifyContent(FlexAlign.Center)
    .borderRadius(TunBoxGeometry.pillRadius)
    .backgroundColor(this.proxyMode === mode
      ? TunBoxColors.modeChipFillFor(this.themeRevision)
      : Color.Transparent)
    .border({
      width: this.proxyMode === mode && ThemeService.isDark() ? 1 : 0,
      color: this.proxyMode === mode && ThemeService.isDark() ? TunBoxColors.modeChipBorderFor(this.themeRevision) : Color.Transparent
    })
    .animation(TunBoxMotion.stateChange())
    .clickEffect(TunBoxMotion.pressControl())
    .onClick(() => this.applyProxyMode(mode))
  }

  /** 关闭诊断面板（蒙层点击与面板内「关闭」共用；离场动画由 build 里的 transition 负责） */
  private closeDiagnostics(): void {
    this.showDiagnostics = false;
  }

  private compactOrbDiameter(): number {
    return Math.max(104, Math.min(this.wideLayout ? 152 : 118, Math.round(this.heroWidth * 0.30)));
  }

  private formatSpeed(bytesPerSec: number): string {
    if (!Number.isFinite(bytesPerSec) || bytesPerSec <= 0) {
      return '0 B/s';
    }
    if (bytesPerSec < 1024) {
      return `${Math.round(bytesPerSec)} B/s`;
    }
    if (bytesPerSec < 1024 * 1024) {
      const kb: number = bytesPerSec / 1024;
      return `${kb >= 100 ? kb.toFixed(0) : kb.toFixed(1)} KB/s`;
    }
    const mb: number = bytesPerSec / (1024 * 1024);
    return `${mb >= 100 ? mb.toFixed(0) : mb.toFixed(1)} MB/s`;
  }

  private formatUptime(startedAtMs: number): string {
    if (startedAtMs <= 0) {
      return '';
    }
    const secTotal: number = Math.max(0, Math.floor((Date.now() - startedAtMs) / 1000));
    const h: number = Math.floor(secTotal / 3600);
    const m: number = Math.floor((secTotal % 3600) / 60);
    const s: number = secTotal % 60;
    const pad2 = (v: number): string => (v < 10 ? `0${v}` : `${v}`);
    return `${pad2(h)}:${pad2(m)}:${pad2(s)}`;
  }

  /** 复用面板的测速目标和作用域。流量更新、动画和渲染均不读取订阅文件。 */
  private syncNodeLatency(): void {
    const id = ProfileRepository.currentId();
    const name = this.currentNodeName;
    // DIRECT 和订阅面板一样允许实测。其余内置策略没有可拨测的出口。
    if (!id || !name || this.nodesLoading || (name !== 'DIRECT' && LatencyPolicy.isBuiltinNode(name))) {
      this.latencyKey = '';
      this.nodeLatency = null;
      return;
    }
    const config = this.orchestrator.kernelConfigSeq();
    if (this.latencyProfile !== id || this.latencyConfig !== config) {
      this.latencyProfile = id;
      this.latencyConfig = config;
      this.latencyRevision = ProfileRepository.revisionOf(id);
    }
    const revision = this.latencyRevision;
    const settings = SettingsService.peek() ?? this.settings;
    const url = BackgroundLatencyService.resolveTestUrl(settings);
    const groups = this.subs.groupsOf(id);
    const online = this.isConnected && this.orchestrator.hasAppliedProfileRevision(id, revision);
    const active = online ? this.orchestrator.getCurrentConnectionTarget() : null;
    const saved = online ? null : ProxyPanelMembers.selectionsFor(settings.proxyGroupSelections, id);
    // 与订阅卡的默认组一致，优先使用已确认的组或用户在面板保存的选择。
    const primary = groups.length > 0 && groups[0].members.includes(name) ? groups[0].name : '';
    const parent = active !== null && active.profileId === id && active.nodeName === name
      ? active.groupName : (groups.find((group): boolean => saved?.get(group.name) === name)?.name ?? primary);
    this.latencyGroup = parent;
    const catalog = online && CoreCatalogService.profileIdOfSnapshot() === id
      ? CoreCatalogService.current() : CoreCatalogService.forProfile(id, revision);
    const target = catalog === null ? null
      : ProxyPanelMembers.delayTarget(catalog, name, parent, url, '', groups, saved);
    const groupUrl = groups.find((group): boolean => group.name === parent)?.url.trim() ?? '';
    const scope = new LatencyContext(id, revision, target?.url ?? (groupUrl || url), target?.expected ?? '');
    const leaf = target?.name ?? name;
    this.latencyKey = scope.key(leaf);
    // 未还原目录时只允许读取同一订阅和测速地址下的具体节点，不能猜测分组的出口。
    this.nodeLatency = target === null && (catalog !== null || groups.some((group): boolean => group.name === name))
      ? null : LatencyStoreBridge.recordFor(leaf, scope);
  }

  private async testCurrentNode(): Promise<void> {
    this.syncNodeLatency();
    const key = this.latencyKey;
    if (!key || this.pendingLatencyKey === key) { return; }
    const ui = this.getUIContext();
    const context = ui.getHostContext();
    if (context === undefined) { return; }
    this.pendingLatencyKey = key;
    try {
      if (BackgroundLatencyService.isRunning()) {
        ui.getPromptAction().showToast({ message: '已有测速任务进行中' });
        return;
      }
      const result = await BackgroundLatencyService.testNodes(context,
        this.latencyProfile, [this.currentNodeName], null, 'manual', this.latencyGroup);
      if (!this.pageMounted) { return; }
      this.syncNodeLatency();
      if (this.latencyKey === key && (result === null || result.message.length > 0 || result.total === 0)) {
        ui.getPromptAction().showToast({ message: result === null ? '测速未执行，请稍后重试' : result.completionMessage() });
      }
    } catch (e) {
      if (this.pageMounted && this.pendingLatencyKey === key && this.latencyKey === key) {
        ui.getPromptAction().showToast({ message: '测速失败，请重试' });
      }
    } finally {
      if (this.pageMounted && this.pendingLatencyKey === key) { this.pendingLatencyKey = ''; }
    }
  }

  private latencyLabel(): string {
    if (this.pendingLatencyKey === this.latencyKey && this.latencyKey.length > 0) { return '测试中'; }
    const value = TunBoxPing.recordText(this.nodeLatency, Date.now());
    return value === '--' ? '测延迟' : value;
  }

  private latencyTint(): ResourceColor {
    if (this.nodeLatency === null) { return TunBoxTextColors.accentBlueFor(this.themeRevision); }
    return TunBoxPing.recordColor(this.nodeLatency, Date.now(), this.themeRevision);
  }

  private latencyBackground(): ResourceColor {
    if (this.nodeLatency !== null && this.nodeLatency.hasValue() && this.nodeLatency.delayMs < 300) {
      return TunBoxColors.successLight;
    }
    if (this.nodeLatency !== null && this.nodeLatency.isFailure()) { return TunBoxColors.dangerLight; }
    return TunBoxColors.primaryLightFor(this.themeRevision);
  }

  private currentNodeProtocol(): string {
    const name: string = this.currentNodeName;
    if (name.length === 0) {
      return '';
    }
    const id = ProfileRepository.currentId();
    for (let i: number = 0; i < this.subs.nodes.length; i++) {
      const n: ProxyNode = this.subs.nodes[i];
      if (n.name === name && n.subscriptionId === id) {
        return NodeProtocolPolicy.fromNode(n).display();
      }
    }
    return '';
  }

  private cockpitNodeSubtitle(): string {
    if (this.isConnected) {
      if (this.publicIpRefreshing) {
        return '正在获取隧道出口 IP…';
      }
      if (this.publicIpError.length > 0) {
        return this.publicIpError;
      }
      return '隧道已连接 · 点击刷新出口 IP';
    }
    if (this.nodesLoading) {
      return '正在同步订阅节点…';
    }
    const proto: string = this.currentNodeProtocol();
    const country = this.currentNodeName.length > 0 ? NodeCountryPolicy.detect(this.currentNodeName) : null;
    const regionPart: string = country !== null && country.code !== 'XX' ? `出口 ${country.nameZh}` : '待命就绪';
    return proto.length > 0 ? `${proto} · ${regionPart}` : regionPart;
  }

  private cockpitCardBg(rev: number): ResourceColor {
    if (ThemeService.isDark()) {
      return 'rgba(18, 27, 46, 0.78)';
    }
    const base = TunBoxColors.surfaceCard(rev);
    if (typeof base === 'string' && base.startsWith('#')) {
      return WorldMapData.parseHexRgb(base, 255, 255, 255).rgba(0.76);
    }
    return 'rgba(255, 255, 255, 0.76)';
  }

  private cockpitInsetBg(rev: number): ResourceColor {
    if (ThemeService.isDark()) {
      return 'rgba(11, 18, 32, 0.56)';
    }
    const base = TunBoxColors.surfaceSubtle(rev);
    if (typeof base === 'string' && base.startsWith('#')) {
      return WorldMapData.parseHexRgb(base, 244, 248, 255).rgba(0.76);
    }
    return 'rgba(244, 248, 255, 0.76)';
  }

  private cockpitCardBorder(_rev: number): ResourceColor {
    return ThemeService.isDark() ? 'rgba(255, 255, 255, 0.10)' : 'rgba(255, 255, 255, 0.92)';
  }

  @Builder
  NodeHeader() {
    Column({ space: 2 }) {
      Flex({ alignItems: ItemAlign.Center }) {
        Text(this.nodesLoading ? '节点加载中…' : (this.currentNodeName || '暂无可用节点'))
          .fontSize(15.5)
          .fontWeight(FontWeight.Bold)
          .fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
          .maxLines(1)
          .textOverflow({ overflow: TextOverflow.MARQUEE })
          .flexShrink(1)

        if (!this.nodesLoading && this.latencyKey.length > 0) {
          Row({ space: 3 }) {
            Image($r('app.media.ic_bolt'))
              .width(11).height(11)
              .fillColor(this.latencyTint())
            Text(this.latencyLabel())
              .fontSize(11.5)
              .fontFeature('"tnum" on')
              .fontWeight(FontWeight.Medium)
              .fontColor(this.latencyTint())
              .maxLines(1)
          }
          .padding({ left: 7, right: 8, top: 3, bottom: 3 })
          .backgroundColor(this.latencyBackground())
          .borderRadius(TunBoxGeometry.pillRadius)
          .margin({ left: 8 })
          .flexShrink(0)
          .responseRegion({ x: -3, y: -6, width: '110%', height: '150%' })
          .accessibilityText('当前节点延迟，' + this.latencyLabel() + '，点击重新测速')
          .clickEffect(TunBoxMotion.pressControl())
          .onClick((): void => { this.testCurrentNode(); })
        }
      }
      .width('100%')

      // 地区和地址分别排版。空间不足时整段地址换行，长 IPv6 也能继续折行。
      Row({ space: 6 }) {
        if (this.isConnected && this.publicIp.length > 0) {
          Flex({ wrap: FlexWrap.Wrap, alignItems: ItemAlign.Center }) {
            Text(this.publicIpLocation || '出口 IP')
              .fontSize(11.5)
              .fontColor(TunBoxTextColors.secondaryFor(this.themeRevision))
              .margin({ right: 8 })
            Text(this.publicIp)
              .fontSize(11.5)
              .fontFeature('"tnum" on')
              .fontColor(TunBoxTextColors.secondaryFor(this.themeRevision))
              .wordBreak(WordBreak.BREAK_ALL)
              .constraintSize({ maxWidth: '100%' })
          }
          .layoutWeight(1)
        } else {
          Text(this.cockpitNodeSubtitle())
            .fontSize(11.5)
            .fontColor(this.isConnected && this.publicIpError.length > 0
              ? TunBoxColors.danger : TunBoxTextColors.secondaryFor(this.themeRevision))
            .layoutWeight(1)
        }
        if (this.isConnected) {
          if (this.publicIpRefreshing) {
            LoadingProgress().width(14).height(14).color(TunBoxColors.primaryFor(this.themeRevision))
          } else {
            Image($r('app.media.ic_refresh'))
              .width(14).height(14)
              .fillColor(TunBoxTextColors.mutedFor(this.themeRevision))
              .accessibilityText('刷新出口 IP')
          }
        }
      }
      .width('100%')
      .constraintSize({ minHeight: 18 })
      .onClick((): void => {
        if (this.isConnected && !this.publicIpRefreshing) {
          this.refreshPublicIp('manual-cockpit', false).catch((): void => {});
        }
      })
    }
    .width('100%')
    .alignItems(HorizontalAlign.Start)
  }

  @Builder
  MapAndPower() {
    Stack({ alignContent: Alignment.End }) {
      HeroWorldBackdrop({
        isConnected: this.isConnected,
        nodeName: this.currentNodeName,
        exitCountryCode: this.isConnected ? this.publicIpCountryCode : '',
        orbDiameter: this.compactOrbDiameter()
      })
        .width('100%').height('100%')

      CelestialPowerOrb({
        isConnected: this.isConnected,
        isConnecting: this.pendingStop || this.isConnecting || (!this.isConnected && (this.pendingStart || this.pendingConnectAfterNodes)),
        verifying: this.connectionVerificationPending,
        recovering: this.recovering,
        stopping: this.pendingStop,
        compact: true,
        targetDiameter: this.compactOrbDiameter(),
        subText: this.isConnected ? this.uptimeText : '',
        nodeName: this.nodesLoading ? '节点加载中…' : this.currentNodeName,
        ipText: this.isConnected ? this.publicIp : '',
        onToggle: (): void => { this.toggleConnection(); }
      })
    }
    .width('100%')
    .height(this.compactOrbDiameter())
    .onAreaChange((_old: Area, cur: Area): void => {
      const width = Number(cur.width);
      if (width > 0 && Math.abs(this.heroWidth - width) > 1) { this.heroWidth = width; }
    })
  }

  /** 动态速率必须在 @Builder 内直接读 this.downSpeed / this.upSpeed：ArkUI V1 按值参数不具备响应式刷新。 */
  @Builder
  SpeedMetric(download: boolean) {
    Row({ space: 5 }) {
      Text(download ? '↓' : '↑')
        .width(18).height(18)
        .borderRadius(9)
        .textAlign(TextAlign.Center)
        .fontSize(11)
        .fontWeight(FontWeight.Bold)
        .fontColor(download ? TunBoxTextColors.accentGreen : TunBoxTextColors.accentBlueFor(this.themeRevision))
        .backgroundColor(download ? TunBoxColors.successLight : TunBoxColors.primaryLightFor(this.themeRevision))
      Text(this.formatSpeed(download ? this.downSpeed : this.upSpeed))
        .layoutWeight(1)
        .maxFontSize(12.5)
        .minFontSize(10)
        .maxLines(1)
        .fontWeight(FontWeight.Medium)
        .fontFeature('"tnum" on')
        .fontColor(this.isConnected && (download ? this.downSpeed : this.upSpeed) > 0
          ? TunBoxTextColors.primaryFor(this.themeRevision)
          : TunBoxTextColors.secondaryFor(this.themeRevision))
    }
    .layoutWeight(1)
    .alignItems(VerticalAlign.Center)
    .accessibilityText((download ? '下行速率 ' : '上行速率 ') + this.formatSpeed(download ? this.downSpeed : this.upSpeed))
  }

  @Builder
  CockpitCard() {
    Column({ space: 6 }) {
      this.NodeHeader()
      this.MapAndPower()
      if (this.startHint.length > 0) {
        Text(this.startHint)
          .width('100%')
          .fontSize(11)
          .fontColor(TunBoxTextColors.mutedFor(this.themeRevision))
          .textAlign(TextAlign.Center)
          .transition(TunBoxMotion.revealDown())
      }
      Row({ space: this.heroWidth < 290 ? 8 : 14 }) {
        this.SpeedMetric(true)
        Divider().vertical(true).height(12).color(TunBoxColors.dividerLine(this.themeRevision))
        this.SpeedMetric(false)
      }
      .width('100%')
      .alignItems(VerticalAlign.Center)
      .padding({ left: 2, right: 2, top: 0, bottom: 2 })

      this.CockpitModeBar()
    }
    .width('100%')
    .padding({ left: 13, right: 13, top: 10, bottom: 10 })
    .borderRadius(22)
    .backgroundColor(this.cockpitCardBg(this.themeRevision))
    .border({ width: 1, color: this.cockpitCardBorder(this.themeRevision) })
    .shadow({
      radius: 22,
      color: ThemeService.isDark() ? 'rgba(0, 0, 0, 0.34)' : 'rgba(15, 23, 42, 0.06)',
      offsetX: 0,
      offsetY: 8
    })
  }

  /** 内嵌在驾驶舱底边的代理模式三段分段器 */
  @Builder
  CockpitModeBar() {
    Row({ space: 2 }) {
      this.ProxyModeButton('rule', '规则')
      this.ProxyModeButton('global', '全局')
      this.ProxyModeButton('direct', '直连')
    }
    .width('100%')
    .height(34)
    .padding(3)
    .borderRadius(TunBoxGeometry.pillRadius)
    .backgroundColor(this.cockpitInsetBg(this.themeRevision))
    .border({ width: 1, color: TunBoxColors.cardSubtleBorder(this.themeRevision) })
  }

  /** 错误条（既有功能，令牌化）：点击打开诊断面板 */
  @Builder
  ErrorBanner() {
    Row({ space: 6 }) {
      Image($r('app.media.ic_warning'))
        .width(16).height(16)
        .fillColor(TunBoxColors.danger)
      Text(this.errorMessage)
        .fontSize(12)
        .fontColor(TunBoxColors.danger)
        .maxLines(2)
        .textOverflow({ overflow: TextOverflow.Ellipsis })
        .layoutWeight(1)
    }
    .width('100%')
    .padding(12)
    .borderRadius(TunBoxGeometry.cardRadius)
    .backgroundColor(TunBoxColors.dangerLight)
    .clickEffect(TunBoxMotion.pressCard())
    .transition(TunBoxMotion.revealDown())
    .onClick(() => {
      this.showDiagnostics = true;
      this.refreshDiagnostics();
    })
  }

  build() {
    Stack({ alignContent: Alignment.Top }) {
      // 底层背景列：全屏主题渐变，铺入系统安全区（AGC 状态栏沉浸合规）
      Column().width('100%').height('100%')
        .linearGradient({ angle: 180, colors: [[TunBoxColors.bgGradientStart(this.themeRevision), 0.0], [TunBoxColors.bgGradientEnd(this.themeRevision), 1.0]] })
        .expandSafeArea([SafeAreaType.SYSTEM], [SafeAreaEdge.TOP, SafeAreaEdge.BOTTOM])

      Column() {
        // 顶栏预留高度：全额让出 TopNavBar（含状态栏），横竖屏均与太阳主题按钮保持清爽间距
        Blank().height(TunBoxGeometry.headerReserve())

        if (this.wideLayout) {
          // ── 宽屏/平板横屏：左 50% 星图驾驶舱舞台卡 | 右 50% 订阅与局部展开节点面板 ──
          Row() {
            // 横屏高度不足时可滚动左栏，不压缩地图或阻挡模式切换。
            Scroll() {
              this.CockpitCard()
            }
            .align(Alignment.Center)
            .scrollBar(BarState.Off)
            .width('50%')
            .height('100%')
            .padding({
              left: TunBoxGeometry.pagePadding,
              right: TunBoxGeometry.pagePadding / 2,
              top: 8,
              bottom: TunBoxGeometry.dockClearance()
            })

            Column({ space: 10 }) {
              if (this.errorMessage.length > 0) {
                Column() {
                  this.ErrorBanner()
                }
                .width('100%')
                .padding({ left: TunBoxGeometry.pagePadding / 2, right: TunBoxGeometry.pagePadding })
              }

              SubscriptionSection({ wideLayout: true })
                .width('100%')
                .layoutWeight(1)
            }
            .width('50%')
            .height('100%')
            .padding({ top: 8 })
          }
          .width('100%')
          .layoutWeight(1)
          .constraintSize({ maxWidth: TunBoxGeometry.tabContentMaxWidth(true) })
        } else {
          // ── 竖屏（手机 / 平板竖屏）：满宽连接卡 + 下半独立订阅与局部节点面板 ──
          Column() {
            Column() {
              this.CockpitCard()
            }
            .width('100%')
            .padding({
              left: TunBoxGeometry.pagePadding,
              right: TunBoxGeometry.pagePadding,
              top: 4,
              bottom: 8
            })
            .flexShrink(0)

            if (this.errorMessage.length > 0) {
              Column() {
                this.ErrorBanner()
              }
              .width('100%')
              .padding({ left: TunBoxGeometry.pagePadding, right: TunBoxGeometry.pagePadding, bottom: 8 })
              .flexShrink(0)
            }

            // 下半订阅区块：标题行常驻，展开节点面板只覆盖从第一个订阅卡往下的区域
            SubscriptionSection({ wideLayout: false })
              .width('100%')
              .layoutWeight(1)
          }
          .width('100%')
          .layoutWeight(1)
          .constraintSize({ maxWidth: TunBoxGeometry.tabContentMaxWidth(false) })
        }
      }
      .width('100%')
      .height('100%')
      .alignItems(HorizontalAlign.Center)

      // ── 1. 顶部导航浮层（文档 §2.1，无返回）：半透明玻璃 + 下缘渐隐，
      //      内容从它下面滚过去时是「渐变模糊」而不是硬切一块。rightSlot 只留主题切换 ──
      TopNavBar({ title: 'TunBox', wideLayout: this.wideLayout, titleSize: 20, barHeight: 52 }) {
        Row({ space: 8 }) {
          Button() {
            SymbolGlyph($r('sys.symbol.sun_max'))
              .fontSize(20)
              .fontColor([TunBoxTextColors.secondaryFor(this.themeRevision)])
          }
          .width(40)
          .height(40)
          .borderRadius(20)
          .backgroundColor(Color.Transparent)
          .accessibilityText('切换浅色或深色主题')
          .onClick(() => this.toggleTheme())
        }
        .alignItems(VerticalAlign.Center)
      }

      // 诊断面板：蒙层淡入淡出、面板从底边升起（离场原路返回）。
      // 蒙层只负责画颜色；点击语义与改造前完全一致 —— 仍由下面这个全屏容器接管
      // （面板以外的空白处点一下关闭），只是两者现在各有自己的转场。
      if (this.showDiagnostics) {
        Column()
          .width('100%')
          .height('100%')
          .backgroundColor(TunBoxColors.scrim)
          .expandSafeArea([SafeAreaType.SYSTEM], [SafeAreaEdge.TOP, SafeAreaEdge.BOTTOM])
          .transition(TunBoxMotion.fade())
        Column() {
          Blank()
          DiagnosticsSheet({
            diag: this.diagData,
            onRefresh: () => {
              this.refreshDiagnostics();
            },
            onClose: () => { this.closeDiagnostics(); }
          })
            .height('78%')
        }
        .width('100%')
        .height('100%')
        .transition(TunBoxMotion.sheetRise())
        .onClick(() => { this.closeDiagnostics(); })
      }
    }
    .width('100%')
    .height('100%')
  }
}

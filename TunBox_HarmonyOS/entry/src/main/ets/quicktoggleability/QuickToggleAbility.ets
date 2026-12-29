/**
 * 无界面快捷宿主：桌面图标长按「启动代理」与服务卡片点击的共同落点。
 *
 * 与 EntryAbility 的区别：不 loadContent 任何页面，onCreate 里直接跑
 * VpnQuickStart（后台连接/断开）。
 *
 * ── 会话守护者（2026-09-18 真机取证后的设计变更）──
 * 真机日志证实：`:vpn` 扩展进程内申请长时任务必然 401（连续任务只支持 UIAbility
 * 上下文），卡片宿主进程被回收后应用组失去一切驻留凭证，`:vpn` 在 0.3 秒内被系统
 * 连带回收（exit 0），表现为「卡片启动代理几秒即断且不自愈、卡片仍显示已连接」。
 * 因此连接成功（'on'/'already'）后本能力不再立即自毁，而是：
 *   1) 用自身 UIAbility 上下文注册长时任务（统一走 UiGuardian.applyContinuousTask：
 *      优先 taskKeeping —— 官方长时任务类型表里「计算任务」才是隧道保活的正确类型；
 *      未获 ohos.permission.KEEP_BACKGROUND_RUNNING_SYSTEM 受限权限时自动回退
 *      dataTransfer，行为与改造前完全一致；需通知权限，用户侧开启）；
 *   2) 保持存活并低频轮询跨进程权威状态（vpn_status 租约），会话终结即释放；
 *   3) 断开/失败/守护被拒 → 释放任务并自毁（removeMissionAfterTerminate 保证不留痕）。
 * 卡片端由此从「message 到 Form 进程内跑连接」改为「router 到本能力」，
 * Form 回调即刻返回，不再长时间占用宿主。
 *
 * 长时任务被取消/暂停后的处置（2026-10-20 合规整改）：按 BackgroundTaskWatch
 * 给出的**取消原因分类**决定 —— 用户主动停止 / 系统判定不合理使用一律不重挂
 * （接入规范红线），一般性系统取消才允许在退避窗口后重挂，且必须先确认会话仍存活。
 *
 * 历史取证（2026-09-10）：本能力「闪一下」是系统为无页面 UIAbility 建启动窗的
 * 必然副产物而非崩溃；窗口隐形化与自毁时序修正保留（见 blindWindow/scheduleSelfDestroy）。
 * 重复点击/在途请求：单航班 + 末次意图合并，绝不吞点击，也不重复拉起。
 */
import { UIAbility, AbilityConstant, Want } from '@kit.AbilityKit';
import { StageSessionRecovery } from '../commons/services/StageSessionRecovery';
import { initRustNativeBackends } from '../core/RustNative';
import { UnifiedScheduler } from '../commons/services/UnifiedScheduler';
import { window } from '@kit.ArkUI';
import { TrafficStatsStore } from '../commons/services/TrafficStatsStore';
import { TaskProgressUpdater } from '../commons/services/TaskProgressUpdater';
import { BusinessError } from '@kit.BasicServicesKit';
import { SubscriptionUpdateScheduler } from '../commons/services/SubscriptionUpdateScheduler';
import { VpnQuickStart } from '../commons/services/VpnQuickStart';
import { VpnGuardianPolicy } from '../commons/services/VpnGuardianPolicy';
import { UiGuardian, CONTINUOUS_TASK_DISABLED_DETAIL } from '../commons/services/UiGuardian';
import { BackgroundTaskWatch } from '../commons/services/BackgroundTaskWatch';
import { ConnectionOrchestrator } from '../commons/services/ConnectionOrchestrator';
import { CORE_READY_WAIT_MS } from '../commons/services/VpnRecoveryPolicy';
import { FormStateSync } from '../commons/services/FormStateSync';
import { ShortcutOutcomeLog, ShortcutOutcomeRecord } from '../commons/services/ShortcutOutcomeLog';
import { AppLogger } from '../commons/utils/AppLogger';
import { PersistentLogStore } from '../commons/services/PersistentLogStore';

const TAG = 'QuickToggleAbility';
/** 明确「只连接」的快捷方式参数值（与 shortcuts_config.json 保持一致） */
const MODE_START = 'start';
/** 无参数/其它值一律按切换处理（服务卡片等入口共用） */
const MODE_TOGGLE = 'toggle';
/** 完全透明色：用于抹掉无界面能力的启动窗与主窗口底色 */
const COLOR_TRANSPARENT = '#00000000';
/**
 * 兜底寿命守护：无页面能力一旦悬留就是一块黑屏，任何异常路径都不允许它常驻。
 * 覆盖最慢建连路径（扩展拉起 + 就绪 + DNS 可达上限），守护模式接管后撤销。
 *
 * 就绪窗口取 CORE_READY_WAIT_MS（从内核原生时限派生），其余环节沿用原有 30s 余量
 * —— 不能再写死 60s：订阅自带规则集时内核启动期要联网加载，就绪可能超过 30s，
 * 写死的守护会在连接进行到一半时把宿主能力连同连接一起终止。
 */
const MAX_LIFETIME_MS = CORE_READY_WAIT_MS + 30000;
/** 自毁前等待 windowStage 就绪的上限（极快的「已连接」短路会早于窗口创建） */
const WINDOW_STAGE_GRACE_MS = 1500;
/** 轮询 windowStage 就绪的步长 */
const WINDOW_STAGE_POLL_MS = 100;
/** 守护期权威态轮询周期：低频，避免电量与调度噪音 */
const GUARDIAN_POLL_MS = 15000;
/** 连续缺失多少次才判定会话终结（≈30s，容忍扩展重启窗口与文件读写抖动） */
const GUARDIAN_MISS_THRESHOLD = 2;

export default class QuickToggleAbility extends UIAbility {
  private running: boolean = false;
  private pendingMode: string = '';
  private windowStageReady: boolean = false;
  private destroyScheduled: boolean = false;
  private destroyed: boolean = false;
  private lifetimeTimer: number = -1;
  /** 守护态：已持有连续任务并轮询会话租约 */
  private guardianActive: boolean = false;
  private guardianTimer: number = -1;
  private guardianMisses: number = 0;
  private guardianChecking: boolean = false;
  /** 自愈单航班：重连在途时不再叠加新的尝试 */
  private healing: boolean = false;
  /** 主窗口句柄：守护接管后用于最小化回桌面（设备不支持时降级为透明悬窗）。 */
  private mainWindow: window.Window | null = null;

  onCreate(want: Want, launchParam: AbilityConstant.LaunchParam): void {
    initRustNativeBackends();
    StageSessionRecovery.noteUiLaunch();
    PersistentLogStore.init(this.context, 'quick');
    SubscriptionUpdateScheduler.instance().listenForWork(this.context.getApplicationContext());
    this.armLifetimeGuard();
    AppLogger.info(TAG, 'headless host created (no page loaded by design)');
    // 取消与暂停由 UiGuardian 的同一个看门狗处理，快捷宿主不单独安排重试。
    BackgroundTaskWatch.ensure();
    this.syncBackgroundMode();
    // 卡片/快捷方式拉起本宿主 = 显式用户操作：清除"用户主动停止后台任务"的抑制态
    UiGuardian.clearExternalCancelSuppression();
    this.enqueue(this.resolveMode(want));
  }

  onSaveState(reason: AbilityConstant.StateType, wantParam: Record<string, Object>): AbilityConstant.OnSaveResult {
    wantParam['tunbox_recovery'] = true;
    return AbilityConstant.OnSaveResult.RECOVERY_AGREE;
  }

  onNewWant(want: Want, launchParam: AbilityConstant.LaunchParam): void {
    // 复用任务栈时的第二次点击（守护期间卡片再次点击 = 断开/重连意图）：必须生效。
    if (this.destroyed) {
      return;
    }
    AppLogger.info(TAG, 'headless host re-used (onNewWant)');
    // 复用任务栈的再次点击同样是显式用户操作（守护期间再次点击 = 断开/重连意图）
    UiGuardian.clearExternalCancelSuppression();
    this.enqueue(this.resolveMode(want));
  }

  onForeground(): void {
    this.drain();
  }

  private syncBackgroundMode(): void {
    // 无页面宿主不代表主界面可见。主界面同时打开时以 EntryAbility 为准。
    if (AppStorage.get<boolean>('tb_app_foreground') === true) { return; }
    AppStorage.setOrCreate('tb_app_foreground', false);
    ConnectionOrchestrator.instance().setAppBackground(true);
    TaskProgressUpdater.setBackground(true);
    TrafficStatsStore.setAppBackground(true);
  }

  onBackground(): void {
    this.syncBackgroundMode();
    PersistentLogStore.flush();
    // 前台的窗口生命周期可能被系统提前收起；在途任务照常继续，这里只做推进。
    this.drain();
  }

  onWindowStageCreate(windowStage: window.WindowStage): void {
    this.windowStageReady = true;
    this.blindWindow(windowStage);
    this.drain();
  }

  onWindowStageDestroy(): void {
    this.windowStageReady = false;
    this.mainWindow = null;
  }

  onDestroy(): void {
    this.destroyed = true;
    this.running = false;
    this.pendingMode = '';
    this.windowStageReady = false;
    this.clearLifetimeGuard();
    this.clearGuardianTimer();
    this.guardianActive = false;
    UiGuardian.onHostDestroyed(this.context).catch((): void => {
      AppLogger.warn(TAG, 'continuous task cleanup failed at destroy');
    });
    AppLogger.info(TAG, 'headless host destroyed');
  }

  /**
   * 把无内容窗口彻底变透明。
   * 这里全部是 UI-only 调用：headless 路径下必须独立 try/catch，
   * 任何失败只降级为「可能可见一闪」，绝不能把整个快捷动作带崩。
   */
  private blindWindow(windowStage: window.WindowStage): void {
    try {
      const mainWindow = windowStage.getMainWindowSync();
      mainWindow.setWindowBackgroundColor(COLOR_TRANSPARENT);
      this.mainWindow = mainWindow;
    } catch (error) {
      AppLogger.warn(TAG,
        `blind window failed (UI-only API): ${AppLogger.errText(error)}`);
    }
  }

  /** 守护接管后自动退回桌面（用户要求 2026-09-18）。minimize 在部分机型返回 801，
   *  失败仅降级为「透明窗口留在桌面」，不影响守护职责。 */
  private retreatToDesktop(): void {
    const target = this.mainWindow;
    if (target === null) {
      AppLogger.warn(TAG, 'guardian retreat skipped: no main window handle');
      return;
    }
    target.minimize().then((): void => {
      AppLogger.info(TAG, 'guardian minimized to desktop');
    }).catch((error: Error): void => {
      const err = error as BusinessError;
      AppLogger.warn(TAG, `guardian minimize unsupported code=${err.code} msg=${err.message}`);
    });
  }

  private resolveMode(want: Want): string {
    const params = want.parameters;
    if (params !== undefined && params['vpn_shortcut'] === MODE_START) {
      return MODE_START;
    }
    return MODE_TOGGLE;
  }

  /** 合并为最后一次有效意图，但绝不因能力已启动或前一次尚未完成而静默丢弃。 */
  private enqueue(mode: string): void {
    if (this.destroyed) {
      return;
    }
    this.pendingMode = mode;
    this.drain();
  }

  private drain(): void {
    if (this.destroyed || this.running || this.pendingMode.length === 0) {
      return;
    }
    const mode = this.pendingMode;
    this.pendingMode = '';
    this.running = true;
    const startedAt = Date.now();
    let outcome = 'failed';
    AppLogger.info(TAG, `quick action started: mode=${mode}`);
    VpnQuickStart.run(mode, this.context).then((result: string): void => {
      outcome = result;
      AppLogger.info(TAG, `quick action done: ${result}`);
      this.recordOutcome(mode, result, '', startedAt);
    }).catch((error: Error): void => {
      AppLogger.error(TAG, `quick action failed: ${error.message}`);
      this.recordOutcome(mode, 'failed', error.message, startedAt);
    }).finally((): void => {
      this.running = false;
      if (this.destroyed) {
        return;
      }
      if (this.pendingMode.length > 0) {
        this.drain();
        return;
      }
      if (VpnGuardianPolicy.shouldGuard(outcome)) {
        this.enterGuardian(outcome);
        return;
      }
      if (outcome === 'off') {
        // 用户明确断开整个会话，包括主界面申请或仍在申请的任务。
        UiGuardian.release().finally((): void => { this.scheduleSelfDestroy(); });
        this.guardianActive = false;
        this.clearGuardianTimer();
        return;
      }
      if (this.guardianActive) {
        // 守护期间动作以非守护结果收尾（断开/失败/no_node）：释放后自毁。
        this.releaseGuardian('action-' + outcome);
        return;
      }
      this.scheduleSelfDestroy();
    });
  }

  /**
   * 进入守护：用本 UIAbility 的上下文注册长时任务。
   *
   * 与主界面共用 UiGuardian 的申请、任务持有记录和自动重挂策略。
   * 成功 → 常驻并低频轮询权威租约；失败（如通知被禁用）→ 如实记录并恢复自毁路径，
   * 让系统按既有语义处理会话，绝不静默伪装成功。
   */
  private async enterGuardian(outcome: string): Promise<void> {
    this.clearLifetimeGuard();
    try {
      UiGuardian.watchSession(this.context,
        (): Promise<boolean> => ConnectionOrchestrator.instance().shouldKeepSessionGuard());
      const result = await UiGuardian.applyContinuousTask(this.context);
      if (this.destroyed || this.running) { return; }
      // 配置层面关闭长时任务时 detail 为 CONTINUOUS_TASK_DISABLED_DETAIL：
      // 这不是申请失败（不是权限/机型问题），不能走失败自毁分支。
      if (!result.ok && !UiGuardian.hasTask() && result.detail !== CONTINUOUS_TASK_DISABLED_DETAIL) {
        const detail = `guard-denied(${result.detail})`;
        AppLogger.warn(TAG, `continuous task registration failed: ${detail}`);
        const record = new ShortcutOutcomeRecord();
        record.at = Date.now();
        record.mode = 'guard';
        record.result = 'failed';
        record.detail = detail;
        record.elapsedMs = 0;
        ShortcutOutcomeLog.record(this.context, record);
        this.scheduleSelfDestroy();
        return;
      }
      this.guardianActive = true;
      this.guardianMisses = 0;
      this.armGuardianPoll();
      this.retreatToDesktop();
      AppLogger.info(TAG, `guardian engaged after ${outcome} (type=${result.kind} continuous task registered)`);
    } catch (e) {
      const err = e as BusinessError;
      const detail = `guard-denied(code=${err.code} ${err.message})`;
      AppLogger.warn(TAG, `continuous task registration failed: ${detail}`);
      const record = new ShortcutOutcomeRecord();
      record.at = Date.now();
      record.mode = 'guard';
      record.result = 'failed';
      record.detail = detail;
      record.elapsedMs = 0;
      ShortcutOutcomeLog.record(this.context, record);
      this.scheduleSelfDestroy();
    }
  }

  private armGuardianPoll(): void {
    this.clearGuardianTimer();
    this.guardianTimer = UnifiedScheduler.every((): void => {
      this.checkSessionAlive();
    }, GUARDIAN_POLL_MS);
  }

  private clearGuardianTimer(): void {
    if (this.guardianTimer >= 0) {
      UnifiedScheduler.clear(this.guardianTimer);
      this.guardianTimer = -1;
    }
  }

  /** 跨进程权威判据（与 UI/Form 侧同源）：租约缺失连续达阈值 → 会话终结 → 释放守护。 */
  private checkSessionAlive(): void {
    if (this.destroyed || !this.guardianActive || this.running || this.guardianChecking) {
      return;
    }
    this.guardianChecking = true;
    const orchestrator = ConnectionOrchestrator.instance();
    orchestrator.init(this.context);
    orchestrator.authorityState().then((state): void => {
      this.guardianChecking = false;
      if (this.destroyed || !this.guardianActive || this.running) {
        return;
      }
      if (state.reason === 'session-ended') {
        this.releaseGuardian('session-ended');
        return;
      }
      if (state.connected || state.recovering) {
        this.guardianMisses = 0;
        return;
      }
      this.guardianMisses = VpnGuardianPolicy.normalizeMisses(this.guardianMisses + 1);
      if (!VpnGuardianPolicy.shouldReleaseOnLeaseLoss(this.guardianMisses, GUARDIAN_MISS_THRESHOLD)) {
        return;
      }
      // 会话租约连续缺失 = 隧道没了（扩展进程被回收 / 内核崩溃）。
      // 关键区分：**用户意图是否仍是"想连着"**。
      //  - 意图还在（desiredConnected）：这是"被杀后台"，守护者应该自己爬起来重连；
      //    原来这里无条件 release，等于把"用户还得手动再点一次"当成方案。
      //  - 意图已断：按原语义释放并自毁。
      if (state.desiredConnected) {
        AppLogger.warn(TAG, `guardian lost session x${this.guardianMisses} but intent still on; self-healing`);
        this.selfHeal();
        return;
      }
      AppLogger.warn(TAG, `guardian releasing: session authority lost x${this.guardianMisses}`);
      this.releaseGuardian('session-lost');
    }).catch((error: Error): void => {
      this.guardianChecking = false;
      // 读失败同样计入缺失：守护不能因权威通道损坏而无限驻留。
      if (this.destroyed || !this.guardianActive) {
        return;
      }
      AppLogger.warn(TAG, `guardian authority read failed: ${error.message}`);
      this.guardianMisses = VpnGuardianPolicy.normalizeMisses(this.guardianMisses + 1);
      if (VpnGuardianPolicy.shouldReleaseOnLeaseLoss(this.guardianMisses, GUARDIAN_MISS_THRESHOLD)) {
        this.releaseGuardian('authority-unreadable');
      }
    });
  }

  /** 与前台/冷启动共用恢复链，禁止用快捷启动重放用户意图或另起一组重试。 */
  private selfHeal(): void {
    if (this.destroyed || !this.guardianActive || this.healing) { return; }
    this.healing = true;
    this.guardianMisses = 0;
    ConnectionOrchestrator.instance().restoreKilledSession(this.context).then((reason: string): void => {
      if (this.destroyed || !this.guardianActive) { return; }
      AppLogger.info(TAG, `guardian self-heal: ${reason}`);
      if (reason === 'no-intent' || reason.startsWith('phase-') || reason === 'no-recovery-target') {
        this.releaseGuardian(`recovery-ended:${reason}`);
      }
    }).catch((error: Error): void => {
      AppLogger.warn(TAG, `guardian self-heal failed: ${error.message}`);
    }).finally((): void => { this.healing = false; });
  }

  /** 释放守护：注销连续任务 → 尽力把真实状态刷到卡片 → 自毁。 */
  private releaseGuardian(reason: string): void {
    if (!this.guardianActive) {
      this.scheduleSelfDestroy();
      return;
    }
    this.guardianActive = false;
    this.clearGuardianTimer();
    const stop = UiGuardian.releaseIfOwned(this.context);
    AppLogger.info(TAG, `guardian released (${reason})`);
    stop.then((): Promise<void> => {
      return FormStateSync.calibrate(this.context).then((snapshot): Promise<void> => {
        return FormStateSync.publish(this.context, snapshot);
      }).catch((): void => {
        AppLogger.warn(TAG, 'guardian release card refresh failed');
      });
    }).finally((): void => {
      this.scheduleSelfDestroy();
    });
  }

  private recordOutcome(mode: string, result: string, detail: string, startedAt: number): void {
    const record = new ShortcutOutcomeRecord();
    record.at = Date.now();
    record.mode = mode;
    record.result = result;
    record.detail = detail.length > 0 ? detail : VpnQuickStart.lastDetail();
    record.elapsedMs = Date.now() - startedAt;
    ShortcutOutcomeLog.record(this.context, record);
  }

  /**
   * 自毁时序修正：terminateSelf 必须发生在 windowStage 创建之后。
   * 若在 onCreate 里同步短路完（如「已连接」直接返回 already）就立刻 terminateSelf，
   * 框架会以 null windowStage 走窗口销毁路径（真机 hilog 里的 [JUA2516]null windowStage），
   * 窗口状态错位且有把启动窗留在屏幕上的风险。这里最多等 WINDOW_STAGE_GRACE_MS。
   */
  private scheduleSelfDestroy(): void {
    if (this.destroyScheduled || this.destroyed || this.guardianActive) {
      return;
    }
    this.destroyScheduled = true;
    if (this.windowStageReady) {
      this.terminate('window-stage-ready');
      return;
    }
    let waited = 0;
    const step = (): void => {
      if (this.destroyed) {
        return;
      }
      if (this.windowStageReady) {
        this.terminate('window-stage-late');
        return;
      }
      waited = waited + WINDOW_STAGE_POLL_MS;
      if (waited >= WINDOW_STAGE_GRACE_MS) {
        this.terminate('window-stage-timeout');
        return;
      }
      setTimeout(step, WINDOW_STAGE_POLL_MS);
    };
    setTimeout(step, WINDOW_STAGE_POLL_MS);
  }

  private terminate(reason: string): void {
    if (this.destroyed) {
      return;
    }
    this.destroyed = true;
    this.clearLifetimeGuard();
    this.clearGuardianTimer();
    AppLogger.info(TAG, `terminateSelf (${reason})`);
    this.context.terminateSelf().catch((error: Error): void => {
      // 自毁失败不重试（重试可能循环）：只记录，交给兜底寿命守护与系统回收。
      AppLogger.warn(TAG, `terminateSelf failed: ${error.message}`);
    });
  }

  private armLifetimeGuard(): void {
    this.clearLifetimeGuard();
    this.lifetimeTimer = setTimeout((): void => {
      this.lifetimeTimer = -1;
      if (this.guardianActive) {
        return;
      }
      AppLogger.warn(TAG, 'lifetime guard fired: forcing terminate to avoid a stuck blank window');
      this.terminate('lifetime-guard');
    }, MAX_LIFETIME_MS);
  }

  private clearLifetimeGuard(): void {
    if (this.lifetimeTimer >= 0) {
      clearTimeout(this.lifetimeTimer);
      this.lifetimeTimer = -1;
    }
  }
}

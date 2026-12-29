/**
 * UI 进程会话守护（App 内手动连接路径的防杀）+ **长时任务类型协商**。
 *
 * 真机取证（2026-09-24）：只有卡片/快捷方式路径（QuickToggleAbility）注册了
 * 连续任务；App 内手动点启动的路径没有任何驻留凭证 —— UI 进程退后台几分钟即被
 * 系统回收，VpnExtensionAbility 无独立驻留资格，跟着宿主进程组被连带杀掉
 * （表现为"启动没几分钟就被杀"）。
 *
 * 本服务在连接成功后用当前 UIAbility 上下文注册长时任务，断开/失败时释放。
 * HomePage/EntryAbility 驱动 engage/release；会话有效期间每 30 秒核对实际后台任务。
 *
 * ── 合规边界（对照官方《Background Tasks Kit 接入规范》）──────────────────
 *  - **类型**：长时任务类型表里 DATA_TRANSFER =「非托管形式的上传、下载」，
 *    TASK_KEEPING =「计算任务」（场景举例：杀毒软件）。VPN 隧道保活语义上更接近后者，
 *    但 taskKeeping 依赖受限权限 `ohos.permission.KEEP_BACKGROUND_RUNNING_SYSTEM`
 *    （SDK `BackgroundTaskMode` 注释原文：非 PC/2-in-1 设备用 MODE_TASK_KEEPING 需先申请
 *    该 ACL 权限），未获 AGC 审批前拿不到。
 *    优先尝试 taskKeeping，失败时回退 dataTransfer。明确拒绝授权后本轮不再重复请求。
 *  - **dataTransfer 的固有风险（已由 SDK 枚举坐实）**：系统会因
 *    「DATA_TRANSFER 类型但传输速率过低」取消 / 暂停长时任务
 *    （ContinuousTaskCancelReason.SYSTEM_CANCEL_DATA_TRANSFER_LOW_SPEED = 4、
 *    ContinuousTaskSuspendReason.SYSTEM_SUSPEND_DATA_TRANSFER_LOW_SPEED = 4）。
 *    VPN 隧道空闲时用户流量本就低，会稳定踩中 → 长时任务一被取消/暂停，
 *    全应用失去「所有进程不被挂起」的保护 → 扩展进程定时器停摆 → 存活租约停更
 *    → UI 误判 core died → 拆隧道重连。
 *    这条链**不能靠换类型解决**（taskKeeping 基本申请不到），靠三件套兜：
 *    ① TaskProgressUpdater 周期推进度，避免被判「无进度」；
 *    ② BackgroundTaskWatch 感知取消/暂停；
 *    ③ UiGuardian 看门狗按退避重挂（earliestRearmAt / watchdogAttempts）。
 *  - **用户主动停止**：删除长时任务通知 = 用户主动停止后台任务。由
 *    BackgroundTaskWatch 感知并按 reason 分类后，本服务进入抑制态
 *    （autoEngageSuppressed）；抑制期内的自动补挂一律跳过，只有显式用户操作
 *    （连接按钮 / 卡片 / 快捷方式 → clearExternalCancelSuppression()）才会
 *    清除抑制并允许重挂。
 *  - **进度更新**：只有 dataTransfer 能推实况窗进度（首次不得超过 10 分钟），
 *    由 TaskProgressUpdater 用申请返回的 notificationId 承担；taskKeeping
 *    **不得**修改长时任务通知内容（非数据传输任务），故不推实况窗进度，
 *    速率/运行时长继续由应用自有常驻通知（TunBoxNotifier）承载。
 */
import backgroundTaskManager from '@ohos.resourceschedule.backgroundTaskManager';
import { UnifiedScheduler } from './UnifiedScheduler';
// `WantAgent` 是模块的**具名类型导出**（不是 wantAgent 命名空间的成员），
// 必须与命名空间一起具名导入 —— 与 TunBoxNotifier.ets 的既有写法一致。
import { wantAgent, WantAgent } from '@kit.AbilityKit';
import type { BusinessError } from '@kit.BasicServicesKit';
import { AppLogger } from '../utils/AppLogger';
import { TaskProgressUpdater, ContinuousTaskKind } from './TaskProgressUpdater';
import type { ContinuousTaskVerdict } from './BackgroundTaskWatch';

const TAG = 'UiGuardian';
const WATCHDOG_INTERVAL_MS: number = 30000;
const WATCHDOG_RETRY_LIMIT: number = 3;
/**
 * 长时任务开关（0.7.7.1 恢复）。
 *
 * true ：优先尝试 taskKeeping，失败时回退 dataTransfer。
 * false：完全不申请，通知栏只留应用自有速率卡（0.7.7 的实验形态，已放弃）。
 */
const CONTINUOUS_TASK_ENABLED: boolean = true;
/** 关闭时回给调用方的 detail（QuickToggleAbility 据此不把会话判成失败） */
export const CONTINUOUS_TASK_DISABLED_DETAIL: string = 'continuous task disabled by config';

/**
 * 一次长时任务申请的结果。
 * 调用方据此决定后续接线与日志（不再直接触碰 startBackgroundRunning）。
 */
export class ContinuousTaskApplyResult {
  /** 是否申请成功 */
  ok: boolean = false;
  /** 最终生效的长时任务类型（NONE = 失败） */
  kind: ContinuousTaskKind = ContinuousTaskKind.NONE;
  /** 长时任务通知 id（只有 dataTransfer 会用它推实况窗进度） */
  notificationId: number = -1;
  /** 系统任务 ID 与通知 ID 不同，用于过滤上一会话迟到的取消/暂停事件。 */
  continuousTaskId: number = -1;
  /** 失败原因（成功时为空串） */
  detail: string = '';
}

export class UiGuardian {
  private static registered: boolean = false;
  private static engaging: boolean = false;
  /**
   * 用户主动停止 / 系统判定不合理使用后的**自动**重挂抑制态。
   *
   * 规范依据：《Background Tasks Kit 接入规范》——用户主动停止后取消长时任务，
   * 不得立即再次申请；系统判定应用不合理使用长时任务并取消/暂停后，也不得立即
   * 再次申请。进程级布尔：置 true 后 engage()/rearm() 的自动补挂一律跳过，
   * 只有显式用户操作（连接按钮 / 卡片 / 快捷方式 → clearExternalCancelSuppression()）
   * 才解除。
   *
   * 改造前该字段从未被赋 true（死代码），导致"取消后 1 秒无条件重挂"直接命中
   * 上面两条违规红线 —— 现由 BackgroundTaskWatch 的 reason 分类结果驱动。
   */
  private static autoEngageSuppressed: boolean = false;
  /** 抑制原因（诊断用；只记录，不参与判定） */
  private static suppressReason: string = '';
  /** 最早可重挂时间戳（0 = 无退避限制）；由一般性系统取消事件写入 */
  private static earliestRearmAt: number = 0;
  /** 当前实际生效的长时任务类型（诊断 / 分叉用） */
  private static currentKind: ContinuousTaskKind = ContinuousTaskKind.NONE;
  /** 最近一次申请返回的长时任务通知 id（暂停恢复时用于把进度心跳接回来） */
  private static lastNotificationId: number = -1;
  private static lastContinuousTaskId: number = -1;
  private static retiredTaskIds: number[] = [];
  private static generation: number = 0;
  private static taskWrites: Promise<void> = Promise.resolve();
  private static watchdogTimer: number = -1;
  private static watchdogContext: Context | null = null;
  private static sessionCheck: (() => Promise<boolean>) | null = null;
  // 主窗口和快捷窗口可能共存。另一个窗口只在原宿主销毁后才可接续任务。
  private static standbyContext: Context | null = null;
  private static standbyCheck: (() => Promise<boolean>) | null = null;
  private static watchdogBusy: boolean = false;
  private static watchdogCheckId: number = 0;
  private static watchdogAttempts: number = 0;
  private static missingSince: number = 0;
  private static suspended: boolean = false;
  // 暂停期间任务仍属于原 UIAbility，即使已停止看门狗也要能按 ID 释放。
  private static taskOwner: Context | null = null;
  private static taskKeepingDenied: boolean = false;
  // 低速取消后即便重新申请成功，也不能重置本次用户操作的自动重挂次数。
  private static lowSpeedCancellations: number = 0;

  /**
   * **全工程唯一**的长时任务申请入口（唯一调用 startBackgroundRunning 的地方）。
   *
   * 类型选择：
   *  1. 优先 API 21+ 的 `ContinuousTaskRequest` 重载申请
   *     `BackgroundTaskMode.MODE_TASK_KEEPING` + `BackgroundTaskSubmode.SUBMODE_NORMAL_NOTIFICATION`；
   *  2. 失败（无 `KEEP_BACKGROUND_RUNNING_SYSTEM` 授权 / 设备不支持 / 其它错误）
   *     → **回退**到现状的 `['dataTransfer']` 字符串重载，行为与改造前完全一致；
   *  3. 两者都失败 → 如实记 warn，绝不伪装成功。
   *
   * 申请成功后统一做三件事：记账（registered / 类型 / 通知 id）、接线进度心跳
   * （TaskProgressUpdater 按类型分叉）、清理退避门禁。
   */
  static async applyContinuousTask(context: Context): Promise<ContinuousTaskApplyResult> {
    if (!CONTINUOUS_TASK_ENABLED) {
      // 实验：不申请长时任务；顺手清掉上一次运行可能残留的任务（系统卡随之消失）
      try {
        await backgroundTaskManager.stopBackgroundRunning(context);
      } catch (e) {
        // 没有存量任务时会报错，忽略
      }
      const off: ContinuousTaskApplyResult = new ContinuousTaskApplyResult();
      off.ok = false;
      off.kind = ContinuousTaskKind.NONE;
      off.detail = CONTINUOUS_TASK_DISABLED_DETAIL;
      AppLogger.info(TAG, 'continuous task disabled by config: app notification is the only card');
      return off;
    }
    const generation = UiGuardian.generation;
    const operation = UiGuardian.taskWrites.then(async (): Promise<ContinuousTaskApplyResult> => {
      if (generation !== UiGuardian.generation || UiGuardian.autoEngageSuppressed) {
        const cancelled = new ContinuousTaskApplyResult();
        cancelled.detail = 'session ended before registration';
        return cancelled;
      }
      if (UiGuardian.registered || UiGuardian.suspended) {
        const current = new ContinuousTaskApplyResult();
        current.ok = UiGuardian.registered;
        current.kind = UiGuardian.currentKind;
        current.notificationId = UiGuardian.lastNotificationId;
        current.continuousTaskId = UiGuardian.lastContinuousTaskId;
        current.detail = UiGuardian.suspended ? 'task suspended' : 'already registered';
        return current;
      }
      if (!UiGuardian.backoffElapsed()) {
        const deferred = new ContinuousTaskApplyResult();
        deferred.detail = 'registration deferred by backoff';
        return deferred;
      }
      if (UiGuardian.missingSince > 0) {
        if (UiGuardian.watchdogAttempts >= WATCHDOG_RETRY_LIMIT) {
          const exhausted = new ContinuousTaskApplyResult();
          exhausted.detail = 'automatic registration budget exhausted';
          return exhausted;
        }
        // Shared by page refresh and watchdog: neither path bypasses the same budget.
        UiGuardian.watchdogAttempts++;
      }
      const result = await UiGuardian.applyContinuousTaskNow(UiGuardian.watchdogContext ?? context, generation);
      if (!result.ok && generation === UiGuardian.generation && !UiGuardian.autoEngageSuppressed) {
        UiGuardian.earliestRearmAt = Math.max(UiGuardian.earliestRearmAt,
          Date.now() + WATCHDOG_INTERVAL_MS);
      }
      return result;
    });
    UiGuardian.taskWrites = operation.then((): void => {}, (): void => {});
    return await operation;
  }

  private static async applyContinuousTaskNow(context: Context,
    generation: number): Promise<ContinuousTaskApplyResult> {
    const result: ContinuousTaskApplyResult = new ContinuousTaskApplyResult();
    let agent: WantAgent | null = null;
    try {
      const agentRequest: wantAgent.WantAgentInfo = {
        wants: [{
          bundleName: 'com.tunbox.client',
          moduleName: 'entry',
          abilityName: 'EntryAbility'
        }],
        operationType: wantAgent.OperationType.START_ABILITY,
        requestCode: 0,
        // UPDATE_PRESENT_FLAG 的 SDK 原文是「替换已存在 WantAgent 的额外信息」
        // （= 复用同一个 WantAgent 记录，不累积垃圾记录），**不是**"把应用拉到
        // 前台"。重挂时真正可见的副作用是系统重新贴出长时任务通知（官方说明：
        // 申请成功会有通知、且不伴随提示音）。
        wantAgentFlags: [wantAgent.WantAgentFlags.UPDATE_PRESENT_FLAG]
      };
      agent = await wantAgent.getWantAgent(agentRequest);
    } catch (e) {
      result.detail = `want agent build failed: ${AppLogger.errText(e)}`;
      AppLogger.warn(TAG, `continuous task registration aborted: ${result.detail}`);
      return result;
    }
    if (agent === null) {
      result.detail = 'want agent build returned nothing';
      AppLogger.warn(TAG, `continuous task registration aborted: ${result.detail}`);
      return result;
    }

    if (UiGuardian.taskKeepingDenied) {
      return await UiGuardian.tryStartDataTransfer(context, generation, agent);
    }
    const tk = await UiGuardian.tryStartTaskKeeping(context, generation, agent);
    if (tk.ok || generation !== UiGuardian.generation) { return tk; }
    const dt = await UiGuardian.tryStartDataTransfer(context, generation, agent);
    if (dt.ok || generation !== UiGuardian.generation) { return dt; }
    result.detail = `both taskKeeping and dataTransfer failed: ${tk.detail} | ${dt.detail}`;
    AppLogger.warn(TAG, `continuous task registration failed: ${result.detail}`);
    return result;
  }

  private static async tryStartDataTransfer(context: Context, generation: number,
    agent: WantAgent): Promise<ContinuousTaskApplyResult> {
    const result: ContinuousTaskApplyResult = new ContinuousTaskApplyResult();
    if (generation !== UiGuardian.generation) { return result; }
    try {
      const modes: string[] = ['dataTransfer'];
      const res = await backgroundTaskManager.startBackgroundRunning(context, modes, agent);
      result.ok = true;
      result.kind = ContinuousTaskKind.DATA_TRANSFER;
      result.notificationId = (res !== undefined && res !== null) ? res.notificationId : -1;
      result.continuousTaskId = res?.continuousTaskId ?? -1;
      result.detail = 'dataTransfer';
      await UiGuardian.acceptApplication(context, generation, result);
      if (result.ok) {
        AppLogger.info(TAG, 'continuous task registered (type=dataTransfer, live view + quota ring)');
      }
      return result;
    } catch (e) {
      result.detail = AppLogger.errText(e);
      AppLogger.warn(TAG,
        `dataTransfer continuous task request failed: ${result.detail}`);
      return result;
    }
  }

  private static async tryStartTaskKeeping(context: Context, generation: number,
    agent: WantAgent): Promise<ContinuousTaskApplyResult> {
    const result: ContinuousTaskApplyResult = new ContinuousTaskApplyResult();
    if (generation !== UiGuardian.generation) { return result; }
    try {
      const request = new backgroundTaskManager.ContinuousTaskRequest();
      request.backgroundTaskModes = [backgroundTaskManager.BackgroundTaskMode.MODE_TASK_KEEPING];
      request.backgroundTaskSubmodes = [backgroundTaskManager.BackgroundTaskSubmode.SUBMODE_NORMAL_NOTIFICATION];
      request.wantAgent = agent;
      const res = await backgroundTaskManager.startBackgroundRunning(context, request);
      result.ok = true;
      result.kind = ContinuousTaskKind.TASK_KEEPING;
      result.notificationId = (res !== undefined && res !== null) ? res.notificationId : -1;
      result.continuousTaskId = res?.continuousTaskId ?? -1;
      result.detail = 'taskKeeping';
      await UiGuardian.acceptApplication(context, generation, result);
      if (result.ok) {
        AppLogger.info(TAG, 'continuous task registered (type=taskKeeping submode=normalNotification)');
      }
      return result;
    } catch (e) {
      if (generation === UiGuardian.generation && (e as BusinessError).code === 201) {
        UiGuardian.taskKeepingDenied = true;
        AppLogger.info(TAG, 'taskKeeping permission denied (201), using dataTransfer for this session');
      }
      result.ok = false;
      result.kind = ContinuousTaskKind.NONE;
      result.detail = AppLogger.errText(e);
      return result;
    }
  }

  private static async acceptApplication(context: Context, generation: number,
    result: ContinuousTaskApplyResult): Promise<void> {
    if (generation !== UiGuardian.generation || UiGuardian.autoEngageSuppressed) {
      await UiGuardian.stopTask(context, result.continuousTaskId);
      result.ok = false;
      result.kind = ContinuousTaskKind.NONE;
      result.detail = 'session ended during registration';
      return;
    }
    UiGuardian.taskOwner = context;
    UiGuardian.onApplied(result);
  }

  /** 申请成功后的统一记账与接线。 */
  private static onApplied(result: ContinuousTaskApplyResult): void {
    UiGuardian.registered = true;
    UiGuardian.currentKind = result.kind;
    UiGuardian.lastNotificationId = result.notificationId;
    UiGuardian.lastContinuousTaskId = result.continuousTaskId;
    UiGuardian.retiredTaskIds = UiGuardian.retiredTaskIds.filter((id: number): boolean =>
      id !== result.continuousTaskId);
    // 成功挂上即解除退避门禁（退避只针对"紧接着的重挂尝试"）
    UiGuardian.earliestRearmAt = 0;
    UiGuardian.missingSince = 0;
    UiGuardian.watchdogAttempts = 0;
    UiGuardian.suspended = false;
    // 进度心跳按类型分叉：dataTransfer 接管通知 id 推实况窗；taskKeeping 不碰通知内容。
    TaskProgressUpdater.attach(result.notificationId, result.kind);
  }

  /**
   * 连接成功后调用（HomePage 连接态同步 / EntryAbility.onBackground 补挂）。
   *
   * 显式用户操作路径（连接按钮 / 卡片 / 快捷方式）请先调
   * clearExternalCancelSuppression() 解除抑制态与退避门禁。
   * 返回 true = 长时任务已挂上；false = 未挂（被抑制 / 退避未到 / 申请失败）。
   */
  static async engage(context: Context, sessionCheck?: () => Promise<boolean>): Promise<boolean> {
    if (sessionCheck !== undefined && !UiGuardian.autoEngageSuppressed) {
      UiGuardian.watchSession(context, sessionCheck);
    }
    // 系统暂停的长时任务仍然存在：此时重复申请会被 9800005 拒绝（真机 2026-11-27 取证），
    // 与自检同口径交给 watchdog 在系统恢复时接回记账。
    if (UiGuardian.suspended) {
      return UiGuardian.registered;
    }
    if (UiGuardian.registered || UiGuardian.engaging) {
      return UiGuardian.registered;
    }
    if (UiGuardian.missingSince > 0 && UiGuardian.watchdogAttempts >= WATCHDOG_RETRY_LIMIT) {
      return false;
    }
    if (UiGuardian.autoEngageSuppressed) {
      AppLogger.info(TAG,
        `guardian engage skipped: suppressed (${UiGuardian.suppressReason}); explicit user action required`);
      return false;
    }
    if (!UiGuardian.backoffElapsed()) {
      return false;
    }
    UiGuardian.engaging = true;
    try {
      const result: ContinuousTaskApplyResult = await UiGuardian.applyContinuousTask(context);
      if (!result.ok) {
        AppLogger.warn(TAG, `guardian engage failed: ${result.detail}`);
        return false;
      }
      AppLogger.info(TAG, `guardian engaged (type=${result.kind})`);
      return true;
    } catch (e) {
      AppLogger.warn(TAG, `guardian engage threw: ${AppLogger.errText(e)}`);
      return false;
    } finally {
      UiGuardian.engaging = false;
    }
  }

  /** A process-local check, not an OS wakeup or a promise to restart a killed process. */
  static watchSession(context: Context, sessionCheck: () => Promise<boolean>): void {
    if (UiGuardian.autoEngageSuppressed) { return; }
    const owner = UiGuardian.taskOwner ?? UiGuardian.watchdogContext;
    if (owner !== null && owner !== context) {
      UiGuardian.standbyContext = context;
      UiGuardian.standbyCheck = sessionCheck;
      return;
    }
    UiGuardian.watchdogContext = context;
    UiGuardian.sessionCheck = sessionCheck;
    if (UiGuardian.watchdogTimer >= 0) { return; }
    UiGuardian.watchdogTimer = UnifiedScheduler.every((): void => {
      UiGuardian.checkBackgroundTask().catch((e: Error): void => {
        AppLogger.warn(TAG, `background task check failed: ${AppLogger.errText(e)}`);
      });
    }, WATCHDOG_INTERVAL_MS);
  }

  static isWatching(): boolean {
    return UiGuardian.watchdogTimer >= 0;
  }

  /** 前后台交接时核对系统任务。复用周期检查的暂停、退避和取消规则。 */
  static async reconcileSession(context: Context, check: () => Promise<boolean>): Promise<void> {
    if (UiGuardian.autoEngageSuppressed || UiGuardian.engaging || UiGuardian.watchdogBusy) { return; }
    const generation = UiGuardian.generation;
    if (!await check() || generation !== UiGuardian.generation || UiGuardian.autoEngageSuppressed) { return; }
    UiGuardian.watchSession(context, check);
    if (UiGuardian.hasTask() || UiGuardian.missingSince > 0) {
      await UiGuardian.checkBackgroundTask();
    } else {
      await UiGuardian.engage(context, check);
    }
  }

  private static stopWatchdog(): void {
    UiGuardian.watchdogCheckId++;
    UiGuardian.watchdogBusy = false;
    if (UiGuardian.watchdogTimer >= 0) { UnifiedScheduler.clear(UiGuardian.watchdogTimer); }
    UiGuardian.watchdogTimer = -1;
    UiGuardian.watchdogContext = null;
    UiGuardian.sessionCheck = null;
    UiGuardian.standbyContext = null;
    UiGuardian.standbyCheck = null;
  }

  private static async checkBackgroundTask(): Promise<void> {
    if (!CONTINUOUS_TASK_ENABLED) { return; }
    const context = UiGuardian.taskOwner ?? UiGuardian.watchdogContext;
    const check = UiGuardian.sessionCheck;
    if (context === null || check === null || UiGuardian.watchdogBusy || UiGuardian.engaging
      || UiGuardian.autoEngageSuppressed) { return; }
    const generation = UiGuardian.generation;
    const checkId = ++UiGuardian.watchdogCheckId;
    UiGuardian.watchdogBusy = true;
    try {
      if (!await check()) { return; }
      if (generation !== UiGuardian.generation || UiGuardian.autoEngageSuppressed) { return; }
      // Query failure is unknown, never proof that the task is missing.
      // Pass includeSuspended=true (API 20+) so suspended tasks stay observable instead of looking missing.
      const tasks = await backgroundTaskManager.getAllContinuousTasks(context, true);
      if (generation !== UiGuardian.generation || UiGuardian.autoEngageSuppressed) { return; }
      for (const task of tasks) {
        const ownsTask = UiGuardian.lastContinuousTaskId >= 0
          ? task.continuousTaskId === UiGuardian.lastContinuousTaskId
          : (UiGuardian.lastNotificationId >= 0
            ? task.notificationId === UiGuardian.lastNotificationId
            : task.backgroundModes.includes(UiGuardian.currentKind));
        if (!ownsTask) { continue; }
        UiGuardian.lastContinuousTaskId = task.continuousTaskId;
        UiGuardian.missingSince = 0;
        UiGuardian.watchdogAttempts = 0;
        if (task.suspendState) {
          UiGuardian.suspended = true;
          UiGuardian.registered = false;
          TaskProgressUpdater.detach();
          AppLogger.warn(TAG, 'background task is suspended; waiting for system/user action');
          return;
        }
        UiGuardian.registered = true;
        UiGuardian.suspended = false;
        // 暂停/恢复事件可能丢失，自检确认恢复时也要接回 dataTransfer 的进度心跳。
        // 已接回时保持原定时器，避免每 30s 自检都推迟五分钟心跳。
        if (UiGuardian.currentKind === ContinuousTaskKind.DATA_TRANSFER
          && !TaskProgressUpdater.isActive() && UiGuardian.lastNotificationId >= 0) {
          TaskProgressUpdater.attach(UiGuardian.lastNotificationId, UiGuardian.currentKind);
        }
        return;
      }
      // 包含暂停任务的列表连续两轮都确认缺失，且没有取消原因。清除失效登记，
      // 等待显式操作以免绕过用户删除通知。查询异常不计入缺失。
      if (UiGuardian.suspended) {
        if (UiGuardian.missingSince === 0) {
          UiGuardian.missingSince = Date.now();
        } else if (Date.now() - UiGuardian.missingSince >= WATCHDOG_INTERVAL_MS) {
          UiGuardian.noteReleased();
          UiGuardian.autoEngageSuppressed = true;
          UiGuardian.suppressReason = 'suspended task missing without cancel reason';
          AppLogger.warn(TAG, UiGuardian.suppressReason);
        }
        return;
      }
      UiGuardian.registered = false;
      TaskProgressUpdater.detach();
      if (generation !== UiGuardian.generation || UiGuardian.autoEngageSuppressed) { return; }
      if (UiGuardian.missingSince === 0) {
        UiGuardian.missingSince = Date.now();
        UiGuardian.earliestRearmAt = Math.max(UiGuardian.earliestRearmAt,
          Date.now() + WATCHDOG_INTERVAL_MS);
        AppLogger.warn(TAG, 'background task missing; waiting for recheck/backoff');
        return;
      }
      if (!UiGuardian.backoffElapsed() || UiGuardian.watchdogAttempts >= WATCHDOG_RETRY_LIMIT) { return; }
      if (!await check() || generation !== UiGuardian.generation || UiGuardian.autoEngageSuppressed) { return; }
      await UiGuardian.rearm(context, true);
    } finally {
      if (checkId === UiGuardian.watchdogCheckId) { UiGuardian.watchdogBusy = false; }
    }
  }

  /** 看门狗和页面共用同一套暂停、退避及次数检查。 */
  static async rearm(context: Context, shouldRearm: boolean): Promise<boolean> {
    return shouldRearm && await UiGuardian.engage(context);
  }

  /** 退避门禁：一般性系统取消后必须等够时间才允许再次申请（规范：不得"立即"）。 */
  private static backoffElapsed(): boolean {
    const now: number = Date.now();
    if (UiGuardian.earliestRearmAt > 0 && now < UiGuardian.earliestRearmAt) {
      AppLogger.info(TAG,
        `guardian re-arm gate: backoff not elapsed, ${UiGuardian.earliestRearmAt - now}ms remaining`);
      return false;
    }
    return true;
  }

  /**
   * 外部取消（用户删除长时任务通知 / 系统取消）的记账入口，由 BackgroundTaskWatch 调用。
   *
   * 按 reason 分类结论处理（分类逻辑见 BackgroundTaskWatch.classifyCancelReason）：
   *  - 用户主动停止（USER_CANCEL / USER_CANCEL_REMOVE_NOTIFICATION）
   *    → 置抑制态：不得自动重挂，只有显式用户操作才能解除；
   *  - 系统判定不合理使用或低速取消次数超限 → 同样置抑制态；
   *  - 一般性系统取消（SYSTEM_CANCEL 等）→ **不**置抑制态，但记录"最早可重挂
   *    时间戳"（退避窗口），避免"立即"再次申请。
   */
  static noteExternalCancel(verdict: ContinuousTaskVerdict): void {
    // 先记录"此前是否持有登记"再清账：监听者据此判断这次事件与本进程是否相关。
    verdict.hadRegistration = UiGuardian.taskOwner !== null;
    UiGuardian.taskOwner = null;
    UiGuardian.generation++;
    if (UiGuardian.registered) {
      AppLogger.warn(TAG, 'guardian registration cleared by external cancel');
    }
    UiGuardian.registered = false;
    UiGuardian.currentKind = ContinuousTaskKind.NONE;
    UiGuardian.lastNotificationId = -1;
    UiGuardian.retireCurrentTask();
    UiGuardian.lastContinuousTaskId = -1;
    UiGuardian.suspended = false;
    TaskProgressUpdater.detach();

    if (verdict.lowSpeed && ++UiGuardian.lowSpeedCancellations > WATCHDOG_RETRY_LIMIT) {
      verdict.requireUserAction = true;
      verdict.allowAutoRearm = false;
      verdict.summary = 'low-speed rearm limit reached';
    }
    if (verdict.requireUserAction || UiGuardian.autoEngageSuppressed) {
      UiGuardian.stopWatchdog();
      UiGuardian.autoEngageSuppressed = true;
      UiGuardian.suppressReason = `${verdict.category}/${verdict.summary}`;
      UiGuardian.earliestRearmAt = 0;
      AppLogger.warn(TAG,
        `guardian auto re-arm suppressed: category=${verdict.category} reason=${verdict.reasonCode} `
        + `summary=${verdict.summary}; explicit user action required `
        + '(Background Tasks Kit 接入规范：取消后不得立即再次申请)');
      return;
    }
    if (verdict.allowAutoRearm) {
      // 系统取消事件已经确认任务缺失，下一次自检只需等同一轮退避。
      UiGuardian.missingSince = Date.now();
      UiGuardian.earliestRearmAt = Date.now() + verdict.backoffMs;
      AppLogger.info(TAG,
        `guardian auto re-arm allowed after backoff: category=${verdict.category} reason=${verdict.reasonCode} `
        + `backoff=${verdict.backoffMs}ms earliestRearmAt=${UiGuardian.earliestRearmAt}`);
      return;
    }
    // 既不允许自动重挂、又不要求用户显式操作（分类上不应出现）：保守按抑制处理。
    UiGuardian.autoEngageSuppressed = true;
    UiGuardian.suppressReason = `${verdict.category}/${verdict.summary}`;
    AppLogger.warn(TAG,
      `guardian auto re-arm suppressed (conservative fallback): category=${verdict.category} `
      + `reason=${verdict.reasonCode} summary=${verdict.summary}`);
  }

  /**
   * 外部暂停 / 恢复的记账入口，由 BackgroundTaskWatch 调用。
   *
   * 暂停态的关键含义：长时任务被暂停后，**应用退到后台会被挂起** —— 「一个
   * UIAbility 申请长时任务后整个应用下的所有进程均不会被挂起」这条保底资格
   * 随之消失（扩展进程定时器停摆 → 存活租约停更 → UI 误判 core died）。
   * 恢复时（suspendState=false）任务仍然存在，只需恢复记账。
   */
  static noteExternalSuspend(verdict: ContinuousTaskVerdict, suspended: boolean): void {
    UiGuardian.missingSince = 0;
    UiGuardian.suspended = suspended;
    if (suspended) {
      UiGuardian.generation++;
      UiGuardian.registered = false;
      TaskProgressUpdater.detach();
      if (verdict.requireUserAction) {
        UiGuardian.stopWatchdog();
        UiGuardian.autoEngageSuppressed = true;
        UiGuardian.suppressReason = `${verdict.category}/${verdict.summary}`;
      }
      AppLogger.warn(TAG,
        `guardian suspended: category=${verdict.category} reason=${verdict.reasonCode} `
        + `summary=${verdict.summary}; app loses the "never suspended" protection while suspended`);
      return;
    }
    // 恢复：任务重新激活 → 重新记账（dataTransfer 还要把进度心跳接回来；已挂则不重复重置 5 分钟心跳）
    UiGuardian.registered = true;
    if (UiGuardian.currentKind === ContinuousTaskKind.DATA_TRANSFER
      && !TaskProgressUpdater.isActive() && UiGuardian.lastNotificationId >= 0) {
      TaskProgressUpdater.attach(UiGuardian.lastNotificationId, UiGuardian.currentKind);
    }
    AppLogger.info(TAG, `guardian resumed: type=${UiGuardian.currentKind} (accounting restored)`);
  }

  /** 两个窗口共享一项任务。销毁时只允许仍有效的正常登记交接，暂停和退避期间不重挂。 */
  static async onHostDestroyed(context: Context): Promise<void> {
    if (UiGuardian.standbyContext === context) {
      UiGuardian.standbyContext = null;
      UiGuardian.standbyCheck = null;
      return;
    }
    if ((UiGuardian.taskOwner ?? UiGuardian.watchdogContext) !== context) { return; }
    const next = UiGuardian.standbyContext;
    const check = UiGuardian.standbyCheck;
    const transfer = UiGuardian.registered && !UiGuardian.suspended && !UiGuardian.autoEngageSuppressed
      && UiGuardian.missingSince === 0 && UiGuardian.backoffElapsed();
    const stopped = UiGuardian.release();
    if (!transfer || next === null || check === null) { await stopped; return; }
    // release 同步作废旧代次。先记下新宿主，等系统注销返回后再核验，便于期间取消。
    const generation = UiGuardian.generation;
    UiGuardian.watchSession(next, check);
    await stopped;
    if (generation !== UiGuardian.generation) { return; }
    const active = await check();
    if (generation !== UiGuardian.generation || UiGuardian.autoEngageSuppressed) { return; }
    if (active) { await UiGuardian.engage(next, check); }
    else if (!UiGuardian.hasTask() && !UiGuardian.engaging) { UiGuardian.stopWatchdog(); }
  }

  /** 取消准备或主动结束时只撤销自己的守护，不能影响另一个 UIAbility 持有的任务。 */
  static async releaseIfOwned(context: Context): Promise<void> {
    if (UiGuardian.standbyContext === context) {
      UiGuardian.standbyContext = null;
      UiGuardian.standbyCheck = null;
    }
    if ((UiGuardian.taskOwner ?? UiGuardian.watchdogContext) === context) {
      await UiGuardian.release();
    }
  }

  private static async stopTask(owner: Context, id: number): Promise<void> {
    try {
      if (id >= 0) {
        await backgroundTaskManager.stopBackgroundRunning(owner, id);
      } else {
        await backgroundTaskManager.stopBackgroundRunning(owner);
      }
    } catch (e) {
      AppLogger.warn(TAG, `guardian release failed id=${id}: ${AppLogger.errText(e)}`);
      // 停止请求可能已在系统端生效。仅当原任务仍存在时按 ID 补一次，绝不扩大到其它任务。
      if (id < 0) { return; }
      try {
        const tasks = await backgroundTaskManager.getAllContinuousTasks(owner, true);
        for (const task of tasks) {
          if (task.continuousTaskId === id) {
            await backgroundTaskManager.stopBackgroundRunning(owner, id);
            break;
          }
        }
      } catch (retryError) {
        AppLogger.warn(TAG, `guardian release unconfirmed id=${id}: ${AppLogger.errText(retryError)}`);
      }
    }
  }

  /** 会话断开时用申请方上下文注销。迟到的申请由 acceptApplication 在同一队列内回收。 */
  static async release(): Promise<void> {
    const owner = UiGuardian.taskOwner;
    const id = UiGuardian.lastContinuousTaskId;
    UiGuardian.noteReleased();
    const operation = UiGuardian.taskWrites.then(async (): Promise<void> => {
      if (owner !== null) { await UiGuardian.stopTask(owner, id); }
    });
    UiGuardian.taskWrites = operation.then((): void => {}, (): void => {});
    await operation;
  }

  static hasTask(): boolean {
    return UiGuardian.taskOwner !== null;
  }

  private static noteReleased(): void {
    UiGuardian.taskOwner = null;
    UiGuardian.generation++;
    UiGuardian.stopWatchdog();
    UiGuardian.suspended = false;
    UiGuardian.missingSince = 0;
    UiGuardian.watchdogAttempts = 0;
    UiGuardian.registered = false;
    UiGuardian.currentKind = ContinuousTaskKind.NONE;
    UiGuardian.lastNotificationId = -1;
    UiGuardian.retireCurrentTask();
    UiGuardian.lastContinuousTaskId = -1;
    UiGuardian.earliestRearmAt = 0;
    UiGuardian.taskKeepingDenied = false;
    TaskProgressUpdater.detach();
  }

  static isRegistered(): boolean {
    return UiGuardian.registered;
  }

  /** Cancel/suspend IDs are continuous-task IDs, never notification IDs. */
  static ownsTaskEvent(taskId: number): boolean {
    if (UiGuardian.retiredTaskIds.includes(taskId)) { return false; }
    if (UiGuardian.lastContinuousTaskId >= 0 && taskId >= 0) {
      return taskId === UiGuardian.lastContinuousTaskId;
    }
    // Older SDKs may omit the ID in the registration reply; retain the legacy path
    // only while this process actually owns or is applying a task.
    return UiGuardian.registered || UiGuardian.engaging || UiGuardian.suspended;
  }

  private static retireCurrentTask(): void {
    const id = UiGuardian.lastContinuousTaskId;
    if (id < 0 || UiGuardian.retiredTaskIds.includes(id)) { return; }
    UiGuardian.retiredTaskIds.push(id);
    if (UiGuardian.retiredTaskIds.length > 16) { UiGuardian.retiredTaskIds.shift(); }
  }

  /**
   * 显式用户操作（连接按钮 / 卡片 / 快捷方式）入口调用：
   * 清除抑制态与退避门禁，允许再次申请长时任务。
   */
  static clearExternalCancelSuppression(): void {
    if (UiGuardian.autoEngageSuppressed) {
      AppLogger.info(TAG,
        `auto-engage suppression cleared by explicit user action (reason=${UiGuardian.suppressReason})`);
    }
    UiGuardian.autoEngageSuppressed = false;
    UiGuardian.suppressReason = '';
    UiGuardian.earliestRearmAt = 0;
    UiGuardian.missingSince = 0;
    UiGuardian.watchdogAttempts = 0;
    UiGuardian.taskKeepingDenied = false;
    UiGuardian.lowSpeedCancellations = 0;
  }

  static isAutoEngageSuppressed(): boolean {
    return UiGuardian.autoEngageSuppressed;
  }

  /** 当前实际生效的长时任务类型（诊断 / 分叉用）。 */
  static currentTaskType(): ContinuousTaskKind {
    return UiGuardian.currentKind;
  }

  /** 最早可重挂时间戳（0 = 无退避限制），供诊断展示。 */
  static earliestRearmAtMs(): number {
    return UiGuardian.earliestRearmAt;
  }
}

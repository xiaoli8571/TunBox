/**
 * 统一调度器（2026-10-27：替换散落的 setInterval）
 *
 * 问题：页面/服务各自 `setInterval`，扫描到 14 处独立定时器（HomePage 3、FormStateSync 2、
 * VpnExtensionAbility 2、QuickToggleAbility、NodeSelectionPage、ConnectionsPage、UiGuardian、
 * TaskProgressUpdater、CelestialPowerOrb…）。单看每个都不贵，叠起来就是持续唤醒。
 *
 * 方案：所有周期任务共享**同一个**定时器，按各自间隔执行。
 *
 * 2026-12-10：底层由固定 250ms 的 `setInterval` 轮询改为「按最早到期时间预定一次 `setTimeout`」。
 * 旧实现只要登记了任务就每秒醒 4 次；连接后 UI 进程靠长时任务在后台常驻，即使只剩
 * 15s/30s 级的任务，一天也要空转约 34.5 万次。现在唤醒频率只取决于任务自身的间隔；
 * 到期时间相差不到 MERGE_WINDOW_MS 的任务仍合并到同一次唤醒里执行。
 * 门禁 ev1.single-tick 依赖 `TICK_MS` 与 `tick()` 这两个名字，改名前先改脚本。
 *
 * 对齐语义：`every(cb, 1000)` 仍是「大约每 1s 一次」，误差不超过 250ms。
 *
 * 约束：
 * - 回调里不得抛异常（内部已 try/catch 隔离，但仍应自行处理）；
 * - 用返回的 token 取消；`clear(token)` 幂等，同一轮里已取消的任务不会再执行；
 * - 不用于精确计时（需要 <250ms 精度请直接用 setTimeout）。
 */
import { AppLogger } from '../utils/AppLogger';

class ScheduledTask {
  id: number = 0;
  intervalMs: number = 0;
  /** 下一次应执行的绝对时间（ms） */
  nextAt: number = 0;
  callback: () => void;
  /** 已记录过异常：同一任务只记一次，避免周期任务持续抛错时刷爆有界日志。 */
  failureLogged: boolean = false;
  /** 已被 clear：本轮 tick 的快照里还留着它时据此跳过。 */
  cancelled: boolean = false;

  constructor(id: number, intervalMs: number, nextAt: number, callback: () => void) {
    this.id = id;
    this.intervalMs = intervalMs;
    this.nextAt = nextAt;
    this.callback = callback;
  }
}

export class UnifiedScheduler {
  /** 最小间隔：更短的请求按此值执行。 */
  private static readonly TICK_MS: number = 250;
  /** 合并窗口：到期时间落在本次唤醒之后这段时间内的任务一并提前执行，减少零碎唤醒。 */
  private static readonly MERGE_WINDOW_MS: number = 250;
  private static timer: number = -1;
  /** 当前定时器预定的触发时刻（绝对 ms）；未预定时为 -1。 */
  private static timerAt: number = -1;
  /** tick 执行中：期间的 every/clear 不单独预定，由 tick 收尾统一预定。 */
  private static ticking: boolean = false;
  private static nextId: number = 1;
  private static tasks: ScheduledTask[] = [];

  /**
   * 每 intervalMs 执行一次；返回 token。
   * 参数顺序与 `setInterval(callback, ms)` **保持一致**，便于整仓平移替换。
   */
  static every(callback: () => void, intervalMs: number): number {
    const step = Math.max(UnifiedScheduler.TICK_MS, Math.floor(intervalMs));
    const id = UnifiedScheduler.nextId++;
    UnifiedScheduler.tasks.push(new ScheduledTask(id, step, Date.now() + step, callback));
    UnifiedScheduler.reschedule();
    return id;
  }

  /** 取消；token 无效时无副作用。 */
  static clear(token: number): void {
    if (token <= 0) { return; }
    const kept: ScheduledTask[] = [];
    for (const t of UnifiedScheduler.tasks) {
      if (t.id === token) {
        t.cancelled = true;
      } else {
        kept.push(t);
      }
    }
    UnifiedScheduler.tasks = kept;
    UnifiedScheduler.reschedule();
  }

  /** 当前挂载任务数（自检/门禁用）。 */
  static count(): number {
    return UnifiedScheduler.tasks.length;
  }

  /**
   * 改已登记任务的间隔（2026-12-10）：前后台切换时直接换间隔，后台不再按前台频率醒来再空返回。
   * 缩短时下一次不晚于「现在 + 新间隔」（reschedule 会收紧 nextAt）；拉长时已排好的那一次照常执行，之后按新间隔。
   * token 无效（任务已清除）时返回 false。
   */
  static retime(token: number, intervalMs: number): boolean {
    if (token <= 0) { return false; }
    const step = Math.max(UnifiedScheduler.TICK_MS, Math.floor(intervalMs));
    for (const t of UnifiedScheduler.tasks) {
      if (t.id === token) {
        if (t.intervalMs !== step) {
          t.intervalMs = step;
          UnifiedScheduler.reschedule();
        }
        return true;
      }
    }
    return false;
  }

  /** 按最早到期的任务预定唯一的定时器；没有任务时停表。 */
  private static reschedule(): void {
    if (UnifiedScheduler.ticking) { return; }
    if (UnifiedScheduler.tasks.length === 0) {
      UnifiedScheduler.stop();
      return;
    }
    const now = Date.now();
    let earliest = Number.MAX_VALUE;
    for (const t of UnifiedScheduler.tasks) {
      // 系统时间被往回调时 nextAt 会远在未来：按间隔重新起算，避免任务长时间停摆
      if (t.nextAt - now > t.intervalMs) { t.nextAt = now + t.intervalMs; }
      if (t.nextAt < earliest) { earliest = t.nextAt; }
    }
    const at = Math.max(earliest, now);
    if (UnifiedScheduler.timer >= 0 && UnifiedScheduler.timerAt === at) { return; }
    UnifiedScheduler.stop();
    UnifiedScheduler.timerAt = at;
    UnifiedScheduler.timer = setTimeout((): void => {
      UnifiedScheduler.timer = -1;
      UnifiedScheduler.timerAt = -1;
      UnifiedScheduler.tick();
    }, at - now);
  }

  private static stop(): void {
    if (UnifiedScheduler.timer >= 0) {
      clearTimeout(UnifiedScheduler.timer);
      UnifiedScheduler.timer = -1;
    }
    UnifiedScheduler.timerAt = -1;
  }

  private static tick(): void {
    UnifiedScheduler.ticking = true;
    try {
      const now = Date.now();
      const dueBy = now + UnifiedScheduler.MERGE_WINDOW_MS;
      const snapshot: ScheduledTask[] = [];
      for (const t of UnifiedScheduler.tasks) { snapshot.push(t); }
      for (const t of snapshot) {
        if (t.cancelled || t.nextAt > dueBy) { continue; }
        // 先推进时间戳：回调里即使 clear 自己也不会重复触发
        t.nextAt = now + t.intervalMs;
        try {
          t.callback();
        } catch (err) {
          // 隔离：单个任务异常不得拖垮其他任务；首次异常留痕便于排障
          if (!t.failureLogged) {
            t.failureLogged = true;
            AppLogger.warn('UnifiedScheduler', `task ${t.id} (every ${t.intervalMs}ms) threw: ${AppLogger.errText(err)}`);
          }
        }
      }
    } finally {
      UnifiedScheduler.ticking = false;
      UnifiedScheduler.reschedule();
    }
  }
}

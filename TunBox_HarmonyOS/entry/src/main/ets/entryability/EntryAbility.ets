/**
 * 应用入口 Ability
 * 移植自 upstream: TunBox_Android/lib/main.dart + app.dart + startup/*（启动编排的 ArkTS 等价）
 */
import { UIAbility, AbilityConstant, Want, Configuration } from '@kit.AbilityKit';
import { StageSessionRecovery } from '../commons/services/StageSessionRecovery';
import { window, display } from '@kit.ArkUI';
import lazy { fileIo as fs } from '@kit.CoreFileKit';
import { hilog } from '@kit.PerformanceAnalysisKit';
import { BusinessError } from '@kit.BasicServicesKit';
import { SettingsService } from '../commons/services/SettingsService';
import lazy { TrafficStatsStore } from '../commons/services/TrafficStatsStore';
import { SubscriptionStorageLock } from '../commons/services/SubscriptionStorageLock';
import { SubscriptionService } from '../commons/services/SubscriptionService';
import lazy { ConnectionOrchestrator } from '../commons/services/ConnectionOrchestrator';
import lazy { UiGuardian } from '../commons/services/UiGuardian';
import lazy { TaskProgressUpdater } from '../commons/services/TaskProgressUpdater';
import lazy { BackgroundTaskWatch } from '../commons/services/BackgroundTaskWatch';
import lazy { SubscriptionUpdateScheduler } from '../commons/services/SubscriptionUpdateScheduler';
import lazy { GeoDataInstaller } from '../commons/services/GeoDataInstaller';
import { AppLogger } from '../commons/utils/AppLogger';
import lazy { PersistentLogStore } from '../commons/services/PersistentLogStore';
import { ThemeService } from '../theme/ThemeService';
import { SafeArea } from '../theme/SafeArea';
import { TunBoxMotion } from '../theme/TunBoxTokens';
import lazy { initRustNativeBackends } from '../core/RustNative';


const TAG = 'EntryAbility';

export default class EntryAbility extends UIAbility {
  private pendingMode: string = '';
  private windowReady: boolean = false;
  /** 自愈编排单航班：冷启动与回前台都走它，避免重复拉起隧道 */
  private healTask: Promise<string> | null = null;
  private displayChangeListener: ((displayId: number) => void) | null = null;
  private windowSizeListener: ((size: window.Size) => void) | null = null;
  private watchedWindow: window.Window | null = null;
  private deferredInitTimers: number[] = [];
  private destroyed: boolean = false;
  private hasBeenBackground: boolean = false;
  /** AGC 物理屏幕分档；逻辑 densityDPI/显示缩放不能用于计算英寸。 */
  private applyMotionFloorByScreenSize(): void {
    let floor: number = 300;
    try {
      const d = display.getDefaultDisplaySync();
      floor = TunBoxMotion.requiredMs(d.width, d.height, d.xDPI, d.yDPI);
    } catch (e) {
      // 无法确定物理尺寸时使用最大档，不能让未知大屏退回手机时长。
      AppLogger.warn(TAG, 'display size unavailable; use 300ms page transitions');
    }
    AppStorage.setOrCreate<number>('tb_motion_required_ms', floor);
  }

  private sweepLegacyGoCache(): void {
    const cacheDir = (this.context !== undefined && this.context !== null
      && typeof this.context.cacheDir === 'string') ? this.context.cacheDir : '';
    if (cacheDir.length === 0) {
      return;
    }
    const legacyFiles: string[] = [
      'core.log', 'core.log.1', 'core.log.2', 'core.log.3',
      'cache.db', 'Country.mmdb', 'ASN.mmdb', 'isolated-latency/core.log'
    ];
    for (const rel of legacyFiles) {
      try {
        fs.unlinkSync(`${cacheDir}/${rel}`);
      } catch (_e) {
        // ignore missing or unmounted path
      }
    }
  }

  private removeRetiredAdBlockFiles(): void {
    // Only the former in-app CA and trust marker; system trust is user-managed.
    const paths: string[] = [
      `${this.context.cacheDir}/.concord-mitm-ca-trust`,
      '/data/storage/el2/base/haps/entry/mitm/ca.key',
      '/data/storage/el2/base/haps/entry/mitm/ca.crt'
    ];
    for (const path of paths) {
      try {
        fs.unlinkSync(path);
      } catch (_e) {
        // The old feature usually never created these files.
      }
    }
  }

  private scheduleAfterLaunch(delayMs: number, fn: () => void): void {
    const id = setTimeout((): void => {
      const idx = this.deferredInitTimers.indexOf(id);
      if (idx >= 0) {
        this.deferredInitTimers.splice(idx, 1);
      }
      if (this.destroyed) {
        return;
      }
      fn();
    }, delayMs);
    this.deferredInitTimers.push(id);
  }

  onCreate(want: Want, launchParam: AbilityConstant.LaunchParam): void {
    StageSessionRecovery.noteUiLaunch();
    AppLogger.info(TAG, 'onCreate');
    this.applyMotionFloorByScreenSize();
    ThemeService.init(this.context).catch((e: BusinessError) => {
      AppLogger.error(TAG, `theme init failed: ${e.message}`);
    });
    SubscriptionStorageLock.acquireForUi(this.context).then((): Promise<void> => SettingsService.init(this.context))
      .catch((e: Object): void => {
        AppLogger.error(TAG, `settings init failed: ${AppLogger.errText(e)}`);
      });
    // 启动速度（2026-10-17）：订阅 hydrate 与页面创建并行推进；init 进程内记忆化。
    SubscriptionService.instance().init(this.context).catch((e: Object): void => {
      AppLogger.warn(TAG, `early subs init failed: ${AppLogger.errText(e)}`);
    });
    if (launchParam.launchReason !== AbilityConstant.LaunchReason.APP_RECOVERY) {
      this.captureWant(want);
    }
    this.captureDeepLink(want);
    this.captureImportScheme(want);
    // 非首帧必需的原生桥/磁盘/系统服务注册一律延后到首屏稳定后，缩短冷启动加载完成时延。
    this.scheduleAfterLaunch(180, (): void => {
      initRustNativeBackends();
      this.scheduleSelfHeal('cold-start');
    });
    this.scheduleAfterLaunch(1200, (): void => {
      PersistentLogStore.init(this.context, 'app');
      BackgroundTaskWatch.ensure();
    });
    // geo 数据首帧不需要，延后到首屏完成后再解压，避免全新安装主线程 I/O 拖慢加载完成时延；
    // 若用户提前连接，ConnectionOrchestrator.connect 会按需同步等待 ensure()。
    GeoDataInstaller.ensureDeferred(this.context, 1800);
    this.scheduleAfterLaunch(2400, (): void => {
      this.sweepLegacyGoCache();
      this.removeRetiredAdBlockFiles();
      SubscriptionUpdateScheduler.instance().onAppStart(this.context);
    });
    // Entry 冷启动不再预热测速核；保留既有按需入口和订阅变更处理，避免与首屏争抢资源。
  }

  onSaveState(reason: AbilityConstant.StateType, wantParam: Record<string, Object>): AbilityConstant.OnSaveResult {
    // VPN 恢复只读已经落盘的连接快照；故障回调里不做异步 I/O 或调用 native。
    wantParam['tunbox_recovery'] = true;
    return AbilityConstant.OnSaveResult.RECOVERY_AGREE;
  }

  /** 应用已在前台/后台存活时, 快捷方式与卡片点击走这里 */
  onNewWant(want: Want, launchParam: AbilityConstant.LaunchParam): void {
    this.captureWant(want);
    this.captureDeepLink(want);
    this.captureImportScheme(want);
  }

  /**
   * 任务栈复用或后台恢复时再次投递尚未消费的快捷意图，并补做一次自愈。
   *
   * 为什么每次回前台都要查：`dataTransfer` 长时任务只是"尽量别被杀"，被杀是常态。
   * 进程重启后进程内一切归零（state / 心跳 / UiGuardian.registered 都不可信），
   * 只有磁盘上的用户意图 + 跨进程心跳租约还在 —— 自愈判定正是基于这两者。
   */
  onForeground(): void {
    // 界面组件据此停/启前台专用的周期刷新（启动按钮动画、数据页 1s 刷新）
    const wasBackground = AppStorage.get<boolean>('tb_app_foreground') === false;
    // 先标记核验，避免界面收到前台事件时用旧连接状态补画一帧。
    if (this.hasBeenBackground) { this.scheduleSelfHeal('foreground'); }
    AppStorage.setOrCreate('tb_app_foreground', true);
    this.applyMotionFloorByScreenSize();
    const win = AppStorage.get<window.Window>('main_window');
    if (win !== undefined) {
      SafeArea.measure(win);
      SafeArea.publish();
      ThemeService.syncSystemBars(win).catch((e: Object): void => {
        AppLogger.warn(TAG, `foreground system bar sync failed: ${AppLogger.errText(e)}`);
      });
    }
    this.publishPendingWant();
    // 卡片先启动时本实例还没收到过 onBackground，也要恢复前台采样。
    if (wasBackground || this.hasBeenBackground) {
      ConnectionOrchestrator.instance().setAppBackground(false);
      TaskProgressUpdater.setBackground(false);
      TrafficStatsStore.setAppBackground(false);
    }
    if (!this.hasBeenBackground) {
      // 冷启动首次 onForeground 由 onCreate 错峰编排自愈与订阅检查，避免首帧前抢载重模块。
      return;
    }
    this.hasBeenBackground = false;
    // 订阅自动刷新的前台兜底（双轨触发之二，5 分钟节流）：
    // WorkScheduler 实际触发时机受系统调度影响，回前台立刻补一次过期检查。
    SubscriptionUpdateScheduler.instance().onForeground(this.context);
  }

  /**
   * 系统配置变化回调（2026-10-28 用户报障：跟随系统时状态栏不跟着变色）。
   *
   * 「跟随系统」时系统切深浅色，ArkUI 会重绘页面内容，但状态栏与导航条是我们用
   * `setWindowSystemBarProperties` 写死的窗口级属性，系统不会替我们重刷 ——
   * 旧实现只在 `onWindowStageCreate` 里刷一次，于是只能重启 App 才恢复。
   * 这里在配置回调里把新配色交给 ThemeService（它会重刷系统栏并递增 theme_revision）。
   */
  onConfigurationUpdate(newConfig: Configuration): void {
    this.applyMotionFloorByScreenSize();
    ThemeService.onSystemColorModeChanged(newConfig.colorMode).catch((e: Object): void => {
      AppLogger.warn(TAG, `theme system bar sync failed: ${AppLogger.errText(e)}`);
    });
  }

  /** Defer UI tree release until after the system memory callback returns. */
  onMemoryLevel(level: AbilityConstant.MemoryLevel): void {
    if (level !== AbilityConstant.MemoryLevel.MEMORY_LEVEL_LOW
      && level !== AbilityConstant.MemoryLevel.MEMORY_LEVEL_CRITICAL
      && level !== AbilityConstant.MemoryLevel.MEMORY_LEVEL_UI_HIDDEN
      && level !== AbilityConstant.MemoryLevel.MEMORY_LEVEL_BACKGROUND_LOW
      && level !== AbilityConstant.MemoryLevel.MEMORY_LEVEL_BACKGROUND_CRITICAL) {
      return;
    }
    this.scheduleAfterLaunch(0, (): void => {
      const pressureSeq = (AppStorage.get<number>('tb_ui_memory_pressure_seq') ?? 0) + 1;
      AppStorage.setOrCreate('tb_ui_memory_pressure_seq', pressureSeq);
    });
  }

  onBackground(): void {
    this.hasBeenBackground = true;
    AppStorage.setOrCreate('tb_app_foreground', false);
    ConnectionOrchestrator.instance().setAppBackground(true);
    TaskProgressUpdater.setBackground(true);
    PersistentLogStore.flush();
    // 设置采用「内存 → 合并 → 防抖落盘」（2026-10-27 写放大整治）：
    // 进后台是最后一个可靠的刷盘点，必须强制落盘，否则防抖窗口内的改动会丢。
    SettingsService.flushNow().catch((e: Error): void => {
      AppLogger.warn(TAG, `settings flush on background failed: ${e.message}`);
    });
    // 流量记账同理：进后台是最后一个可靠刷盘点。内核累计计数器只在隧道存活期间有效，
    // 若不在此把增量补齐落盘，App 随后被系统回收就会把这段流量永久丢掉。
    TrafficStatsStore.flushNow();
    TrafficStatsStore.setAppBackground(true);
    // 进后台时若隧道确实活着，补一次驻留凭证：UiGuardian.registered 是进程级静态
    // 布尔，进程重启后必然为 false，只有 HomePage 存在时才会被重新 engage ——
    // 卡片/快捷方式路径拉起的会话没有页面，这里兜住最后一环。
    this.reengageGuardian().catch((e: Error): void => {
      AppLogger.warn(TAG, `background guardian re-engage failed: ${e.message}`);
    });
  }

  private scheduleSelfHeal(trigger: string): void {
    if (this.healTask !== null) {
      return;
    }
    // 有明确的用户请求（桌面快捷方式 / 服务卡片）时不介入：
    // 那条路径自己会走 VpnQuickStart，语义是"切换"，自愈再并行拉一次连接
    // 只会和它抢 connectSeq，把一次点击变成两次互相打断的建连。
    if (this.pendingMode.length > 0) {
      AppLogger.info(TAG, `self-heal(${trigger}) skipped: explicit request "${this.pendingMode}" in flight`);
      return;
    }
    const task = ConnectionOrchestrator.instance()
      .restoreKilledSession(this.context)
      .then((reason: string): string => {
        AppLogger.info(TAG, `self-heal(${trigger}): ${reason}`);
        this.reengageGuardian().catch((e: Error): void => {
          AppLogger.warn(TAG, `session guardian check failed: ${e.message}`);
        });
        return reason;
      })
      .catch((e: Error): string => {
        AppLogger.warn(TAG, `self-heal(${trigger}) failed: ${e.message}`);
        return 'error';
      })
      .finally((): void => {
        if (this.healTask === task) {
          this.healTask = null;
        }
      });
    this.healTask = task;
  }

  /** 系统可能已暂停或取消了本地仍标为 registered 的任务。 */
  private async reengageGuardian(): Promise<void> {
    if (this.destroyed) { return; }
    const orchestrator = ConnectionOrchestrator.instance();
    await UiGuardian.reconcileSession(this.context, async (): Promise<boolean> => {
      return await orchestrator.shouldKeepSessionGuard() && !this.destroyed;
    });
  }

  /**
   * 外部启动请求统一入口（对应 AutoConnectRequestRegistry）：
   * - vpn_shortcut=start      桌面图标长按「启动代理」快捷方式 → 未连接则连接
   * - auto_connect=1          服务卡片"连接/断开" → 切换语义
   * 通过 AppStorage 递增 seq + mode 交给 HomePage 消费（前台 @Watch 即时响应,
   * 冷启动由 onPageShow 兜底消费）。
   */
  private captureWant(want: Want): void {
    let mode = '';
    if (want.parameters && want.parameters['vpn_shortcut'] === 'start') {
      mode = 'start';
    } else if (want.parameters && want.parameters['auto_connect'] === '1') {
      mode = 'toggle';
    }
    if (mode.length === 0) {
      return;
    }
    // 单槽保留最后一次有效请求。页面未挂载或 Ability 正在恢复时不丢失意图。
    this.pendingMode = mode;
    this.publishPendingWant();
  }

  /**
   * 卡片 targetPage 深链（P1-3b）：卡片 router 通道带 targetPage 参数时，
   * 折算成 MainPage 页签索引经 AppStorage 投递（@StorageLink 即时切换，无需重启页面）。
   * EntryAbility 是单页应用（loadContent('pages/MainPage')），targetPage 只能映射到页签。
   */
  private captureDeepLink(want: Want): void {
    if (!want.parameters) {
      return;
    }
    const target = want.parameters['targetPage'];
    if (typeof target !== 'string' || target.length === 0) {
      return;
    }
    let index = -1;
    /**
     * 2026-10-28：订阅已从页签迁到主页（页签 1 现在是「数据」页），
     * 因此 SubscriptionPage 深链不再能折算成页签 1 —— 改为「主页 + 打开订阅管理页」。
     */
    // 2026-10-28：订阅管理页已并入主页订阅区块，深链只切到主页（页签 0）。
    if (target.endsWith('SubscriptionPage') || target.endsWith('SubscriptionSection')) {
      index = 0;
    }
    if (index < 0) {
      return;
    }
    AppStorage.setOrCreate('deep_link_tab', index);
    const seq = (AppStorage.get<number>('deep_link_seq') ?? 0) + 1;
    AppStorage.setOrCreate('deep_link_seq', seq);
    AppLogger.info(TAG, `deep link queued: target=${target} index=${index} seq=${seq}`);
  }

  /**
   * tunbox://import scheme（P1-3c）：外部应用/浏览器以 tunbox://import?url=<encoded>
   * 拉起本应用时（module.json5 skills 已声明 ohos.want.action.viewData + scheme tunbox），
   * 解析 url 参数经 AppStorage 投递给 SubscriptionPage 导入（@Watch 即时消费，取后清空）。
   */
  private captureImportScheme(want: Want): void {
    const uri = want.uri;
    if (typeof uri !== 'string' || !uri.startsWith('tunbox://import')) {
      return;
    }
    const qIndex = uri.indexOf('?');
    if (qIndex < 0) {
      return;
    }
    const params = uri.substring(qIndex + 1).split('&');
    for (const p of params) {
      const eq = p.indexOf('=');
      if (eq < 0) {
        continue;
      }
      const key = p.substring(0, eq);
      if (key === 'url') {
        const value = decodeURIComponent(p.substring(eq + 1));
        if (value.length > 0) {
          AppStorage.setOrCreate('import_request_url', value);
          const seq = (AppStorage.get<number>('import_request_seq') ?? 0) + 1;
          AppStorage.setOrCreate('import_request_seq', seq);
          AppLogger.info(TAG, `tunbox import queued: seq=${seq}`);
        }
        return;
      }
    }
  }

  private publishPendingWant(): void {
    if (!this.windowReady || this.pendingMode.length === 0) {
      return;
    }
    const mode = this.pendingMode;
    this.pendingMode = '';
    AppStorage.setOrCreate('vpn_request_mode', mode);
    const seq = (AppStorage.get<number>('vpn_request_seq') ?? 0) + 1;
    AppStorage.setOrCreate('vpn_request_seq', seq);
    AppLogger.info(TAG, `vpn request queued: mode=${mode} seq=${seq}`);
  }

  /**
   * 开启窗口级沉浸式布局（2026-10-30 用户报障：底部系统导航条是一条实色带，和 Dock 割裂）。
   *
   * 真机像素取证（详见 `theme/SafeArea.ets` 文件头）：那条带 = 页面渐变终点 `#0F131D`
   * 被系统又压了一层 25% 的黑。`navigationBarColor: '#00000000'` 关不掉它 ——
   * 非沉浸式时系统把底部那一条当自己的地盘，自己画底以保证手势条可见。
   * `setWindowLayoutFullScreen(true)` 之后这条归属 App，透明才是真的透明：
   *   ① 底部不再有实色带，内容能从手势条底下滚过 → 用户说的「遮挡内容」消失；
   *   ② Dock 不再被那条带顶在上面，可以沉到手势区里 → 用户说的「dock 太高」解决。
   *
   * 代价（必须由 SafeArea 补回来）：沉浸式 = 布局不再自动避让状态栏/导航条。
   * 顶栏留白与 Dock 位置全部改由 `SafeArea` 的实测值驱动，见 `SafeArea.calibrate()`。
   * 失败不影响启动：拿不到就退回原来的非沉浸式行为（顶栏不补白、Dock 靠 sink 下沉）。
   */
  private watchDisplayAndWindow(win: window.Window): void {
    if (this.displayChangeListener === null) {
      const onDisplayChange = (_displayId: number): void => {
        this.applyMotionFloorByScreenSize();
        const currentWin = AppStorage.get<window.Window>('main_window');
        if (currentWin !== undefined) {
          SafeArea.measure(currentWin);
          SafeArea.publish();
          ThemeService.syncSystemBars(currentWin).catch(() => {});
        }
      };
      try {
        display.on('change', onDisplayChange);
        this.displayChangeListener = onDisplayChange;
      } catch (e) {
        AppLogger.warn(TAG, `display change listener unavailable: ${AppLogger.errText(e)}`);
      }
    }
    if (this.watchedWindow !== win) {
      if (this.watchedWindow !== null && this.windowSizeListener !== null) {
        try {
          this.watchedWindow.off('windowSizeChange', this.windowSizeListener);
        } catch (_e) {
          // ignore
        }
      }
      const onWindowSize = (_size: window.Size): void => {
        this.applyMotionFloorByScreenSize();
        SafeArea.measure(win);
        SafeArea.publish();
        ThemeService.syncSystemBars(win).catch(() => {});
      };
      try {
        win.on('windowSizeChange', onWindowSize);
        this.watchedWindow = win;
        this.windowSizeListener = onWindowSize;
      } catch (e) {
        AppLogger.warn(TAG, `windowSizeChange listener unavailable: ${AppLogger.errText(e)}`);
      }
    }
  }

  private enableImmersiveLayout(win: window.Window): void {
    this.watchDisplayAndWindow(win);
    // 先按当前窗口测一次初始安全区，避免首帧 insetTop=0 造成顶栏二次下跳。
    SafeArea.measure(win);
    SafeArea.publish();
    // 必须等 setWindowLayoutFullScreen 完成后再重测：切换前量到的是旧模式下的避让区
    win.setWindowLayoutFullScreen(true).then(() => {
      AppLogger.info(TAG, 'immersive layout enabled');
      // 沉浸式生效后避让区立刻重算（TYPE_SYSTEM 的 bottomRect 在两种模式下取值不同）。
      // 必须 await 或链式调用确保顺序，否则仍会拿到旧值。
      SafeArea.init(win);
      SafeArea.publish();
      ThemeService.syncSystemBars(win).catch(() => {});
    }).catch((e: BusinessError) => {
      AppLogger.warn(TAG, `setWindowLayoutFullScreen failed: ${e.message}`);
      ThemeService.syncSystemBars(win).catch(() => {});
    });
  }

  private preconfigureWindow(windowStage: window.WindowStage): void {
    try {
      const preWin = windowStage.getMainWindowSync();
      AppStorage.setOrCreate('main_window', preWin);
      this.enableImmersiveLayout(preWin);
      ThemeService.syncSystemBars(preWin).catch(() => {});
    } catch (_e) {
      // Fallback to getMainWindow after loadContent.
    }
  }

  onWindowStageCreate(windowStage: window.WindowStage): void {
    // 尽早开启沉浸式并测量安全区，避免 loadContent 首帧出现状态栏切割与顶栏跳变。
    this.preconfigureWindow(windowStage);
    ThemeService.init(this.context).then(() => {
      const preWin = AppStorage.get<window.Window>('main_window');
      if (preWin !== undefined) {
        ThemeService.syncSystemBars(preWin).catch(() => {});
      }
      windowStage.loadContent('pages/MainPage', (err) => {
        if (err.code) {
          hilog.error(0x0, TAG, 'loadContent failed: %{public}s', JSON.stringify(err));
          return;
        }
        this.windowReady = true;
        this.publishPendingWant();
        windowStage.getMainWindow((err2, win) => {
          if (!err2.code) {
            this.enableImmersiveLayout(win);
            // enableImmersiveLayout 内会 await setWindowLayoutFullScreen 完成后再 measure
            ThemeService.syncSystemBars(win).catch(() => {});
            AppStorage.setOrCreate('main_window', win);
          }
        });
      });
    }).catch((e: BusinessError) => {
      AppLogger.error(TAG, `theme restore failed: ${e.message}`);
      windowStage.loadContent('pages/MainPage', (err) => {
        if (!err.code) {
          this.windowReady = true;
          this.publishPendingWant();
          // 主题恢复失败也要开沉浸式：窗口外观可以晚点再刷，底栏割裂是每帧都看得见的
          windowStage.getMainWindow((err2, win) => {
            if (!err2.code) {
              this.enableImmersiveLayout(win);
              // enableImmersiveLayout 内会 await 沉浸式后再 measure 与同步系统栏
              ThemeService.syncSystemBars(win).catch(() => {});
              AppStorage.setOrCreate('main_window', win);
            }
          });
        }
      });
    });
  }

  onDestroy(): void {
    this.destroyed = true;
    UiGuardian.onHostDestroyed(this.context).catch((e: Error): void => {
      AppLogger.warn(TAG, `guardian owner cleanup failed: ${e.message}`);
    });
    for (const id of this.deferredInitTimers) {
      clearTimeout(id);
    }
    this.deferredInitTimers = [];
    if (this.displayChangeListener !== null) {
      try {
        display.off('change', this.displayChangeListener);
      } catch (_e) {
        // ignore
      }
      this.displayChangeListener = null;
    }
    if (this.watchedWindow !== null && this.windowSizeListener !== null) {
      try {
        this.watchedWindow.off('windowSizeChange', this.windowSizeListener);
      } catch (_e) {
        // ignore
      }
      this.watchedWindow = null;
      this.windowSizeListener = null;
    }
    PersistentLogStore.flush();
    AppLogger.info(TAG, 'onDestroy: UI ability released; preserve active VPN runtime artifacts');
    SettingsService.flushNow().catch((e: Error): void => {
      AppLogger.warn(TAG, `settings flush on destroy failed: ${e.message}`);
    });
    // UI Ability 被系统回收不代表用户主动停止 VPN。运行配置、Extension 状态和恢复工件
    // 由 VpnExtensionAbility 在确认会话终止后统一清理，避免破坏仍在后台运行的隧道及其恢复链。
  }
}

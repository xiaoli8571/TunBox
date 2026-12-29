/**
 * MainPage —— 应用主容器页（自绘悬浮导航栏，严格对齐《TunBox-UI重构笔记》§2.2）
 *
 * 2026-10-17 UI 重构（用户决策「完全按文档」）：移除 HdsTabs 系统沉浸材质页签，
 * 改为自绘悬浮栏（2026-10-17 用户要求回到三页签：主页 / 订阅 / 设置；规则页走
 * router 推入式子页，与节点/连接等页同级）。
 * 2026-10-26 用户最终定稿：底栏「完全透明」—— 栏体零渲染（无填充/无模糊/无描边/无投影），
 * 只留页签项浮在内容之上；见 components/FloatingBottomBar.ets 头注释。
 * 2026-10-28 用户要求：**去掉底部那条渐变渐隐底**（dockScrim），内容直接透到栏体下方；
 * 各页自身的下边距（TunBoxGeometry.dockClearance）继续保证内容不被页签压住。
 * 页签继续共用同一底部悬浮栏；内容根据实际窗口断点在单列与双列之间切换。
 *
 * 页面容器（与旧版宿主语义一致，只是页签栏换成自绘）：
 *  - 内容层：四个页签组件按需创建（visited 懒挂载）后常驻（visibility 切换），
 *    保持旧 TabContent 的懒创建 + keep-alive 行为，避免启动时四页同时 bootstrap；
 *  - 悬浮栏：Stack(alignContent: Bottom) 浮在内容之上，内容自然延伸到栏体之下
 *    （透明栏才有可透内容，栏体不会退化成实色圆角片）；
 *  - 刷新桥：切页签 / 从推入式子页返回时，用 TabLifecycleBridge 通知对应页签执行
 *    原 onPageShow 语义的刷新（桥的迟注册兜底覆盖「首次进入」）；
 *  - 跨页跳转：AppStorage 'tb_main_tab' 是页签真相源（@StorageLink），
 *    首页「规则管理」卡片等入口写该键即可切到目标页签。
 */
import { FloatingBottomBar } from '../components/FloatingBottomBar';
import { FloatingQuickLaunchButton } from '../components/FloatingQuickLaunchButton';
import { TunBoxColors, TunBoxGeometry, TunBoxMotion } from '../theme/TunBoxTokens';
import { TabLifecycleBridge } from '../commons/utils/TabLifecycleBridge';
import { SafeArea } from '../theme/SafeArea';
import { AppLogger } from '../commons/utils/AppLogger';
import { SettingsService } from '../commons/services/SettingsService';
import { HomePage } from './HomePage';
import lazy { StatsPage } from './StatsPage'; // 页签 1「数据」= ClashPlus 数据页
import lazy { SettingsView } from './SettingsPage';

const TAG = 'MainPage';
/** 页签数：主页 / 数据 / 设置 */
const TAB_COUNT = 3;
const TAB_HOME = 0;
const TAB_SUBS = 1;
const TAB_SETTINGS = 2;

@Entry
@Component
struct MainPage {
  @StorageLink('theme_revision') themeRevision: number = 0;
  @StorageLink('floating_quick_launch_enabled') floatingQuickLaunchEnabled: boolean = false;
  @StorageProp('tb_ui_memory_pressure_seq') @Watch('onMemoryPressure') memoryPressureSeq: number = 0;
  /** 当前页签（AppStorage 真相源：外部入口可写 'tb_main_tab' 直接跳页签） */
  @StorageLink('tb_main_tab') @Watch('onTabChanged') activeIndex: number = TAB_HOME;
  /** 已创建过的页签（懒挂载 + 常驻） */
  @State private visited: boolean[] = [true, false, false];
  @State private wideLayout: boolean = false;
  /** 页签切入方向：+1 向右切（新页从右滑入），-1 向左切（新页从左滑入） */
  @State private slideDir: number = 1;
  /** 重复切页签时显式驱动新旧页签滑入/滑出（ArkUI .transition 仅在挂载/卸载触发，不作用于 visibility） */
  @State private tabOpacity: number[] = [1, 0, 0];
  @State private tabOffset: number[] = [0, 0, 0];
  @State private leavingTab: number = -1;
  private tabAnimSeq: number = 0;
  private tabAnimTimer: number = -1;
  private prevTab: number = TAB_HOME;
  /** 页签内容与宿主之间的「重新展示」桥（替代原各页 onPageShow 语义） */
  private homeBridge: TabLifecycleBridge = new TabLifecycleBridge();
  private statsBridge: TabLifecycleBridge = new TabLifecycleBridge();
  private settingsBridge: TabLifecycleBridge = new TabLifecycleBridge();

  aboutToAppear(): void {
    this.loadQuickLaunchPreference();
  }

  aboutToDisappear(): void {
    if (this.tabAnimTimer >= 0) {
      clearTimeout(this.tabAnimTimer);
      this.tabAnimTimer = -1;
    }
    this.tabAnimSeq += 1;
  }

  private async loadQuickLaunchPreference(): Promise<void> {
    try {
      const context = getContext(this) as Context;
      await SettingsService.init(context);
      const settings = await SettingsService.load();
      AppStorage.setOrCreate('floating_quick_launch_enabled', settings.floatingQuickLaunchEnabled);
    } catch (e) {
      AppLogger.warn(TAG, `quick launch preference unavailable: ${AppLogger.errText(e)}`);
    }
  }

  private requestConnectionToggle(): void {
    AppStorage.setOrCreate('vpn_request_mode', 'toggle');
    const seq = (AppStorage.get<number>('vpn_request_seq') ?? 0) + 1;
    AppStorage.setOrCreate('vpn_request_seq', seq);
  }

  onPageShow(): void {
    // 从推入式子页（节点 / 连接 / 应用分流 / 网站分流等）返回时刷新当前页签
    this.notifyTab(this.activeIndex);
  }

  onBackPress(): boolean {
    // 主页订阅局部节点面板展开时，系统侧滑返回优先收起面板（或退出删除选择态），不直接退回桌面
    if (this.activeIndex === TAB_HOME && (AppStorage.get<boolean>('tb_node_panel_open') ?? false)) {
      const seq: number = (AppStorage.get<number>('tb_node_panel_back_seq') ?? 0) + 1;
      AppStorage.setOrCreate('tb_node_panel_back_seq', seq);
      return true;
    }
    return false;
  }

  private onTabChanged(): void {
    const from = this.prevTab;
    const to = this.activeIndex;
    if (to < 0 || to >= TAB_COUNT) {
      this.notifyTab(to);
      return;
    }
    const dir: number = to === from ? 0 : (to > from ? 1 : -1);
    if (dir !== 0) {
      this.slideDir = dir;
    }
    this.prevTab = to;
    const wasVisited = this.visited[to];
    this.notifyTab(to);
    if (dir === 0) {
      return;
    }
    if (this.tabAnimTimer >= 0) {
      clearTimeout(this.tabAnimTimer);
      this.tabAnimTimer = -1;
    }
    const seq = ++this.tabAnimSeq;
    const startOpacity: number[] = [0, 0, 0];
    const startOffset: number[] = [0, 0, 0];
    startOpacity[from] = 1;
    startOffset[from] = 0;
    // 首次访问由 ArkUI .transition 负责入场；已挂载页签由 animateTo 负责显式滑入，避免 0ms 瞬切
    startOpacity[to] = wasVisited ? 0 : 1;
    startOffset[to] = wasVisited ? dir * TunBoxMotion.slideVp : 0;
    this.leavingTab = from;
    this.tabOpacity = startOpacity;
    this.tabOffset = startOffset;

    const endOpacity: number[] = [0, 0, 0];
    const endOffset: number[] = [0, 0, 0];
    endOpacity[from] = 0;
    endOffset[from] = dir * -TunBoxMotion.slideVp;
    endOpacity[to] = 1;
    endOffset[to] = 0;

    this.tabAnimTimer = setTimeout((): void => {
      this.tabAnimTimer = -1;
      if (seq !== this.tabAnimSeq) {
        return;
      }
      try {
        this.getUIContext().animateTo({
          duration: TunBoxMotion.ms,
          curve: TunBoxMotion.curve,
          onFinish: (): void => {
            if (seq === this.tabAnimSeq) {
              this.leavingTab = -1;
            }
          }
        }, (): void => {
          this.tabOpacity = endOpacity;
          this.tabOffset = endOffset;
        });
      } catch (_e) {
        this.tabOpacity = endOpacity;
        this.tabOffset = endOffset;
        this.leavingTab = -1;
      }
    }, 16);
  }

  /** Drop hidden tab component trees when the system reports low memory. */
  private onMemoryPressure(): void {
    if (this.memoryPressureSeq <= 0 || this.activeIndex < 0 || this.activeIndex >= TAB_COUNT) {
      return;
    }
    if (this.tabAnimTimer >= 0) {
      clearTimeout(this.tabAnimTimer);
      this.tabAnimTimer = -1;
    }
    this.tabAnimSeq += 1;
    this.prevTab = this.activeIndex;
    this.leavingTab = -1;

    const retained: boolean[] = [false, false, false];
    // HomePage owns the in-flight start flow. Keep it mounted until that
    // request settles so memory trimming cannot cancel a queued node wait.
    retained[TAB_HOME] = this.activeIndex === TAB_HOME
      || (AppStorage.get<boolean>('tb_ui_home_connect_pending') ?? false);
    retained[this.activeIndex] = true;
    this.visited = retained;

    const opacity: number[] = [0, 0, 0];
    opacity[this.activeIndex] = 1;
    this.tabOpacity = opacity;
    this.tabOffset = [0, 0, 0];
  }

  /**
   * 底栏点击入口（替代底栏直接写页签）：先落方向、下一帧再切页签。
   *
   * 反向切页原先没有动画的根因：方向与页签在同一帧内改动时，退出中的旧页面
   * 用的还是上一次渲染绑定的 transition（旧方向），新旧两页位移方向互相抵消，
   * 看起来就像没动画。隔一帧再切页签，退出效果一定吃到新方向。
   */
  private selectTab(index: number): void {
    if (index === this.activeIndex) {
      return;
    }
    this.slideDir = index > this.activeIndex ? 1 : -1;
    setTimeout((): void => {
      this.activeIndex = index;
    }, 0);
  }

  /** 懒挂载 + 通知目标页签「重新展示」（未创建时由桥挂起，创建后再补发） */
  private notifyTab(index: number): void {
    if (index < 0 || index >= TAB_COUNT) {
      AppLogger.warn(TAG, `unknown tab index ${index}, fallback to home`);
      this.activeIndex = TAB_HOME;
      return;
    }
    if (!this.visited[index]) {
      const next: boolean[] = this.visited.slice();
      next[index] = true;
      this.visited = next;
    }
    this.bridgeOf(index).notifyShown();
  }

  private bridgeOf(index: number): TabLifecycleBridge {
    if (index === TAB_SUBS) {
      return this.statsBridge;
    }
    if (index === TAB_SETTINGS) {
      return this.settingsBridge;
    }
    return this.homeBridge;
  }

  pageTransition() {
    PageTransitionEnter({ duration: TunBoxMotion.ms, curve: TunBoxMotion.curve })
      .translate({ x: TunBoxMotion.slidePercent, y: 0 }).opacity(0)
    PageTransitionExit({ duration: TunBoxMotion.ms, curve: TunBoxMotion.curve })
      .translate({ x: `-${TunBoxMotion.slidePercent}`, y: 0 }).opacity(0)
  }

  build() {
    Stack({ alignContent: Alignment.Bottom }) {
      Stack() {
        if (this.visited[TAB_HOME]) {
          HomePage({ shownBridge: this.homeBridge, wideLayout: this.wideLayout })
            .width('100%').height('100%')
            .visibility(this.activeIndex === TAB_HOME || this.leavingTab === TAB_HOME ? Visibility.Visible : Visibility.None)
            .opacity(this.tabOpacity[TAB_HOME])
            .translate({ x: this.tabOffset[TAB_HOME], y: 0 })
            .hitTestBehavior(this.activeIndex === TAB_HOME ? HitTestMode.Default : HitTestMode.None)
            .zIndex(this.activeIndex === TAB_HOME ? 1 : 0)
            .transition(TransitionEffect.asymmetric(
              TransitionEffect.OPACITY.combine(TransitionEffect.translate({ x: this.slideDir * TunBoxMotion.slideVp }))
                .animation({ duration: TunBoxMotion.ms, curve: TunBoxMotion.curve }),
              TransitionEffect.OPACITY.combine(TransitionEffect.translate({ x: this.slideDir * -TunBoxMotion.slideVp }))
                .animation({ duration: TunBoxMotion.ms, curve: TunBoxMotion.curve })))
        }
        if (this.visited[TAB_SUBS]) {
          StatsPage({ shownBridge: this.statsBridge, wideLayout: this.wideLayout })
            .width('100%').height('100%')
            .visibility(this.activeIndex === TAB_SUBS || this.leavingTab === TAB_SUBS ? Visibility.Visible : Visibility.None)
            .opacity(this.tabOpacity[TAB_SUBS])
            .translate({ x: this.tabOffset[TAB_SUBS], y: 0 })
            .hitTestBehavior(this.activeIndex === TAB_SUBS ? HitTestMode.Default : HitTestMode.None)
            .zIndex(this.activeIndex === TAB_SUBS ? 1 : 0)
            .transition(TransitionEffect.asymmetric(
              TransitionEffect.OPACITY.combine(TransitionEffect.translate({ x: this.slideDir * TunBoxMotion.slideVp }))
                .animation({ duration: TunBoxMotion.ms, curve: TunBoxMotion.curve }),
              TransitionEffect.OPACITY.combine(TransitionEffect.translate({ x: this.slideDir * -TunBoxMotion.slideVp }))
                .animation({ duration: TunBoxMotion.ms, curve: TunBoxMotion.curve })))
        }
        if (this.visited[TAB_SETTINGS]) {
          SettingsView({ shownBridge: this.settingsBridge, wideLayout: this.wideLayout })
            .width('100%').height('100%')
            .visibility(this.activeIndex === TAB_SETTINGS || this.leavingTab === TAB_SETTINGS ? Visibility.Visible : Visibility.None)
            .opacity(this.tabOpacity[TAB_SETTINGS])
            .translate({ x: this.tabOffset[TAB_SETTINGS], y: 0 })
            .hitTestBehavior(this.activeIndex === TAB_SETTINGS ? HitTestMode.Default : HitTestMode.None)
            .zIndex(this.activeIndex === TAB_SETTINGS ? 1 : 0)
            .transition(TransitionEffect.asymmetric(
              TransitionEffect.OPACITY.combine(TransitionEffect.translate({ x: this.slideDir * TunBoxMotion.slideVp }))
                .animation({ duration: TunBoxMotion.ms, curve: TunBoxMotion.curve }),
              TransitionEffect.OPACITY.combine(TransitionEffect.translate({ x: this.slideDir * -TunBoxMotion.slideVp }))
                .animation({ duration: TunBoxMotion.ms, curve: TunBoxMotion.curve })))
        }
      }
      .width('100%')
      .height('100%')
      // 2026-10-30：安全区自校准的取样点（见 theme/SafeArea.ets 文件头）。
      // 这个 Stack 是「100% 高 + 没掛 expandSafeArea」的容器：它的实测高度就是布局可用高度。
      // 沉浸式生效时它 = 整屏；仍在避让时它 = 整屏 − 状态栏 − 手势区 —— 两者一比就知道
      // 要不要给顶栏补白、要不要把 Dock 往下沉。取第一次非零值，偏差 2vp 内算「没避让」。
      .onAreaChange((_old: Area, cur: Area) => {
        SafeArea.calibrate(Number(cur.height));
        const ui = this.getUIContext();
        this.wideLayout = TunBoxGeometry.isWideWindow(ui.getWindowWidthBreakpoint(), ui.getWindowHeightBreakpoint());
      })

      // 底部悬浮导航栏（文档 §2.2，浮在内容之上，栏体完全透明）
      if (this.floatingQuickLaunchEnabled) {
        Row({ space: 10 }) {
          FloatingBottomBar({
            currentTab: this.activeIndex,
            compact: true,
            onSelect: (index: number): void => { this.selectTab(index); }
          }).layoutWeight(1)
          FloatingQuickLaunchButton({
            onToggle: (): void => { this.requestConnectionToggle(); }
          })
        }
        .width('100%')
        .constraintSize({ maxWidth: TunBoxGeometry.dockMaxWidth + 68 })
        .padding({ left: 12, right: 12 })
        .align(Alignment.Bottom)
      } else {
        FloatingBottomBar({
          currentTab: this.activeIndex,
          onSelect: (index: number): void => { this.selectTab(index); }
        })
        .align(Alignment.Bottom)
      }
    }
    .width('100%')
    .height('100%')
    .linearGradient({ angle: 180, colors: [[TunBoxColors.bgGradientStart(this.themeRevision), 0.0], [TunBoxColors.bgGradientEnd(this.themeRevision), 1.0]] })
    // 根渐变铺进状态栏/手势条安全区：切页动画期间不再露出窗口白底（2026-10-17 修「顶部/底栏闪浅白」）
    .expandSafeArea([SafeAreaType.SYSTEM], [SafeAreaEdge.TOP, SafeAreaEdge.BOTTOM])
  }
}

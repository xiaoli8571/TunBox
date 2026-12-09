/**
 * 设置中心（2026-10-18 UI 精简：隐藏网络重连 / 故障切换 / 诊断三项高级选项）
 *
 * 职责：把第二阶段新增的设置项以分组形式呈现，读写均走既有服务：
 *   - 读取：SettingsService.load() → AppSettings（页面首次进入取持久化真实值）
 *   - 写入：SettingsService.patchSettings(mutator)（字段级写入：mutator 拿到刚从盘上读出的
 *     最新设置，只改本页拥有的字段；内部 fromJson(toJson()) 归一化，与 UI 夹取形成双重夹取）。
 *     ⚠ 不要再用 load() → 改字段 → save(整份)：两个写者各持一份内存副本时后写者会把
 *     先写者的字段整片盖回旧值（审计 F2，2026-10-27 全量迁移完毕）。
 * 每项改动即时落盘并 showToast 反馈；返回主页后再次进入仍读回真实值（不丢状态）。
 *
 * 约束：本文件只调用既有服务的公开接口，不修改 Orchestrator/AppSettings/SettingsService。
 * 2026-10-17 用户要求：设置页不再暴露「重连退避上限」三档时间 —— 编排器固定用
 * 内置最优默认 8s（RECONNECT_MAX_MS），用户只需控制「自动重连」开关。
 *
 * 2026-10-18 用户要求：简化设置，不要让用户选择复杂的配置项
 * - 网络重连 → 默认开启，完全隐藏
 * - 故障切换 → 默认开启，完全隐藏（3 次失败即切换、60 秒冷却为最优值）
 * - 诊断自检 → 默认开启，完全隐藏（自动修复、最多 2 步）
 * 用户感知：无感保障连接质量，无需任何配置。
 */
import { router, promptAction, LengthMetrics } from '@kit.ArkUI';
import { RulesEditorSnapshot, RulesPageParams } from '../commons/models/RulesEditorSnapshot';
import { TabLifecycleBridge } from '../commons/utils/TabLifecycleBridge';
import { TunBoxColors, TunBoxGeometry, TunBoxMotion } from '../theme/TunBoxTokens';
import { TunBoxTextColors } from '../theme/TextColors';
import { ThemeService, AppThemeMode, AppBgTheme, BgThemeColors } from '../theme/ThemeService';
import { TopNavBar } from '../components/TopNavBar';
import { AppInfo } from '../commons/utils/AppInfo';
import { SettingsService } from '../commons/services/SettingsService';
import { AppSettings, AutoSelectModes } from '../commons/models/AppSettings';
import { ConnectionOrchestrator } from '../commons/services/ConnectionOrchestrator';
import { SubscriptionService } from '../commons/services/SubscriptionService';
import { GeoAssetStatus } from '../commons/services/ConnectionOrchestrator';
import { LocalSubConverter } from '../commons/services/LocalSubConverter';
// 订阅转换：URL 拉取 + 与订阅解析同一条转换实现（SubConverter = mihomo ConvertsV2Ray 移植）
import { SubscriptionFetchPolicy } from '../commons/services/SubscriptionFetchPolicy';
import { SubConverter } from '../commons/tunbox/SubConverter';
import { ProfileConfigMerger } from '../commons/tunbox/ProfileConfigMerger';
import { AppLogger } from '../commons/utils/AppLogger';
import { DiagnosticExportService } from '../commons/services/DiagnosticExportService';
import { picker, fileIo as fs } from '@kit.CoreFileKit';

/**
 * 2026-10-17 用户要求：重连退避上限不再暴露三档时间选项 —— 固定为 8s
 * （与 Orchestrator 的 RECONNECT_MAX_MS 一致的最优默认值），用户只需
 * 开/关「自动重连」。退避上限的进程内记忆与设置 UI 一并移除。
 */
/** 内容列最大宽度（与原 UiTokens.pageMaxWidth 取值一致，平板/折叠屏防过宽） */

/** 浅色背景配色选项（顺序即设置页展示顺序；默认排最前） */
const BG_THEME_OPTIONS: AppBgTheme[] = [
  AppBgTheme.DEFAULT, AppBgTheme.MINT, AppBgTheme.HOMEBREW, AppBgTheme.NOCTIS
];

function formatGeoSize(bytes: number): string {
  if (bytes <= 0) {
    return '-';
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(0)} KB`;
  }
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

@Component
export struct SettingsView {
  @Prop wideLayout: boolean = false;
  @StorageLink('theme_revision') themeRevision: number = 0;
  /** 宿主（底部页签 MainPage / 路由包装页 SettingsPage）「重新展示」通知桥（替代 onPageShow 语义） */
  shownBridge?: TabLifecycleBridge;

  @State appRoutingSummary: string = '正在读取应用分流…';
  /** 广告拦截规则状态（原首页「规则模式」卡片迁入，语义与首页 rulesStatusText 一致） */
  @State adRulesSummary: string = '正在读取规则状态…';
  // ── 选点 ──
  @State autoSelectMode: string = AutoSelectModes.MANUAL;
  @State currentNodeName: string = '';
  @State switchReason: string = '';
  @State switchFrom: string = '';
  @State switchTo: string = '';
  // ── 数据与规则（geo 资产） ──
  @State geoAssets: GeoAssetStatus[] = [];
  @State assetSource: string = 'auto';
  @State geoUpdatingId: string = '';
  // ── 网络（IPv6 双栈，产品默认关）──
  @State ipv6Enabled: boolean = false;
  /** DNS 覆写开关（默认关）：关闭时优先保留订阅中的 DNS 上游与策略 */
  @State dnsOverrideEnabled: boolean = false;
  @State dnsLeakProtectionEnabled: boolean = false;
  @State webRtcLeakProtectionEnabled: boolean = false;
  /** FlClash 口径的测速超时（ms，默认 8000，白名单档 §5.7）。 */
  /**
   * 深浅色主题（2026-10-20 新增）：直接镜像 ThemeService 在 AppStorage 里的 theme_mode，
   * 因此主页太阳按钮改了它也会同步（StorageLink 双向）。
   * SYSTEM = 跟随系统（默认）；LIGHT / DARK = 用户固定。
   */
  @StorageLink('theme_mode') themeMode: AppThemeMode = AppThemeMode.SYSTEM;
  /** 浅色背景配色（2026-10-28 用户要求）：StorageLink 镜像 ThemeService，改完立即全 App 重绘 */
  @StorageLink('bg_theme') bgTheme: AppBgTheme = AppBgTheme.DEFAULT;
  // ── 关于 ──
  @State collectingLogs: boolean = false;
  @State floatingQuickLaunchEnabled: boolean = false;
  /** 顶栏标题（app.string.settings_title 的本地化取值；TopNavBar.title 为 string 型） */
  private settingsTitle: string = '';

  private settings: AppSettings = new AppSettings();
  private openingRules: boolean = false;
  private floatingQuickLaunchWriteSequence: number = 0;
  private persistedFloatingQuickLaunchEnabled: boolean = false;
  private orchestrator: ConnectionOrchestrator = ConnectionOrchestrator.instance();
  private subs: SubscriptionService = SubscriptionService.instance();

  aboutToAppear(): void {
    // 顶栏标题：读取当前语言的本地化文案（与原 Text($r(...)) 呈现一致）
    try {
      this.settingsTitle = getContext(this).resourceManager.getStringSync($r('app.string.settings_title'));
    } catch (e) {
      this.settingsTitle = '设置';
    }
    if (this.shownBridge !== undefined) {
      this.shownBridge.setShowHandler((): void => { this.bootstrap(); });
    }
  }

  aboutToDisappear(): void {
    if (this.shownBridge !== undefined) {
      this.shownBridge.setShowHandler(null);
    }
  }

  private async bootstrap(): Promise<void> {
    const ctx = getContext(this) as Context;
    this.orchestrator.init(ctx);
    await SettingsService.init(ctx);
    await this.subs.init(ctx);
    this.settings = await SettingsService.load();
    this.floatingQuickLaunchEnabled = this.settings.floatingQuickLaunchEnabled;
    this.persistedFloatingQuickLaunchEnabled = this.settings.floatingQuickLaunchEnabled;
    AppStorage.setOrCreate('floating_quick_launch_enabled', this.settings.floatingQuickLaunchEnabled);
    this.refreshAppRoutingSummary();
    // 每次进入：从持久化读取真实值回填（缺字段/脏值由 AppSettings.fromJson 兜底）
    this.autoSelectMode = AutoSelectModes.normalize(this.settings.autoSelectMode);
    this.ipv6Enabled = this.settings.ipv6Enabled === true;
    this.dnsOverrideEnabled = this.settings.dnsOverrideEnabled === true;
    this.dnsLeakProtectionEnabled = this.settings.dnsLeakProtectionEnabled === true;
    this.webRtcLeakProtectionEnabled = this.settings.webRtcLeakProtectionEnabled === true;
    this.assetSource = this.settings.assetSource;
    this.refreshGeoStatuses();
    this.refreshNodeAndSwitchInfo();
  }

  private async exportDiagnosticLogs(): Promise<void> {
    if (this.collectingLogs) { return; }
    this.collectingLogs = true;
    try {
      const context = getContext(this) as Context;
      const dialog = new picker.DocumentViewPicker(context);
      const options = new picker.DocumentSaveOptions();
      options.newFileNames = [`TunBox-diagnostics-${Date.now()}.txt`];
      options.fileSuffixChoices = ['诊断日志|.txt'];
      const uris = await dialog.save(options);
      if (uris.length === 0) { return; }
      const count = await DiagnosticExportService.export(context, uris[0], String(this.orchestrator.state));
      promptAction.showToast({ message: `已导出诊断日志（${count} 个来源），分享前请检查隐私` });
    } catch (e) {
      AppLogger.error('SettingsPage', `diagnostic export failed: ${AppLogger.errText(e)}`);
      promptAction.showToast({ message: '日志导出失败，请检查保存位置和剩余空间后重试' });
    } finally { this.collectingLogs = false; }
  }

  private async openRulesPage(): Promise<void> {
    if (this.openingRules) { return; }
    this.openingRules = true;
    try {
      await SettingsService.init(getContext(this) as Context);
      const settings = await SettingsService.load();
      const params = new RulesPageParams();
      params.initialRules = RulesEditorSnapshot.fromSettings(settings);
      await router.pushUrl({ url: 'pages/RulesPage', params: params });
    } catch (e) {
      promptAction.showToast({ message: '读取规则设置失败，请重试' });
    } finally {
      this.openingRules = false;
    }
  }

  /** 只展示当前模式对应的数量，切回本页时与保存结果同步。 */
  private refreshAppRoutingSummary(): void {
    let summary = '全部应用 · 不限应用（0 个筛选项）';
    if (this.settings.appRoutingMode === 'exclude') {
      summary = `绕过所选应用 · 已选 ${this.settings.excludedApps.length} 个`;
    } else if (this.settings.appRoutingMode === 'include') {
      summary = `仅所选应用 · 已选 ${this.settings.includedApps.length} 个`;
    }
    // 去广告已并入统一规则集体系，摘要直接展示规则引擎开关与当前规则/规则集数量。
    const engine = this.settings.rulesEnabled ? '规则引擎开' : '规则引擎关';
    const totalRules = this.settings.customRules.length + this.settings.customRuleSets.length;
    this.adRulesSummary = totalRules > 0 ? `${engine} · ${totalRules} 条规则` : engine;
    this.appRoutingSummary = this.settings.appRoutingNeedsReview
      ? summary + ' · 待确认，请进入检查' : summary;
  }

  private refreshNodeAndSwitchInfo(): void {
    // 作用域化：跨订阅旧偏好不再当「当前节点」显示；name+id 双锚防止只留 name 时丢选中。
    const node = this.subs.resolveUserPreference(
      this.settings.preferredNodeId, this.settings.preferredNodeName);
    if (node !== null) {
      this.currentNodeName = node.name;
    } else {
      this.currentNodeName = this.subs.nodes.length > 0 ? this.subs.nodes[0].name : '';
    }
    this.switchReason = this.orchestrator.autoSwitchReason();
    this.switchFrom = this.orchestrator.lastFailoverFromName();
    this.switchTo = this.orchestrator.lastFailoverToName();
  }


  // ── 网络（IPv6 双栈）─────────────────────────────────────────────

  /**
   * 把转换出来的本地订阅链接交给订阅页导入。
   *
   * 复用 `tunbox://import` 的同一条通道（`import_request_url` + `import_request_seq` + @Watch），
   * 不另写一套导入逻辑：格式判定、去重、明文 http 闸门、失败提示仍由订阅页那一条链路负责。
   */
  /**
   * IPv6 双栈开关。
   *
   * 这个开关同时改两处，且两处必须一起改（否则 v6 会黑洞或被绕过）：
   *   ① 生成的 YAML：`ipv6:` / `dns.ipv6:`（enhanced-mode 为 redir-host，AAAA 走真实上游）；
   *   ② TUN：扩展进程读**同一份 YAML 的 ipv6 行**决定是否装 v6 地址与 ::/0。
   * 也就是说这里只负责把值写进设置，其余联动都是「一份配置、两处读同一真源」。
   *
   * DNS 不在这里：DNS 覆写由下方 setDnsOverrideEnabled 单独控制
   * （生成器写 `dns.enable` / `dns-hijack`，扩展读同一份 YAML 决定是否下发 dnsAddresses）。
   */
  private setIpv6Enabled(v: boolean): void {
    if (v === (this.settings.ipv6Enabled === true)) {
      return;
    }
    this.ipv6Enabled = v;
    this.settings.ipv6Enabled = v;
    // 字段级写：只改这一个字段（整单覆盖会把别的写者刚写的值盖回旧值）
    SettingsService.patchSettings((s: AppSettings): void => {
      s.ipv6Enabled = v;
    }).then((): void => {
      this.applyNetworkSwitch();
    }).catch((): void => {
      promptAction.showToast({ message: $r('app.string.settings_save_failed_toast') });
    });
  }

  /**
   * DNS 覆写开关（默认关）。开启时使用应用生成的 DNS；关闭时优先保留订阅 DNS
   * 上游、策略与 fake-ip 设置，不强制关闭内核 DNS。
   *
   * 联动同样只有「一份真源」：写进设置 → 生成器按开关决定 DNS 配置来源，扩展读
   * **同一份 YAML** 的 dns.enable 决定是否下发 dnsAddresses。
   * 三处不可能各说各话（这正是 2026-10-21 之前那版开关最致命的坑：扩展自己存了一个
   * 默认 true 的状态位，YAML 读失败时设备 DNS 被指向没接管的内核 ⇒ 整机解析黑洞）。
   *
   * 关闭时 DNS 层 REJECT 预匹配也一并退场，站点拦截仍由路由层规则兜底。
   */
  private setDnsOverrideEnabled(v: boolean): void {
    if (v === (this.settings.dnsOverrideEnabled === true)) {
      return;
    }
    this.dnsOverrideEnabled = v;
    this.settings.dnsOverrideEnabled = v;
    SettingsService.patchSettings((s: AppSettings): void => {
      s.dnsOverrideEnabled = v;
    }).then((): void => {
      this.applyNetworkSwitch();
    }).catch((): void => {
      promptAction.showToast({ message: $r('app.string.settings_save_failed_toast') });
    });
  }

  private setDnsLeakProtectionEnabled(v: boolean): void {
    if (v === (this.settings.dnsLeakProtectionEnabled === true)) {
      return;
    }
    this.dnsLeakProtectionEnabled = v;
    this.settings.dnsLeakProtectionEnabled = v;
    SettingsService.patchSettings((s: AppSettings): void => {
      s.dnsLeakProtectionEnabled = v;
    }).then((): void => {
      this.applyNetworkSwitch();
    }).catch((): void => {
      promptAction.showToast({ message: $r('app.string.settings_save_failed_toast') });
    });
  }

  private setWebRtcLeakProtectionEnabled(v: boolean): void {
    if (v === (this.settings.webRtcLeakProtectionEnabled === true)) {
      return;
    }
    this.webRtcLeakProtectionEnabled = v;
    this.settings.webRtcLeakProtectionEnabled = v;
    SettingsService.patchSettings((s: AppSettings): void => {
      s.webRtcLeakProtectionEnabled = v;
    }).then((): void => {
      this.applyNetworkSwitch();
    }).catch((): void => {
      promptAction.showToast({ message: $r('app.string.settings_save_failed_toast') });
    });
  }

  private setFloatingQuickLaunchEnabled(v: boolean): void {
    if (v === this.persistedFloatingQuickLaunchEnabled) {
      return;
    }
    this.floatingQuickLaunchEnabled = v;
    AppStorage.setOrCreate('floating_quick_launch_enabled', v);
    const sequence = ++this.floatingQuickLaunchWriteSequence;
    SettingsService.patchSettings((s: AppSettings): void => {
      s.floatingQuickLaunchEnabled = v;
    }).then((): void => {
      this.persistedFloatingQuickLaunchEnabled = v;
    }).catch((): void => {
      if (sequence !== this.floatingQuickLaunchWriteSequence) {
        return;
      }
      this.floatingQuickLaunchEnabled = this.persistedFloatingQuickLaunchEnabled;
      AppStorage.setOrCreate('floating_quick_launch_enabled', this.persistedFloatingQuickLaunchEnabled);
      promptAction.showToast({ message: $r('app.string.settings_save_failed_toast') });
    });
  }


  /**
   * 深浅色主题：默认跟随系统（SYSTEM）。关掉「跟随系统」时固定为当前外观，
   * 之后由主页太阳按钮在浅色/深色之间切换（ThemeService.toggle）。
   * setMode 内部会 setColorMode + 刷新 AppStorage 的 theme_mode / theme_revision，
   * 全 App 立即重绘；不涉及隧道，所以不需要重连。
   */
  private setFollowSystemTheme(follow: boolean): void {
    if (follow === (this.themeMode === AppThemeMode.SYSTEM)) {
      return;
    }
    const next: AppThemeMode = follow
      ? AppThemeMode.SYSTEM
      : (ThemeService.isDark() ? AppThemeMode.DARK : AppThemeMode.LIGHT);
    ThemeService.setMode(next).then((): void => {
      promptAction.showToast({
        message: follow ? '主题已跟随系统' : '已固定当前主题（主页太阳按钮可切换）'
      });
    }).catch((): void => {
      promptAction.showToast({ message: $r('app.string.settings_save_failed_toast') });
    });
  }

  /**
   * 两个开关都改变「TUN + 内核配置」，热更新改不了 —— 已连接时必须重建隧道。
   * restartIfConnected 内部会重新 `SettingsService.load()`，所以拿到的一定是刚落盘的新值；
   * 未连接时它直接返回 false，下次手动连接自然带上新配置。
   */
  private applyNetworkSwitch(): void {
    this.orchestrator.restartIfConnected('network-settings').then((restarted: boolean): void => {
      promptAction.showToast({
        message: restarted
          ? '已保存，隧道正在按新配置重连'
          : $r('app.string.settings_saved_toast')
      });
    }).catch((): void => {
      promptAction.showToast({ message: $r('app.string.settings_saved_toast') });
    });
  }

  // ── 数据与规则（geo 资产管理） ────────────────────────────────────

  private refreshGeoStatuses(): void {
    this.geoAssets = this.orchestrator.geoAssetStatuses();
  }

  private geoStatusText(asset: GeoAssetStatus): string {
    if (!asset.ready) {
      // GeoIP 会在连接成功后自动补齐；去广告规则集随包内置，不在此页。
      return '未就绪（连接后自动补齐）';
    }
    let age = '';
    if (asset.mtimeMs > 0) {
      const days = Math.floor((Date.now() - asset.mtimeMs) / 86400000);
      age = days <= 0 ? '今天更新' : `${days} 天前更新`;
    }
    return `就绪 · ${formatGeoSize(asset.sizeBytes)} · ${age}`;
  }

 

 

  private async updateAsset(id: string): Promise<void> {
    if (this.geoUpdatingId.length > 0) {
      return;
    }
    this.geoUpdatingId = id;
    try {
      const err = await this.orchestrator.refreshGeoAsset(id, this.assetSource);
      promptAction.showToast({ message: err.length > 0 ? err : '更新完成' });
    } catch (e) {
      promptAction.showToast({ message: '更新失败，请重试' });
    } finally {
      this.geoUpdatingId = '';
      this.refreshGeoStatuses();
    }
  }


  // ── UI ────────────────────────────────────────────────────────────

  build() {
    Stack({ alignContent: Alignment.Bottom }) {
      Column().width('100%').height('100%')
        .linearGradient({ angle: 180, colors: [[TunBoxColors.bgGradientStart(this.themeRevision), 0.0], [TunBoxColors.bgGradientEnd(this.themeRevision), 1.0]] })
        .expandSafeArea([SafeAreaType.SYSTEM], [SafeAreaEdge.TOP, SafeAreaEdge.BOTTOM])

      Stack({ alignContent: Alignment.Top }) {
        Column() {
          Blank().height(Math.max(20, TunBoxGeometry.headerReserve() - 36))
          Scroll() {
          Column() {
            Column({ space: 12 }) {
              Flex({ direction: this.wideLayout ? FlexDirection.Row : FlexDirection.Column, alignItems: ItemAlign.Start }) {
                Column({ space: 12 }) {
                  // ── 分组一：核心分流与配置入口 ──
                  Column({ space: 0 }) {
                    Row({ space: 12 }) {
                      this.NavIcon($r('app.media.ic_apps'))
                      Column({ space: 2 }) {
                        Text('应用分流')
                          .fontSize(15).fontWeight(FontWeight.Medium)
                          .fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
                        Text(this.appRoutingSummary)
                          .fontSize(12).fontColor(TunBoxTextColors.mutedFor(this.themeRevision))
                          .maxLines(1).textOverflow({ overflow: TextOverflow.Ellipsis })
                      }.layoutWeight(1).alignItems(HorizontalAlign.Start)
                      this.ArrowIcon()
                    }
                    .width('100%').padding({ top: 10, bottom: 10 }).alignItems(VerticalAlign.Center)
                    .onClick(() => router.pushUrl({ url: 'pages/AppRoutingPage' }))

                    Divider()
                      .strokeWidth(0.5)
                      .color(TunBoxColors.dividerLine(this.themeRevision))
                      .margin({ left: 48 })

                    Row({ space: 12 }) {
                      this.NavIcon($r('app.media.ic_route'))
                      Column({ space: 2 }) {
                        Text('网站分流')
                          .fontSize(15).fontWeight(FontWeight.Medium)
                          .fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
                        Text(`代理 ${this.settings.forceProxySites.length} · 直连 ${this.settings.forceDirectSites.length}`)
                          .fontSize(12).fontColor(TunBoxTextColors.mutedFor(this.themeRevision))
                          .maxLines(1).textOverflow({ overflow: TextOverflow.Ellipsis })
                      }.layoutWeight(1).alignItems(HorizontalAlign.Start)
                      this.ArrowIcon()
                    }
                    .width('100%').padding({ top: 10, bottom: 10 }).alignItems(VerticalAlign.Center)
                    .onClick(() => router.pushUrl({ url: 'pages/SiteRoutingPage' }))

                    Divider()
                      .strokeWidth(0.5)
                      .color(TunBoxColors.dividerLine(this.themeRevision))
                      .margin({ left: 48 })

                    Row({ space: 12 }) {
                      this.NavIcon($r('app.media.ic_doc'))
                      Column({ space: 2 }) {
                        Text('配置编辑与覆写')
                          .fontSize(15).fontWeight(FontWeight.Medium)
                          .fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
                        Text('编辑当前订阅 YAML 与覆写规则')
                          .fontSize(12).fontColor(TunBoxTextColors.mutedFor(this.themeRevision))
                          .maxLines(1).textOverflow({ overflow: TextOverflow.Ellipsis })
                      }.layoutWeight(1).alignItems(HorizontalAlign.Start)
                      this.ArrowIcon()
                    }
                    .width('100%').padding({ top: 10, bottom: 10 }).alignItems(VerticalAlign.Center)
                    .onClick(() => router.pushUrl({ url: 'pages/ProfileEditorPage' }))

                    Divider()
                      .strokeWidth(0.5)
                      .color(TunBoxColors.dividerLine(this.themeRevision))
                      .margin({ left: 48 })

                    Row({ space: 12 }) {
                      this.NavIcon($r('app.media.ic_chart'))
                      Column({ space: 2 }) {
                        Text('DNS 查询')
                          .fontSize(15).fontWeight(FontWeight.Medium)
                          .fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
                        Text('查询域名并查看 DNS 日志。')
                          .fontSize(12).fontColor(TunBoxTextColors.mutedFor(this.themeRevision))
                          .maxLines(1).textOverflow({ overflow: TextOverflow.Ellipsis })
                      }.layoutWeight(1).alignItems(HorizontalAlign.Start)
                      this.ArrowIcon()
                    }
                    .width('100%').padding({ top: 10, bottom: 10 }).alignItems(VerticalAlign.Center)
                    .onClick(() => router.pushUrl({ url: 'pages/DnsQueryPage' }))

                    Divider()
                      .strokeWidth(0.5)
                      .color(TunBoxColors.dividerLine(this.themeRevision))
                      .margin({ left: 48 })

                    Row({ space: 12 }) {
                      this.NavIcon($r('app.media.ic_shield'))
                      Column({ space: 2 }) {
                        Text('路由与规则')
                          .fontSize(15).fontWeight(FontWeight.Medium)
                          .fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
                        Text(this.adRulesSummary)
                          .fontSize(12).fontColor(TunBoxTextColors.mutedFor(this.themeRevision))
                          .maxLines(1).textOverflow({ overflow: TextOverflow.Ellipsis })
                      }.layoutWeight(1).alignItems(HorizontalAlign.Start)
                      this.ArrowIcon()
                    }
                    .width('100%').padding({ top: 10, bottom: 10 }).alignItems(VerticalAlign.Center)
                    .onClick(() => { this.openRulesPage(); })
                  }
                  .width('100%').padding({ left: TunBoxGeometry.cardPadding, right: TunBoxGeometry.cardPadding, top: 6, bottom: 6 })
                  .borderRadius(TunBoxGeometry.cardRadius)
                  .backgroundColor(TunBoxColors.surfaceCard(this.themeRevision))
                  .border({ width: 1, color: TunBoxColors.cardSubtleBorder(this.themeRevision) })

                  // ── 分组二：网络与数据 ──
                  Column({ space: 0 }) {
                    Column() {
                      this.SectionHeader($r('app.media.ic_settings'), '网络与数据')
                    }
                    .width('100%')
                    .padding({ bottom: 8 })

                    Row({ space: 12 }) {
                      Column({ space: 3 }) {
                        Text('IPv6 双栈')
                          .fontSize(15).fontWeight(FontWeight.Medium)
                          .fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
                        Text('开启后接管 IPv6 流量。')
                          .fontSize(12).fontColor(TunBoxTextColors.mutedFor(this.themeRevision)).lineHeight(17)
                      }.layoutWeight(1).alignItems(HorizontalAlign.Start)
                      Toggle({ type: ToggleType.Switch, isOn: this.ipv6Enabled })
                        .selectedColor(TunBoxColors.primaryFor(this.themeRevision))
                        .onChange((v: boolean): void => this.setIpv6Enabled(v))
                    }.width('100%').padding({ top: 10, bottom: 10 }).alignItems(VerticalAlign.Center)

                    Divider().strokeWidth(0.5).color(TunBoxColors.dividerLine(this.themeRevision))

                    Row({ space: 12 }) {
                      Column({ space: 3 }) {
                        Text('DNS 覆写')
                          .fontSize(15).fontWeight(FontWeight.Medium)
                          .fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
                        Text('用 TunBox 的加密 DNS 替代订阅 DNS。')
                          .fontSize(12).fontColor(TunBoxTextColors.mutedFor(this.themeRevision)).lineHeight(17)
                      }.layoutWeight(1).alignItems(HorizontalAlign.Start)
                      Toggle({ type: ToggleType.Switch, isOn: this.dnsOverrideEnabled })
                        .selectedColor(TunBoxColors.primaryFor(this.themeRevision))
                        .onChange((v: boolean): void => this.setDnsOverrideEnabled(v))
                    }.width('100%').padding({ top: 10, bottom: 10 }).alignItems(VerticalAlign.Center)

                    Divider().strokeWidth(0.5).color(TunBoxColors.dividerLine(this.themeRevision))

                    Row({ space: 12 }) {
                      Column({ space: 3 }) {
                        Text('DNS 防泄露')
                          .fontSize(15).fontWeight(FontWeight.Medium)
                          .fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
                        Text('接管的 DNS 经代理加密查询，节点解析除外。')
                          .fontSize(12).fontColor(TunBoxTextColors.mutedFor(this.themeRevision)).lineHeight(17)
                      }.layoutWeight(1).alignItems(HorizontalAlign.Start)
                      Toggle({ type: ToggleType.Switch, isOn: this.dnsLeakProtectionEnabled })
                        .selectedColor(TunBoxColors.primaryFor(this.themeRevision))
                        .onChange((v: boolean): void => this.setDnsLeakProtectionEnabled(v))
                    }.width('100%').padding({ top: 10, bottom: 10 }).alignItems(VerticalAlign.Center)

                    Divider().strokeWidth(0.5).color(TunBoxColors.dividerLine(this.themeRevision))

                    Row({ space: 12 }) {
                      Column({ space: 3 }) {
                        Text('WebRTC 防泄露')
                          .fontSize(15).fontWeight(FontWeight.Medium)
                          .fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
                        Text('常见 STUN UDP 走代理，节点不支持 UDP 时拦截。')
                          .fontSize(12).fontColor(TunBoxTextColors.mutedFor(this.themeRevision)).lineHeight(17)
                      }.layoutWeight(1).alignItems(HorizontalAlign.Start)
                      Toggle({ type: ToggleType.Switch, isOn: this.webRtcLeakProtectionEnabled })
                        .selectedColor(TunBoxColors.primaryFor(this.themeRevision))
                        .onChange((v: boolean): void => this.setWebRtcLeakProtectionEnabled(v))
                    }.width('100%').padding({ top: 10, bottom: 2 }).alignItems(VerticalAlign.Center)
                  }
                  .width('100%').padding(TunBoxGeometry.cardPadding)
                  .borderRadius(TunBoxGeometry.cardRadius)
                  .backgroundColor(TunBoxColors.surfaceCard(this.themeRevision))
                  .border({ width: 1, color: TunBoxColors.cardSubtleBorder(this.themeRevision) })
                }
                .width(this.wideLayout ? '50%' : '100%')
                .padding({ right: this.wideLayout ? TunBoxGeometry.pagePadding / 2 : 0, bottom: this.wideLayout ? 0 : 12 })

                Column({ space: 12 }) {
                  // ── 分组三：外观与交互 ──
                  Column({ space: 0 }) {
                    Column() {
                      this.SectionHeader($r('app.media.ic_tune'), '外观与交互')
                    }
                    .width('100%')
                    .padding({ bottom: 8 })

                    Row({ space: 12 }) {
                      Text('主题跟随系统')
                        .fontSize(15).fontWeight(FontWeight.Medium)
                        .fontColor(TunBoxTextColors.primaryFor(this.themeRevision)).layoutWeight(1)
                      Toggle({ type: ToggleType.Switch, isOn: this.themeMode === AppThemeMode.SYSTEM })
                        .selectedColor(TunBoxColors.primaryFor(this.themeRevision))
                        .onChange((v: boolean): void => this.setFollowSystemTheme(v))
                    }.width('100%').padding({ top: 8, bottom: 8 }).alignItems(VerticalAlign.Center)

                    Divider().strokeWidth(0.5).color(TunBoxColors.dividerLine(this.themeRevision))

                    Row({ space: 12 }) {
                      Text('悬浮启动按钮')
                        .fontSize(15).fontWeight(FontWeight.Medium)
                        .fontColor(TunBoxTextColors.primaryFor(this.themeRevision)).layoutWeight(1)
                      Toggle({ type: ToggleType.Switch, isOn: this.floatingQuickLaunchEnabled })
                        .selectedColor(TunBoxColors.primaryFor(this.themeRevision))
                        .onChange((v: boolean): void => this.setFloatingQuickLaunchEnabled(v))
                    }.width('100%').padding({ top: 8, bottom: this.isDarkNow() ? 2 : 8 }).alignItems(VerticalAlign.Center)

                    if (!this.isDarkNow()) {
                      Divider().strokeWidth(0.5).color(TunBoxColors.dividerLine(this.themeRevision))
                      Column() {
                        this.BgThemePicker()
                      }
                      .width('100%')
                      .padding({ top: 10 })
                    }
                  }
                  .width('100%').padding(TunBoxGeometry.cardPadding)
                  .borderRadius(TunBoxGeometry.cardRadius)
                  .backgroundColor(TunBoxColors.surfaceCard(this.themeRevision))
                  .border({ width: 1, color: TunBoxColors.cardSubtleBorder(this.themeRevision) })

                  // ── 分组四：关于 ──
                  Column({ space: 0 }) {
                    Column() {
                      this.SectionHeader($r('app.media.ic_globe'), $r('app.string.settings_about_title'))
                    }
                    .width('100%')
                    .padding({ bottom: 8 })

                    Row() {
                      Text('备份与恢复')
                        .fontSize(15).fontWeight(FontWeight.Medium)
                        .fontColor(TunBoxTextColors.primaryFor(this.themeRevision)).layoutWeight(1)
                      this.ArrowIcon()
                    }
                    .width('100%')
                    .padding({ top: 10, bottom: 10 })
                    .alignItems(VerticalAlign.Center)
                    .onClick(() => {
                      router.pushUrl({ url: 'pages/BackupPage' }).catch((): void => {
                        promptAction.showToast({ message: '打开备份页面失败，请重试' });
                      });
                    })

                    Divider().strokeWidth(0.5).color(TunBoxColors.dividerLine(this.themeRevision))

                    Row() {
                      Text(this.collectingLogs ? '正在导出…' : '导出日志')
                        .fontSize(15).fontWeight(FontWeight.Medium)
                        .fontColor(TunBoxTextColors.primaryFor(this.themeRevision)).layoutWeight(1)
                      this.ArrowIcon()
                    }
                    .width('100%')
                    .padding({ top: 10, bottom: 10 })
                    .alignItems(VerticalAlign.Center)
                    .enabled(!this.collectingLogs)
                    .onClick(() => this.exportDiagnosticLogs())

                    Divider().strokeWidth(0.5).color(TunBoxColors.dividerLine(this.themeRevision))

                    Row() {
                      Text($r('app.string.settings_version_label'))
                        .fontSize(15).fontWeight(FontWeight.Medium)
                        .fontColor(TunBoxTextColors.primaryFor(this.themeRevision)).layoutWeight(1)
                      Text(AppInfo.version())
                        .fontSize(13)
                        .fontColor(TunBoxTextColors.mutedFor(this.themeRevision))
                        .fontFeature('"tnum" on')
                    }
                    .width('100%')
                    .padding({ top: 10, bottom: 2 })
                    .alignItems(VerticalAlign.Center)
                  }
                  .width('100%').padding(TunBoxGeometry.cardPadding)
                  .borderRadius(TunBoxGeometry.cardRadius)
                  .backgroundColor(TunBoxColors.surfaceCard(this.themeRevision))
                  .border({ width: 1, color: TunBoxColors.cardSubtleBorder(this.themeRevision) })
                }
                .width(this.wideLayout ? '50%' : '100%')
                .padding({ left: this.wideLayout ? TunBoxGeometry.pagePadding / 2 : 0 })
              }
              .width('100%')

            // 页签页底部为悬浮 Dock 预留（契约：≥ TunBoxGeometry.dockClearance）
            Blank().height(TunBoxGeometry.dockClearance())
            }
            .width('100%')
            .constraintSize({ maxWidth: TunBoxGeometry.tabContentMaxWidth(this.wideLayout) })
          }
          .width('100%')
          .alignItems(HorizontalAlign.Center)
          .padding({
            left: TunBoxGeometry.pagePadding, right: TunBoxGeometry.pagePadding,
            top: 28, bottom: 24
          })
        }.edgeEffect(EdgeEffect.Spring)
        .fadingEdge(true, { fadingEdgeLength: LengthMetrics.vp(TunBoxGeometry.scrollFadeEdge) })
        .width('100%').layoutWeight(1)
        .scrollBar(BarState.Off)
        .align(Alignment.Top)
        }
        .width('100%').height('100%')

        // ── 顶栏浮层（底部页签页：无返回）：玻璃 + 下缘渐隐，内容从它下面滚过去 ──
        TopNavBar({ title: this.settingsTitle, wideLayout: this.wideLayout, titleSize: 24, barHeight: 48 })
      }
      .width('100%').height('100%')
    }
    .width('100%').height('100%')
  }

  @Builder
  NavIcon(icon: Resource) {
    Row() {
      Image(icon)
        .width(18).height(18).fillColor(TunBoxColors.primaryFor(this.themeRevision))
    }
    .width(36).height(36).borderRadius(10)
    .backgroundColor(TunBoxColors.iconBoxBgFor(this.themeRevision))
    .justifyContent(FlexAlign.Center)
    .flexShrink(0)
  }

  @Builder
  ArrowIcon() {
    Image($r('app.media.ic_arrow_right'))
      .width(16).height(16).fillColor(TunBoxColors.iconMuted(this.themeRevision))
      .flexShrink(0)
  }

  @Builder
  SectionHeader(icon: Resource, title: ResourceStr) {
    Row({ space: 8 }) {
      Image(icon).width(16).height(16).fillColor(TunBoxColors.primaryFor(this.themeRevision))
      Text(title).fontSize(14).fontWeight(FontWeight.Bold).fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
      Blank()
    }
    .width('100%')
    .alignItems(VerticalAlign.Center)
  }

  /** 当前是否深色（每次读 ThemeService，跟着 theme_revision 重算） */
  private isDarkNow(): boolean {
    return ThemeService.isDark();
  }

  private bgThemeLabel(t: AppBgTheme): string {
    if (t === AppBgTheme.MINT) {
      return 'Mint';
    }
    if (t === AppBgTheme.HOMEBREW) {
      return 'Homebrew';
    }
    if (t === AppBgTheme.NOCTIS) {
      return 'Noctis';
    }
    return '默认';
  }

  private bgThemeSwatch(t: AppBgTheme): BgThemeColors {
    return ThemeService.previewBgColors(t);
  }

  /**
   * 背景配色选择器（2026-10-28 用户要求）。
   * 每个选项直接用该配色自己的渐变做预览块 —— 选之前就能看到结果，不靠名字猜。
   */
  @Builder
  BgThemePicker() {
    Column({ space: 10 }) {
      Row() {
        Text('浅色背景')
          .fontSize(15).fontWeight(FontWeight.Medium)
          .fontColor(TunBoxTextColors.primaryFor(this.themeRevision)).layoutWeight(1)
        Text(this.bgThemeLabel(this.bgTheme))
          .fontSize(12).fontColor(TunBoxTextColors.mutedFor(this.themeRevision))
      }.width('100%').alignItems(VerticalAlign.Center)
      Row({ space: 10 }) {
        ForEach(BG_THEME_OPTIONS, (item: AppBgTheme) => {
          Column({ space: 6 }) {
            Row()
              .width('100%').height(36)
              .borderRadius(10)
              .linearGradient({
                angle: 160,
                colors: [[this.bgThemeSwatch(item).start, 0.0], [this.bgThemeSwatch(item).end, 1.0]]
              })
              .border({
                width: this.bgTheme === item ? 2 : 1,
                color: this.bgTheme === item ? TunBoxColors.primaryFor(this.themeRevision) : TunBoxColors.cardBorder(this.themeRevision)
              })
            Text(this.bgThemeLabel(item))
              .fontSize(11)
              .fontColor(this.bgTheme === item ? TunBoxTextColors.accentBlueFor(this.themeRevision) : TunBoxTextColors.mutedFor(this.themeRevision))
              .fontWeight(this.bgTheme === item ? FontWeight.Medium : FontWeight.Regular)
              .textAlign(TextAlign.Center)
              .width('100%')
          }
          .layoutWeight(1)
          .onClick((): void => {
            if (this.bgTheme === item) {
              return;
            }
            ThemeService.setBgTheme(item).then((): void => {
              promptAction.showToast({ message: `背景已切换为 ${this.bgThemeLabel(item)}` });
            }).catch((): void => {
              promptAction.showToast({ message: $r('app.string.settings_save_failed_toast') });
            });
          })
        }, (item: AppBgTheme) => item)
      }.width('100%')
    }
    .width('100%')
  }

}

/**
 * 路由兼容入口（2026-10-17 UI 重构）：设置页内容已抽为 SettingsView，
 * 底部页签（MainPage）直接挂 SettingsView；外部深链仍走本 @Entry 页。
 */

@Entry
@Component
struct SettingsPage {
  @StorageLink('theme_revision') themeRevision: number = 0;
  private bridge: TabLifecycleBridge = new TabLifecycleBridge();

  onPageShow(): void {
    this.bridge.notifyShown();
  }

  pageTransition() {
    PageTransitionEnter({ duration: TunBoxMotion.ms, curve: TunBoxMotion.curve })
      .translate({ x: TunBoxMotion.slidePercent, y: 0 }).opacity(0)
    PageTransitionExit({ duration: TunBoxMotion.ms, curve: TunBoxMotion.curve })
      .translate({ x: `-${TunBoxMotion.slidePercent}`, y: 0 }).opacity(0)
  }

  build() {
    // @Entry 的 build 根必须是容器组件，故用 Stack 承载页签内容视图
    Stack() {
      SettingsView({ shownBridge: this.bridge })
    }
    .width('100%')
    .height('100%')
  }
}

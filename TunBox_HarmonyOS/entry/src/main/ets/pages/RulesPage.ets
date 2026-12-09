import { promptAction, LengthMetrics, router } from '@kit.ArkUI';
import { TabLifecycleBridge } from '../commons/utils/TabLifecycleBridge';
import { TunBoxColors, TunBoxGeometry, TunBoxMotion } from '../theme/TunBoxTokens';
import { TopNavBar } from '../components/TopNavBar';
import { RuleEditSheet, RuleImportSheet, ruleDotColor } from '../components/RuleDialogs';
import { AppSettings, CustomRuleSet } from '../commons/models/AppSettings';
import { RulesEditorSnapshot, RulesPageParams } from '../commons/models/RulesEditorSnapshot';
import { SettingsService } from '../commons/services/SettingsService';
import { ImportFilePolicy } from '../commons/services/ImportFilePolicy';
import { ClashConfigGenerator } from '../commons/services/ClashConfigGenerator';
import { ConnectionOrchestrator } from '../commons/services/ConnectionOrchestrator';
import { CoreCatalogService } from '../commons/tunbox/CoreCatalogService';
import { ParsedRuleEntry, RuleImportCore } from '../commons/services/RuleImportCore';
import { RuleImportService } from '../commons/services/RuleImportService';

@Component
export struct RulesView {
  @State private wideLayout: boolean = false;
  @StorageLink('theme_revision') themeRevision: number = 0;
  /** 宿主（底部页签 MainPage / 路由包装页 RulesPage）「重新展示」通知桥（替代 onPageShow 语义） */
  shownBridge?: TabLifecycleBridge;
  initialRules: RulesEditorSnapshot | null = null;
  /** 延迟加载定时器（转场后再读盘校验） */
  private bootstrapTimer: number = -1;
  @State settingsReady: boolean = false;
  private bootstrapEpoch: number = 0;
  @State rulesEnabled: boolean = false;
  @State customRulesText: string = '';
  /** 可视化规则列表投影（与 customRulesText 双向同步） */
  @State parsedRules: ParsedRuleEntry[] = [];
  /** false = 「我的规则」视觉列表（默认），true = 原始等宽文本编辑器 */
  @State rawTextMode: boolean = false;
  /** 逐行校验错误（"第 N 行：原因"），输入即刷新（M8：所见校验 = 实际落盘） */
  @State ruleErrors: string[] = [];
  /** 用户自定义远程规则集（P1-2）：条目列表 + 手动新增表单状态 */
  @State ruleSets: CustomRuleSet[] = [];
  @State rsName: string = '';
  @State rsUrl: string = '';
  @State rsBehavior: string = 'domain';
  @State rsPolicy: string = 'REJECT';
  @State rsFormat: string = 'yaml';
  /** 规则调试（P1-5）：输入域名 → 实时命中判定 */
  @State debugDomain: string = '';
  @State debugResult: string = '';
  /** YAML 覆盖层（P2）：settings.yamlOverride 双向绑定 */
  @State yamlOverrideText: string = '';
  /** 高级工具区折叠面板状态（默认全部收起，保持主视图清爽聚焦） */
  @State expandManualRuleSet: boolean = false;
  @State expandDebugSandbox: boolean = false;
  @State expandYamlOverride: boolean = false;
  /** 添加 / 编辑单条规则弹层状态 */
  @State showEditSheet: boolean = false;
  @State editRuleIndex: number = -1;
  @State editRuleType: string = 'GEOSITE';
  @State editRuleValue: string = '';
  @State editRuleTarget: string = 'PROXY';
  @State editRuleNoResolve: boolean = false;
  /** 四合一规则导入弹层状态 */
  @State showImportSheet: boolean = false;
  @State importSheetTab: number = 0;
  /** 当前订阅/内核已知的策略组列表（供目标选择器使用） */
  @State subscriptionGroups: string[] = [];
  private settings: AppSettings = new AppSettings();
  private orchestrator: ConnectionOrchestrator = ConnectionOrchestrator.instance();

  private ruleApplyEffect(outcome: string): string {
    if (outcome === 'hot') { return '已即时生效（未重建隧道）'; }
    if (outcome === 'reconnect') { return '正在自动重连'; }
    if (outcome === 'ad-unavailable') { return '规则集尚未就绪，请检查网络连接后重试'; }
    if (outcome === 'pending') { return '另一规则更新进行中，请稍后重试保存'; }
    if (outcome === 'apply-failed') { return '立即应用未完成，未主动断开当前连接；请检查配置后重试'; }
    return '下次连接生效';
  }

  aboutToAppear(): void {
    if (this.initialRules !== null) {
      this.applyInitialRules(this.initialRules);
    }
    if (this.shownBridge !== undefined) {
      this.shownBridge.setShowHandler((): void => {
        if (!this.settingsReady) { this.scheduleBootstrap(); }
      });
    } else if (!this.settingsReady) {
      this.scheduleBootstrap();
    }
  }

  aboutToDisappear(): void {
    this.bootstrapEpoch++;
    if (this.bootstrapTimer >= 0) {
      clearTimeout(this.bootstrapTimer);
      this.bootstrapTimer = -1;
    }
    if (this.shownBridge !== undefined) {
      this.shownBridge.setShowHandler(null);
    }
  }

  /**
   * 读盘 + 逐行规则校验（SettingsService.load / refreshRuleErrors）会占满 UI 线程，
   * 入场转场期间执行会让页面进入明显掉帧 —— 让转场先跑完再加载（2026-10-17 用户反馈卡顿）。
   */
  private scheduleBootstrap(): void {
    if (this.settingsReady) { return; }
    this.bootstrapEpoch++;
    if (this.bootstrapTimer >= 0) {
      clearTimeout(this.bootstrapTimer);
    }
    this.bootstrapTimer = setTimeout((): void => {
      this.bootstrapTimer = -1;
      this.bootstrap().catch((): void => {
        promptAction.showToast({ message: '读取规则设置失败，请重新进入此页重试' });
      });
    }, 240);
  }

  /** 输入变化时逐行校验并同步「我的规则」可视化列表与订阅策略组快照 */
  private refreshRuleErrors(): void {
    const errors: string[] = [];
    const lines = this.customRulesText.split('\n');
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim();
      if (line.length === 0) {
        continue;
      }
      const error = ClashConfigGenerator.validateCustomRuleDetailed(line);
      if (error.length > 0) {
        errors.push(`第 ${i + 1} 行：${error}`);
      }
    }
    this.ruleErrors = errors;
    this.parsedRules = RuleImportCore.parseRuleList(this.customRulesText);
    const catalog = CoreCatalogService.current();
    if (catalog !== null) {
      const names: string[] = [];
      for (const g of catalog.groups) {
        if (g.name.length > 0 && g.name !== 'GLOBAL' && !names.includes(g.name)) {
          names.push(g.name);
        }
      }
      this.subscriptionGroups = names;
    }
  }

  private async bootstrap(): Promise<void> {
    const epoch = this.bootstrapEpoch;
    await SettingsService.init(getContext(this) as Context);
    const settings = await SettingsService.load();
    if (epoch !== this.bootstrapEpoch) {
      return;
    }
    this.applyInitialRules(RulesEditorSnapshot.fromSettings(settings));
  }

  private applyInitialRules(rules: RulesEditorSnapshot): void {
    this.rulesEnabled = rules.rulesEnabled;
    this.customRulesText = rules.customRules.join('\n');
    this.ruleSets = rules.customRuleSets;
    this.yamlOverrideText = rules.yamlOverride;
    this.refreshRuleErrors();
    // 开关首次挂载时即使用真实值，避免把延迟读盘表现成用户开启动画。
    this.settingsReady = true;
  }

  /** 保存 YAML 覆盖层（P2）：超长显式拒绝而非静默截断 */
  private async saveYamlOverride(): Promise<void> {
    const text = this.yamlOverrideText;
    const lenError: string = ImportFilePolicy.validateLength(
      text, ImportFilePolicy.YAML_OVERRIDE_MAX_CHARS, 'YAML 覆盖层');
    if (lenError.length > 0) {
      promptAction.showToast({ message: lenError });
      return;
    }
    this.settings.yamlOverride = text;
    await SettingsService.patchSettings((s: AppSettings): void => {
      s.yamlOverride = text;
    });
    promptAction.showToast({ message: '覆盖层已保存，下次连接/热重载生效' });
  }

  /** 手动新增自定义远程规则集（P1-2）：走 normalizeRuleSets 统一校验，自动开启规则引擎 */
  private async addRuleSet(): Promise<void> {
    const name = this.rsName.trim();
    const url = this.rsUrl.trim();
    if (name.length === 0 || url.length === 0) {
      promptAction.showToast({ message: '请填写规则集名称与 https URL' });
      return;
    }
    if (this.ruleSets.length >= 40) {
      promptAction.showToast({ message: '最多 40 条自定义规则集' });
      return;
    }
    const candidate = new CustomRuleSet();
    candidate.name = name;
    candidate.url = url;
    candidate.behavior = this.rsBehavior;
    candidate.format = this.rsFormat;
    candidate.policy = this.rsPolicy;
    candidate.interval = 86400;
    const merged = this.ruleSets.slice(0);
    merged.push(candidate);
    const normalized = AppSettings.normalizeRuleSets(merged);
    if (normalized.length === this.ruleSets.length) {
      promptAction.showToast({ message: '规则集无效：名称限字母数字-_，URL 必须 https 且 ≤512 字符' });
      return;
    }
    this.ruleSets = normalized;
    this.settings.customRuleSets = normalized;
    if (!this.rulesEnabled) {
      this.rulesEnabled = true;
    }
    this.rsName = '';
    this.rsUrl = '';
    await SettingsService.patchSettings((s: AppSettings): void => {
      s.rulesEnabled = this.rulesEnabled;
      s.hyperAdRulesEnabled = false;
      s.customRuleSets = normalized;
    });
    const outcome = await this.orchestrator.applyRulesChanged('rulesChanged');
    const effect = this.ruleApplyEffect(outcome);
    promptAction.showToast({ message: `规则集已添加，${effect}` });
  }

  private async removeRuleSet(name: string): Promise<void> {
    const kept: CustomRuleSet[] = [];
    for (const entry of this.ruleSets) {
      if (entry.name !== name) {
        kept.push(entry);
      }
    }
    this.ruleSets = kept;
    this.settings.customRuleSets = kept;
    await SettingsService.patchSettings((s: AppSettings): void => {
      s.customRuleSets = kept;
    });
    const outcome = await this.orchestrator.applyRulesChanged('rulesChanged');
    const effect = this.ruleApplyEffect(outcome);
    promptAction.showToast({ message: `规则集已删除，${effect}` });
  }

  private async save(): Promise<void> {
    if (!this.settingsReady) {
      return;
    }
    const supplied = this.customRulesText.split('\n')
      .map((v: string) => v.trim()).filter((v: string) => v.length > 0);
    const normalized = ClashConfigGenerator.normalizeCustomRules(supplied);
    const invalidCount = Math.max(0, supplied.length - normalized.length);
    this.settings.rulesEnabled = this.rulesEnabled;
    this.settings.hyperAdRulesEnabled = false;
    this.settings.customRules = normalized;
    this.settings.customRuleSets = this.ruleSets;
    this.customRulesText = normalized.join('\n');
    this.refreshRuleErrors();
    // 去广告已统一并入规则集体系，保存时关闭旧独立开关避免隐性残留生效。
    await SettingsService.patchSettings((s: AppSettings): void => {
      s.rulesEnabled = this.rulesEnabled;
      s.hyperAdRulesEnabled = false;
      s.customRules = normalized;
      s.customRuleSets = this.ruleSets;
    });
    const outcome = await this.orchestrator.applyRulesChanged('rulesChanged');
    const suffix = invalidCount > 0 ? `，已忽略 ${invalidCount} 条无效规则` : '';
    const effect = this.ruleApplyEffect(outcome);
    promptAction.showToast({
      message: `规则已保存，${effect}${suffix}`
    });
  }

  /** 模版注入：把常用示例规则幂等并入既有自定义规则文本 */
  private injectRuleTemplate(): void {
    const template: string[] = [
      'GEOSITE,openai,AI 服务',
      'DOMAIN-SUFFIX,apple.com,DIRECT',
      'DOMAIN-KEYWORD,google,PROXY',
      'DOMAIN-SUFFIX,analytics.local,REJECT',
      'IP-CIDR,192.168.0.0/16,DIRECT,no-resolve'
    ];
    const merged: string[] = this.customRulesText.split('\n')
      .map((v: string) => v.trim()).filter((v: string) => v.length > 0);
    for (const t of template) {
      if (!merged.includes(t)) {
        merged.push(t);
      }
    }
    this.customRulesText = merged.join('\n');
    this.refreshRuleErrors();
  }

  private openAddRuleSheet(): void {
    this.editRuleIndex = -1;
    this.editRuleType = 'GEOSITE';
    this.editRuleValue = '';
    this.editRuleTarget = 'PROXY';
    this.editRuleNoResolve = false;
    this.showEditSheet = true;
  }

  private openEditRuleSheet(entry: ParsedRuleEntry): void {
    this.editRuleIndex = entry.index;
    this.editRuleType = entry.ruleType.length > 0 ? entry.ruleType : 'GEOSITE';
    this.editRuleValue = entry.value;
    this.editRuleTarget = entry.target.length > 0 ? entry.target : 'PROXY';
    this.editRuleNoResolve = entry.noResolve;
    this.showEditSheet = true;
  }

  private openImportSheet(tab: number): void {
    this.importSheetTab = tab;
    this.showImportSheet = true;
  }

  private async commitRuleEdit(ruleLine: string, editingIndex: number): Promise<void> {
    const lines = this.customRulesText.split('\n')
      .map((v: string) => v.trim()).filter((v: string) => v.length > 0);
    if (editingIndex >= 0 && editingIndex < lines.length) {
      lines[editingIndex] = ruleLine;
    } else if (!lines.includes(ruleLine)) {
      lines.push(ruleLine);
    }
    this.customRulesText = lines.join('\n');
    if (!this.rulesEnabled) {
      this.rulesEnabled = true;
    }
    this.showEditSheet = false;
    this.refreshRuleErrors();
    await this.save();
  }

  private async removeRuleAt(index: number): Promise<void> {
    this.customRulesText = RuleImportCore.removeRuleAt(this.customRulesText, index);
    this.showEditSheet = false;
    this.refreshRuleErrors();
    await this.save();
  }

  private async moveRuleAt(index: number, delta: number): Promise<void> {
    this.customRulesText = RuleImportCore.moveRule(this.customRulesText, index, delta);
    this.editRuleIndex = Math.max(0, Math.min(this.parsedRules.length - 1, index + delta));
    this.refreshRuleErrors();
    await this.save();
  }

  private async commitRuleImport(rules: string[], sets: CustomRuleSet[], mode: string, sourceLabel: string): Promise<void> {
    const existingRules = this.customRulesText.split('\n')
      .map((v: string) => v.trim()).filter((v: string) => v.length > 0);
    const nextRules = rules.length > 0
      ? RuleImportCore.mergeRules(existingRules, rules, mode)
      : existingRules;
    const nextSets = sets.length > 0
      ? RuleImportCore.mergeRuleSets(this.ruleSets, sets, mode)
      : this.ruleSets;

    this.customRulesText = nextRules.join('\n');
    this.ruleSets = nextSets;
    if (!this.rulesEnabled) {
      this.rulesEnabled = true;
    }
    this.showImportSheet = false;
    this.refreshRuleErrors();

    const normalized = ClashConfigGenerator.normalizeCustomRules(nextRules);
    this.settings.rulesEnabled = this.rulesEnabled;
    this.settings.hyperAdRulesEnabled = false;
    this.settings.customRules = normalized;
    this.settings.customRuleSets = nextSets;
    this.customRulesText = normalized.join('\n');
    this.refreshRuleErrors();
    await SettingsService.patchSettings((s: AppSettings): void => {
      s.rulesEnabled = this.rulesEnabled;
      s.hyperAdRulesEnabled = false;
      s.customRules = normalized;
      s.customRuleSets = nextSets;
    });
    const outcome = await this.orchestrator.applyRulesChanged('rulesChanged');
    const effect = this.ruleApplyEffect(outcome);
    const verb = mode === 'replace' ? '覆盖导入' : '追加导入';
    promptAction.showToast({
      message: `${sourceLabel}${verb}完成（${normalized.length} 条规则 · ${nextSets.length} 个规则集），${effect}`
    });
  }

  private async exportRules(): Promise<void> {
    const rules = this.customRulesText.split('\n')
      .map((v: string) => v.trim()).filter((v: string) => v.length > 0);
    if (rules.length === 0 && this.ruleSets.length === 0) {
      promptAction.showToast({ message: '当前暂无可导出的自定义规则' });
      return;
    }
    const ok = await RuleImportService.copyRulesToClipboard(rules, this.ruleSets);
    promptAction.showToast({
      message: ok ? `已复制 ${rules.length} 条规则与 ${this.ruleSets.length} 个规则集到剪贴板` : '复制失败，请重试'
    });
  }

  private confirmClearAllRules(): void {
    promptAction.showDialog({
      title: '清空自定义规则',
      message: '将清空「我的规则」中的全部自定义规则与远程规则集（不影响 YAML 覆盖层），确定继续吗？',
      buttons: [
        { text: '取消', color: '#64748B' },
        { text: '确认清空', color: '#E5484D' }
      ]
    }).then((res: promptAction.ShowDialogSuccessResponse): void => {
      if (res.index === 1) {
        this.customRulesText = '';
        this.ruleSets = [];
        this.refreshRuleErrors();
        this.save();
      }
    }).catch((): void => { /* cancelled */ });
  }

  private existingRuleSetNames(): string[] {
    const out: string[] = [];
    for (const rs of this.ruleSets) {
      out.push(rs.name);
    }
    return out;
  }

  private engineStatusSubtitle(): string {
    const total = this.parsedRules.length + this.ruleSets.length;
    if (!this.rulesEnabled) {
      return '未开启 · 开启后自定义规则与规则集立即生效';
    }
    if (total === 0) {
      return '已开启 · 添加分流规则或热门规则集即可生效';
    }
    return `已开启 · ${this.parsedRules.length} 条分流规则 · ${this.ruleSets.length} 个规则集`;
  }

  private debugMatchedRule(): string {
    const idx = this.debugResult.indexOf(' → ');
    return idx >= 0 ? this.debugResult.substring(0, idx) : '';
  }

  private debugTargetPolicy(): string {
    const idx = this.debugResult.indexOf(' → ');
    return idx >= 0 ? this.debugResult.substring(idx + 3) : '';
  }

  private policyDesc(policy: string): string {
    if (policy === 'DIRECT') { return '直连 (DIRECT)'; }
    if (policy === 'PROXY') { return '代理 (PROXY)'; }
    if (policy === 'REJECT') { return '拦截 (REJECT)'; }
    if (policy === 'REJECT-DROP') { return '丢弃 (REJECT-DROP)'; }
    if (policy === 'PASS') { return '跳过 (PASS)'; }
    return policy;
  }

  private policyColor(policy: string): ResourceColor {
    if (policy === 'PROXY') { return TunBoxColors.primaryFor(this.themeRevision); }
    if (policy === 'REJECT' || policy === 'REJECT-DROP') { return TunBoxColors.danger; }
    if (policy === 'DIRECT') { return TunBoxColors.success; }
    return TunBoxColors.textSecondaryFor(this.themeRevision);
  }

  private policyBg(policy: string): ResourceColor {
    if (policy === 'PROXY') { return TunBoxColors.primaryLightFor(this.themeRevision); }
    if (policy === 'REJECT' || policy === 'REJECT-DROP') { return TunBoxColors.dangerLight; }
    if (policy === 'DIRECT') { return TunBoxColors.successLight; }
    return TunBoxColors.chipBg(this.themeRevision);
  }

  @Builder
  private quickStartTile(icon: Resource, title: string, caption: string, accent: boolean, tab: number) {
    Column({ space: 6 }) {
      Row() {
        Image(icon)
          .width(16).height(16)
          .fillColor(accent ? TunBoxColors.textOnPrimary : TunBoxColors.primaryFor(this.themeRevision))
      }
      .width(32).height(32).borderRadius(10).justifyContent(FlexAlign.Center)
      .backgroundColor(accent
        ? TunBoxColors.primaryFor(this.themeRevision) : TunBoxColors.primaryLightFor(this.themeRevision))

      Text(title)
        .fontSize(13).fontWeight(FontWeight.Bold)
        .fontColor(TunBoxColors.textPrimaryFor(this.themeRevision))
        .maxLines(1).textOverflow({ overflow: TextOverflow.Ellipsis })
      Text(caption)
        .fontSize(10)
        .fontColor(TunBoxColors.textMutedFor(this.themeRevision))
        .maxLines(1).textOverflow({ overflow: TextOverflow.Ellipsis })
    }
    .alignItems(HorizontalAlign.Start)
    .layoutWeight(1)
    .padding(12)
    .borderRadius(14)
    .backgroundColor(TunBoxColors.surfaceCard(this.themeRevision))
    .border({
      width: 1,
      color: accent ? TunBoxColors.primaryFor(this.themeRevision) : TunBoxColors.cardBorder(this.themeRevision)
    })
    .clickEffect(TunBoxMotion.pressCard())
    .onClick(() => { this.openImportSheet(tab); })
  }

  @Builder
  private advancedToolsSection() {
    Column({ space: 8 }) {
      Text('高级工具')
        .fontSize(12).fontWeight(FontWeight.Medium)
        .fontColor(TunBoxColors.textMutedFor(this.themeRevision))
        .padding({ left: 4 }).width('100%')

      Column({ space: 0 }) {
        // ── 工具 1：手动添加远程规则集（直接读 @State，避免 @Builder 值传递导致计数/箭头不刷新）──
        Row({ space: 12 }) {
          Row() {
            Image($r('app.media.ic_globe'))
              .width(16).height(16)
              .fillColor(this.expandManualRuleSet
                ? TunBoxColors.primaryFor(this.themeRevision) : TunBoxColors.textSecondaryFor(this.themeRevision))
          }
          .width(34).height(34).borderRadius(10).justifyContent(FlexAlign.Center)
          .backgroundColor(this.expandManualRuleSet
            ? TunBoxColors.primaryLightFor(this.themeRevision) : TunBoxColors.surfaceSubtle(this.themeRevision))

          Column({ space: 2 }) {
            Text('手动添加远程规则集')
              .fontSize(14).fontWeight(FontWeight.Bold)
              .fontColor(TunBoxColors.textPrimaryFor(this.themeRevision))
            Text('自定义 HTTPS 规则集链接（YAML / Text / MRS）')
              .fontSize(11).fontColor(TunBoxColors.textMutedFor(this.themeRevision))
              .maxLines(1).textOverflow({ overflow: TextOverflow.Ellipsis })
          }.alignItems(HorizontalAlign.Start).layoutWeight(1)

          Text(`${this.ruleSets.length}/40`)
            .fontSize(10).fontWeight(FontWeight.Medium)
            .fontColor(this.ruleSets.length > 0
              ? TunBoxColors.primaryFor(this.themeRevision) : TunBoxColors.textMutedFor(this.themeRevision))
            .backgroundColor(this.ruleSets.length > 0
              ? TunBoxColors.primaryLightFor(this.themeRevision) : TunBoxColors.surfaceSubtle(this.themeRevision))
            .padding({ left: 7, right: 7, top: 3, bottom: 3 }).borderRadius(8)

          Image($r('app.media.ic_chevron_down'))
            .width(14).height(14)
            .fillColor(TunBoxColors.textMutedFor(this.themeRevision))
            .rotate({ angle: this.expandManualRuleSet ? 180 : 0 })
            .animation(TunBoxMotion.stateChange())
        }
        .width('100%').padding({ left: 16, right: 16, top: 14, bottom: 14 })
        .alignItems(VerticalAlign.Center)
        .onClick(() => { this.expandManualRuleSet = !this.expandManualRuleSet; })

        if (this.expandManualRuleSet) {
          Column({ space: 10 }) {
            Row({ space: 8 }) {
              Text('不想手动填链接？可直接从内置 GitHub 热门库一键多选')
                .fontSize(11).fontColor(TunBoxColors.textSecondaryFor(this.themeRevision)).layoutWeight(1)
              Text('打开热门库')
                .fontSize(11).fontWeight(FontWeight.Bold)
                .fontColor(TunBoxColors.primaryFor(this.themeRevision))
                .onClick(() => { this.openImportSheet(1); })
            }
            .width('100%').padding(10).borderRadius(10)
            .backgroundColor(TunBoxColors.primaryLightFor(this.themeRevision))

            TextInput({ placeholder: '名称（字母数字-_，如 my-rules）', text: this.rsName })
              .onChange((value: string) => { this.rsName = value; })
              .height(40).fontSize(13).fontColor(TunBoxColors.textPrimaryFor(this.themeRevision))
              .placeholderColor(TunBoxColors.textMutedFor(this.themeRevision))
              .backgroundColor(TunBoxColors.surfaceSubtle(this.themeRevision))
              .borderRadius(12).padding({ left: 12, right: 12 })
              .border({ width: 1, color: TunBoxColors.cardBorder(this.themeRevision) })

            TextInput({ placeholder: 'https://… 规则集 URL（yaml / text / mrs）', text: this.rsUrl })
              .onChange((value: string) => { this.rsUrl = value; })
              .height(40).fontSize(13).fontColor(TunBoxColors.textPrimaryFor(this.themeRevision))
              .placeholderColor(TunBoxColors.textMutedFor(this.themeRevision))
              .backgroundColor(TunBoxColors.surfaceSubtle(this.themeRevision))
              .borderRadius(12).padding({ left: 12, right: 12 })
              .border({ width: 1, color: TunBoxColors.cardBorder(this.themeRevision) })

            Row({ space: 8 }) {
              Text('类型').fontSize(12).fontColor(TunBoxColors.textMutedFor(this.themeRevision)).width(32)
              Flex({ wrap: FlexWrap.Wrap, space: { main: LengthMetrics.vp(6), cross: LengthMetrics.vp(6) } }) {
                ForEach(['domain', 'classical', 'ipcidr'], (b: string) => {
                  Text(b).fontSize(12).padding({ left: 10, right: 10, top: 5, bottom: 5 })
                    .borderRadius(TunBoxGeometry.pillRadius)
                    .fontColor(this.rsBehavior === b ? TunBoxColors.textOnPrimary : TunBoxColors.textSecondaryFor(this.themeRevision))
                    .backgroundColor(this.rsBehavior === b ? TunBoxColors.primaryFor(this.themeRevision) : TunBoxColors.chipBg(this.themeRevision))
                    .onClick(() => { this.rsBehavior = b; })
                }, (b: string) => b)
              }.layoutWeight(1)
            }.width('100%').alignItems(VerticalAlign.Center)

            Row({ space: 8 }) {
              Text('格式').fontSize(12).fontColor(TunBoxColors.textMutedFor(this.themeRevision)).width(32)
              Flex({ wrap: FlexWrap.Wrap, space: { main: LengthMetrics.vp(6), cross: LengthMetrics.vp(6) } }) {
                ForEach(['yaml', 'text', 'mrs'], (f: string) => {
                  Text(f).fontSize(12).padding({ left: 10, right: 10, top: 5, bottom: 5 })
                    .borderRadius(TunBoxGeometry.pillRadius)
                    .fontColor(this.rsFormat === f ? TunBoxColors.textOnPrimary : TunBoxColors.textSecondaryFor(this.themeRevision))
                    .backgroundColor(this.rsFormat === f ? TunBoxColors.primaryFor(this.themeRevision) : TunBoxColors.chipBg(this.themeRevision))
                    .onClick(() => { this.rsFormat = f; })
                }, (f: string) => f)
              }.layoutWeight(1)
            }.width('100%').alignItems(VerticalAlign.Center)

            Row({ space: 8 }) {
              Text('策略').fontSize(12).fontColor(TunBoxColors.textMutedFor(this.themeRevision)).width(32)
              Flex({ wrap: FlexWrap.Wrap, space: { main: LengthMetrics.vp(6), cross: LengthMetrics.vp(6) } }) {
                ForEach(['REJECT', 'DIRECT', 'PROXY', 'AI 服务', '流媒体', 'Telegram'], (p: string) => {
                  Text(p).fontSize(12).padding({ left: 10, right: 10, top: 5, bottom: 5 })
                    .borderRadius(TunBoxGeometry.pillRadius)
                    .fontColor(this.rsPolicy === p ? TunBoxColors.textOnPrimary : TunBoxColors.textSecondaryFor(this.themeRevision))
                    .backgroundColor(this.rsPolicy === p ? TunBoxColors.primaryFor(this.themeRevision) : TunBoxColors.chipBg(this.themeRevision))
                    .onClick(() => { this.rsPolicy = p; })
                }, (p: string) => p)
              }.layoutWeight(1)
            }.width('100%').alignItems(VerticalAlign.Top)

            Text('添加到规则集')
              .fontSize(13).fontWeight(FontWeight.Bold)
              .fontColor(TunBoxColors.textOnPrimary)
              .textAlign(TextAlign.Center).width('100%').height(40)
              .borderRadius(TunBoxGeometry.controlRadius)
              .backgroundColor(TunBoxColors.primaryFor(this.themeRevision))
              .onClick(() => this.addRuleSet())
          }
          .width('100%').padding({ left: 16, right: 16, bottom: 16 })
        }

        Divider().strokeWidth(0.5).color(TunBoxColors.cardBorder(this.themeRevision)).margin({ left: 16, right: 16 })

        // ── 工具 2：规则命中快速调试（沙盒模拟）──
        Row({ space: 12 }) {
          Row() {
            Image($r('app.media.ic_radar'))
              .width(16).height(16)
              .fillColor(this.expandDebugSandbox
                ? TunBoxColors.primaryFor(this.themeRevision) : TunBoxColors.textSecondaryFor(this.themeRevision))
          }
          .width(34).height(34).borderRadius(10).justifyContent(FlexAlign.Center)
          .backgroundColor(this.expandDebugSandbox
            ? TunBoxColors.primaryLightFor(this.themeRevision) : TunBoxColors.surfaceSubtle(this.themeRevision))

          Column({ space: 2 }) {
            Text('规则命中快速调试')
              .fontSize(14).fontWeight(FontWeight.Bold)
              .fontColor(TunBoxColors.textPrimaryFor(this.themeRevision))
            Text('输入域名，沙盒模拟当前自定义规则的命中去向')
              .fontSize(11).fontColor(TunBoxColors.textMutedFor(this.themeRevision))
              .maxLines(1).textOverflow({ overflow: TextOverflow.Ellipsis })
          }.alignItems(HorizontalAlign.Start).layoutWeight(1)

          Text('沙盒')
            .fontSize(10).fontWeight(FontWeight.Medium)
            .fontColor(TunBoxColors.textMutedFor(this.themeRevision))
            .backgroundColor(TunBoxColors.surfaceSubtle(this.themeRevision))
            .padding({ left: 7, right: 7, top: 3, bottom: 3 }).borderRadius(8)

          Image($r('app.media.ic_chevron_down'))
            .width(14).height(14)
            .fillColor(TunBoxColors.textMutedFor(this.themeRevision))
            .rotate({ angle: this.expandDebugSandbox ? 180 : 0 })
            .animation(TunBoxMotion.stateChange())
        }
        .width('100%').padding({ left: 16, right: 16, top: 14, bottom: 14 })
        .alignItems(VerticalAlign.Center)
        .onClick(() => { this.expandDebugSandbox = !this.expandDebugSandbox; })

        if (this.expandDebugSandbox) {
          Column({ space: 10 }) {
            Row({ space: 8 }) {
              TextInput({ placeholder: 'developer.apple.com', text: this.debugDomain })
                .layoutWeight(1).height(40)
                .fontSize(13)
                .fontColor(TunBoxColors.textPrimaryFor(this.themeRevision))
                .placeholderColor(TunBoxColors.textMutedFor(this.themeRevision))
                .backgroundColor(TunBoxColors.surfaceSubtle(this.themeRevision))
                .borderRadius(10)
                .padding({ left: 12, right: 12 })
                .onChange((value: string) => {
                  this.debugDomain = value;
                  this.debugResult = ClashConfigGenerator.debugDomainMatch(value, this.customRulesText.split('\n'));
                })
              Text('诊断')
                .fontSize(13).fontWeight(FontWeight.Medium)
                .fontColor(TunBoxColors.primaryFor(this.themeRevision))
                .backgroundColor(TunBoxColors.primaryLightFor(this.themeRevision))
                .height(40)
                .padding({ left: 16, right: 16 })
                .borderRadius(10)
                .onClick(() => {
                  this.debugResult = ClashConfigGenerator.debugDomainMatch(this.debugDomain,
                    this.customRulesText.split('\n'));
                })
            }.width('100%').alignItems(VerticalAlign.Center)
            if (this.debugDomain.trim().length > 0) {
              Row() {
                Circle({ width: 6, height: 6 })
                  .fill(this.debugResult.length > 0 ? TunBoxColors.success : TunBoxColors.textMutedFor(this.themeRevision))
                  .margin({ right: 8 })
                Column({ space: 2 }) {
                  Text(this.debugResult.length > 0
                    ? `匹配规则: ${this.debugMatchedRule()}` : '未命中自定义域名规则')
                    .fontSize(12).fontWeight(FontWeight.Medium).fontColor(TunBoxColors.textPrimaryFor(this.themeRevision))
                  Text(this.debugResult.length > 0
                    ? `路由去向: ${this.policyDesc(this.debugTargetPolicy())}`
                    : '（走 GEOSITE / 规则集 / GEOIP / MATCH）')
                    .fontSize(11).fontColor(TunBoxColors.textMutedFor(this.themeRevision))
                }.alignItems(HorizontalAlign.Start).layoutWeight(1)
                if (this.debugResult.length > 0) {
                  Text(this.debugTargetPolicy())
                    .fontSize(12).fontWeight(FontWeight.Bold)
                    .fontColor(this.policyColor(this.debugTargetPolicy()))
                    .backgroundColor(this.policyBg(this.debugTargetPolicy()))
                    .padding({ left: 8, right: 8, top: 4, bottom: 4 })
                    .borderRadius(6)
                }
              }
              .width('100%').alignItems(VerticalAlign.Center)
              .padding(12)
              .backgroundColor(TunBoxColors.surfaceSubtle(this.themeRevision))
              .borderRadius(12)
            }
          }
          .width('100%').padding({ left: 16, right: 16, bottom: 16 })
        }

        Divider().strokeWidth(0.5).color(TunBoxColors.cardBorder(this.themeRevision)).margin({ left: 16, right: 16 })

        // ── 工具 3：YAML 覆盖层 ──
        Row({ space: 12 }) {
          Row() {
            Image($r('app.media.ic_tune'))
              .width(16).height(16)
              .fillColor(this.expandYamlOverride
                ? TunBoxColors.primaryFor(this.themeRevision) : TunBoxColors.textSecondaryFor(this.themeRevision))
          }
          .width(34).height(34).borderRadius(10).justifyContent(FlexAlign.Center)
          .backgroundColor(this.expandYamlOverride
            ? TunBoxColors.primaryLightFor(this.themeRevision) : TunBoxColors.surfaceSubtle(this.themeRevision))

          Column({ space: 2 }) {
            Text('YAML 覆盖层')
              .fontSize(14).fontWeight(FontWeight.Bold)
              .fontColor(TunBoxColors.textPrimaryFor(this.themeRevision))
            Text('追加在配置尾部的高级片段（如 sniffer / profile）')
              .fontSize(11).fontColor(TunBoxColors.textMutedFor(this.themeRevision))
              .maxLines(1).textOverflow({ overflow: TextOverflow.Ellipsis })
          }.alignItems(HorizontalAlign.Start).layoutWeight(1)

          Text(this.yamlOverrideText.trim().length > 0 ? '已配置' : '未配置')
            .fontSize(10).fontWeight(FontWeight.Medium)
            .fontColor(this.yamlOverrideText.trim().length > 0
              ? TunBoxColors.primaryFor(this.themeRevision) : TunBoxColors.textMutedFor(this.themeRevision))
            .backgroundColor(this.yamlOverrideText.trim().length > 0
              ? TunBoxColors.primaryLightFor(this.themeRevision) : TunBoxColors.surfaceSubtle(this.themeRevision))
            .padding({ left: 7, right: 7, top: 3, bottom: 3 }).borderRadius(8)

          Image($r('app.media.ic_chevron_down'))
            .width(14).height(14)
            .fillColor(TunBoxColors.textMutedFor(this.themeRevision))
            .rotate({ angle: this.expandYamlOverride ? 180 : 0 })
            .animation(TunBoxMotion.stateChange())
        }
        .width('100%').padding({ left: 16, right: 16, top: 14, bottom: 14 })
        .alignItems(VerticalAlign.Center)
        .onClick(() => { this.expandYamlOverride = !this.expandYamlOverride; })

        if (this.expandYamlOverride) {
          Column({ space: 10 }) {
            Text('同名键覆盖默认值；rules / proxies / proxy-groups / external-controller / secret / tun 六键由程序统一管理。')
              .fontSize(11).fontColor(TunBoxColors.textMutedFor(this.themeRevision)).width('100%')
            TextArea({ placeholder: '如：\nprofile:\n  store-selected: true', text: this.yamlOverrideText })
              .enabled(true)
              .maxLength(ImportFilePolicy.YAML_OVERRIDE_MAX_CHARS)
              .onChange((value: string) => { this.yamlOverrideText = value; })
              .width('100%').height(128)
              .fontSize(12).fontFamily('monospace').lineHeight(20)
              .fontColor(TunBoxColors.codeText)
              .placeholderColor(TunBoxColors.textMutedFor(this.themeRevision))
              .backgroundColor(TunBoxColors.codeBg(this.themeRevision))
              .borderRadius(14)
              .padding(12)
              .border({ width: 1, color: TunBoxColors.codeBorder(this.themeRevision) })
            Row() {
              Text(`${this.yamlOverrideText.length}/${ImportFilePolicy.YAML_OVERRIDE_MAX_CHARS}`)
                .fontSize(11).fontColor(TunBoxColors.textMutedFor(this.themeRevision))
              Blank()
              Text('保存覆盖层')
                .fontSize(13).fontWeight(FontWeight.Bold)
                .fontColor(TunBoxColors.textOnPrimary)
                .padding({ left: 18, right: 18, top: 8, bottom: 8 })
                .borderRadius(TunBoxGeometry.controlRadius)
                .backgroundColor(TunBoxColors.primaryFor(this.themeRevision))
                .onClick(() => this.saveYamlOverride())
            }.width('100%').alignItems(VerticalAlign.Center)
          }
          .width('100%').padding({ left: 16, right: 16, bottom: 16 })
        }
      }
      .width('100%')
      .backgroundColor(TunBoxColors.surfaceCard(this.themeRevision))
      .borderRadius(TunBoxGeometry.cardRadius)
      .border({ width: 1, color: TunBoxColors.cardBorder(this.themeRevision) })
    }.width('100%')
  }

  build() {
    Stack({ alignContent: Alignment.Bottom }) {
      Column().width('100%').height('100%')
        .linearGradient({ angle: 180, colors: [[TunBoxColors.bgGradientStart(this.themeRevision), 0.0], [TunBoxColors.bgGradientEnd(this.themeRevision), 1.0]] })
        .expandSafeArea([SafeAreaType.SYSTEM], [SafeAreaEdge.TOP, SafeAreaEdge.BOTTOM])
      Column() {
        // ── 顶栏（settingsReady 门控整页；右侧精巧「保存」胶囊）──
        if (this.settingsReady) {
          TopNavBar({ title: '路由与规则', hasBack: true, wideLayout: this.wideLayout }) {
            Text('保存')
              .fontSize(13).fontWeight(FontWeight.Bold)
              .fontColor(TunBoxColors.textOnPrimary)
              .backgroundColor(TunBoxColors.primaryFor(this.themeRevision))
              .height(34)
              .padding({ left: 16, right: 16 })
              .borderRadius(17)
              .clickEffect(TunBoxMotion.pressControl())
              .onClick(() => { this.save(); })
          }
          Scroll() {
            Flex({ direction: this.wideLayout ? FlexDirection.Row : FlexDirection.Column, alignItems: ItemAlign.Start }) {
              // ── 主列：规则引擎总开关 + 「我的规则」主卡片 ──
              Column({ space: 14 }) {
                // 1) 精简单行规则路由引擎开关卡
                Row({ space: 12 }) {
                  Row() {
                    Image($r('app.media.ic_route'))
                      .width(18).height(18)
                      .fillColor(this.rulesEnabled
                        ? TunBoxColors.primaryFor(this.themeRevision) : TunBoxColors.textMutedFor(this.themeRevision))
                  }
                  .width(38).height(38).borderRadius(11).justifyContent(FlexAlign.Center)
                  .backgroundColor(this.rulesEnabled
                    ? TunBoxColors.primaryLightFor(this.themeRevision) : TunBoxColors.surfaceSubtle(this.themeRevision))

                  Column({ space: 2 }) {
                    Text('规则路由引擎')
                      .fontSize(15).fontWeight(FontWeight.Bold)
                      .fontColor(TunBoxColors.textPrimaryFor(this.themeRevision))
                    Text(this.engineStatusSubtitle())
                      .fontSize(11)
                      .fontColor(this.rulesEnabled
                        ? TunBoxColors.primaryFor(this.themeRevision) : TunBoxColors.textMutedFor(this.themeRevision))
                      .maxLines(1).textOverflow({ overflow: TextOverflow.Ellipsis })
                  }.alignItems(HorizontalAlign.Start).layoutWeight(1)

                  Toggle({ type: ToggleType.Switch, isOn: this.rulesEnabled })
                    .selectedColor(TunBoxColors.primaryFor(this.themeRevision))
                    .onChange((value: boolean) => { this.rulesEnabled = value; })
                }
                .width('100%')
                .padding({ left: 16, right: 16, top: 14, bottom: 14 })
                .alignItems(VerticalAlign.Center)
                .backgroundColor(TunBoxColors.surfaceCard(this.themeRevision))
                .borderRadius(TunBoxGeometry.cardRadius)
                .border({ width: 1, color: TunBoxColors.cardBorder(this.themeRevision) })

                // 2) 主体卡片：我的规则（可视化分流列表 + 一键导入预设/热门规则集/.bowel + 原生文本切换）
                Column({ space: 12 }) {
                  Row({ space: 6 }) {
                    Text('我的规则')
                      .fontSize(16).fontWeight(FontWeight.Bold)
                      .fontColor(TunBoxColors.textPrimaryFor(this.themeRevision))
                    Text(`${this.parsedRules.length + this.ruleSets.length}`)
                      .fontSize(11).fontWeight(FontWeight.Medium)
                      .fontColor(TunBoxColors.textSecondaryFor(this.themeRevision))
                      .backgroundColor(TunBoxColors.surfaceSubtle(this.themeRevision))
                      .padding({ left: 7, right: 7, top: 2, bottom: 2 })
                      .borderRadius(8)
                    Blank()
                    Row({ space: 4 }) {
                      Image($r('app.media.ic_plus'))
                        .width(11).height(11).fillColor(TunBoxColors.textOnPrimary)
                      Text('添加').fontSize(12).fontWeight(FontWeight.Medium).fontColor(TunBoxColors.textOnPrimary)
                    }
                    .height(30).padding({ left: 10, right: 11 })
                    .borderRadius(15)
                    .backgroundColor(TunBoxColors.primaryFor(this.themeRevision))
                    .clickEffect(TunBoxMotion.pressControl())
                    .onClick(() => { this.openAddRuleSheet(); })

                    Text('导入')
                      .fontSize(12).fontWeight(FontWeight.Medium)
                      .fontColor(TunBoxColors.primaryFor(this.themeRevision))
                      .backgroundColor(TunBoxColors.primaryLightFor(this.themeRevision))
                      .height(30).padding({ left: 11, right: 11 })
                      .borderRadius(15)
                      .clickEffect(TunBoxMotion.pressControl())
                      .onClick(() => { this.openImportSheet(0); })

                    Text(this.rawTextMode ? '列表' : '文本')
                      .fontSize(12).fontWeight(FontWeight.Medium)
                      .fontColor(TunBoxColors.textSecondaryFor(this.themeRevision))
                      .backgroundColor(TunBoxColors.surfaceSubtle(this.themeRevision))
                      .border({ width: 1, color: TunBoxColors.cardBorder(this.themeRevision) })
                      .height(30).padding({ left: 10, right: 10 })
                      .borderRadius(15)
                      .clickEffect(TunBoxMotion.pressControl())
                      .onClick(() => { this.rawTextMode = !this.rawTextMode; })
                  }.width('100%').alignItems(VerticalAlign.Center)

                  if (!this.rulesEnabled && (this.parsedRules.length > 0 || this.ruleSets.length > 0)) {
                    Row({ space: 8 }) {
                      Text('规则路由引擎尚未开启，启用后立即生效')
                        .fontSize(11).fontColor(TunBoxColors.textSecondaryFor(this.themeRevision)).layoutWeight(1)
                      Text('立即开启')
                        .fontSize(11).fontWeight(FontWeight.Bold)
                        .fontColor(TunBoxColors.primaryFor(this.themeRevision))
                        .onClick(() => {
                          this.rulesEnabled = true;
                          this.save();
                        })
                    }
                    .width('100%').padding(10).borderRadius(10)
                    .backgroundColor(TunBoxColors.primaryLightFor(this.themeRevision))
                  }

                  if (!this.rawTextMode) {
                    if (this.parsedRules.length === 0 && this.ruleSets.length === 0) {
                      // 空状态：视觉居中引导 + 3 枚对称快捷入口卡
                      Column({ space: 14 }) {
                        Column({ space: 6 }) {
                          Row() {
                            Image($r('app.media.ic_rules'))
                              .width(22).height(22).fillColor(TunBoxColors.primaryFor(this.themeRevision))
                          }
                          .width(44).height(44).borderRadius(14).justifyContent(FlexAlign.Center)
                          .backgroundColor(TunBoxColors.primaryLightFor(this.themeRevision))

                          Text('开始配置你的专属分流')
                            .fontSize(15).fontWeight(FontWeight.Bold)
                            .fontColor(TunBoxColors.textPrimaryFor(this.themeRevision))
                          Text('去广告与分流已全部统一至规则集体系，可一键选用离线预设、GitHub 热门规则集，或直接导入 .bowel / Clash 文件。')
                            .fontSize(12).lineHeight(18).textAlign(TextAlign.Center)
                            .fontColor(TunBoxColors.textMutedFor(this.themeRevision))
                            .constraintSize({ maxWidth: 340 })
                        }.width('100%').alignItems(HorizontalAlign.Center).padding({ top: 6 })

                        Row({ space: 8 }) {
                          this.quickStartTile($r('app.media.ic_bolt'), '离线预设', 'AI / 流媒体 / 直连', true, 0)
                          this.quickStartTile($r('app.media.ic_globe'), '热门规则集', '去广告 / 社区库', false, 1)
                          this.quickStartTile($r('app.media.ic_doc'), '导入文件', '.bowel / .yaml', false, 2)
                        }.width('100%')
                      }
                      .width('100%').padding({ top: 14, bottom: 14, left: 10, right: 10 })
                      .borderRadius(14)
                      .backgroundColor(TunBoxColors.surfaceSubtle(this.themeRevision))
                    } else {
                      // 常驻快捷入口条（添加规则后永不消失，随时可继续追加离线预设 / 热门规则集 / 导入文件）
                      Row({ space: 8 }) {
                        Row({ space: 5 }) {
                          Image($r('app.media.ic_bolt'))
                            .width(12).height(12).fillColor(TunBoxColors.primaryFor(this.themeRevision))
                          Text('离线预设')
                            .fontSize(11).fontWeight(FontWeight.Medium)
                            .fontColor(TunBoxColors.textPrimaryFor(this.themeRevision))
                        }
                        .layoutWeight(1).height(32).justifyContent(FlexAlign.Center)
                        .borderRadius(10)
                        .backgroundColor(TunBoxColors.surfaceSubtle(this.themeRevision))
                        .border({ width: 1, color: TunBoxColors.cardBorder(this.themeRevision) })
                        .clickEffect(TunBoxMotion.pressControl())
                        .onClick(() => { this.openImportSheet(0); })

                        Row({ space: 5 }) {
                          Image($r('app.media.ic_globe'))
                            .width(12).height(12).fillColor(TunBoxColors.primaryFor(this.themeRevision))
                          Text('热门规则集')
                            .fontSize(11).fontWeight(FontWeight.Medium)
                            .fontColor(TunBoxColors.textPrimaryFor(this.themeRevision))
                        }
                        .layoutWeight(1).height(32).justifyContent(FlexAlign.Center)
                        .borderRadius(10)
                        .backgroundColor(TunBoxColors.surfaceSubtle(this.themeRevision))
                        .border({ width: 1, color: TunBoxColors.cardBorder(this.themeRevision) })
                        .clickEffect(TunBoxMotion.pressControl())
                        .onClick(() => { this.openImportSheet(1); })

                        Row({ space: 5 }) {
                          Image($r('app.media.ic_doc'))
                            .width(12).height(12).fillColor(TunBoxColors.primaryFor(this.themeRevision))
                          Text('导入文件')
                            .fontSize(11).fontWeight(FontWeight.Medium)
                            .fontColor(TunBoxColors.textPrimaryFor(this.themeRevision))
                        }
                        .layoutWeight(1).height(32).justifyContent(FlexAlign.Center)
                        .borderRadius(10)
                        .backgroundColor(TunBoxColors.surfaceSubtle(this.themeRevision))
                        .border({ width: 1, color: TunBoxColors.cardBorder(this.themeRevision) })
                        .clickEffect(TunBoxMotion.pressControl())
                        .onClick(() => { this.openImportSheet(2); })
                      }.width('100%')

                      // 已配置列表（Bowel 简洁色点风格：值 + 中文类型与去向 + 右侧 ×）
                      Column({ space: 0 }) {
                        if (this.parsedRules.length > 0 && this.ruleSets.length > 0) {
                          Text(`分流规则 (${this.parsedRules.length})`)
                            .fontSize(11).fontWeight(FontWeight.Medium)
                            .fontColor(TunBoxColors.textMutedFor(this.themeRevision))
                            .width('100%').padding({ left: 2, bottom: 4 })
                        }
                        ForEach(this.parsedRules, (entry: ParsedRuleEntry, idx: number) => {
                          Column() {
                            Row({ space: 12 }) {
                              Column()
                                .width(10).height(10).borderRadius(3)
                                .backgroundColor(entry.valid
                                  ? ruleDotColor(entry.dotKind, this.themeRevision) : TunBoxColors.danger)
                              Column({ space: 2 }) {
                                Text(entry.value)
                                  .fontSize(15).fontWeight(FontWeight.Medium)
                                  .fontColor(TunBoxColors.textPrimaryFor(this.themeRevision))
                                  .maxLines(1).textOverflow({ overflow: TextOverflow.Ellipsis })
                                Text(entry.valid ? entry.subtitle : entry.error)
                                  .fontSize(12)
                                  .fontColor(entry.valid
                                    ? TunBoxColors.textMutedFor(this.themeRevision) : TunBoxColors.danger)
                                  .maxLines(1).textOverflow({ overflow: TextOverflow.Ellipsis })
                              }.alignItems(HorizontalAlign.Start).layoutWeight(1)

                              Row() {
                                Image($r('app.media.ic_close'))
                                  .width(15).height(15)
                                  .fillColor(TunBoxColors.textMutedFor(this.themeRevision))
                              }
                              .width(34).height(34).justifyContent(FlexAlign.Center)
                              .borderRadius(17)
                              .onClick(() => { this.removeRuleAt(entry.index); })
                            }
                            .width('100%').padding({ top: 10, bottom: 10, left: 4, right: 2 })
                            .alignItems(VerticalAlign.Center)
                            .onClick(() => { this.openEditRuleSheet(entry); })

                            if (idx < this.parsedRules.length - 1) {
                              Divider().strokeWidth(0.5).color(TunBoxColors.cardBorder(this.themeRevision))
                            }
                          }.width('100%')
                        }, (entry: ParsedRuleEntry) => `${entry.index}-${entry.raw}`)

                        if (this.parsedRules.length > 0 && this.ruleSets.length > 0) {
                          Text(`远程规则集 (${this.ruleSets.length})`)
                            .fontSize(11).fontWeight(FontWeight.Medium)
                            .fontColor(TunBoxColors.textMutedFor(this.themeRevision))
                            .width('100%').padding({ left: 2, top: 12, bottom: 4 })
                        }

                        ForEach(this.ruleSets, (rs: CustomRuleSet, idx: number) => {
                          Column() {
                            Row({ space: 12 }) {
                              Column()
                                .width(10).height(10).borderRadius(3)
                                .backgroundColor(ruleDotColor(RuleImportCore.dotKindForTarget(rs.policy), this.themeRevision))
                              Column({ space: 2 }) {
                                Text(rs.name)
                                  .fontSize(15).fontWeight(FontWeight.Medium)
                                  .fontColor(TunBoxColors.textPrimaryFor(this.themeRevision))
                                  .maxLines(1).textOverflow({ overflow: TextOverflow.Ellipsis })
                                Text(`远程规则集 (${rs.behavior}/${rs.format}) · ${RuleImportCore.targetDisplayLabel(rs.policy)}`)
                                  .fontSize(12)
                                  .fontColor(TunBoxColors.textMutedFor(this.themeRevision))
                                  .maxLines(1).textOverflow({ overflow: TextOverflow.Ellipsis })
                              }.alignItems(HorizontalAlign.Start).layoutWeight(1)

                              Row() {
                                Image($r('app.media.ic_close'))
                                  .width(15).height(15)
                                  .fillColor(TunBoxColors.textMutedFor(this.themeRevision))
                              }
                              .width(34).height(34).justifyContent(FlexAlign.Center)
                              .borderRadius(17)
                              .onClick(() => { this.removeRuleSet(rs.name); })
                            }
                            .width('100%').padding({ top: 10, bottom: 10, left: 4, right: 2 })
                            .alignItems(VerticalAlign.Center)

                            if (idx < this.ruleSets.length - 1) {
                              Divider().strokeWidth(0.5).color(TunBoxColors.cardBorder(this.themeRevision))
                            }
                          }.width('100%')
                        }, (rs: CustomRuleSet) => `visual-rs-${rs.name}-${rs.policy}`)
                      }.width('100%')

                      Divider().strokeWidth(0.5).color(TunBoxColors.cardBorder(this.themeRevision))
                      Row({ space: 12 }) {
                        Text('点击规则可修改去向或排序')
                          .fontSize(11).fontColor(TunBoxColors.textMutedFor(this.themeRevision)).layoutWeight(1)
                        Text('导出')
                          .fontSize(12).fontWeight(FontWeight.Medium)
                          .fontColor(TunBoxColors.primaryFor(this.themeRevision))
                          .padding({ left: 6, right: 6, top: 4, bottom: 4 })
                          .onClick(() => { this.exportRules(); })
                        Text('清空')
                          .fontSize(12).fontWeight(FontWeight.Medium)
                          .fontColor(TunBoxColors.danger)
                          .padding({ left: 6, right: 2, top: 4, bottom: 4 })
                          .onClick(() => { this.confirmClearAllRules(); })
                      }.width('100%').alignItems(VerticalAlign.Center)
                    }
                  } else {
                    // 原始文本编辑模式（保留完整等宽代码编辑器 + 模版注入 + 逐行错误校验）
                    Row() {
                      Text('每行一条，例如 GEOSITE,openai,AI 服务')
                        .fontSize(12).fontColor(TunBoxColors.textMutedFor(this.themeRevision)).layoutWeight(1)
                      Text('模版注入')
                        .fontSize(12).fontWeight(FontWeight.Medium)
                        .fontColor(TunBoxColors.primaryFor(this.themeRevision))
                        .padding({ left: 8, right: 4, top: 4, bottom: 4 })
                        .onClick(() => { this.injectRuleTemplate(); })
                    }.width('100%').alignItems(VerticalAlign.Center)
                    TextArea({
                      placeholder: 'GEOSITE,openai,AI 服务\nDOMAIN-SUFFIX,example.com,REJECT\nDOMAIN,example.org,DIRECT',
                      text: this.customRulesText
                    })
                      .enabled(this.rulesEnabled)
                      .onChange((value: string) => {
                        this.customRulesText = value;
                        this.refreshRuleErrors();
                      })
                      .width('100%').height(260)
                      .fontSize(12).fontFamily('monospace').lineHeight(20)
                      .fontColor(TunBoxColors.codeText)
                      .placeholderColor(TunBoxColors.textMutedFor(this.themeRevision))
                      .backgroundColor(TunBoxColors.codeBg(this.themeRevision))
                      .borderRadius(14)
                      .padding(12)
                      .border({
                        width: 1,
                        color: this.ruleErrors.length > 0 ? TunBoxColors.danger : TunBoxColors.codeBorder(this.themeRevision)
                      })
                    if (this.ruleErrors.length > 0) {
                      Column({ space: 4 }) {
                        ForEach(this.ruleErrors, (err: string) => {
                          Row({ space: 6 }) {
                            Image($r('app.media.ic_warning'))
                              .width(12).height(12).fillColor(TunBoxColors.danger).margin({ top: 2 })
                            Text(err).fontSize(11).fontColor(TunBoxColors.danger).layoutWeight(1)
                          }.width('100%').alignItems(VerticalAlign.Top)
                        }, (err: string, idx: number) => `${idx}-${err}`)
                      }
                      .width('100%')
                      .padding(10)
                      .borderRadius(12)
                      .backgroundColor(TunBoxColors.dangerLight)
                      .border({ width: 1, color: TunBoxColors.danger })
                      .alignItems(HorizontalAlign.Start)
                    }
                    Text('支持 GEOSITE、GEOIP、DOMAIN、DOMAIN-SUFFIX、DOMAIN-KEYWORD、IP-CIDR、IP-CIDR6；策略支持内置策略或任意自定义策略组名；IP/GEOIP 规则可追加 no-resolve。')
                      .fontSize(11).fontColor(TunBoxColors.textMutedFor(this.themeRevision)).width('100%')
                  }
                }
                .width('100%')
                .padding(TunBoxGeometry.cardPadding)
                .backgroundColor(TunBoxColors.surfaceCard(this.themeRevision))
                .borderRadius(TunBoxGeometry.cardRadius)
                .border({ width: 1, color: TunBoxColors.cardBorder(this.themeRevision) })
              }
              .width(this.wideLayout ? '55%' : '100%')
              .padding({
                right: this.wideLayout ? TunBoxGeometry.pagePadding / 2 : 0,
                bottom: this.wideLayout ? 0 : 16
              })

              // ── 次列 / 下方：统一折叠式「高级工具」组 ──
              Column() {
                this.advancedToolsSection()
              }
              .width(this.wideLayout ? '45%' : '100%')
              .padding({ left: this.wideLayout ? TunBoxGeometry.pagePadding / 2 : 0 })
            }
            .width('100%')
            .constraintSize({ maxWidth: TunBoxGeometry.tabContentMaxWidth(this.wideLayout) })
            .padding({
              left: TunBoxGeometry.pagePadding, right: TunBoxGeometry.pagePadding, top: 8, bottom: 28
            })
          }.width('100%').layoutWeight(1).scrollBar(BarState.Off).edgeEffect(EdgeEffect.Spring)
            .fadingEdge(true, { fadingEdgeLength: LengthMetrics.vp(TunBoxGeometry.scrollFadeEdge) })
            .align(Alignment.Top)
        } else {
          TopNavBar({ title: '路由与规则', hasBack: true, wideLayout: this.wideLayout })
          Text('正在读取规则设置…').fontSize(14).fontColor(TunBoxColors.textMutedFor(this.themeRevision)).margin({ top: 24 })
        }
      }.width('100%').height('100%')

      if (this.showEditSheet) {
        RuleEditSheet({
          themeRevision: this.themeRevision,
          wideLayout: this.wideLayout,
          editingIndex: this.editRuleIndex,
          totalRuleCount: this.parsedRules.length,
          initialType: this.editRuleType,
          initialValue: this.editRuleValue,
          initialTarget: this.editRuleTarget,
          initialNoResolve: this.editRuleNoResolve,
          subscriptionGroups: this.subscriptionGroups,
          onClose: () => { this.showEditSheet = false; },
          onSubmit: (line: string, idx: number) => { this.commitRuleEdit(line, idx); },
          onMove: (idx: number, delta: number) => { this.moveRuleAt(idx, delta); },
          onDelete: (idx: number) => { this.removeRuleAt(idx); }
        })
      }

      if (this.showImportSheet) {
        RuleImportSheet({
          themeRevision: this.themeRevision,
          wideLayout: this.wideLayout,
          initialTab: this.importSheetTab,
          existingRuleSetNames: this.existingRuleSetNames(),
          onClose: () => { this.showImportSheet = false; },
          onApplyImport: (rules: string[], sets: CustomRuleSet[], mode: string, label: string) => {
            this.commitRuleImport(rules, sets, mode, label);
          }
        })
      }
    }.width('100%').height('100%')
    .onAreaChange((): void => {
      const ui = this.getUIContext();
      this.wideLayout = TunBoxGeometry.isWideWindow(ui.getWindowWidthBreakpoint(), ui.getWindowHeightBreakpoint());
    })
  }
}

/**
 * 路由兼容入口（2026-10-17 UI 重构）：规则页内容已抽为 RulesView，
 * 底部页签（MainPage）直接挂 RulesView；外部推入 / 深链仍走本 @Entry 页。
 */
@Entry
@Component
struct RulesPage {
  @StorageLink('theme_revision') themeRevision: number = 0;
  private bridge: TabLifecycleBridge = new TabLifecycleBridge();
  private initialRules: RulesEditorSnapshot | null = null;

  aboutToAppear(): void {
    const params = router.getParams() as RulesPageParams | undefined;
    this.initialRules = params?.initialRules ?? null;
  }

  onPageShow(): void {
    this.bridge.notifyShown();
  }

  build() {
    // @Entry 的 build 根必须是容器组件，故用 Stack 承载页签内容视图
    Stack() {
      RulesView({ shownBridge: this.bridge, initialRules: this.initialRules })
    }
    .width('100%')
    .height('100%')
  }

  /** 路由推入式子页统一转场：水平滑动 + 淡入淡出（与页签切换同规格，见 TunBoxMotion） */
  pageTransition() {
    PageTransitionEnter({ duration: TunBoxMotion.ms, curve: TunBoxMotion.curve })
      .translate({ x: TunBoxMotion.slidePercent, y: 0 }).opacity(0)
    PageTransitionExit({ duration: TunBoxMotion.ms, curve: TunBoxMotion.curve })
      .translate({ x: `-${TunBoxMotion.slidePercent}`, y: 0 }).opacity(0)
  }
}

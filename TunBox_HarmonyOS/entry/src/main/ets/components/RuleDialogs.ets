/**
 * 路由与规则页交互弹层组件：
 * 1. RuleEditSheet —— 可视化新增/编辑单条分流规则（支持类型/快捷值/策略组/优先级移动/删除）
 * 2. RuleImportSheet —— 四合一规则导入中心（离线场景预设 / GitHub 热门规则集 / 本地文件(.bowel/.yaml/.list) / 文本粘贴）
 *
 * 注意：遵循全仓规则，所有弹层内部选项均使用胶囊/chip，不新增 ToggleType.Switch。
 */
import { common } from '@kit.AbilityKit';
import { LengthMetrics, promptAction } from '@kit.ArkUI';
import { TunBoxColors, TunBoxGeometry, TunBoxMotion } from '../theme/TunBoxTokens';
import { SafeArea } from '../theme/SafeArea';
import { CustomRuleSet } from '../commons/models/AppSettings';
import { ClashConfigGenerator } from '../commons/services/ClashConfigGenerator';
import {
  PopularRuleSetPreset, RuleImportCore, RuleImportResult, RuleScenePreset, RuleTargetChoice
} from '../commons/services/RuleImportCore';
import { RuleImportService } from '../commons/services/RuleImportService';

/** 统一策略色点颜色（与「我的规则」列表和弹层共享） */
export function ruleDotColor(dotKind: string, themeRevision: number): ResourceColor {
  if (dotKind === 'ai') { return '#7C5CFA'; }
  if (dotKind === 'media') { return '#E13C78'; }
  if (dotKind === 'telegram') { return '#6D5BD0'; }
  if (dotKind === 'direct') { return '#8E8A84'; }
  if (dotKind === 'reject') { return TunBoxColors.danger; }
  if (dotKind === 'custom') { return '#0EA5A4'; }
  return TunBoxColors.primaryFor(themeRevision);
}

/** 底部安全留白计算（避让系统导航条） */
function sheetBottomPad(): number {
  return SafeArea.avoidActive() ? 16 : Math.max(16, SafeArea.insetBottom() + 8);
}

@Component
export struct RuleEditSheet {
  @Prop themeRevision: number = 0;
  @Prop wideLayout: boolean = false;
  @Prop editingIndex: number = -1;
  @Prop totalRuleCount: number = 0;
  @Prop initialType: string = 'GEOSITE';
  @Prop initialValue: string = '';
  @Prop initialTarget: string = 'PROXY';
  @Prop initialNoResolve: boolean = false;
  @Prop subscriptionGroups: string[] = [];
  onClose: () => void = () => {};
  onSubmit: (ruleLine: string, editingIndex: number) => void = () => {};
  onMove: (index: number, delta: number) => void = () => {};
  onDelete: (index: number) => void = () => {};

  @State private ruleType: string = 'GEOSITE';
  @State private ruleValue: string = '';
  @State private targetPolicy: string = 'PROXY';
  @State private customTargetInput: string = '';
  @State private useCustomTarget: boolean = false;
  @State private noResolve: boolean = false;

  aboutToAppear(): void {
    this.ruleType = this.initialType.length > 0 ? this.initialType.toUpperCase() : 'GEOSITE';
    this.ruleValue = this.initialValue;
    this.noResolve = this.initialNoResolve;
    const target = this.initialTarget.trim().length > 0 ? this.initialTarget.trim() : 'PROXY';
    const known = this.targetChoices().some((c: RuleTargetChoice) => c.value === target);
    if (known) {
      this.targetPolicy = target;
      this.useCustomTarget = false;
      this.customTargetInput = '';
    } else {
      this.targetPolicy = target;
      this.useCustomTarget = true;
      this.customTargetInput = target;
    }
  }

  private targetChoices(): RuleTargetChoice[] {
    const out: RuleTargetChoice[] = RuleImportCore.defaultTargetChoices();
    const seen = new Set<string>();
    for (const c of out) {
      seen.add(c.value);
    }
    for (const group of this.subscriptionGroups) {
      const g = group.trim();
      if (g.length > 0 && !seen.has(g)) {
        seen.add(g);
        out.push(RuleTargetChoice.create(g, g, RuleImportCore.dotKindForTarget(g)));
      }
    }
    return out;
  }

  private effectiveTarget(): string {
    return this.useCustomTarget ? this.customTargetInput.trim() : this.targetPolicy.trim();
  }

  private supportsNoResolve(): boolean {
    return this.ruleType === 'IP-CIDR' || this.ruleType === 'IP-CIDR6' || this.ruleType === 'GEOIP';
  }

  private previewLine(): string {
    const val = this.ruleValue.trim();
    const tgt = this.effectiveTarget();
    if (val.length === 0 || tgt.length === 0) {
      return '';
    }
    return RuleImportCore.formatRuleLine(this.ruleType, val, tgt, this.noResolve);
  }

  private validationError(): string {
    const line = this.previewLine();
    if (line.length === 0) {
      return '';
    }
    return ClashConfigGenerator.validateCustomRuleDetailed(line);
  }

  private valuePlaceholder(): string {
    if (this.ruleType === 'GEOSITE') { return '如 anthropic、openai、netflix、cn、private'; }
    if (this.ruleType === 'GEOIP') { return '如 CN、US、private、telegram'; }
    if (this.ruleType === 'DOMAIN-SUFFIX') { return '如 apple.com、openai.com'; }
    if (this.ruleType === 'DOMAIN') { return '如 api.openai.com'; }
    if (this.ruleType === 'DOMAIN-KEYWORD') { return '如 google、chatgpt'; }
    if (this.ruleType === 'IP-CIDR') { return '如 192.168.0.0/16'; }
    return '如 fe80::/10';
  }

  private handleConfirm(): void {
    const line = this.previewLine();
    if (line.length === 0) {
      promptAction.showToast({ message: '请填写匹配值与目标策略' });
      return;
    }
    const err = ClashConfigGenerator.validateCustomRuleDetailed(line);
    if (err.length > 0) {
      promptAction.showToast({ message: err });
      return;
    }
    this.onSubmit(line, this.editingIndex);
  }

  build() {
    Stack({ alignContent: this.wideLayout ? Alignment.Center : Alignment.Bottom }) {
      Column()
        .width('100%').height('100%')
        .backgroundColor('rgba(0,0,0,0.42)')
        .transition(TunBoxMotion.fade())
        .onClick(() => { this.onClose(); })

      Column({ space: 14 }) {
        // 顶栏
        Row() {
          Column({ space: 2 }) {
            Text(this.editingIndex >= 0 ? '编辑分流规则' : '添加分流规则')
              .fontSize(17).fontWeight(FontWeight.Bold)
              .fontColor(TunBoxColors.textPrimaryFor(this.themeRevision))
            Text('支持 GeoSite / GeoIP 离线库与自定义策略组')
              .fontSize(11).fontColor(TunBoxColors.textMutedFor(this.themeRevision))
          }.alignItems(HorizontalAlign.Start).layoutWeight(1)
          Row() {
            Image($r('app.media.ic_close'))
              .width(16).height(16)
              .fillColor(TunBoxColors.textSecondaryFor(this.themeRevision))
          }
          .width(34).height(34).justifyContent(FlexAlign.Center)
          .borderRadius(17)
          .backgroundColor(TunBoxColors.surfaceSubtle(this.themeRevision))
          .onClick(() => { this.onClose(); })
        }.width('100%').alignItems(VerticalAlign.Center)

        Scroll() {
          Column({ space: 14 }) {
            // 1. 规则类型
            Column({ space: 8 }) {
              Text('规则类型').fontSize(12).fontWeight(FontWeight.Medium)
                .fontColor(TunBoxColors.textSecondaryFor(this.themeRevision)).width('100%')
              Flex({ wrap: FlexWrap.Wrap, space: { main: LengthMetrics.vp(8), cross: LengthMetrics.vp(8) } }) {
                ForEach(RuleImportCore.RULE_TYPES, (rt: string) => {
                  Text(RuleImportCore.ruleTypeLabel(rt))
                    .fontSize(12)
                    .fontWeight(this.ruleType === rt ? FontWeight.Bold : FontWeight.Normal)
                    .padding({ left: 10, right: 10, top: 6, bottom: 6 })
                    .borderRadius(TunBoxGeometry.pillRadius)
                    .fontColor(this.ruleType === rt
                      ? TunBoxColors.textOnPrimary : TunBoxColors.textSecondaryFor(this.themeRevision))
                    .backgroundColor(this.ruleType === rt
                      ? TunBoxColors.primaryFor(this.themeRevision) : TunBoxColors.chipBg(this.themeRevision))
                    .onClick(() => {
                      this.ruleType = rt;
                      if (rt === 'IP-CIDR' || rt === 'IP-CIDR6' || rt === 'GEOIP') {
                        this.noResolve = true;
                      } else {
                        this.noResolve = false;
                      }
                    })
                }, (rt: string) => rt)
              }.width('100%')
            }.width('100%')

            // 2. 匹配值 + 快捷常用标签
            Column({ space: 8 }) {
              Text('匹配值').fontSize(12).fontWeight(FontWeight.Medium)
                .fontColor(TunBoxColors.textSecondaryFor(this.themeRevision)).width('100%')
              TextInput({ placeholder: this.valuePlaceholder(), text: this.ruleValue })
                .height(42).fontSize(14)
                .fontColor(TunBoxColors.textPrimaryFor(this.themeRevision))
                .placeholderColor(TunBoxColors.textMutedFor(this.themeRevision))
                .backgroundColor(TunBoxColors.surfaceSubtle(this.themeRevision))
                .borderRadius(12).padding({ left: 12, right: 12 })
                .border({ width: 1, color: TunBoxColors.cardBorder(this.themeRevision) })
                .onChange((v: string) => { this.ruleValue = v; })

              if (this.ruleType === 'GEOSITE' || this.ruleType === 'GEOIP') {
                Flex({ wrap: FlexWrap.Wrap, space: { main: LengthMetrics.vp(6), cross: LengthMetrics.vp(6) } }) {
                  ForEach(
                    this.ruleType === 'GEOSITE' ? RuleImportCore.GEOSITE_QUICK_VALUES : RuleImportCore.GEOIP_QUICK_VALUES,
                    (tag: string) => {
                      Text(tag)
                        .fontSize(11)
                        .padding({ left: 9, right: 9, top: 4, bottom: 4 })
                        .borderRadius(10)
                        .fontColor(this.ruleValue.trim() === tag
                          ? TunBoxColors.primaryFor(this.themeRevision) : TunBoxColors.textSecondaryFor(this.themeRevision))
                        .backgroundColor(this.ruleValue.trim() === tag
                          ? TunBoxColors.primaryLightFor(this.themeRevision) : TunBoxColors.surfaceSubtle(this.themeRevision))
                        .onClick(() => { this.ruleValue = tag; })
                    }, (tag: string) => tag)
                }.width('100%')
              }
            }.width('100%')

            // 3. 目标策略
            Column({ space: 8 }) {
              Text('路由目标').fontSize(12).fontWeight(FontWeight.Medium)
                .fontColor(TunBoxColors.textSecondaryFor(this.themeRevision)).width('100%')
              Flex({ wrap: FlexWrap.Wrap, space: { main: LengthMetrics.vp(8), cross: LengthMetrics.vp(8) } }) {
                ForEach(this.targetChoices(), (choice: RuleTargetChoice) => {
                  Row({ space: 6 }) {
                    Column()
                      .width(8).height(8).borderRadius(2.5)
                      .backgroundColor(!this.useCustomTarget && this.targetPolicy === choice.value
                        ? TunBoxColors.textOnPrimary : ruleDotColor(choice.dotKind, this.themeRevision))
                    Text(choice.label)
                      .fontSize(12)
                      .fontWeight(!this.useCustomTarget && this.targetPolicy === choice.value
                        ? FontWeight.Bold : FontWeight.Normal)
                      .fontColor(!this.useCustomTarget && this.targetPolicy === choice.value
                        ? TunBoxColors.textOnPrimary : TunBoxColors.textSecondaryFor(this.themeRevision))
                  }
                  .padding({ left: 10, right: 10, top: 6, bottom: 6 })
                  .borderRadius(TunBoxGeometry.pillRadius)
                  .backgroundColor(!this.useCustomTarget && this.targetPolicy === choice.value
                    ? TunBoxColors.primaryFor(this.themeRevision) : TunBoxColors.chipBg(this.themeRevision))
                  .onClick(() => {
                    this.targetPolicy = choice.value;
                    this.useCustomTarget = false;
                  })
                }, (choice: RuleTargetChoice) => choice.value)

                Text('+ 自定义组名')
                  .fontSize(12)
                  .fontWeight(this.useCustomTarget ? FontWeight.Bold : FontWeight.Normal)
                  .padding({ left: 10, right: 10, top: 6, bottom: 6 })
                  .borderRadius(TunBoxGeometry.pillRadius)
                  .fontColor(this.useCustomTarget
                    ? TunBoxColors.textOnPrimary : TunBoxColors.primaryFor(this.themeRevision))
                  .backgroundColor(this.useCustomTarget
                    ? TunBoxColors.primaryFor(this.themeRevision) : TunBoxColors.primaryLightFor(this.themeRevision))
                  .onClick(() => { this.useCustomTarget = true; })
              }.width('100%')

              if (this.useCustomTarget) {
                TextInput({ placeholder: '输入自定义策略组名称（如 游戏专线、AI 服务）', text: this.customTargetInput })
                  .height(40).fontSize(13)
                  .fontColor(TunBoxColors.textPrimaryFor(this.themeRevision))
                  .placeholderColor(TunBoxColors.textMutedFor(this.themeRevision))
                  .backgroundColor(TunBoxColors.surfaceSubtle(this.themeRevision))
                  .borderRadius(12).padding({ left: 12, right: 12 })
                  .border({ width: 1, color: TunBoxColors.cardBorder(this.themeRevision) })
                  .onChange((v: string) => { this.customTargetInput = v; })
              }

              Text('指向当前订阅未包含的策略组时，将自动在节点页创建可独立选点的对应分组。')
                .fontSize(11).fontColor(TunBoxColors.textMutedFor(this.themeRevision)).width('100%')
            }.width('100%')

            // 4. no-resolve 选项（仅 IP / GEOIP 显示）
            if (this.supportsNoResolve()) {
              Row({ space: 8 }) {
                Row() {
                  if (this.noResolve) {
                    Image($r('app.media.ic_check')).width(12).height(12).fillColor(TunBoxColors.textOnPrimary)
                  }
                }
                .width(18).height(18).borderRadius(5).justifyContent(FlexAlign.Center)
                .backgroundColor(this.noResolve
                  ? TunBoxColors.primaryFor(this.themeRevision) : TunBoxColors.surfaceSubtle(this.themeRevision))
                .border({ width: 1, color: this.noResolve
                  ? TunBoxColors.primaryFor(this.themeRevision) : TunBoxColors.cardBorder(this.themeRevision) })

                Column({ space: 1 }) {
                  Text('附加 no-resolve')
                    .fontSize(13).fontWeight(FontWeight.Medium)
                    .fontColor(TunBoxColors.textPrimaryFor(this.themeRevision))
                  Text('仅对 IP 流量生效，避免对域名提前做本地 DNS 解析（推荐开启）')
                    .fontSize(11).fontColor(TunBoxColors.textMutedFor(this.themeRevision))
                }.alignItems(HorizontalAlign.Start).layoutWeight(1)
              }
              .width('100%').padding(10).borderRadius(12)
              .backgroundColor(TunBoxColors.surfaceSubtle(this.themeRevision))
              .onClick(() => { this.noResolve = !this.noResolve; })
            }

            // 5. 实时预览与校验
            if (this.previewLine().length > 0) {
              Column({ space: 4 }) {
                Text(this.previewLine())
                  .fontSize(12).fontFamily('monospace')
                  .fontColor(this.validationError().length > 0
                    ? TunBoxColors.danger : TunBoxColors.textPrimaryFor(this.themeRevision))
                if (this.validationError().length > 0) {
                  Text(this.validationError()).fontSize(11).fontColor(TunBoxColors.danger)
                }
              }
              .width('100%').alignItems(HorizontalAlign.Start)
              .padding(10).borderRadius(10)
              .backgroundColor(this.validationError().length > 0
                ? TunBoxColors.dangerLight : TunBoxColors.surfaceSubtle(this.themeRevision))
            }

            // 6. 编辑模式下的优先级与删除操作
            if (this.editingIndex >= 0) {
              Row({ space: 8 }) {
                Text('上移')
                  .fontSize(12).fontWeight(FontWeight.Medium).textAlign(TextAlign.Center)
                  .fontColor(this.editingIndex > 0
                    ? TunBoxColors.textPrimaryFor(this.themeRevision) : TunBoxColors.textMutedFor(this.themeRevision))
                  .backgroundColor(TunBoxColors.surfaceSubtle(this.themeRevision))
                  .borderRadius(10).padding({ top: 8, bottom: 8 }).layoutWeight(1)
                  .onClick(() => {
                    if (this.editingIndex > 0) { this.onMove(this.editingIndex, -1); }
                  })
                Text('下移')
                  .fontSize(12).fontWeight(FontWeight.Medium).textAlign(TextAlign.Center)
                  .fontColor(this.editingIndex < this.totalRuleCount - 1
                    ? TunBoxColors.textPrimaryFor(this.themeRevision) : TunBoxColors.textMutedFor(this.themeRevision))
                  .backgroundColor(TunBoxColors.surfaceSubtle(this.themeRevision))
                  .borderRadius(10).padding({ top: 8, bottom: 8 }).layoutWeight(1)
                  .onClick(() => {
                    if (this.editingIndex < this.totalRuleCount - 1) { this.onMove(this.editingIndex, 1); }
                  })
                Text('删除规则')
                  .fontSize(12).fontWeight(FontWeight.Medium).textAlign(TextAlign.Center)
                  .fontColor(TunBoxColors.danger)
                  .backgroundColor(TunBoxColors.dangerLight)
                  .borderRadius(10).padding({ top: 8, bottom: 8 }).layoutWeight(1)
                  .onClick(() => { this.onDelete(this.editingIndex); })
              }.width('100%')
            }
          }.width('100%')
        }.width('100%').constraintSize({ maxHeight: '62%' }).scrollBar(BarState.Off)

        // 底部按钮
        Row({ space: 10 }) {
          Text('取消')
            .fontSize(14).fontWeight(FontWeight.Medium).textAlign(TextAlign.Center)
            .fontColor(TunBoxColors.textSecondaryFor(this.themeRevision))
            .backgroundColor(TunBoxColors.surfaceSubtle(this.themeRevision))
            .borderRadius(TunBoxGeometry.controlRadius).height(42).layoutWeight(1)
            .onClick(() => { this.onClose(); })
          Text(this.editingIndex >= 0 ? '保存修改' : '确认添加')
            .fontSize(14).fontWeight(FontWeight.Bold).textAlign(TextAlign.Center)
            .fontColor(TunBoxColors.textOnPrimary)
            .backgroundColor(TunBoxColors.primaryFor(this.themeRevision))
            .borderRadius(TunBoxGeometry.controlRadius).height(42).layoutWeight(1.6)
            .onClick(() => { this.handleConfirm(); })
        }.width('100%')
      }
      .width(this.wideLayout ? 540 : '100%')
      .padding({ left: 18, right: 18, top: 18, bottom: this.wideLayout ? 18 : sheetBottomPad() })
      .backgroundColor(TunBoxColors.surfaceCard(this.themeRevision))
      .borderRadius(this.wideLayout
        ? { topLeft: 22, topRight: 22, bottomLeft: 22, bottomRight: 22 }
        : { topLeft: 24, topRight: 24, bottomLeft: 0, bottomRight: 0 })
      .border({ width: 1, color: TunBoxColors.cardBorder(this.themeRevision) })
      .transition(this.wideLayout ? TunBoxMotion.fade() : TunBoxMotion.sheetRise())
    }
    .width('100%').height('100%')
  }
}

@Component
export struct RuleImportSheet {
  @Prop themeRevision: number = 0;
  @Prop wideLayout: boolean = false;
  @Prop initialTab: number = 0;
  @Prop existingRuleSetNames: string[] = [];
  onClose: () => void = () => {};
  onApplyImport: (rules: string[], ruleSets: CustomRuleSet[], mode: string, sourceLabel: string) => void = () => {};

  /** 0=场景预设 · 1=热门规则集 · 2=文件导入(.bowel/.yaml/.list) · 3=粘贴导入 */
  @State private activeTab: number = 0;
  @State private selectedPresetIds: string[] = [];
  @State private selectedPopularIds: string[] = [];
  @State private defaultTarget: string = 'PROXY';
  @State private pickingFile: boolean = false;
  @State private pickedFileName: string = '';
  @State private fileResult: RuleImportResult | null = null;
  @State private pasteText: string = '';
  @State private pasteResult: RuleImportResult | null = null;

  private readonly presets: RuleScenePreset[] = RuleImportCore.builtinScenePresets();
  private readonly popularSets: PopularRuleSetPreset[] = RuleImportCore.popularGitHubRuleSets();

  aboutToAppear(): void {
    this.activeTab = this.initialTab >= 0 && this.initialTab <= 3 ? this.initialTab : 0;
  }

  private togglePreset(id: string): void {
    const next = this.selectedPresetIds.slice();
    const idx = next.indexOf(id);
    if (idx >= 0) {
      next.splice(idx, 1);
    } else {
      next.push(id);
    }
    this.selectedPresetIds = next;
  }

  private togglePopular(id: string): void {
    const next = this.selectedPopularIds.slice();
    const idx = next.indexOf(id);
    if (idx >= 0) {
      next.splice(idx, 1);
    } else {
      next.push(id);
    }
    this.selectedPopularIds = next;
  }

  private isRuleSetAlreadyAdded(name: string): boolean {
    const key = name.toLowerCase();
    for (const n of this.existingRuleSetNames) {
      if (n.toLowerCase() === key) {
        return true;
      }
    }
    return false;
  }

  private async pickFile(): Promise<void> {
    if (this.pickingFile) {
      return;
    }
    this.pickingFile = true;
    try {
      const outcome = await RuleImportService.pickAndParseRuleFile(
        getContext(this) as common.UIAbilityContext, this.defaultTarget);
      if (outcome.cancelled) {
        return;
      }
      this.pickedFileName = outcome.fileName;
      this.fileResult = outcome.result;
      if (!outcome.result.ok && outcome.result.error.length > 0) {
        promptAction.showToast({ message: outcome.result.error });
      }
    } finally {
      this.pickingFile = false;
    }
  }

  private reparsePaste(): void {
    if (this.pasteText.trim().length === 0) {
      this.pasteResult = null;
      return;
    }
    this.pasteResult = RuleImportCore.parseTextOrYaml(this.pasteText, this.defaultTarget);
  }

  /** 汇总准备导入的规则与规则集（常用预设与热门规则集支持跨页签联动勾选一次导入） */
  private currentBatchRules(): string[] {
    if (this.activeTab === 0 || this.activeTab === 1) {
      const out: string[] = [];
      for (const preset of this.presets) {
        if (!this.selectedPresetIds.includes(preset.id)) {
          continue;
        }
        for (const r of preset.rules) {
          if (!out.includes(r)) {
            out.push(r);
          }
        }
      }
      return out;
    }
    if (this.activeTab === 2 && this.fileResult !== null && this.fileResult.ok) {
      return this.fileResult.rules.slice();
    }
    if (this.activeTab === 3 && this.pasteResult !== null && this.pasteResult.ok) {
      return this.pasteResult.rules.slice();
    }
    return [];
  }

  private currentBatchRuleSets(): CustomRuleSet[] {
    if (this.activeTab === 0 || this.activeTab === 1) {
      const out: CustomRuleSet[] = [];
      for (const item of this.popularSets) {
        if (this.selectedPopularIds.includes(item.id)) {
          out.push(item.toCustomRuleSet());
        }
      }
      return out;
    }
    if (this.activeTab === 2 && this.fileResult !== null && this.fileResult.ok) {
      return this.fileResult.ruleSets.slice();
    }
    if (this.activeTab === 3 && this.pasteResult !== null && this.pasteResult.ok) {
      return this.pasteResult.ruleSets.slice();
    }
    return [];
  }

  private currentSourceLabel(): string {
    if (this.activeTab === 0 || this.activeTab === 1) {
      if (this.selectedPresetIds.length > 0 && this.selectedPopularIds.length > 0) {
        return '预设与热门规则集';
      }
      return this.selectedPopularIds.length > 0 ? 'GitHub 热门规则集' : '内置场景预设';
    }
    if (this.activeTab === 2) {
      return this.fileResult !== null && this.fileResult.sourceLabel.length > 0
        ? this.fileResult.sourceLabel : '本地规则文件';
    }
    return '粘贴规则';
  }

  private hasReadyBatch(): boolean {
    return this.currentBatchRules().length > 0 || this.currentBatchRuleSets().length > 0;
  }

  private batchSummaryText(): string {
    const rCount = this.currentBatchRules().length;
    const sCount = this.currentBatchRuleSets().length;
    if (rCount === 0 && sCount === 0) {
      if (this.activeTab === 0) { return '请勾选至少一个离线分流预设'; }
      if (this.activeTab === 1) { return '请勾选至少一个热门规则集'; }
      if (this.activeTab === 2) { return '请选择 .bowel / .yaml / .list 文件'; }
      return '请粘贴规则文本或 Clash YAML';
    }
    const parts: string[] = [];
    if (rCount > 0) { parts.push(`${rCount} 条规则`); }
    if (sCount > 0) { parts.push(`${sCount} 个规则集`); }
    return `待导入：${parts.join(' · ')}`;
  }

  private commit(mode: string): void {
    const rules = this.currentBatchRules();
    const sets = this.currentBatchRuleSets();
    if (rules.length === 0 && sets.length === 0) {
      promptAction.showToast({ message: this.batchSummaryText() });
      return;
    }
    this.onApplyImport(rules, sets, mode, this.currentSourceLabel());
  }

  @Builder
  private defaultTargetBar() {
    Column({ space: 6 }) {
      Text('无目标规则的默认去向（用于 .list / 纯域名列表）')
        .fontSize(11).fontColor(TunBoxColors.textMutedFor(this.themeRevision)).width('100%')
      Flex({ wrap: FlexWrap.Wrap, space: { main: LengthMetrics.vp(6), cross: LengthMetrics.vp(6) } }) {
        ForEach(RuleImportCore.defaultTargetChoices(), (c: RuleTargetChoice) => {
          Text(c.label)
            .fontSize(11)
            .padding({ left: 9, right: 9, top: 4, bottom: 4 })
            .borderRadius(10)
            .fontColor(this.defaultTarget === c.value
              ? TunBoxColors.textOnPrimary : TunBoxColors.textSecondaryFor(this.themeRevision))
            .backgroundColor(this.defaultTarget === c.value
              ? TunBoxColors.primaryFor(this.themeRevision) : TunBoxColors.chipBg(this.themeRevision))
            .onClick(() => {
              this.defaultTarget = c.value;
              if (this.activeTab === 3 && this.pasteText.trim().length > 0) {
                this.reparsePaste();
              }
            })
        }, (c: RuleTargetChoice) => c.value)
      }.width('100%')
    }.width('100%')
  }

  @Builder
  private previewCard(res: RuleImportResult, title: string) {
    Column({ space: 8 }) {
      Row({ space: 6 }) {
        Text(title)
          .fontSize(13).fontWeight(FontWeight.Bold)
          .fontColor(TunBoxColors.textPrimaryFor(this.themeRevision)).layoutWeight(1)
          .maxLines(1).textOverflow({ overflow: TextOverflow.Ellipsis })
        Text(res.sourceLabel)
          .fontSize(10).fontColor(TunBoxColors.primaryFor(this.themeRevision))
          .backgroundColor(TunBoxColors.primaryLightFor(this.themeRevision))
          .padding({ left: 6, right: 6, top: 2, bottom: 2 }).borderRadius(6)
      }.width('100%')

      if (res.ok) {
        Text(`解析成功：${res.rules.length} 条分流规则 · ${res.ruleSets.length} 个远程规则集`
          + (res.skippedCount > 0 ? `（跳过 ${res.skippedCount} 条不支持项）` : ''))
          .fontSize(12).fontColor(TunBoxColors.success).width('100%')

        if (res.targetGroups.length > 0) {
          Text(`将自动关联策略组：${res.targetGroups.join(' · ')}（节点页可单独选点）`)
            .fontSize(11).fontColor(TunBoxColors.textSecondaryFor(this.themeRevision)).width('100%')
        }

        if (res.rules.length > 0) {
          Column({ space: 3 }) {
            ForEach(res.rules.slice(0, 5), (line: string, idx: number) => {
              Text(line).fontSize(11).fontFamily('monospace')
                .fontColor(TunBoxColors.textSecondaryFor(this.themeRevision))
                .maxLines(1).textOverflow({ overflow: TextOverflow.Ellipsis }).width('100%')
            }, (line: string, idx: number) => `${idx}-${line}`)
            if (res.rules.length > 5) {
              Text(`… 另有 ${res.rules.length - 5} 条规则`)
                .fontSize(11).fontColor(TunBoxColors.textMutedFor(this.themeRevision))
            }
          }
          .width('100%').padding(8).borderRadius(10)
          .backgroundColor(TunBoxColors.surfaceCard(this.themeRevision))
        }

        if (res.ruleSets.length > 0) {
          Flex({ wrap: FlexWrap.Wrap, space: { main: LengthMetrics.vp(6), cross: LengthMetrics.vp(6) } }) {
            ForEach(res.ruleSets, (rs: CustomRuleSet) => {
              Text(`${rs.name} → ${RuleImportCore.targetDisplayLabel(rs.policy)}`)
                .fontSize(10)
                .fontColor(TunBoxColors.textSecondaryFor(this.themeRevision))
                .backgroundColor(TunBoxColors.surfaceCard(this.themeRevision))
                .padding({ left: 8, right: 8, top: 4, bottom: 4 }).borderRadius(8)
            }, (rs: CustomRuleSet) => rs.name)
          }.width('100%')
        }
      } else {
        Text(res.error.length > 0 ? res.error : '未解析到可导入的规则')
          .fontSize(12).fontColor(TunBoxColors.danger).width('100%')
      }
    }
    .width('100%').padding(12).borderRadius(14)
    .backgroundColor(TunBoxColors.surfaceSubtle(this.themeRevision))
    .border({ width: 1, color: res.ok ? TunBoxColors.cardBorder(this.themeRevision) : TunBoxColors.danger })
  }

  build() {
    Stack({ alignContent: this.wideLayout ? Alignment.Center : Alignment.Bottom }) {
      Column()
        .width('100%').height('100%')
        .backgroundColor('rgba(0,0,0,0.42)')
        .transition(TunBoxMotion.fade())
        .onClick(() => { this.onClose(); })

      Column({ space: 12 }) {
        // 顶栏
        Row() {
          Column({ space: 2 }) {
            Text('导入分流规则')
              .fontSize(17).fontWeight(FontWeight.Bold)
              .fontColor(TunBoxColors.textPrimaryFor(this.themeRevision))
            Text('支持内置预设、GitHub 热门规则集及 .bowel / Clash 文件')
              .fontSize(11).fontColor(TunBoxColors.textMutedFor(this.themeRevision))
          }.alignItems(HorizontalAlign.Start).layoutWeight(1)
          Row() {
            Image($r('app.media.ic_close'))
              .width(16).height(16)
              .fillColor(TunBoxColors.textSecondaryFor(this.themeRevision))
          }
          .width(34).height(34).justifyContent(FlexAlign.Center)
          .borderRadius(17)
          .backgroundColor(TunBoxColors.surfaceSubtle(this.themeRevision))
          .onClick(() => { this.onClose(); })
        }.width('100%').alignItems(VerticalAlign.Center)

        // 4 页签切换条（直接读 @State，保证计数与激活态实时刷新）
        Row({ space: 4 }) {
          Text(this.selectedPresetIds.length > 0 ? `常用预设(${this.selectedPresetIds.length})` : '常用预设')
            .fontSize(12)
            .fontWeight(this.activeTab === 0 ? FontWeight.Bold : FontWeight.Medium)
            .textAlign(TextAlign.Center)
            .fontColor(this.activeTab === 0
              ? TunBoxColors.textOnPrimary : TunBoxColors.textSecondaryFor(this.themeRevision))
            .backgroundColor(this.activeTab === 0
              ? TunBoxColors.primaryFor(this.themeRevision) : Color.Transparent)
            .borderRadius(10).padding({ top: 7, bottom: 7, left: 4, right: 4 }).layoutWeight(1)
            .onClick(() => { this.activeTab = 0; })

          Text(this.selectedPopularIds.length > 0 ? `热门规则集(${this.selectedPopularIds.length})` : '热门规则集')
            .fontSize(12)
            .fontWeight(this.activeTab === 1 ? FontWeight.Bold : FontWeight.Medium)
            .textAlign(TextAlign.Center)
            .fontColor(this.activeTab === 1
              ? TunBoxColors.textOnPrimary : TunBoxColors.textSecondaryFor(this.themeRevision))
            .backgroundColor(this.activeTab === 1
              ? TunBoxColors.primaryFor(this.themeRevision) : Color.Transparent)
            .borderRadius(10).padding({ top: 7, bottom: 7, left: 4, right: 4 }).layoutWeight(1)
            .onClick(() => { this.activeTab = 1; })

          Text('文件导入')
            .fontSize(12)
            .fontWeight(this.activeTab === 2 ? FontWeight.Bold : FontWeight.Medium)
            .textAlign(TextAlign.Center)
            .fontColor(this.activeTab === 2
              ? TunBoxColors.textOnPrimary : TunBoxColors.textSecondaryFor(this.themeRevision))
            .backgroundColor(this.activeTab === 2
              ? TunBoxColors.primaryFor(this.themeRevision) : Color.Transparent)
            .borderRadius(10).padding({ top: 7, bottom: 7, left: 4, right: 4 }).layoutWeight(1)
            .onClick(() => { this.activeTab = 2; })

          Text('粘贴导入')
            .fontSize(12)
            .fontWeight(this.activeTab === 3 ? FontWeight.Bold : FontWeight.Medium)
            .textAlign(TextAlign.Center)
            .fontColor(this.activeTab === 3
              ? TunBoxColors.textOnPrimary : TunBoxColors.textSecondaryFor(this.themeRevision))
            .backgroundColor(this.activeTab === 3
              ? TunBoxColors.primaryFor(this.themeRevision) : Color.Transparent)
            .borderRadius(10).padding({ top: 7, bottom: 7, left: 4, right: 4 }).layoutWeight(1)
            .onClick(() => { this.activeTab = 3; })
        }
        .width('100%').padding(4).borderRadius(12)
        .backgroundColor(TunBoxColors.surfaceSubtle(this.themeRevision))

        // 主体滚动区
        Scroll() {
          Column({ space: 10 }) {
            if (this.activeTab === 0) {
              // Tab 0：内置离线 Geo 场景预设
              Text('复用随包内置 geosite.dat 与 geoip.metadb，零联网秒生效。勾选后点击下方追加或覆盖导入：')
                .fontSize(11).fontColor(TunBoxColors.textMutedFor(this.themeRevision)).width('100%')
              ForEach(this.presets, (preset: RuleScenePreset) => {
                Row({ space: 10 }) {
                  Column()
                    .width(10).height(10).borderRadius(3)
                    .backgroundColor(ruleDotColor(preset.dotKind, this.themeRevision))
                  Column({ space: 3 }) {
                    Row({ space: 6 }) {
                      Text(preset.title)
                        .fontSize(14).fontWeight(FontWeight.Medium)
                        .fontColor(TunBoxColors.textPrimaryFor(this.themeRevision))
                      Text(preset.badge)
                        .fontSize(9)
                        .fontColor(TunBoxColors.primaryFor(this.themeRevision))
                        .backgroundColor(TunBoxColors.primaryLightFor(this.themeRevision))
                        .padding({ left: 5, right: 5, top: 2, bottom: 2 }).borderRadius(5)
                    }.alignItems(VerticalAlign.Center)
                    Text(preset.subtitle)
                      .fontSize(11).fontColor(TunBoxColors.textMutedFor(this.themeRevision))
                  }.alignItems(HorizontalAlign.Start).layoutWeight(1)
                  Row() {
                    if (this.selectedPresetIds.includes(preset.id)) {
                      Image($r('app.media.ic_check')).width(13).height(13).fillColor(TunBoxColors.textOnPrimary)
                    }
                  }
                  .width(22).height(22).borderRadius(11).justifyContent(FlexAlign.Center)
                  .backgroundColor(this.selectedPresetIds.includes(preset.id)
                    ? TunBoxColors.primaryFor(this.themeRevision) : TunBoxColors.surfaceCard(this.themeRevision))
                  .border({
                    width: 1.5,
                    color: this.selectedPresetIds.includes(preset.id)
                      ? TunBoxColors.primaryFor(this.themeRevision) : TunBoxColors.textMutedFor(this.themeRevision)
                  })
                }
                .width('100%').padding(12).borderRadius(14).alignItems(VerticalAlign.Center)
                .backgroundColor(this.selectedPresetIds.includes(preset.id)
                  ? TunBoxColors.primaryLightFor(this.themeRevision) : TunBoxColors.surfaceSubtle(this.themeRevision))
                .border({
                  width: 1,
                  color: this.selectedPresetIds.includes(preset.id)
                    ? TunBoxColors.primaryFor(this.themeRevision) : TunBoxColors.cardBorder(this.themeRevision)
                })
                .onClick(() => { this.togglePreset(preset.id); })
              }, (preset: RuleScenePreset) => preset.id)
            } else if (this.activeTab === 1) {
              // Tab 1：GitHub 热门规则集精选目录
              Text('支持多选：可一次勾选多个规则集追加添加，内核自动下载并定时增量更新，失败保留上一版：')
                .fontSize(11).fontColor(TunBoxColors.textMutedFor(this.themeRevision)).width('100%')
              ForEach(this.popularSets, (item: PopularRuleSetPreset) => {
                Row({ space: 10 }) {
                  Column()
                    .width(10).height(10).borderRadius(3)
                    .backgroundColor(ruleDotColor(item.dotKind, this.themeRevision))
                  Column({ space: 3 }) {
                    Row({ space: 6 }) {
                      Text(item.title)
                        .fontSize(13).fontWeight(FontWeight.Medium)
                        .fontColor(TunBoxColors.textPrimaryFor(this.themeRevision))
                        .layoutWeight(1).maxLines(1).textOverflow({ overflow: TextOverflow.Ellipsis })
                      if (this.isRuleSetAlreadyAdded(item.name)) {
                        Text('已添加')
                          .fontSize(9).fontColor(TunBoxColors.success)
                          .backgroundColor(TunBoxColors.successLight)
                          .padding({ left: 5, right: 5, top: 2, bottom: 2 }).borderRadius(5)
                      }
                    }.width('100%').alignItems(VerticalAlign.Center)
                    Text(`${item.repo} · ${item.behavior}/${item.format} → ${RuleImportCore.targetDisplayLabel(item.policy)}`)
                      .fontSize(10).fontColor(TunBoxColors.primaryFor(this.themeRevision))
                    Text(item.description)
                      .fontSize(11).fontColor(TunBoxColors.textMutedFor(this.themeRevision))
                  }.alignItems(HorizontalAlign.Start).layoutWeight(1)
                  Row() {
                    if (this.selectedPopularIds.includes(item.id)) {
                      Image($r('app.media.ic_check')).width(13).height(13).fillColor(TunBoxColors.textOnPrimary)
                    }
                  }
                  .width(22).height(22).borderRadius(11).justifyContent(FlexAlign.Center)
                  .backgroundColor(this.selectedPopularIds.includes(item.id)
                    ? TunBoxColors.primaryFor(this.themeRevision) : TunBoxColors.surfaceCard(this.themeRevision))
                  .border({
                    width: 1.5,
                    color: this.selectedPopularIds.includes(item.id)
                      ? TunBoxColors.primaryFor(this.themeRevision) : TunBoxColors.textMutedFor(this.themeRevision)
                  })
                }
                .width('100%').padding(12).borderRadius(14).alignItems(VerticalAlign.Center)
                .backgroundColor(this.selectedPopularIds.includes(item.id)
                  ? TunBoxColors.primaryLightFor(this.themeRevision) : TunBoxColors.surfaceSubtle(this.themeRevision))
                .border({
                  width: 1,
                  color: this.selectedPopularIds.includes(item.id)
                    ? TunBoxColors.primaryFor(this.themeRevision) : TunBoxColors.cardBorder(this.themeRevision)
                })
                .onClick(() => { this.togglePopular(item.id); })
              }, (item: PopularRuleSetPreset) => item.id)
            } else if (this.activeTab === 2) {
              // Tab 2：本地文件导入（.bowel / .yaml / .list / .txt）
              Column({ space: 8 }) {
                Text('支持以下本地规则文件格式')
                  .fontSize(13).fontWeight(FontWeight.Bold)
                  .fontColor(TunBoxColors.textPrimaryFor(this.themeRevision)).width('100%')
                Text('• .bowel 规则包：自动解压并仅提取分流规则、策略组与远程规则集，绝不导入或覆盖现有订阅与节点。\n• .yaml / .yml：提取 Clash 配置中的 rules 与 rule-providers 段。\n• .list / .txt：自动清理注释，无目标策略的行按下方默认去向补全。')
                  .fontSize(11).lineHeight(18)
                  .fontColor(TunBoxColors.textMutedFor(this.themeRevision)).width('100%')
              }
              .width('100%').padding(12).borderRadius(14)
              .backgroundColor(TunBoxColors.surfaceSubtle(this.themeRevision))

              this.defaultTargetBar()

              Row({ space: 8 }) {
                Image($r('app.media.ic_doc')).width(16).height(16).fillColor(TunBoxColors.textOnPrimary)
                Text(this.pickingFile ? '正在读取解析…' : (this.pickedFileName.length > 0 ? '重新选择规则文件' : '选择本地规则文件'))
                  .fontSize(14).fontWeight(FontWeight.Bold).fontColor(TunBoxColors.textOnPrimary)
              }
              .width('100%').height(44).justifyContent(FlexAlign.Center)
              .borderRadius(TunBoxGeometry.controlRadius)
              .backgroundColor(TunBoxColors.primaryFor(this.themeRevision))
              .onClick(() => { this.pickFile(); })

              if (this.fileResult !== null) {
                this.previewCard(this.fileResult, this.pickedFileName.length > 0 ? this.pickedFileName : '已选文件')
              }
            } else {
              // Tab 3：粘贴导入
              this.defaultTargetBar()
              TextArea({
                placeholder: '在此粘贴 Clash rules:、.list 规则列表、裸域名列表或 Bowel settings.json…\n\n例如：\nGEOSITE,openai,AI 服务\nGEOSITE,netflix,流媒体\nDOMAIN-SUFFIX,apple.com,DIRECT',
                text: this.pasteText
              })
                .width('100%').height(160)
                .fontSize(12).fontFamily('monospace').lineHeight(19)
                .fontColor(TunBoxColors.codeText)
                .placeholderColor(TunBoxColors.textMutedFor(this.themeRevision))
                .backgroundColor(TunBoxColors.codeBg(this.themeRevision))
                .borderRadius(14).padding(12)
                .border({ width: 1, color: TunBoxColors.codeBorder(this.themeRevision) })
                .onChange((val: string) => {
                  this.pasteText = val;
                  this.reparsePaste();
                })

              if (this.pasteResult !== null) {
                this.previewCard(this.pasteResult, '实时解析预览')
              }
            }
          }.width('100%')
        }.width('100%').constraintSize({ maxHeight: '58%' }).scrollBar(BarState.Off)

        // 底部导入操作条
        Column({ space: 8 }) {
          Text(this.batchSummaryText())
            .fontSize(12)
            .fontColor(this.hasReadyBatch()
              ? TunBoxColors.textPrimaryFor(this.themeRevision) : TunBoxColors.textMutedFor(this.themeRevision))
            .width('100%')
          Row({ space: 10 }) {
            Text('覆盖替换')
              .fontSize(14).fontWeight(FontWeight.Medium).textAlign(TextAlign.Center)
              .fontColor(this.hasReadyBatch()
                ? TunBoxColors.danger : TunBoxColors.textMutedFor(this.themeRevision))
              .backgroundColor(this.hasReadyBatch()
                ? TunBoxColors.dangerLight : TunBoxColors.surfaceSubtle(this.themeRevision))
              .borderRadius(TunBoxGeometry.controlRadius).height(42).layoutWeight(1)
              .onClick(() => { this.commit('replace'); })
            Text('追加添加')
              .fontSize(14).fontWeight(FontWeight.Bold).textAlign(TextAlign.Center)
              .fontColor(this.hasReadyBatch()
                ? TunBoxColors.textOnPrimary : TunBoxColors.textMutedFor(this.themeRevision))
              .backgroundColor(this.hasReadyBatch()
                ? TunBoxColors.primaryFor(this.themeRevision) : TunBoxColors.surfaceSubtle(this.themeRevision))
              .borderRadius(TunBoxGeometry.controlRadius).height(42).layoutWeight(1.5)
              .onClick(() => { this.commit('append'); })
          }.width('100%')
        }.width('100%')
      }
      .width(this.wideLayout ? 580 : '100%')
      .padding({ left: 18, right: 18, top: 18, bottom: this.wideLayout ? 18 : sheetBottomPad() })
      .backgroundColor(TunBoxColors.surfaceCard(this.themeRevision))
      .borderRadius(this.wideLayout
        ? { topLeft: 22, topRight: 22, bottomLeft: 22, bottomRight: 22 }
        : { topLeft: 24, topRight: 24, bottomLeft: 0, bottomRight: 0 })
      .border({ width: 1, color: TunBoxColors.cardBorder(this.themeRevision) })
      .transition(this.wideLayout ? TunBoxMotion.fade() : TunBoxMotion.sheetRise())
    }
    .width('100%').height('100%')
  }
}

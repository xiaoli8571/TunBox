import { promptAction } from '@kit.ArkUI';
import { TunBoxColors, TunBoxGeometry, TunBoxMotion } from '../theme/TunBoxTokens';
import { TunBoxTextColors } from '../theme/TextColors';
import { TopNavBar } from '../components/TopNavBar';
import { ProfileRepository } from '../commons/tunbox/ProfileRepository';
import { ProfileOverrideStore } from '../commons/services/ProfileOverrideStore';
import { ConnectionOrchestrator } from '../commons/services/ConnectionOrchestrator';
import { SubscriptionService } from '../commons/services/SubscriptionService';
import { Subscription } from '../commons/models/Subscription';
import { ImportFilePolicy } from '../commons/services/ImportFilePolicy';
import { AppLogger } from '../commons/utils/AppLogger';

/**
 * 配置编辑器（FlClash profile 编辑器的鸿蒙等价物）。
 *
 * 1) 整份 YAML 编辑：保存前走与订阅导入同一条 `ProfileRepository.validateAndStore`
 *    （原生 preparer 展开锚点 + 校验）；失败**不覆盖旧文件**并显示真实原因。
 * 2) 每订阅 Override（FlClash `Profile.overrides`）：只作用于当前 profile 的 YAML 尾部
 *    覆盖，与全局 `yamlOverride` 合并语义相同但按 profile 隔离。
 *
 * 保存后若已连接，走 `ensureProfileApplied` 既有热重载（PUT /configs，不重建 TUN）。
 */
/** 超过该阈值的大配置文件不在进页首帧直接灌入 TextArea，改为先秒开预览与覆写框、按需展开全文编辑。 */
const LARGE_YAML_THRESHOLD_CHARS: number = 48 * 1024;
const PREVIEW_MAX_LINES: number = 24;
const PREVIEW_MAX_CHARS: number = 2400;

@Entry
@Component
struct ProfileEditorPage {
  @State private wideLayout: boolean = false;
  @StorageLink('theme_revision') themeRevision: number = 0;
  @State private text: string = '';
  @State private overrideText: string = '';
  @State private profileName: string = '';
  @State private profileId: string = '';
  @State private busy: boolean = false;
  @State private loadingProfile: boolean = false;
  @State private fullEditorLoaded: boolean = false;
  @State private loadingFullEditor: boolean = false;
  @State private profileCharCount: number = 0;
  @State private profileLineCount: number = 0;
  @State private profilePreview: string = '';
  @State private editorRevision: number = 0;
  @State private status: string = '';
  private fullProfileText: string = '';
  private draftText: string = '';
  private fullProfileDirty: boolean = false;
  private pageAlive: boolean = false;
  private loadSeq: number = 0;
  private loadDelayTimer: number = -1;
  private expandEditorTimer: number = -1;
  private orchestrator: ConnectionOrchestrator = ConnectionOrchestrator.instance();
  private subs: SubscriptionService = SubscriptionService.instance();

  aboutToAppear(): void {
    this.pageAlive = true;
    this.load(true);
  }

  aboutToDisappear(): void {
    this.pageAlive = false;
    this.loadSeq++;
    if (this.loadDelayTimer >= 0) {
      clearTimeout(this.loadDelayTimer);
      this.loadDelayTimer = -1;
    }
    if (this.expandEditorTimer >= 0) {
      clearTimeout(this.expandEditorTimer);
      this.expandEditorTimer = -1;
    }
  }

  private buildPreview(content: string): string {
    if (content.length === 0) {
      return '';
    }
    const slice = content.length > PREVIEW_MAX_CHARS ? content.substring(0, PREVIEW_MAX_CHARS) : content;
    const lines = slice.split(/\r?\n/);
    if (lines.length <= PREVIEW_MAX_LINES) {
      return slice;
    }
    return lines.slice(0, PREVIEW_MAX_LINES).join('\n') + '\n…';
  }

  private countLines(content: string): number {
    if (content.length === 0) {
      return 0;
    }
    let count: number = 1;
    for (let i = 0; i < content.length; i++) {
      if (content.charCodeAt(i) === 10) {
        count++;
      }
    }
    return count;
  }

  private formatSizeLabel(chars: number): string {
    if (chars >= 1024) {
      return `${(chars / 1024).toFixed(1)} KB`;
    }
    return `${chars} 字符`;
  }

  private applyLoadedProfile(content: string, keepExpanded: boolean): void {
    this.fullProfileText = content;
    this.draftText = content;
    this.fullProfileDirty = false;
    this.profileCharCount = content.length;
    this.profileLineCount = this.countLines(content);
    this.profilePreview = this.buildPreview(content);
    if (keepExpanded || content.length <= LARGE_YAML_THRESHOLD_CHARS) {
      this.text = content;
      this.fullEditorLoaded = true;
      this.editorRevision = this.editorRevision + 1;
    } else {
      this.text = '';
      this.fullEditorLoaded = false;
    }
    this.loadingProfile = false;
  }

  private load(deferUntilTransitionEnd: boolean = false, keepExpanded: boolean = false): void {
    const applied: string = this.orchestrator.appliedProfile();
    const id: string = applied.length > 0 ? applied : ProfileRepository.currentId();
    this.profileId = id;
    if (id.length === 0) {
      this.loadingProfile = false;
      this.fullEditorLoaded = true;
      this.text = '';
      this.draftText = '';
      this.fullProfileText = '';
      this.profileCharCount = 0;
      this.profileLineCount = 0;
      this.profilePreview = '';
      this.status = '还没有可编辑的订阅配置';
      return;
    }
    this.overrideText = ProfileOverrideStore.get(id);
    const sub: Subscription | undefined = this.subs.subscriptions.find(
      (s: Subscription): boolean => s.id === id);
    this.profileName = sub !== undefined ? sub.name : id;
    this.status = '';
    this.loadingProfile = true;
    const seq: number = ++this.loadSeq;
    const startedAt: number = Date.now();
    // 异步读盘 + 等待入场转场落定后再挂载编辑器内容，彻底避免进页前阻塞 UI 线程。
    ProfileRepository.readAsync(id).then((content: string): void => {
      if (!this.pageAlive || seq !== this.loadSeq) {
        return;
      }
      const elapsed: number = Date.now() - startedAt;
      const waitMs: number = deferUntilTransitionEnd ? Math.max(0, TunBoxMotion.ms - elapsed) : 0;
      if (waitMs > 0) {
        if (this.loadDelayTimer >= 0) {
          clearTimeout(this.loadDelayTimer);
        }
        this.loadDelayTimer = setTimeout((): void => {
          this.loadDelayTimer = -1;
          if (!this.pageAlive || seq !== this.loadSeq) {
            return;
          }
          this.applyLoadedProfile(content, keepExpanded);
        }, waitMs);
      } else {
        this.applyLoadedProfile(content, keepExpanded);
      }
    }).catch((e: Object): void => {
      if (!this.pageAlive || seq !== this.loadSeq) {
        return;
      }
      this.loadingProfile = false;
      this.status = `读取配置失败｜${AppLogger.errText(e)}`;
    });
  }

  private openFullEditor(): void {
    if (this.fullEditorLoaded || this.loadingFullEditor || this.loadingProfile) {
      return;
    }
    this.loadingFullEditor = true;
    if (this.expandEditorTimer >= 0) {
      clearTimeout(this.expandEditorTimer);
    }
    // 让出一帧先绘制“加载中”状态，再把大文本挂载进 TextArea。
    this.expandEditorTimer = setTimeout((): void => {
      this.expandEditorTimer = -1;
      if (!this.pageAlive) {
        return;
      }
      this.text = this.fullProfileText;
      this.draftText = this.fullProfileText;
      this.fullEditorLoaded = true;
      this.loadingFullEditor = false;
      this.editorRevision = this.editorRevision + 1;
    }, 16);
  }

  private toast(message: string): void {
    try {
      promptAction.showToast({ message: message, duration: 3000 });
    } catch (e) {
      // 提示失败不影响保存结论
    }
  }

  private async save(): Promise<void> {
    if (this.busy || this.loadingProfile) {
      return;
    }
    if (this.profileId.length === 0) {
      this.toast('没有可保存的配置');
      return;
    }
    const body: string = (this.fullEditorLoaded ? this.draftText : this.fullProfileText).trim();
    if (this.fullProfileDirty) {
      if (body.length === 0) {
        this.toast('配置内容为空');
        return;
      }
      if (body.length > ImportFilePolicy.YAML_MAX_BYTES) {
        this.toast(ImportFilePolicy.tooLarge('配置文件', ImportFilePolicy.YAML_MAX_BYTES));
        return;
      }
    }
    if (this.overrideText.trim().length > ImportFilePolicy.YAML_OVERRIDE_MAX_CHARS) {
      this.toast(`覆盖层过长（上限 ${ImportFilePolicy.YAML_OVERRIDE_MAX_CHARS} 字符）`);
      return;
    }
    this.busy = true;
    this.status = '保存中…';
    try {
      if (this.fullProfileDirty) {
        const result = await ProfileRepository.validateAndStore(this.profileId, body);
        if (!result.ok) {
          this.status = result.message;
          this.toast(result.message);
          return;
        }
      }
      const saved: boolean = await ProfileOverrideStore.set(this.profileId, this.overrideText);
      if (!saved && this.overrideText.trim().length > 0) {
        this.status = '配置已保存，但覆盖层落盘失败';
        this.toast(this.status);
        return;
      }
      const applied: boolean = await this.orchestrator.ensureProfileApplied('profile-editor');
      this.status = applied ? '已保存并应用' : '已保存；连接后生效';
      this.toast(this.status);
      if (this.fullProfileDirty) {
        // native preparer 会规范化（展开锚点/统一缩进），异步回读让用户看到内核将读到的文本
        const refreshed: string = await ProfileRepository.readAsync(this.profileId);
        if (this.pageAlive) {
          this.applyLoadedProfile(refreshed, this.fullEditorLoaded);
        }
      }
    } catch (e) {
      const reason: string = AppLogger.errText(e);
      this.status = `保存失败｜${reason}`;
      this.toast(this.status);
    } finally {
      this.busy = false;
    }
  }

  /** 路由推入式子页统一转场：水平滑动 + 淡入淡出（与页签切换同规格，见 TunBoxMotion） */
  pageTransition() {
    PageTransitionEnter({ duration: TunBoxMotion.ms, curve: TunBoxMotion.curve })
      .translate({ x: TunBoxMotion.slidePercent, y: 0 }).opacity(0)
    PageTransitionExit({ duration: TunBoxMotion.ms, curve: TunBoxMotion.curve })
      .translate({ x: `-${TunBoxMotion.slidePercent}`, y: 0 }).opacity(0)
  }

  build() {
    Stack({ alignContent: Alignment.Top }) {
      Column()
        .width('100%').height('100%')
        .linearGradient({
          angle: 180,
          colors: [[TunBoxColors.bgGradientStart(this.themeRevision), 0.0],
            [TunBoxColors.bgGradientEnd(this.themeRevision), 1.0]]
        })
        .expandSafeArea([SafeAreaType.SYSTEM], [SafeAreaEdge.TOP, SafeAreaEdge.BOTTOM])

      Column() {
        TopNavBar({ title: '配置编辑', hasBack: true, wideLayout: this.wideLayout })
        Scroll() {
          Column({ space: 12 }) {
            Row({ space: 8 }) {
              Text(this.profileName.length > 0 ? this.profileName : '未选择')
                .fontSize(15).fontWeight(FontWeight.Bold)
                .fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
                .layoutWeight(1).maxLines(1).textOverflow({ overflow: TextOverflow.Ellipsis })
              Text(this.busy ? '处理中' : (this.loadingProfile ? '读取中…' : '可编辑'))
                .fontSize(11).fontColor(TunBoxTextColors.secondaryFor(this.themeRevision))
            }.width('100%')

            Flex({ direction: this.wideLayout ? FlexDirection.Row : FlexDirection.Column, alignItems: ItemAlign.Start }) {
              Column({ space: 12 }) {
                Text('整份配置（保存前走与导入相同的校验；失败保留旧配置）')
                  .fontSize(12).fontColor(TunBoxTextColors.secondaryFor(this.themeRevision)).width('100%')
                if (this.loadingProfile) {
                  Column({ space: 10 }) {
                    LoadingProgress().width(24).height(24).color(TunBoxColors.primaryFor(this.themeRevision))
                    Text('正在读取配置文件…')
                      .fontSize(12).fontColor(TunBoxTextColors.secondaryFor(this.themeRevision))
                  }
                  .width('100%').height(160)
                  .justifyContent(FlexAlign.Center)
                  .alignItems(HorizontalAlign.Center)
                  .borderRadius(TunBoxGeometry.controlRadius)
                  .backgroundColor(TunBoxColors.surfaceCard(this.themeRevision))
                } else if (this.fullEditorLoaded) {
                  ForEach([this.editorRevision], (_rev: number) => {
                    TextArea({ text: this.text, placeholder: 'proxies:\nproxy-groups:\nrules:' })
                      .height(340).width('100%').maxLength(ImportFilePolicy.YAML_MAX_BYTES)
                      .fontSize(12)
                      .backgroundColor(TunBoxColors.surfaceCard(this.themeRevision))
                      .fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
                      .onChange((value: string) => {
                        this.draftText = value;
                        this.fullProfileDirty = value !== this.fullProfileText;
                        this.profileCharCount = value.length;
                      })
                  }, (rev: number) => `${this.profileId}|${rev}`)
                } else {
                  Column({ space: 10 }) {
                    Row({ space: 8 }) {
                      Text(`大配置文件（${this.formatSizeLabel(this.profileCharCount)} · ${this.profileLineCount} 行）`)
                        .fontSize(12).fontWeight(FontWeight.Medium)
                        .fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
                        .layoutWeight(1)
                      Button(this.loadingFullEditor ? '加载中…' : '加载全文编辑')
                        .height(30).fontSize(12)
                        .padding({ left: 12, right: 12 })
                        .enabled(!this.loadingFullEditor)
                        .backgroundColor(TunBoxColors.primaryFor(this.themeRevision))
                        .fontColor(TunBoxColors.textOnPrimary)
                        .borderRadius(TunBoxGeometry.pillRadius)
                        .onClick(() => { this.openFullEditor(); })
                    }.width('100%').alignItems(VerticalAlign.Center)

                    Text('仅修改下方「覆盖层」无需加载全文；如需编辑整份 YAML 再点右上按钮。')
                      .fontSize(11).fontColor(TunBoxTextColors.mutedFor(this.themeRevision)).width('100%')

                    Text(this.profilePreview)
                      .fontSize(11)
                      .fontColor(TunBoxTextColors.secondaryFor(this.themeRevision))
                      .width('100%')
                      .maxLines(12)
                      .textOverflow({ overflow: TextOverflow.Ellipsis })
                      .padding(10)
                      .borderRadius(10)
                      .backgroundColor(TunBoxColors.chipBg(this.themeRevision))
                  }
                  .width('100%')
                  .padding(12)
                  .borderRadius(TunBoxGeometry.controlRadius)
                  .backgroundColor(TunBoxColors.surfaceCard(this.themeRevision))
                  .alignItems(HorizontalAlign.Start)
                }
                Text(this.loadingProfile ? '读取中…'
                  : `${this.profileCharCount} 字符` + (this.profileLineCount > 0 ? ` · ${this.profileLineCount} 行` : ''))
                  .fontSize(10).fontColor(TunBoxTextColors.secondaryFor(this.themeRevision)).width('100%')
              }
              .width(this.wideLayout ? '50%' : '100%')
              .alignItems(HorizontalAlign.Start)
              .padding({ right: this.wideLayout ? TunBoxGeometry.pagePadding / 2 : 0, bottom: this.wideLayout ? 0 : 12 })
              Column({ space: 12 }) {
                Text(`覆盖层（仅本订阅；YAML 尾部合并，上限 ${ImportFilePolicy.YAML_OVERRIDE_MAX_CHARS} 字符）`)
                  .fontSize(12).fontColor(TunBoxTextColors.secondaryFor(this.themeRevision)).width('100%')
                TextArea({ text: this.overrideText, placeholder: '如：\nprofile:\n  store-selected: true' })
                  .height(this.wideLayout ? 340 : 150).width('100%').maxLength(ImportFilePolicy.YAML_OVERRIDE_MAX_CHARS)
                  .fontSize(12)
                  .backgroundColor(TunBoxColors.surfaceCard(this.themeRevision))
                  .fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
                  .onChange((value: string) => { this.overrideText = value; })
              }
              .width(this.wideLayout ? '50%' : '100%')
              .alignItems(HorizontalAlign.Start)
              .padding({ left: this.wideLayout ? TunBoxGeometry.pagePadding / 2 : 0 })
            }
            .width('100%')

            Row({ space: 12 }) {
              Button('保存并应用')
                .layoutWeight(2).enabled(!this.busy && !this.loadingProfile)
                .backgroundColor(this.busy || this.loadingProfile ? TunBoxColors.textMutedFor(this.themeRevision)
                  : TunBoxColors.primaryFor(this.themeRevision))
                .fontColor(TunBoxColors.textOnPrimary)
                .onClick(() => { this.save(); })
              Button('还原')
                .layoutWeight(1).enabled(!this.busy && !this.loadingProfile)
                .backgroundColor(TunBoxColors.surfaceCard(this.themeRevision))
                .fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
                .onClick(() => { this.load(false, this.fullEditorLoaded); this.toast('已还原为磁盘内容'); })
            }.width('100%')

            if (this.status.length > 0) {
              Text(this.status)
                .fontSize(12).width('100%')
                .fontColor(TunBoxTextColors.secondaryFor(this.themeRevision))
            }
          }
          .width('100%')
            .constraintSize({ maxWidth: TunBoxGeometry.tabContentMaxWidth(this.wideLayout) })
          .padding({
            left: TunBoxGeometry.pagePadding, right: TunBoxGeometry.pagePadding,
            top: 8, bottom: 40
          })
        }
        .layoutWeight(1)
        .scrollBar(BarState.Off)
        .width('100%')
        .align(Alignment.Top)
      }
      .width('100%')
      .height('100%')
    }
    .width('100%')
    .height('100%')
    .onAreaChange((): void => {
      const ui = this.getUIContext();
      this.wideLayout = TunBoxGeometry.isWideWindow(ui.getWindowWidthBreakpoint(), ui.getWindowHeightBreakpoint());
    })
  }
}

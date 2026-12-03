import { TunBoxColors } from '../theme/TunBoxTokens';
import { TunBoxTextColors } from '../theme/TextColors';
import { ArrayDataSource } from '../commons/utils/ArrayDataSource';
import { SubscriptionCompatibilityReport, SubscriptionCompatibilityRow } from '../commons/tunbox/SubscriptionCompatibility';

@CustomDialog
export struct SubscriptionCompatibilityDialog {
  controller?: CustomDialogController;
  getReport: () => SubscriptionCompatibilityReport = (): SubscriptionCompatibilityReport => new SubscriptionCompatibilityReport();
  @StorageLink('theme_revision') themeRevision: number = 0;
  @State private summary: string = '';
  private rows: ArrayDataSource<SubscriptionCompatibilityRow> = new ArrayDataSource<SubscriptionCompatibilityRow>();

  aboutToAppear(): void {
    const report = this.getReport();
    this.summary = report.summary;
    this.rows.replaceAll(report.rows);
  }

  build() {
    Column({ space: 12 }) {
      Text('订阅兼容报告').fontSize(18).fontWeight(FontWeight.Bold).width('100%')
        .fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
      Text('只读快照 · 仅显示已有测速；组成员不等于已连通。').fontSize(12).width('100%')
        .fontColor(TunBoxTextColors.mutedFor(this.themeRevision))
      List({ space: 10 }) {
        ListItem() {
          Text(this.summary).fontSize(13).width('100%')
            .fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
        }
        LazyForEach(this.rows, (item: SubscriptionCompatibilityRow): void => {
          ListItem() {
            Column({ space: 3 }) {
              Text(item.name).fontSize(13).fontWeight(FontWeight.Medium).width('100%')
                .fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
              Text(item.detail).fontSize(12).width('100%')
                .fontColor(TunBoxTextColors.secondaryFor(this.themeRevision))
            }.width('100%')
          }
        }, (item: SubscriptionCompatibilityRow): string => item.key + '|' + this.themeRevision)
      }.layoutWeight(1).width('100%').cachedCount(6)
      Button('关闭').width('100%').onClick((): void => { this.controller?.close(); })
    }
    .width('90%').height('70%').constraintSize({ maxWidth: 500 })
    .padding(20).backgroundColor(TunBoxColors.surfaceCard(this.themeRevision)).borderRadius(20)
  }
}

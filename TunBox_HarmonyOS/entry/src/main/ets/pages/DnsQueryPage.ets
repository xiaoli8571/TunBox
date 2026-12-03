import { TunBoxColors, TunBoxGeometry, TunBoxMotion } from '../theme/TunBoxTokens';
import { TunBoxTextColors } from '../theme/TextColors';
import { TopNavBar } from '../components/TopNavBar';
import { CoreLogLine, CoreLogListener, CoreLogStream } from '../commons/services/CoreLogStream';
import { ConnectionOrchestrator } from '../commons/services/ConnectionOrchestrator';
import { ArrayDataSource } from '../commons/utils/ArrayDataSource';
import { DialFailureEvidence, DnsQueryAnswer, DnsQueryResult,
  ReadOnlyDnsDiagnostics } from '../commons/services/ReadOnlyDnsDiagnostics';

class DnsRow {
  id: string = '';
  time: string = '';
  text: string = '';
  failure: DialFailureEvidence | null = null;
  dnsLog: boolean = false;
}

/** 手动查询当前解析器；原有日志环独立展示历史 DNS 与拨号证据。 */
@Entry
@Component
struct DnsQueryPage {
  @State private wideLayout: boolean = false;
  @StorageLink('theme_revision') @Watch('syncRowsSource') themeRevision: number = 0;
  @State @Watch('syncRowsSource') private rows: DnsRow[] = [];
  @State @Watch('syncRowsSource') private keyword: string = '';
  @State @Watch('syncRowsSource') private showDialFailures: boolean = false;
  @State private paused: boolean = false;
  @State private phase: string = 'idle';
  @State private queryName: string = '';
  @State private queryType: string = 'A';
  @State private queryBusy: boolean = false;
  @State private queryLabel: string = '';
  @State private queryMessage: string = '';
  @State private queryResult: DnsQueryResult | null = null;
  private pageGeneration: number = 0;
  private rowsSource: ArrayDataSource<DnsRow> = new ArrayDataSource<DnsRow>();
  private stream: CoreLogStream = CoreLogStream.instance();
  private orchestrator: ConnectionOrchestrator = ConnectionOrchestrator.instance();

  private syncRowsSource(): void {
    this.rowsSource.replaceAll(this.visibleRows());
  }
  private listener: CoreLogListener = (lines: CoreLogLine[]): void => {
    this.apply(lines);
  };

  aboutToAppear(): void {
    this.stream.addListener(this.listener);
    this.connect();
    this.apply(this.stream.snapshot());
  }

  aboutToDisappear(): void {
    this.pageGeneration++;
    this.queryBusy = false;
    this.stream.removeListener(this.listener);
    // 只有仍有其他监听者（如诊断面板）在消费日志流时才恢复为 info；无监听者时立即断开，避免后台悬空 WebSocket。
    if (this.stream.listenerCount() > 0) {
      const port: number = this.orchestrator.api.currentPort();
      if (port > 0) {
        this.stream.connect(port, this.orchestrator.api.currentSecret(), 'info');
      }
    } else {
      this.stream.close();
    }
  }

  private connect(): void {
    const port: number = this.orchestrator.api.currentPort();
    if (port <= 0) {
      this.phase = 'closed';
      return;
    }
    this.stream.connect(port, this.orchestrator.api.currentSecret(), 'debug');
    this.phase = this.stream.phase();
  }

  private async query(): Promise<void> {
    const name: string = this.queryName.trim();
    if (name.length === 0 || this.queryBusy) { return; }
    const generation = this.pageGeneration;
    const type = this.queryType;
    this.queryBusy = true;
    this.queryResult = null;
    this.queryMessage = '';
    this.queryLabel = name + ' · ' + type;
    try {
      const reply = await this.orchestrator.api.queryDns(name, type);
      if (generation !== this.pageGeneration) { return; }
      if (typeof reply === 'number') {
        this.queryMessage = '控制器未返回 DNS 应答（HTTP ' + String(reply) + '）';
      } else if (typeof reply === 'string') {
        this.queryResult = ReadOnlyDnsDiagnostics.parseQueryReply(reply);
        if (this.queryResult === null) { this.queryMessage = '无法读取控制器的 DNS 应答'; }
      } else {
        this.queryMessage = '未取得 DNS 应答，原因未知';
      }
    } catch (e) {
      if (generation === this.pageGeneration) { this.queryMessage = '未取得 DNS 应答，原因未知'; }
    } finally {
      if (generation === this.pageGeneration) { this.queryBusy = false; }
    }
  }

  private clockOf(ms: number): string {
    const d: Date = new Date(ms);
    const hh: string = String(d.getHours()).padStart(2, '0');
    const mm: string = String(d.getMinutes()).padStart(2, '0');
    const ss: string = String(d.getSeconds()).padStart(2, '0');
    return `${hh}:${mm}:${ss}`;
  }

  private apply(lines: CoreLogLine[]): void {
    if (this.paused) {
      return;
    }
    const out: DnsRow[] = [];
    const keys: Map<string, number> = new Map<string, number>();
    let dnsCount: number = 0;
    let failureCount: number = 0;
    for (const line of lines) {
      const text = line.text.trim();
      const failure = ReadOnlyDnsDiagnostics.dialFailure(line.level, text);
      // Preserve the existing DNS filter; a dial warning mentioning DNS can appear in both views.
      const isDns = line.text.toLowerCase().includes('dns');
      const showDns = isDns && dnsCount < 300;
      const showFailure = failure !== null && failureCount < 300;
      if (!showDns && !showFailure) { continue; }
      if (showDns) { dnsCount++; }
      if (showFailure) { failureCount++; }
      const key = String(line.receivedAt) + '#' + text;
      const ordinal = keys.get(key) ?? 0;
      keys.set(key, ordinal + 1);
      const row = new DnsRow();
      row.id = key + '#' + String(ordinal);
      row.time = this.clockOf(line.receivedAt);
      row.text = text;
      row.dnsLog = showDns;
      row.failure = showFailure ? failure : null;
      out.push(row);
    }
    this.rows = out;
    this.phase = this.stream.phase();
  }

  private visibleRows(): DnsRow[] {
    const key: string = this.keyword.trim().toLowerCase();
    return this.rows.filter((row: DnsRow): boolean =>
      (this.showDialFailures ? row.failure !== null : row.dnsLog) && row.text.toLowerCase().includes(key));
  }


  private phaseText(): string {
    if (this.phase === 'open') {
      return '实时';
    }
    if (this.phase === 'connecting') {
      return '连接中…';
    }
    return '未连接内核';
  }

  @Builder
  private queryPanel() {
    Column({ space: 8 }) {
      Text('当前控制器 · 默认解析器').fontSize(14)
        .fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
      TextInput({ text: this.queryName, placeholder: '输入域名' })
        .height(38).width('100%').fontSize(13)
        .backgroundColor(TunBoxColors.chipBg(this.themeRevision))
        .fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
        .onChange((value: string) => { this.queryName = value; })
      Row({ space: 8 }) {
        this.queryTypeButton('A')
        this.queryTypeButton('AAAA')
        Blank()
        Button(this.queryBusy ? '查询中…' : '查询').fontSize(13)
          .enabled(!this.queryBusy && this.queryName.trim().length > 0)
          .onClick((): void => { this.query(); })
      }.width('100%')
      Text('本次实际使用的上游：未观测。控制器查询接口不返回上游；下方日志不与本次查询关联。')
        .fontSize(11).fontColor(TunBoxTextColors.secondaryFor(this.themeRevision))
      if (this.queryResult !== null) {
        Text(this.queryLabel + ' · RCODE ' + String(this.queryResult.rcode))
          .fontSize(13).fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
        if (this.queryResult.answers.length === 0) {
          Text('应答中没有 Answer 记录').fontSize(12)
            .fontColor(TunBoxTextColors.secondaryFor(this.themeRevision))
        }
        ForEach(this.queryResult.answers, (answer: DnsQueryAnswer) => {
          Text(answer.name + ' · TYPE ' + String(answer.type) + ' · TTL ' + String(answer.ttl) + '\n' + answer.data)
            .fontSize(12).fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
        })
      } else if (this.queryMessage.length > 0) {
        Text(this.queryLabel + '：' + this.queryMessage).fontSize(12)
          .fontColor(TunBoxTextColors.secondaryFor(this.themeRevision))
      }
    }
    .width('100%').padding(10).borderRadius(12).alignItems(HorizontalAlign.Start)
    .backgroundColor(TunBoxColors.surfaceCard(this.themeRevision))
  }

  @Builder
  private queryTypeButton(type: string) {
    Button(type).fontSize(12)
      .backgroundColor(this.queryType === type ? TunBoxColors.surfaceCard(this.themeRevision) :
        TunBoxColors.chipBg(this.themeRevision))
      .fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
      .onClick((): void => { this.queryType = type; })
  }

  @Builder
  private logPanel() {
    Column({ space: 8 }) {
      Row({ space: 8 }) {
        this.logTab('DNS 日志', false)
        this.logTab('近期拨号失败', true)
        Blank()
        Text(this.phaseText()).fontSize(11).fontColor(TunBoxTextColors.secondaryFor(this.themeRevision))
      }.width('100%')
      TextInput({ text: this.keyword, placeholder: '过滤日志' })
        .height(38).width('100%').fontSize(13)
        .backgroundColor(TunBoxColors.surfaceCard(this.themeRevision))
        .fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
        .onChange((value: string) => { this.keyword = value; })
      Text(this.showDialFailures ? '来自已有内核日志；单条记录不一定代表最终连接失败，不能据此确定根因。' :
        '现有内核日志中的 DNS 事件，可能来自其他查询。')
        .fontSize(11).fontColor(TunBoxTextColors.secondaryFor(this.themeRevision))
      if (this.visibleRows().length === 0) {
        Text(this.showDialFailures ? '当前日志中未见匹配的拨号失败' : '当前日志中未见匹配的 DNS 记录')
          .fontSize(13).fontColor(TunBoxTextColors.secondaryFor(this.themeRevision))
      } else {
        Text(String(this.visibleRows().length) + ' 条').fontSize(11)
          .fontColor(TunBoxTextColors.secondaryFor(this.themeRevision))
      }
    }.width('100%').alignItems(HorizontalAlign.Start)
  }

  @Builder
  private logTab(label: string, dial: boolean) {
    Button(label).fontSize(12)
      .backgroundColor(this.showDialFailures === dial ? TunBoxColors.surfaceCard(this.themeRevision) :
        TunBoxColors.chipBg(this.themeRevision))
      .fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
      .onClick((): void => { this.showDialFailures = dial; })
  }

  @Builder
  private logRow(row: DnsRow) {
    Row({ space: 8 }) {
      Text(row.time).fontSize(10)
        .fontColor(TunBoxTextColors.secondaryFor(this.themeRevision))
      Column({ space: 4 }) {
        if (this.showDialFailures && row.failure !== null) {
          Text(row.failure.network + ' · ' + row.failure.target).fontSize(12)
            .fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
          Text('拨号记录：' + row.failure.context).fontSize(11)
            .fontColor(TunBoxTextColors.secondaryFor(this.themeRevision))
          Text('错误表现：' + row.failure.symptom).fontSize(11)
            .fontColor(TunBoxTextColors.secondaryFor(this.themeRevision))
          Text('内核原文：' + row.failure.detail).fontSize(11)
            .fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
        } else {
          Text(row.text).fontSize(11)
            .fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
            .maxLines(3).textOverflow({ overflow: TextOverflow.Ellipsis })
        }
      }.layoutWeight(1).alignItems(HorizontalAlign.Start)
    }
    .width('100%').padding(10).borderRadius(12)
    .backgroundColor(TunBoxColors.surfaceCard(this.themeRevision))
    .alignItems(VerticalAlign.Top)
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
        TopNavBar({ title: 'DNS 查询', hasBack: true, wideLayout: this.wideLayout }) {
          Row({ space: 8 }) {
            Button(this.paused ? '继续' : '暂停').fontSize(13)
              .backgroundColor(TunBoxColors.chipBg(this.themeRevision))
              .fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
              .onClick(() => {
                this.paused = !this.paused;
                if (!this.paused) {
                  this.apply(this.stream.snapshot());
                }
              })
            Button('清空').fontSize(13)
              .backgroundColor(TunBoxColors.chipBg(this.themeRevision))
              .fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
              .onClick(() => { this.rows = []; })
          }
        }

        Row() {
          if (this.wideLayout) {
            Scroll() {
              this.queryPanel()
            }
            .width('40%')
            .height('100%')
            .padding({ right: TunBoxGeometry.pagePadding })
            .align(Alignment.Top)
            .scrollBar(BarState.Off)
          }
          List({ space: 8 }) {
            if (!this.wideLayout) {
              ListItem() { this.queryPanel() }
            }
            ListItem() { this.logPanel() }
            LazyForEach(this.rowsSource, (row: DnsRow) => {
              ListItem() { this.logRow(row) }
            }, (row: DnsRow): string => row.id + '#' + String(this.themeRevision))
          }
          .cachedCount(6)
          .scrollBar(BarState.Off)
          .width('100%')
          .height('100%')
          .layoutWeight(1)
        }
        .width('100%')
        .layoutWeight(1)
        .alignItems(VerticalAlign.Top)
        .constraintSize({ maxWidth: TunBoxGeometry.tabContentMaxWidth(this.wideLayout) })
        .padding({
          left: TunBoxGeometry.pagePadding, right: TunBoxGeometry.pagePadding,
          top: 8, bottom: 16
        })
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

/**
 * 数据页（页签「数据」）—— 内容对齐 ClashPlus 1.2.7 `views/stats/stats.dart`
 *
 * ## 卡片
 * 1. 速率卡：实时速率双曲线（下载/上传）+ 峰值/平均 + 本次连接/累计总量/今日
 * 2. 内存占用 / 运行时间：**两张独立卡片**（2026-10-28 用户要求）+ 图标
 * 3. 出口 IP 卡：国旗 + 国家/城市 + ISP + ASN + 时区
 * 4. 连通性卡：默认 google.com / github.com，可增删；TCP443 直连或 HTTP(S) 经本机代理
 *
 * ## 注意（真机踩坑）
 * 动态数值一律在 build 里**直接读 this.<state>**，不要经 @Builder 的值参数传递：
 * ArkUI 的 @Builder 值参数不是响应式的，传进去的 string/number 变化不会重渲染 ——
 * 之前「内存占用 / 运行时间不显示（实际是永不刷新）」就是这个原因。
 */
import { promptAction , LengthMetrics} from '@kit.ArkUI';
import { fileIo as fs } from '@kit.CoreFileKit';
import { TunBoxColors, TunBoxGeometry, TunBoxMotion } from '../theme/TunBoxTokens';
import { TunBoxTextColors } from '../theme/TextColors';
import { TopNavBar } from '../components/TopNavBar';
import { TabLifecycleBridge } from '../commons/utils/TabLifecycleBridge';
import { UnifiedScheduler } from '../commons/services/UnifiedScheduler';
import { ConnectionOrchestrator, ConnState } from '../commons/services/ConnectionOrchestrator';
import { TrafficStatsStore, TrafficStatsView } from '../commons/services/TrafficStatsStore';
import {
  ConnectivityProbe,
  ConnectivityEntry,
  ProbeKind,
  ProbeState,
  ProbeResult
} from '../commons/services/ConnectivityProbe';
import { PublicIpService } from '../commons/services/PublicIpService';
import { PublicIpInfo } from '../commons/models/PublicIpInfo';
import { AppLogger } from '../commons/utils/AppLogger';
import { MemorySamplePolicy } from '../commons/services/MemorySamplePolicy';
import { ConnEvent, ConnEventKind } from '../commons/services/ConnectionEvents';

const TAG = 'StatsPage';
/** 速率曲线采样点数（与主页 RateChart 的 26 点窗口一致） */
const RATE_POINTS: number = 26;
/** 记账 tick 间隔（ms）—— Plus 数值卡轮询周期同为 1000ms */
const TICK_MS: number = 1000;
/** 每多少个 tick 落盘一次（5s） */
const PERSIST_EVERY: number = 5;
/** 内存端点轮询间隔（tick 数） */
const MEMORY_EVERY: number = 2;
/** 速率卡数值行的种类：TrafficMetricRow 凭它在 @Builder 内部直接读 @State（见文件头「真机踩坑」） */
const METRIC_PEAK: number = 0;
const METRIC_AVG: number = 1;
const METRIC_SESSION: number = 2;
const METRIC_LIFETIME: number = 3;
const METRIC_TODAY: number = 4;

function zeroRatePoints(): number[] {
  const out: number[] = [];
  for (let i = 0; i < RATE_POINTS; i++) {
    out.push(0);
  }
  return out;
}

/** 两位国家码 → 国旗 emoji（Plus `_countryCodeToEmoji` 同款） */
function countryCodeToFlag(code: string): string {
  const cc: string = code.trim().toUpperCase();
  if (cc.length !== 2) {
    return '';
  }
  const a: number = cc.charCodeAt(0) - 65;
  const b: number = cc.charCodeAt(1) - 65;
  if (a < 0 || a > 25 || b < 0 || b > 25) {
    return '';
  }
  return String.fromCharCode(0x1F1E6 + a) + String.fromCharCode(0x1F1E6 + b);
}

/**
 * 双线速率曲线（对齐 Plus `_TrafficChartPainter` 的双序列 + 平滑折线）。
 * 纵轴按窗口峰值归一化（下限 1 B/s 防除零），横轴等分。
 */
@Component
struct StatsRateChart {
  @StorageLink('theme_revision') themeRevision: number = 0;
  @Prop upPoints: number[] = [];
  @Prop downPoints: number[] = [];

  @State private chartW: number = 300;
  @State private chartH: number = 100;

  private toPoints(data: number[]): number[][] {
    const n: number = Math.max(2, data.length);
    const out: number[][] = [];
    for (let i = 0; i < data.length; i++) {
      const v: number = Math.min(1, Math.max(0, data[i]));
      const x: number = i * (this.chartW / (n - 1));
      const y: number = this.chartH - v * (this.chartH - 8) - 4;
      out.push([x, y]);
    }
    return out;
  }

  private areaOf(data: number[]): number[][] {
    const line: number[][] = this.toPoints(data);
    const closed: number[][] = line.slice();
    closed.push([this.chartW, this.chartH]);
    closed.push([0, this.chartH]);
    return closed;
  }

  private hasTraffic(): boolean {
    for (let i = 0; i < this.downPoints.length; i++) {
      if (this.downPoints[i] > 0) { return true; }
    }
    for (let i = 0; i < this.upPoints.length; i++) {
      if (this.upPoints[i] > 0) { return true; }
    }
    return false;
  }

  build() {
    Stack({ alignContent: Alignment.Center }) {
      Polyline({ width: this.chartW, height: this.chartH })
        .points([[0, this.chartH * 0.5], [this.chartW, this.chartH * 0.5]])
        .stroke(TunBoxColors.dividerLine(this.themeRevision))
        .strokeWidth(1)
        .strokeDashArray([4, 4])
        .fill(Color.Transparent)

      if (this.hasTraffic()) {
        Polygon({ width: this.chartW, height: this.chartH })
          .points(this.areaOf(this.downPoints))
          .fill(TunBoxColors.primaryLightFor(this.themeRevision))
          .stroke(Color.Transparent)
          .strokeWidth(0)
        Polyline({ width: this.chartW, height: this.chartH })
          .points(this.toPoints(this.downPoints))
          .stroke(TunBoxColors.primaryFor(this.themeRevision))
          .strokeWidth(2.2)
          .strokeLineCap(LineCapStyle.Round)
          .strokeLineJoin(LineJoinStyle.Round)
          .fill(Color.Transparent)
        Polyline({ width: this.chartW, height: this.chartH })
          .points(this.toPoints(this.upPoints))
          .stroke(TunBoxColors.dotActive(this.themeRevision))
          .strokeWidth(2)
          .strokeLineCap(LineCapStyle.Round)
          .strokeLineJoin(LineJoinStyle.Round)
          .fill(Color.Transparent)
      } else {
        Text('暂无实时速率')
          .fontSize(12)
          .fontColor(TunBoxTextColors.mutedFor(this.themeRevision))
          .padding({ left: 12, right: 12, top: 4, bottom: 4 })
          .borderRadius(TunBoxGeometry.pillRadius)
          .backgroundColor(TunBoxColors.surfaceCard(this.themeRevision))
          .border({ width: 1, color: TunBoxColors.cardSubtleBorder(this.themeRevision) })
      }
    }
    .width('100%')
    .height(100)
    .borderRadius(14)
    .backgroundColor(TunBoxColors.insetSurface(this.themeRevision))
    .clip(true)
    .onAreaChange((_old: Area, cur: Area) => {
      const w: number = Number(cur.width);
      const h: number = Number(cur.height);
      if (!Number.isNaN(w) && w > 0) {
        this.chartW = w;
      }
      if (!Number.isNaN(h) && h > 0) {
        this.chartH = h;
      }
    })
  }
}

/** 清零日滚轮的选项：「1 日」…「28 日」（下标 = 日 - 1） */
function resetDayLabels(): string[] {
  const out: string[] = [];
  for (let d = 1; d <= 28; d++) {
    out.push(`${d} 日`);
  }
  return out;
}

/**
 * 每月清零日选择弹窗：滚轮滑动选 1–28 日，「确定」才生效。
 *
 * 2026-11-12 用户要求：原来是点一下加一天，想回退或跨很多天要连点十几二十次；
 * 且每点一次就立刻落盘并触发一次「是否到清零日」判定。改成弹出滚轮，一次选定。
 */
@CustomDialog
struct ResetDayDialog {
  controller?: CustomDialogController;
  /** 仅供配色 token 登记重绘依赖（themeRevision 必须在 build 表达式里被读到） */
  @StorageLink('theme_revision') themeRevision: number = 0;
  /** 打开时的清零日（滚轮初始位置）；每次弹出在 aboutToAppear 里从存储现读 */
  private initialDay: number = 1;
  /** 滚轮当前停留的日 */
  @State day: number = 1;
  onPick: (day: number) => void = (_day: number) => {};

  aboutToAppear(): void {
    this.initialDay = TrafficStatsStore.resetDayValue();
    this.day = this.initialDay;
  }

  build() {
    Column({ space: 12 }) {
      Text('每月清零日')
        .fontSize(16).fontWeight(FontWeight.Bold).fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
        .width('100%')
      Text(`每月 ${this.day} 日 00:00 自动清零累计总量`)
        .fontSize(11.5).fontColor(TunBoxTextColors.mutedFor(this.themeRevision))
        .width('100%')
      TextPicker({ range: resetDayLabels(), selected: this.initialDay - 1 })
        .width('100%')
        .height(180)
        .canLoop(true)
        .disappearTextStyle({ color: TunBoxTextColors.mutedFor(this.themeRevision) })
        .textStyle({ color: TunBoxTextColors.secondaryFor(this.themeRevision) })
        .selectedTextStyle({ color: TunBoxTextColors.primaryFor(this.themeRevision) })
        .onChange((_value: string | string[], index: number | number[]): void => {
          if (typeof index === 'number') {
            this.day = index + 1;
          }
        })
      Row({ space: 10 }) {
        Button('取消')
          .layoutWeight(1).height(38).borderRadius(8)
          .backgroundColor(TunBoxColors.surfaceCard(this.themeRevision))
          .fontColor(TunBoxTextColors.mutedFor(this.themeRevision)).fontSize(13)
          .borderWidth(1).borderColor(TunBoxColors.cardBorder(this.themeRevision))
          .onClick((): void => {
            if (this.controller !== undefined) {
              this.controller.close();
            }
          })
        Button('确定')
          .layoutWeight(1).height(38).borderRadius(8)
          .backgroundColor(TunBoxColors.primaryFor(this.themeRevision)).fontColor(Color.White).fontSize(13)
          .onClick((): void => {
            const picked: number = this.day;
            if (this.controller !== undefined) {
              this.controller.close();
            }
            this.onPick(picked);
          })
      }
      .width('100%')
    }
    .padding(20)
    .borderRadius(20)
    // 沉浸光感：材质由系统托管，根容器不设不透明底色/模糊/自定义阴影（与其余弹窗一致）。
  }
}

@Component
export struct StatsPage {
  @Prop wideLayout: boolean = false;
  @StorageLink('theme_revision') themeRevision: number = 0;
  /** 页签宿主桥（MainPage 传入；切回本页时刷新一次） */
  shownBridge?: TabLifecycleBridge;

  @State private upPoints: number[] = zeroRatePoints();
  @State private downPoints: number[] = zeroRatePoints();
  @State private upSpeed: number = 0;
  @State private downSpeed: number = 0;
  @State private isConnected: boolean = false;

  @State private memoryText: string = '--';
  @State private uptimeText: string = '--:--:--';

  @State private ipText: string = '';
  @State private ipCountry: string = '';
  @State private ipFlag: string = '';
  @State private ipCity: string = '';
  @State private ipIsp: string = '';
  @State private ipAsn: string = '';
  @State private ipTimezone: string = '';
  /** 0=空 1=加载中 2=成功 3=失败 */
  @State private ipState: number = 0;

  @State private entries: ConnectivityEntry[] = [];
  @State private addingHost: boolean = false;
  @State private hostInput: string = '';
  @State private testingAll: boolean = false;

  @State private lifetimeUp: number = 0;
  @State private lifetimeDown: number = 0;
  @State private sessionUp: number = 0;
  @State private sessionDown: number = 0;
  @State private peakUp: number = 0;
  @State private peakDown: number = 0;
  @State private avgUp: number = 0;
  @State private avgDown: number = 0;
  @State private resetDay: number = 1;
  @State private todayUp: number = 0;
  @State private todayDown: number = 0;

  private orchestrator: ConnectionOrchestrator = ConnectionOrchestrator.instance();
  private tickToken: number = -1;
  /** 应用前后台（EntryAbility 写入）：切后台停 1s 刷新（UI 进程靠长时任务常驻，原来后台也每秒刷新） */
  @StorageProp('tb_app_foreground') @Watch('onAppForegroundChanged') appForeground: boolean = true;
  private tickCount: number = 0;
  private memoryBusy: boolean = false;
  private ipBusy: boolean = false;
  /** RSS 回落只记一次日志（避免每秒刷屏） */
  private rssReadLogged: boolean = false;
  private ipQueuedTrigger: string = '';
  private ipRequestId: number = 0;
  private ipActiveRequestId: number = 0;
  private pageMounted: boolean = false;
  private connEventToken: number = -1;
  private ready: boolean = false;
  private windowUpPeak: number = 1;
  private windowDownPeak: number = 1;
  /** 清零日滚轮弹窗（初始位置由弹窗自己在 aboutToAppear 里读存储，不靠这里传值） */
  private resetDayDialog: CustomDialogController = new CustomDialogController({
    builder: ResetDayDialog({
      onPick: (day: number): void => { this.applyResetDay(day); }
    })
  });

  aboutToAppear(): void {
    this.pageMounted = true;
    if (this.connEventToken < 0) {
      this.connEventToken = this.orchestrator.subscribeConnEvents((event: ConnEvent): void => {
        if (event.kind !== ConnEventKind.STATE) {
          return;
        }
        const connected = event.state === ConnState.CONNECTED && !this.orchestrator.isConnectionVerificationPending();
        this.isConnected = connected;
        this.clearIpInfo();
        if (connected) {
          this.queryIp('stats-connected');
          this.refreshMemory();
        } else {
          this.upSpeed = 0;
          this.downSpeed = 0;
          this.memoryText = '--';
          this.uptimeText = '--:--:--';
        }
      });
    }
    if (this.shownBridge !== undefined) {
      this.shownBridge.setShowHandler((): void => { this.onShown(); });
    }
    this.bootstrap();
  }

  aboutToDisappear(): void {
    if (this.connEventToken >= 0) {
      this.orchestrator.unsubscribeConnEvents(this.connEventToken);
      this.connEventToken = -1;
    }
    this.pageMounted = false;
    this.ipRequestId += 1;
    this.ipQueuedTrigger = '';
    if (this.shownBridge !== undefined) {
      this.shownBridge.setShowHandler(null);
    }
    this.stopTick();
    TrafficStatsStore.persist(true).catch((): void => {});
  }

  private onShown(): void {
    this.reloadStats();
    this.updateUptime();
    this.isConnected = this.orchestrator.state === ConnState.CONNECTED && !this.orchestrator.isConnectionVerificationPending();
    if (this.isConnected) {
      this.queryIp('stats-shown');
      this.refreshMemory();
    }
  }

  private async bootstrap(): Promise<void> {
    if (this.ready) {
      return;
    }
    this.ready = true;
    try {
      const ctx: Context = getContext(this) as Context;
      await TrafficStatsStore.init(ctx);
      // 记账 tick 由 App 侧启动（TrafficStatsStore.startAccounting）；此处幂等兜底。
      TrafficStatsStore.startAccounting();
      await ConnectivityProbe.init(ctx);
      const hosts: string[] = await ConnectivityProbe.loadHosts();
      const list: ConnectivityEntry[] = [];
      for (let i = 0; i < hosts.length; i++) {
        const e: ConnectivityEntry = new ConnectivityEntry();
        e.host = hosts[i];
        e.kind = ProbeKind.HTTPS;
        list.push(e);
      }
      this.entries = list;
    } catch (e) {
      AppLogger.warn(TAG, `bootstrap failed: ${AppLogger.errText(e)}`);
    }
    this.isConnected = this.orchestrator.state === ConnState.CONNECTED && !this.orchestrator.isConnectionVerificationPending();
    this.reloadStats();
    this.updateUptime();
    this.startTick();
    if (this.isConnected) {
      this.queryIp('stats-bootstrap');
    }
    this.refreshMemory();
  }

  private reloadStats(): void {
    const v: TrafficStatsView = TrafficStatsStore.view();
    this.lifetimeUp = v.lifetimeUp;
    this.lifetimeDown = v.lifetimeDown;
    this.sessionUp = v.sessionUp;
    this.sessionDown = v.sessionDown;
    this.peakUp = v.peakUp;
    this.peakDown = v.peakDown;
    this.avgUp = v.avgUp;
    this.avgDown = v.avgDown;
    this.resetDay = v.resetDay;
    this.todayUp = v.todayUp;
    this.todayDown = v.todayDown;
  }

  /** 回前台先补一帧再启表，切后台停表 */
  private onAppForegroundChanged(): void {
    if (!this.pageMounted || !this.ready) {
      return;
    }
    if (this.appForeground) {
      this.tick();
      this.startTick();
    } else {
      this.stopTick();
    }
  }

  private startTick(): void {
    if (this.tickToken >= 0) {
      return;
    }
    this.tickToken = UnifiedScheduler.every((): void => { this.tick(); }, TICK_MS);
  }

  private stopTick(): void {
    if (this.tickToken >= 0) {
      UnifiedScheduler.clear(this.tickToken);
      this.tickToken = -1;
    }
  }

  /** 每秒：曲线推点 + 读快照 + 运行时间 + 周期性取内存 */
  private tick(): void {
    this.tickCount += 1;
    const connected = this.orchestrator.state === ConnState.CONNECTED && !this.orchestrator.isConnectionVerificationPending();
    if (connected && !this.isConnected && this.ipState !== 2) { this.queryIp('stats-verified'); }
    this.isConnected = connected;
    // 记账（累计/按日/峰值/平均）由 TrafficStatsStore 的 App 级 tick 负责，这里只读。
    this.upSpeed = connected ? this.orchestrator.traffic.uploadSpeed : 0;
    this.downSpeed = connected ? this.orchestrator.traffic.downloadSpeed : 0;

    this.pushRatePoints();
    this.reloadStats();
    this.updateUptime();

    if (connected && !this.memoryBusy && this.tickCount % MEMORY_EVERY === 0) {
      this.refreshMemory();
    }
    if (!connected) {
      this.memoryText = '--';
    }
    if (this.tickCount % PERSIST_EVERY === 0) {
      TrafficStatsStore.persist(false).catch((): void => {});
    }
  }

  private pushRatePoints(): void {
    const ups: number[] = this.upPoints.slice();
    const downs: number[] = this.downPoints.slice();
    ups.push(this.upSpeed);
    downs.push(this.downSpeed);
    while (ups.length > RATE_POINTS) {
      ups.shift();
      downs.shift();
    }
    let upMax: number = 1;
    let downMax: number = 1;
    for (let i = 0; i < ups.length; i++) {
      if (ups[i] > upMax) {
        upMax = ups[i];
      }
      if (downs[i] > downMax) {
        downMax = downs[i];
      }
    }
    if (upMax > this.windowUpPeak) {
      this.windowUpPeak = upMax;
    }
    if (downMax > this.windowDownPeak) {
      this.windowDownPeak = downMax;
    }
    if (this.tickCount % 30 === 0 && this.upSpeed === 0 && this.downSpeed === 0) {
      this.windowUpPeak = 1;
      this.windowDownPeak = 1;
    }
    const nu: number[] = [];
    const nd: number[] = [];
    for (let i = 0; i < ups.length; i++) {
      nu.push(Math.min(1, ups[i] / this.windowUpPeak));
      nd.push(Math.min(1, downs[i] / this.windowDownPeak));
    }
    this.upPoints = nu;
    this.downPoints = nd;
  }

  private updateUptime(): void {
    if (this.orchestrator.state !== ConnState.CONNECTED || this.orchestrator.isConnectionVerificationPending()
      || this.orchestrator.startedAt <= 0) {
      this.uptimeText = '--:--:--';
      return;
    }
    const secs: number = Math.max(0, Math.floor((Date.now() - this.orchestrator.startedAt) / 1000));
    const h: string = `${Math.floor(secs / 3600)}`.padStart(2, '0');
    const m: string = `${Math.floor((secs % 3600) / 60)}`.padStart(2, '0');
    const s: string = `${secs % 60}`.padStart(2, '0');
    this.uptimeText = `${h}:${m}:${s}`;
  }

  /**
   * 内存占用：只显示扩展进程 PSS（含 SwapPss），不再对无限流 /memory 作普通 GET。
   * 样本超过 15 秒失效；RSS 与 Go 堆分别保留在诊断报告，不与 PSS 混用。
   */
  private async refreshMemory(): Promise<void> {
    if (this.memoryBusy) {
      return;
    }
    this.memoryBusy = true;
    try {
      const kb: number = this.readProcRssKb();
      this.memoryText = kb > 0 ? this.formatBytes(kb * 1024) : '--';
    } catch (e) {
      this.memoryText = '--';
    } finally {
      this.memoryBusy = false;
    }
  }

  /** 读带时间戳的 PSS 样本；不可用返回负数。 */
  private readProcRssKb(): number {
    const ctx: Context = getContext(this) as Context;
    const path: string = `${ctx.cacheDir}/vpn_mem.json`;
    try {
      const text: string = fs.readTextSync(path, { length: 4096 });
      const kb: number = MemorySamplePolicy.bytes(text, Date.now()) / 1024;
      if (!this.rssReadLogged) {
        this.rssReadLogged = true;
        AppLogger.info(TAG, `rss sample read ok: ${kb} kB from ${path}`);
      }
      return Number.isFinite(kb) && kb > 0 ? kb : -1;
    } catch (e) {
      if (!this.rssReadLogged) {
        this.rssReadLogged = true;
        AppLogger.warn(TAG, `rss sample unreadable at ${path}: ${AppLogger.errText(e)}`);
      }
      return -1;
    }
  }

  private clearIpInfo(): void {
    this.ipRequestId += 1;
    this.ipQueuedTrigger = '';
    this.ipText = '';
    this.ipCountry = '';
    this.ipFlag = '';
    this.ipCity = '';
    this.ipIsp = '';
    this.ipAsn = '';
    this.ipTimezone = '';
    this.ipState = 0;
  }

  private async queryIp(trigger: string): Promise<void> {
    // 数据页只显示代理出口，未连接时不能把设备自身公网 IP 误显示成出口 IP。
    if (this.orchestrator.state !== ConnState.CONNECTED || this.orchestrator.isConnectionVerificationPending()) {
      this.clearIpInfo();
      return;
    }
    if (this.ipBusy) {
      // 同一会话的 shown/bootstrap 共用在飞查询；只有换会话作废旧请求后才补一轮。
      if (this.ipActiveRequestId !== this.ipRequestId) { this.ipQueuedTrigger = trigger; }
      return;
    }
    const requestId: number = ++this.ipRequestId;
    this.ipActiveRequestId = requestId;
    this.ipBusy = true;
    this.ipState = 1;
    try {
      const node = this.orchestrator.confirmedExitIpv6Node();
      const config = this.orchestrator.kernelConfigSeq();
      const revision = AppStorage.get<number>('public_ip_revision') ?? 0;
      const current = (): boolean => this.pageMounted && requestId === this.ipRequestId
        && this.orchestrator.state === ConnState.CONNECTED && !this.orchestrator.isConnectionVerificationPending()
        && this.orchestrator.kernelConfigSeq() === config
        && (AppStorage.get<number>('public_ip_revision') ?? 0) === revision && this.orchestrator.confirmedExitIpv6Node() === node;
      const info: PublicIpInfo = await PublicIpService.query('stats/' + trigger, true, current,
        node.length > 0 ? { key: `${config}:${revision}:${node}`,
          query: (): Promise<string> => this.orchestrator.api.queryExitIpv6(node) } : undefined,
        (address: string): void => { this.ipText = address; });
      if (!current()) { return; }
      if (requestId !== this.ipRequestId) {
        return;
      }
      if (info.ip.length === 0) {
        this.ipState = 3;
        this.clearIpInfo();
        this.ipState = 3;
        return;
      }
      this.ipState = 2;
      this.ipText = info.ip;
      this.ipCountry = info.country;
      this.ipFlag = countryCodeToFlag(info.countryCode);
      this.ipCity = info.city;
      this.ipIsp = info.isp;
      this.ipAsn = info.asn;
      this.ipTimezone = info.timezone;
    } catch (e) {
      if (requestId === this.ipRequestId) {
        AppLogger.warn(TAG, `ip query failed: ${AppLogger.errText(e)}`);
        this.ipState = 3;
      }
    } finally {
      this.ipBusy = false;
      if (this.pageMounted && this.ipQueuedTrigger.length > 0) {
        const queued: string = this.ipQueuedTrigger;
        this.ipQueuedTrigger = '';
        this.queryIp(queued);
      }
    }
  }

  private formatBytes(bytes: number): string {
    if (!Number.isFinite(bytes) || bytes <= 0) {
      return '0 B';
    }
    const units: string[] = ['B', 'KB', 'MB', 'GB', 'TB'];
    let value: number = bytes;
    let idx: number = 0;
    while (value >= 1024 && idx < units.length - 1) {
      value = value / 1024;
      idx += 1;
    }
    const fixed: string = idx === 0 ? `${Math.round(value)}` : value.toFixed(2);
    return `${fixed} ${units[idx]}`;
  }

  private formatSpeed(bps: number): string {
    return `${this.formatBytes(bps)}/s`;
  }

  /**
   * 速率卡数值行的文本。**只能在 @Builder 内部调用**：在那里读到的 @State 才会登记成
   * 该 Text 的依赖，数值变化才会重渲染。在调用处拼好字符串再当值参数传进 @Builder，
   * 得到的是首帧快照（2026-11-12：峰值 / 平均 / 本次连接恒为 0 的根因）。
   */
  private trafficMetricText(kind: number): string {
    if (kind === METRIC_PEAK) {
      return `${this.formatSpeed(this.peakDown)} / ${this.formatSpeed(this.peakUp)}`;
    }
    if (kind === METRIC_AVG) {
      return `${this.formatSpeed(this.avgDown)} / ${this.formatSpeed(this.avgUp)}`;
    }
    if (kind === METRIC_SESSION) {
      return `↓ ${this.formatBytes(this.sessionDown)}   ↑ ${this.formatBytes(this.sessionUp)}`;
    }
    if (kind === METRIC_LIFETIME) {
      return `↓ ${this.formatBytes(this.lifetimeDown)}   ↑ ${this.formatBytes(this.lifetimeUp)}`;
    }
    return `↓ ${this.formatBytes(this.todayDown)}   ↑ ${this.formatBytes(this.todayUp)}`;
  }

  private async testEntry(entry: ConnectivityEntry): Promise<void> {
    const marked: ConnectivityEntry[] = this.entries.slice();
    for (let i = 0; i < marked.length; i++) {
      if (marked[i].host === entry.host) {
        marked[i].state = ProbeState.TESTING;
      }
    }
    this.entries = marked;
    const result: ProbeResult = await ConnectivityProbe.probe(entry.host, entry.kind);
    const next: ConnectivityEntry[] = this.entries.slice();
    for (let i = 0; i < next.length; i++) {
      if (next[i].host === entry.host) {
        next[i].state = result.state;
        next[i].delayMs = result.delayMs;
        next[i].detail = result.detail;
      }
    }
    this.entries = next;
  }

  private async testAll(): Promise<void> {
    if (this.testingAll) {
      return;
    }
    this.testingAll = true;
    try {
      const hosts: string[] = [];
      for (let i = 0; i < this.entries.length; i++) {
        hosts.push(this.entries[i].host);
      }
      for (let i = 0; i < hosts.length; i++) {
        const e: ConnectivityEntry = new ConnectivityEntry();
        e.host = hosts[i];
        e.kind = ProbeKind.HTTPS;
        await this.testEntry(e);
      }
      promptAction.showToast({ message: '✓ 连通性测试完成' });
    } finally {
      this.testingAll = false;
    }
  }

  private async addHost(): Promise<void> {
    const host: string = ConnectivityProbe.normalizeHost(this.hostInput);
    if (host.length === 0) {
      promptAction.showToast({ message: '请输入有效域名' });
      return;
    }
    let exists: boolean = false;
    for (let i = 0; i < this.entries.length; i++) {
      if (this.entries[i].host === host) {
        exists = true;
      }
    }
    if (!exists) {
      const e: ConnectivityEntry = new ConnectivityEntry();
      e.host = host;
      e.kind = ProbeKind.HTTPS;
      this.entries = this.entries.concat([e]);
      await this.persistHosts();
    }
    this.hostInput = '';
    this.addingHost = false;
  }

  private async persistHosts(): Promise<void> {
    const hosts: string[] = [];
    for (let i = 0; i < this.entries.length; i++) {
      hosts.push(this.entries[i].host);
    }
    await ConnectivityProbe.saveHosts(hosts);
  }

  private async removeHost(host: string): Promise<void> {
    this.entries = this.entries.filter((x: ConnectivityEntry): boolean => x.host !== host);
    await this.persistHosts();
  }

  /** 滚轮弹窗点「确定」后落盘清零日（1–28）。日子没变就什么都不做。 */
  private async applyResetDay(day: number): Promise<void> {
    if (day === this.resetDay) {
      return;
    }
    await TrafficStatsStore.setResetDay(day);
    this.reloadStats();
    promptAction.showToast({ message: `每月 ${this.resetDay} 日 00:00 清零累计` });
  }

  private probeStateText(state: ProbeState): string {
    if (state === ProbeState.TESTING) {
      return '测试中…';
    }
    if (state === ProbeState.TIMEOUT) {
      return '超时';
    }
    if (state === ProbeState.UNREACHABLE) {
      return '不可达';
    }
    if (state === ProbeState.FAILED) {
      return '失败';
    }
    if (state === ProbeState.IDLE) {
      return '--';
    }
    return '';
  }

  private probeStateColor(state: ProbeState, delayMs: number): ResourceColor {
    if (state === ProbeState.OK) {
      if (delayMs < 0 || delayMs < 300) {
        return TunBoxColors.success;
      }
      if (delayMs < 800) {
        return TunBoxColors.warning;
      }
      return TunBoxColors.danger;
    }
    if (state === ProbeState.IDLE || state === ProbeState.TESTING) {
      return TunBoxTextColors.mutedFor(this.themeRevision);
    }
    return TunBoxColors.danger;
  }

  // ───────────────────────── 卡片 ─────────────────────────

  @Builder
  MetricRow(icon: Resource, label: string, value: string) {
    Row({ space: 8 }) {
      Image(icon).width(16).height(16).fillColor(TunBoxColors.iconMuted(this.themeRevision))
      Text(label)
        .fontSize(13)
        .fontColor(TunBoxTextColors.secondaryFor(this.themeRevision))
        .maxLines(1)
      Text(value)
        .fontSize(13)
        .fontWeight(FontWeight.Medium)
        .fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
        .fontFeature('"tnum" on')
        .maxLines(1)
        .textOverflow({ overflow: TextOverflow.Ellipsis })
        .layoutWeight(1)
        .textAlign(TextAlign.End)
    }
    .width('100%')
    .height(34)
    .alignItems(VerticalAlign.Center)
  }

  /**
   * 速率卡的数值行：版式与 MetricRow 相同，但数值按 kind 在这里现读 @State。
   * MetricRow 的 value 是值参数，只在外层重建时才会换新，每秒变化的数值不能走它。
   */
  @Builder
  TrafficMetricRow(icon: Resource, label: string, kind: number) {
    Row({ space: 8 }) {
      Image(icon).width(16).height(16).fillColor(TunBoxColors.iconMuted(this.themeRevision))
      Text(label)
        .fontSize(13)
        .fontColor(TunBoxTextColors.secondaryFor(this.themeRevision))
        .maxLines(1)
      Text(this.trafficMetricText(kind))
        .fontSize(13)
        .fontWeight(FontWeight.Medium)
        .fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
        .fontFeature('"tnum" on')
        .maxLines(1)
        .textOverflow({ overflow: TextOverflow.Ellipsis })
        .layoutWeight(1)
        .textAlign(TextAlign.End)
    }
    .width('100%')
    .height(34)
    .alignItems(VerticalAlign.Center)
  }

  @Builder
  SpeedCard() {
    Column({ space: 0 }) {
      Row({ space: 12 }) {
        Column({ space: 4 }) {
          Row({ space: 4 }) {
            Image($r('app.media.ic_chevron_down')).width(14).height(14).fillColor(TunBoxColors.primaryFor(this.themeRevision))
            Text('下载').fontSize(12).fontColor(TunBoxTextColors.secondaryFor(this.themeRevision))
          }
          Text(this.formatSpeed(this.downSpeed))
            .fontSize(22)
            .fontWeight(FontWeight.Bold)
            .fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
            .fontFeature('"tnum" on')
            .maxLines(1)
            .textOverflow({ overflow: TextOverflow.Ellipsis })
        }
        .alignItems(HorizontalAlign.Start)
        .layoutWeight(1)

        Column({ space: 4 }) {
          Row({ space: 4 }) {
            Image($r('app.media.ic_chevron_down'))
              .width(14).height(14).fillColor(TunBoxColors.dotActive(this.themeRevision))
              .rotate({ angle: 180 })
            Text('上传').fontSize(12).fontColor(TunBoxTextColors.secondaryFor(this.themeRevision))
          }
          Text(this.formatSpeed(this.upSpeed))
            .fontSize(22)
            .fontWeight(FontWeight.Bold)
            .fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
            .fontFeature('"tnum" on')
            .maxLines(1)
            .textOverflow({ overflow: TextOverflow.Ellipsis })
        }
        .alignItems(HorizontalAlign.Start)
        .layoutWeight(1)
      }
      .width('100%')
      .alignItems(VerticalAlign.Top)

      Column() {
        StatsRateChart({ upPoints: this.upPoints, downPoints: this.downPoints })
      }
      .width('100%')
      .margin({ top: 14, bottom: 14 })

      this.TrafficMetricRow($r('app.media.ic_bolt'), '峰值', METRIC_PEAK)
      this.TrafficMetricRow($r('app.media.ic_sort'), '平均', METRIC_AVG)

      Divider()
        .color(TunBoxColors.dividerLine(this.themeRevision))
        .strokeWidth(0.5)
        .margin({ top: 4, bottom: 4 })

      this.TrafficMetricRow($r('app.media.ic_swap'), '本次连接', METRIC_SESSION)
      this.TrafficMetricRow($r('app.media.ic_doc'), '累计总量', METRIC_LIFETIME)
      this.TrafficMetricRow($r('app.media.ic_globe'), '今日', METRIC_TODAY)

      Text(`每月 ${this.resetDay} 日 00:00 自动清零累计（点按选择 1-28 日）`)
        .fontSize(11)
        .fontColor(TunBoxTextColors.mutedFor(this.themeRevision))
        .width('100%')
        .margin({ top: 8 })
        .maxLines(1)
        .textOverflow({ overflow: TextOverflow.Ellipsis })
        .onClick((): void => { this.resetDayDialog.open(); })
    }
    .width('100%')
    .padding(TunBoxGeometry.cardPadding)
    .backgroundColor(TunBoxColors.surfaceCard(this.themeRevision))
    .borderRadius(TunBoxGeometry.cardRadius)
    .border({ width: 1, color: TunBoxColors.cardSubtleBorder(this.themeRevision) })
    .clip(true)
  }

  /** 内存占用 / 运行时长：两张独立卡片 */
  @Builder
  GridCard() {
    Row({ space: 12 }) {
      Column({ space: 6 }) {
        Row({ space: 6 }) {
          Image($r('app.media.ic_memory')).width(15).height(15).fillColor(TunBoxColors.primaryFor(this.themeRevision))
          Text('内存占用')
            .fontSize(12)
            .fontColor(TunBoxTextColors.secondaryFor(this.themeRevision))
            .maxLines(1)
            .textOverflow({ overflow: TextOverflow.Ellipsis })
        }
        .width('100%')
        .alignItems(VerticalAlign.Center)
        Text(this.memoryText)
          .fontSize(18)
          .fontWeight(FontWeight.Bold)
          .fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
          .fontFeature('"tnum" on')
          .maxLines(1)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
          .width('100%')
      }
      .layoutWeight(1)
      .alignItems(HorizontalAlign.Start)
      .padding(14)
      .backgroundColor(TunBoxColors.surfaceCard(this.themeRevision))
      .borderRadius(TunBoxGeometry.cardRadius)
      .border({ width: 1, color: TunBoxColors.cardSubtleBorder(this.themeRevision) })

      Column({ space: 6 }) {
        Row({ space: 6 }) {
          Image($r('app.media.ic_clock')).width(15).height(15).fillColor(TunBoxColors.primaryFor(this.themeRevision))
          Text('运行时长')
            .fontSize(12)
            .fontColor(TunBoxTextColors.secondaryFor(this.themeRevision))
            .maxLines(1)
            .textOverflow({ overflow: TextOverflow.Ellipsis })
        }
        .width('100%')
        .alignItems(VerticalAlign.Center)
        Text(this.uptimeText)
          .fontSize(18)
          .fontWeight(FontWeight.Bold)
          .fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
          .fontFeature('"tnum" on')
          .maxLines(1)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
          .width('100%')
      }
      .layoutWeight(1)
      .alignItems(HorizontalAlign.Start)
      .padding(14)
      .backgroundColor(TunBoxColors.surfaceCard(this.themeRevision))
      .borderRadius(TunBoxGeometry.cardRadius)
      .border({ width: 1, color: TunBoxColors.cardSubtleBorder(this.themeRevision) })
    }
    .width('100%')
    .alignItems(VerticalAlign.Top)
  }

  @Builder
  IpCard() {
    Column({ space: 10 }) {
      Row({ space: 10 }) {
        Image($r('app.media.ic_globe'))
          .width(18)
          .height(18)
          .fillColor(TunBoxColors.primaryFor(this.themeRevision))
          .flexShrink(0)
        Column({ space: 2 }) {
          Text('出口 IP')
            .fontSize(15)
            .fontWeight(FontWeight.Bold)
            .fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
          Text(!this.isConnected ? '连接后显示出口信息' : this.ipState === 3
            ? '未取得出口信息（节点可能不可用，或查询被限流）'
            : (this.ipState === 2
              ? (this.ipCountry.length > 0 ? `${this.ipCountry}${this.ipCity.length > 0 ? ' · ' + this.ipCity : ''}` : '已获取出口 IP，归属信息暂不可用')
              : (this.ipState === 1 && this.ipText.length > 0
                ? '正在查询出口 IP 的归属…' : '正在通过隧道查询出口信息…')))
            .fontSize(12)
            .fontColor(TunBoxTextColors.mutedFor(this.themeRevision))
            .maxLines(1)
            .textOverflow({ overflow: TextOverflow.Ellipsis })
        }
        .layoutWeight(1)
        .alignItems(HorizontalAlign.Start)

        Row({ space: 4 }) {
          if (this.isConnected && this.ipFlag.length > 0) {
            Text(this.ipFlag).fontSize(14)
          }
          Text(!this.isConnected ? '--' : this.ipState === 1 && this.ipText.length === 0 ? '获取中…'
            : (this.ipState === 3 ? '点按重试'
              : (this.ipText.length > 0 ? this.ipText : '--')))
            .fontSize(12)
            .fontWeight(FontWeight.Medium)
            .fontColor(this.ipState === 3 ? TunBoxColors.danger
              : (this.ipState === 1 ? TunBoxTextColors.mutedFor(this.themeRevision)
                : (this.ipText.length > 0 ? TunBoxTextColors.primaryFor(this.themeRevision) : TunBoxTextColors.secondaryFor(this.themeRevision))))
            .fontFeature('"tnum" on')
            .maxLines(1)
            .textOverflow({ overflow: TextOverflow.Ellipsis })
        }
        .padding({ left: 10, right: 10, top: 5, bottom: 5 })
        .borderRadius(TunBoxGeometry.pillRadius)
        .backgroundColor(TunBoxColors.neutralChipBg(this.themeRevision))
        .flexShrink(0)
        .onClick((): void => { this.queryIp('user-retry'); })
      }
      .width('100%')
      .alignItems(VerticalAlign.Center)

      if (this.isConnected && this.ipState === 2) {
        Divider()
          .color(TunBoxColors.dividerLine(this.themeRevision))
          .strokeWidth(0.5)
        Column({ space: 0 }) {
          this.MetricRow($r('app.media.ic_globe'), '国家/地区',
            this.ipCountry.length > 0 ? this.ipCountry : '--')
          this.MetricRow($r('app.media.ic_globe'), '城市',
            this.ipCity.length > 0 ? this.ipCity : '--')
          this.MetricRow($r('app.media.ic_globe'), 'ISP',
            this.ipIsp.length > 0 ? this.ipIsp : '--')
          this.MetricRow($r('app.media.ic_globe'), 'ASN',
            this.ipAsn.length > 0 ? this.ipAsn : '--')
          this.MetricRow($r('app.media.ic_globe'), '时区',
            this.ipTimezone.length > 0 ? this.ipTimezone : '--')
        }
        .width('100%')
      }
    }
    .width('100%')
    .padding(TunBoxGeometry.cardPadding)
    .backgroundColor(TunBoxColors.surfaceCard(this.themeRevision))
    .borderRadius(TunBoxGeometry.cardRadius)
    .border({ width: 1, color: TunBoxColors.cardSubtleBorder(this.themeRevision) })
    .clip(true)
  }

  @Builder
  ConnectivityRow(entry: ConnectivityEntry) {
    Row({ space: 10 }) {
      Circle({ width: 8, height: 8 })
        .fill(this.probeStateColor(entry.state, entry.delayMs))
        .flexShrink(0)
      Text(entry.host)
        .fontSize(13)
        .fontWeight(FontWeight.Medium)
        .fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
        .maxLines(1)
        .textOverflow({ overflow: TextOverflow.Ellipsis })
        .layoutWeight(1)
      Text(entry.state === ProbeState.OK
        ? (entry.delayMs >= 0 ? `${entry.delayMs} ms` : '通')
        : this.probeStateText(entry.state))
        .fontSize(13)
        .fontWeight(FontWeight.Medium)
        .fontColor(this.probeStateColor(entry.state, entry.delayMs))
        .fontFeature('"tnum" on')
        .flexShrink(0)
    }
    .width('100%')
    .constraintSize({ minHeight: 44 })
    .padding(12)
    .backgroundColor(TunBoxColors.insetSurface(this.themeRevision))
    .borderRadius(12)
    .alignItems(VerticalAlign.Center)
    .onClick((): void => { this.testEntry(entry); })
  }

  @Builder
  DeleteAction(host: string) {
    Row() {
      Image($r('app.media.ic_delete')).width(18).height(18).fillColor(TunBoxColors.danger)
    }
    .width(64)
    .height('100%')
    .justifyContent(FlexAlign.Center)
    .backgroundColor(TunBoxColors.dangerLight)
    .onClick((): void => { this.removeHost(host); })
  }

  @Builder
  ConnectivityCard() {
    Column({ space: 10 }) {
      Row({ space: 8 }) {
        Image($r('app.media.ic_shield')).width(18).height(18).fillColor(TunBoxColors.primaryFor(this.themeRevision))
        Text('连通性')
          .fontSize(15)
          .fontWeight(FontWeight.Bold)
          .fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
        Blank()
        Row({ space: 4 }) {
          if (this.testingAll) {
            LoadingProgress().width(13).height(13).color(TunBoxColors.primaryFor(this.themeRevision))
          } else {
            Image($r('app.media.ic_bolt')).width(13).height(13).fillColor(TunBoxColors.primaryFor(this.themeRevision))
          }
          Text('全部测试')
            .fontSize(12)
            .fontWeight(FontWeight.Medium)
            .fontColor(TunBoxTextColors.accentBlueFor(this.themeRevision))
        }
        .padding({ left: 10, right: 10, top: 6, bottom: 6 })
        .borderRadius(TunBoxGeometry.pillRadius)
        .backgroundColor(TunBoxColors.accentPillBgFor(this.themeRevision))
        .onClick((): void => { this.testAll(); })

        Row({ space: 4 }) {
          Image($r('app.media.ic_plus')).width(13).height(13).fillColor(TunBoxTextColors.secondaryFor(this.themeRevision))
          Text('添加')
            .fontSize(12)
            .fontWeight(FontWeight.Medium)
            .fontColor(TunBoxTextColors.secondaryFor(this.themeRevision))
        }
        .padding({ left: 10, right: 10, top: 6, bottom: 6 })
        .borderRadius(TunBoxGeometry.pillRadius)
        .backgroundColor(TunBoxColors.neutralChipBg(this.themeRevision))
        .onClick((): void => { this.addingHost = !this.addingHost; })
      }
      .width('100%')
      .alignItems(VerticalAlign.Center)

      if (this.addingHost) {
        Row({ space: 8 }) {
          TextInput({ placeholder: 'example.com 或 https://example.com/path' })
            .height(38)
            .layoutWeight(1)
            .fontSize(12)
            .fontColor(TunBoxTextColors.primaryFor(this.themeRevision))
            .backgroundColor(TunBoxColors.insetSurface(this.themeRevision))
            .borderRadius(10)
            .onChange((v: string): void => { this.hostInput = v; })
            .onSubmit((_key: EnterKeyType): void => { this.addHost(); })
          Text('确定')
            .fontSize(12)
            .fontWeight(FontWeight.Medium)
            .fontColor(TunBoxTextColors.accentBlueFor(this.themeRevision))
            .padding({ left: 12, right: 12, top: 8, bottom: 8 })
            .backgroundColor(TunBoxColors.accentPillBgFor(this.themeRevision))
            .borderRadius(10)
            .onClick((): void => { this.addHost(); })
        }
        .width('100%')
        .alignItems(VerticalAlign.Center)
        // 「添加」输入行：淡入 + 轻落，收起原路返回（原来是直接弹出/消失，下面的列表跟着跳一下）
        .transition(TunBoxMotion.revealDown())
      }

      if (this.entries.length > 0) {
        List({ space: 8 }) {
          ForEach(this.entries, (entry: ConnectivityEntry) => {
            ListItem() {
              this.ConnectivityRow(entry)
            }
            .swipeAction({ end: this.DeleteAction(entry.host) })
          }, (entry: ConnectivityEntry) => `${entry.host}|${entry.state}|${entry.delayMs}|${this.themeRevision}`)
        }
        .width('100%')
        .height(Math.min(this.entries.length * 52 - 8, 252))
        .scrollBar(BarState.Off)
        .edgeEffect(EdgeEffect.Spring)
        .fadingEdge(true, { fadingEdgeLength: LengthMetrics.vp(TunBoxGeometry.scrollFadeEdge) })
      } else {
        Text('暂无目标，点「添加」输入域名')
          .fontSize(12).fontColor(TunBoxTextColors.mutedFor(this.themeRevision)).width('100%')
      }

      Text('TCP 直连目标 443; HTTP/HTTPS 在代理运行时经本机代理端口。点按单项重测，左滑删除。')
        .fontSize(11)
        .fontColor(TunBoxTextColors.mutedFor(this.themeRevision))
        .lineHeight(16)
        .width('100%')
    }
    .width('100%')
    .padding(TunBoxGeometry.cardPadding)
    .backgroundColor(TunBoxColors.surfaceCard(this.themeRevision))
    .borderRadius(TunBoxGeometry.cardRadius)
    .border({ width: 1, color: TunBoxColors.cardSubtleBorder(this.themeRevision) })
    .clip(true)
  }

  build() {
    // 2026-10-30：顶栏改成浮层玻璃（内容从它下面滚过去时渐变模糊，而不是被硬切），
    // 所以根节点从 Column 换成 Stack：Scroll 铺满、顶栏最后画（在最上层）。
    Stack({ alignContent: Alignment.Top }) {
      Column() {
        Blank().height(Math.max(20, TunBoxGeometry.headerReserve() - 36))
        Scroll() {
          Column() {
            Flex({ direction: this.wideLayout ? FlexDirection.Row : FlexDirection.Column, alignItems: ItemAlign.Start }) {
              Column({ space: 12 }) {
                this.SpeedCard()
                this.GridCard()
              }
              .width(this.wideLayout ? '50%' : '100%')
              .padding({ right: this.wideLayout ? TunBoxGeometry.pagePadding / 2 : 0, bottom: this.wideLayout ? 0 : 12 })
              Column({ space: 12 }) {
                this.IpCard()
                this.ConnectivityCard()
              }
              .width(this.wideLayout ? '50%' : '100%')
              .padding({ left: this.wideLayout ? TunBoxGeometry.pagePadding / 2 : 0 })
            }
            .width('100%')
            .constraintSize({ maxWidth: TunBoxGeometry.tabContentMaxWidth(this.wideLayout) })
          }
          .width('100%')
          .alignItems(HorizontalAlign.Center)
          .padding({
            left: TunBoxGeometry.pagePadding,
            right: TunBoxGeometry.pagePadding,
            top: 28,
            bottom: TunBoxGeometry.dockClearance()
          })
        }
        .edgeEffect(EdgeEffect.Spring)
        .fadingEdge(true, { fadingEdgeLength: LengthMetrics.vp(TunBoxGeometry.scrollFadeEdge) })
        .width('100%')
        .layoutWeight(1)
        .scrollBar(BarState.Off)
        .align(Alignment.Top)
      }
      .width('100%')
      .height('100%')

      TopNavBar({ title: '数据', wideLayout: this.wideLayout, titleSize: 24, barHeight: 48 })
    }
    .width('100%')
    .height('100%')
  }
}

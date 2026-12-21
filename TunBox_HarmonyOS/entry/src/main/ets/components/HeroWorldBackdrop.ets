/**
 * 主页上半区氛围背景：点阵世界地图 + 节点地区信标与航线光弧 + 原生 GPU 粒子。
 *
 * 性能与功耗原则（对齐 CelestialPowerOrb 的「逐帧 JS 归零」口径）：
 *  1. 点阵世界地图 + 经纬细网格 + 静态航线弧：只在尺寸 / 主题 / 连接态 / 节点地区变化时
 *     在静态 Canvas 绘制一次，平时 0% JS CPU；
 *  2. 地区信标雷达波纹与连接流光珠：声明式 `animateTo({ iterations: -1 })` 交渲染线程插帧；
 *  3. 双层微光粒子（全域环境微尘 + 轨域环形光粒）：ArkUI 原生 GPU `Particle` 组件驱动；
 *  4. 严控生命周期：离开主页页签 / 退后台 / 不可见时直接停发并卸载动态层，后台功耗为 0。
 *  5. 地图与电源并排放置，屏幕宽度变化时同步重新投影地区标记。
 */
import { LengthMetrics } from '@kit.ArkUI';
import { ThemeService } from '../theme/ThemeService';
import { TunBoxGeometry } from '../theme/TunBoxTokens';
import { GeoRegionPoint, MapDot, RgbTriple, WorldMapData } from './WorldMapData';

class MapFrame {
  readonly x: number;
  readonly y: number;
  readonly width: number;
  readonly height: number;

  constructor(x: number, y: number, width: number, height: number) {
    this.x = x;
    this.y = y;
    this.width = width;
    this.height = height;
  }
}

class Point2D {
  readonly x: number;
  readonly y: number;

  constructor(x: number, y: number) {
    this.x = x;
    this.y = y;
  }
}

@Component
export struct HeroWorldBackdrop {
  @Prop @Watch('onVisualStateChanged') isConnected: boolean = false;
  @Prop @Watch('onRegionInputsChanged') nodeName: string = '';
  @Prop @Watch('onRegionInputsChanged') exitCountryCode: string = '';
  /** 和前景按钮共用外径。画布在右边为它留位，航线和轨域仍锚定同一圆心。 */
  @Prop @Watch('onLayoutInputsChanged') orbDiameter: number = 120;

  @StorageLink('theme_revision') @Watch('onVisualStateChanged') themeRevision: number = 0;
  @StorageProp('tb_app_foreground') @Watch('onActivityInputsChanged') appForeground: boolean = true;
  @StorageProp('tb_main_tab') @Watch('onActivityInputsChanged') activeTab: number = 0;

  private mapSettings: RenderingContextSettings = new RenderingContextSettings(true);
  private mapCtx: CanvasRenderingContext2D = new CanvasRenderingContext2D(this.mapSettings);
  private mapReady: boolean = false;
  private areaVisible: boolean = true;

  @State private boxW: number = 0;
  @State private boxH: number = 0;
  @State private effectsActive: boolean = true;

  /** 当前点亮的节点地区坐标（vp）；切换节点时平滑滑行到新地区 */
  @State private hasBeacon: boolean = false;
  @State private beaconX: number = 0;
  @State private beaconY: number = 0;
  @State private arcMidX: number = 0;
  @State private arcMidY: number = 0;

  /** GPU 渲染线程驱动的信标雷达波纹与连接流光相 */
  @State private ripple1Phase: number = 0;
  @State private ripple2Phase: number = 0;
  @State private bead1Lit: boolean = false;
  @State private bead2Lit: boolean = false;
  @State private bead3Lit: boolean = false;
  private animRunning: boolean = false;
  private lastRegionCode: string = '';

  aboutToAppear(): void {
    this.syncActivity();
  }

  aboutToDisappear(): void {
    this.stopDeclarativeAnims();
  }

  private onVisualStateChanged(): void {
    this.syncBeaconPosition(true);
    this.redrawMap();
    this.restartDeclarativeAnimsIfNeeded();
  }

  private onRegionInputsChanged(): void {
    this.syncBeaconPosition(true);
    this.redrawMap();
  }

  private onLayoutInputsChanged(): void {
    this.syncBeaconPosition(false);
    this.redrawMap();
  }

  private onActivityInputsChanged(): void {
    this.syncActivity();
  }

  private syncActivity(): void {
    const next: boolean = this.areaVisible && this.appForeground && this.activeTab === 0;
    if (next !== this.effectsActive) {
      this.effectsActive = next;
    }
    if (next) {
      this.redrawMap();
      this.startDeclarativeAnims();
    } else {
      this.stopDeclarativeAnims();
    }
  }

  private restartDeclarativeAnimsIfNeeded(): void {
    if (!this.effectsActive) {
      return;
    }
    this.stopDeclarativeAnims();
    this.startDeclarativeAnims();
  }

  private startDeclarativeAnims(): void {
    if (this.animRunning || !this.effectsActive) {
      return;
    }
    this.animRunning = true;
    const ui = this.getUIContext();
    this.ripple1Phase = 0;
    this.ripple2Phase = 0;
    this.bead1Lit = false;
    this.bead2Lit = false;
    this.bead3Lit = false;

    ui.animateTo({
      duration: this.isConnected ? 2000 : 2600,
      curve: Curve.EaseOut,
      iterations: -1,
      playMode: PlayMode.Normal
    }, (): void => {
      this.ripple1Phase = 1;
    });

    ui.animateTo({
      duration: this.isConnected ? 2000 : 2600,
      delay: this.isConnected ? 1000 : 1300,
      curve: Curve.EaseOut,
      iterations: -1,
      playMode: PlayMode.Normal
    }, (): void => {
      this.ripple2Phase = 1;
    });

    ui.animateTo({
      duration: 900,
      delay: 0,
      curve: Curve.EaseInOut,
      iterations: -1,
      playMode: PlayMode.Alternate
    }, (): void => {
      this.bead1Lit = true;
    });

    ui.animateTo({
      duration: 900,
      delay: 300,
      curve: Curve.EaseInOut,
      iterations: -1,
      playMode: PlayMode.Alternate
    }, (): void => {
      this.bead2Lit = true;
    });

    ui.animateTo({
      duration: 900,
      delay: 600,
      curve: Curve.EaseInOut,
      iterations: -1,
      playMode: PlayMode.Alternate
    }, (): void => {
      this.bead3Lit = true;
    });
  }

  private stopDeclarativeAnims(): void {
    if (!this.animRunning) {
      return;
    }
    this.animRunning = false;
    try {
      this.getUIContext().animateTo({ duration: 0, curve: Curve.Linear }, (): void => {
        this.ripple1Phase = 0;
        this.ripple2Phase = 0;
        this.bead1Lit = false;
        this.bead2Lit = false;
        this.bead3Lit = false;
      });
    } catch (_e) {
      this.ripple1Phase = 0;
      this.ripple2Phase = 0;
      this.bead1Lit = false;
      this.bead2Lit = false;
      this.bead3Lit = false;
    }
  }

  // ── 几何与配色派生 ──

  private centerX(): number {
    return this.boxW - this.orbDiameter / 2;
  }

  private centerY(): number {
    return this.boxH / 2;
  }

  private mapFrame(): MapFrame {
    // 横向铺满星环左侧空间，高度受舞台高度约束，确保地图与最东侧信标均在电源触控区之外。
    const available = Math.max(0, this.boxW - this.orbDiameter - 8);
    const maxHeight = Math.max(0, this.boxH - 12);
    const width = available;
    const height = Math.min(maxHeight, width * 0.48);
    return new MapFrame(0, (this.boxH - height) / 2, width, height);
  }

  private computeArcMid(ox: number, oy: number, bx: number, by: number): Point2D {
    const dist: number = Math.sqrt((bx - ox) * (bx - ox) + (by - oy) * (by - oy));
    const lift: number = Math.max(24, dist * 0.25);
    return new Point2D((ox + bx) * 0.5, Math.max(14, Math.min(oy, by) - lift));
  }

  private bezierPoint(t: number): Point2D {
    const ox: number = this.centerX();
    const oy: number = this.centerY();
    const inv: number = 1 - t;
    const x: number = inv * inv * ox + 2 * inv * t * this.arcMidX + t * t * this.beaconX;
    const y: number = inv * inv * oy + 2 * inv * t * this.arcMidY + t * t * this.beaconY;
    return new Point2D(x, y);
  }

  private syncBeaconPosition(animated: boolean): void {
    if (this.boxW <= 0 || this.boxH <= 0) {
      return;
    }
    const region: GeoRegionPoint | null = WorldMapData.resolveRegion(this.exitCountryCode, this.nodeName);
    if (region === null) {
      this.hasBeacon = false;
      this.lastRegionCode = '';
      return;
    }
    const frame: MapFrame = this.mapFrame();
    const nx: number = frame.x + region.u * frame.width;
    const ny: number = frame.y + region.v * frame.height;
    const mid: Point2D = this.computeArcMid(this.centerX(), this.centerY(), nx, ny);
    const shouldAnimate: boolean = animated && this.hasBeacon && this.lastRegionCode !== region.code;
    this.lastRegionCode = region.code;

    if (shouldAnimate) {
      try {
        this.getUIContext().animateTo({ duration: 420, curve: Curve.EaseInOut }, (): void => {
          this.beaconX = nx;
          this.beaconY = ny;
          this.arcMidX = mid.x;
          this.arcMidY = mid.y;
        });
      } catch (_e) {
        this.beaconX = nx;
        this.beaconY = ny;
        this.arcMidX = mid.x;
        this.arcMidY = mid.y;
      }
    } else {
      this.beaconX = nx;
      this.beaconY = ny;
      this.arcMidX = mid.x;
      this.arcMidY = mid.y;
    }
    this.hasBeacon = true;
  }

  private brandRgb(): RgbTriple {
    const palette = ThemeService.semanticPalette(this.themeRevision);
    if (ThemeService.isDark()) {
      return new RgbTriple(96, 165, 250);
    }
    return WorldMapData.parseHexRgb(palette.brandPrimary, 10, 89, 247);
  }

  private greenRgb(): RgbTriple {
    return ThemeService.isDark() ? new RgbTriple(16, 185, 129) : new RgbTriple(0, 186, 102);
  }

  private cyanRgb(): RgbTriple {
    return ThemeService.isDark() ? new RgbTriple(94, 234, 212) : new RgbTriple(45, 212, 191);
  }

  private accentRgb(_rev: number): RgbTriple {
    return this.isConnected ? this.greenRgb() : this.brandRgb();
  }

  private cyanRgbFor(_rev: number): RgbTriple {
    return this.cyanRgb();
  }

  private mapDotRgb(): RgbTriple {
    const base: RgbTriple = ThemeService.isDark()
      ? new RgbTriple(125, 175, 255)
      : this.brandRgb();
    return this.isConnected ? base.mix(this.greenRgb(), 0.42) : base;
  }

  private particleColorStart(): ResourceColor {
    if (this.isConnected) {
      return ThemeService.isDark() ? '#10B981' : '#00BA66';
    }
    return ThemeService.isDark() ? '#60A5FA' : ThemeService.semanticPalette(this.themeRevision).brandPrimary;
  }

  private particleColorEnd(): ResourceColor {
    if (this.isConnected) {
      return ThemeService.isDark() ? '#5EEAD4' : '#2DD4BF';
    }
    return ThemeService.isDark() ? '#93C5FD' : '#60A5FA';
  }

  private ambientPeakAlpha(): number {
    if (ThemeService.isDark()) {
      return this.isConnected ? 0.62 : 0.44;
    }
    return this.isConnected ? 0.50 : 0.34;
  }

  private orbitalPeakAlpha(): number {
    if (ThemeService.isDark()) {
      return this.isConnected ? 0.72 : 0.38;
    }
    return this.isConnected ? 0.56 : 0.28;
  }

  private particleKey(): string {
    return `${this.themeRevision}:${this.isConnected ? 1 : 0}:${Math.round(this.boxW / 24)}:${Math.round(this.boxH / 24)}`
      + `:${Math.round(this.centerX() / 16)}:${Math.round(this.centerY() / 16)}:${this.orbDiameter}`;
  }

  // ── 静态点阵地图与航线绘制（仅状态变化时触发，平时零开销）──

  private redrawMap(): void {
    if (!this.mapReady || this.boxW <= 0 || this.boxH <= 0) {
      return;
    }
    const ctx: CanvasRenderingContext2D = this.mapCtx;
    const w: number = this.boxW;
    const h: number = this.boxH;
    ctx.clearRect(0, 0, w, h);

    const dark: boolean = ThemeService.isDark();
    const frame: MapFrame = this.mapFrame();
    const dotRgb: RgbTriple = this.mapDotRgb();
    const ox: number = this.centerX();
    const oy: number = this.centerY();

    // 1. 极淡经纬辅助细线（营造星图空间感，两端留白不碰边）
    const gridAlpha: number = dark ? 0.075 : 0.055;
    ctx.strokeStyle = dotRgb.rgba(gridAlpha);
    ctx.lineWidth = 0.75;
    for (let i: number = 1; i <= 3; i++) {
      const gy: number = frame.y + (frame.height * i) / 4;
      ctx.beginPath();
      ctx.moveTo(frame.x + 14, gy);
      ctx.lineTo(frame.x + frame.width - 14, gy);
      ctx.stroke();
    }
    for (let i: number = 1; i <= 5; i++) {
      const gx: number = frame.x + (frame.width * i) / 6;
      ctx.beginPath();
      ctx.moveTo(gx, frame.y + 8);
      ctx.lineTo(gx, frame.y + frame.height - 8);
      ctx.stroke();
    }

    // 2. 点阵世界地图
    const region: GeoRegionPoint | null = WorldMapData.resolveRegion(this.exitCountryCode, this.nodeName);
    const hasTarget: boolean = region !== null;
    const bx: number = hasTarget ? frame.x + (region as GeoRegionPoint).u * frame.width : 0;
    const by: number = hasTarget ? frame.y + (region as GeoRegionPoint).v * frame.height : 0;

    const baseAlpha: number = dark ? 0.46 : 0.34;
    const dotRadius: number = Math.max(0.55, Math.min(1.65, frame.width / 226, frame.height / 92));
    const dots: MapDot[] = WorldMapData.dots();

    for (let i: number = 0; i < dots.length; i++) {
      const d: MapDot = dots[i];
      const px: number = frame.x + d.u * frame.width;
      const py: number = frame.y + d.v * frame.height;

      // 四边柔和羽化，左右收窄羽化带以尽量铺满星环左侧宽度
      const edgeX: number = Math.min(d.u / 0.04, (1 - d.u) / 0.04, 1);
      const edgeY: number = Math.min(d.v / 0.10, (1 - d.v) / 0.12, 1);
      // 当前节点地区周边微提亮
      let localBoost: number = 0;
      if (hasTarget) {
        const dxB: number = px - bx;
        const dyB: number = py - by;
        const distB: number = Math.sqrt(dxB * dxB + dyB * dyB);
        if (distB < 38) {
          localBoost = (1 - distB / 38) * (this.isConnected ? 0.36 : 0.24);
        }
      }

      const alpha: number = Math.min(0.85, (baseAlpha + localBoost) * edgeX * edgeY);
      if (alpha <= 0.01) {
        continue;
      }
      ctx.fillStyle = dotRgb.rgba(alpha);
      ctx.beginPath();
      ctx.arc(px, py, dotRadius + localBoost * 0.75, 0, Math.PI * 2);
      ctx.fill();
    }

    // 3. 全球网络微枢纽点（柔和点缀，非当前地区保持低调）
    const hubs: GeoRegionPoint[] = WorldMapData.ambientHubs();
    const accent: RgbTriple = this.accentRgb(this.themeRevision);
    for (let i: number = 0; i < hubs.length; i++) {
      const hub: GeoRegionPoint = hubs[i];
      if (hasTarget && hub.code === (region as GeoRegionPoint).code) {
        continue;
      }
      const hx: number = frame.x + hub.u * frame.width;
      const hy: number = frame.y + hub.v * frame.height;
      ctx.fillStyle = accent.rgba(dark ? 0.32 : 0.22);
      ctx.beginPath();
      ctx.arc(hx, hy, 2.0, 0, Math.PI * 2);
      ctx.fill();
    }

    // 4. 启动钮 → 当前节点地区的连接航线光弧（待命虚线，已连接实线渐变）
    if (hasTarget) {
      const mid: Point2D = this.computeArcMid(ox, oy, bx, by);
      const arcGrad = ctx.createLinearGradient(ox, oy, bx, by);
      arcGrad.addColorStop(0, accent.rgba(0.02));
      arcGrad.addColorStop(0.45, accent.rgba(this.isConnected ? (dark ? 0.42 : 0.34) : (dark ? 0.22 : 0.17)));
      arcGrad.addColorStop(1, accent.rgba(this.isConnected ? (dark ? 0.78 : 0.66) : (dark ? 0.44 : 0.36)));

      ctx.strokeStyle = arcGrad;
      ctx.lineWidth = this.isConnected ? 1.55 : 1.1;
      ctx.lineCap = 'round';
      if (this.isConnected) {
        ctx.beginPath();
        ctx.moveTo(ox, oy);
        ctx.quadraticCurveTo(mid.x, mid.y, bx, by);
        ctx.stroke();
      } else {
        // 避开 setLineDash 兼容性差异，按弧参数分 18 段绘制极细腻虚线弧
        const steps: number = 18;
        for (let s: number = 0; s < steps; s += 2) {
          const t0: number = s / steps;
          const t1: number = Math.min(1, (s + 1) / steps);
          const p0x: number = (1 - t0) * (1 - t0) * ox + 2 * (1 - t0) * t0 * mid.x + t0 * t0 * bx;
          const p0y: number = (1 - t0) * (1 - t0) * oy + 2 * (1 - t0) * t0 * mid.y + t0 * t0 * by;
          const p1x: number = (1 - t1) * (1 - t1) * ox + 2 * (1 - t1) * t1 * mid.x + t1 * t1 * bx;
          const p1y: number = (1 - t1) * (1 - t1) * oy + 2 * (1 - t1) * t1 * mid.y + t1 * t1 * by;
          ctx.beginPath();
          ctx.moveTo(p0x, p0y);
          ctx.lineTo(p1x, p1y);
          ctx.stroke();
        }
      }
    }
  }

  private beadLit(idx: number): boolean {
    if (idx === 0) {
      return this.bead1Lit;
    }
    if (idx === 1) {
      return this.bead2Lit;
    }
    return this.bead3Lit;
  }

  @Builder
  private ArcPulseBead(t: number, idx: number) {
    Circle({ width: 5, height: 5 })
      .fill(this.cyanRgbFor(this.themeRevision).rgba(0.95))
      .shadow({
        radius: 6,
        color: this.cyanRgbFor(this.themeRevision).rgba(0.75),
        offsetX: 0,
        offsetY: 0
      })
      .scale({ x: this.beadLit(idx) ? 1.25 : 0.55, y: this.beadLit(idx) ? 1.25 : 0.55 })
      .opacity(this.beadLit(idx) ? 0.92 : 0.14)
      .position({
        x: this.bezierPoint(t).x - 2.5,
        y: this.bezierPoint(t).y - 2.5
      })
  }

  @Builder
  private ActiveRegionBeacon() {
    // 双层同心雷达波纹 + 光晕 + 实心核 + 白高光
    Stack({ alignContent: Alignment.Center }) {
      Circle({ width: 32, height: 32 })
        .fill(Color.Transparent)
        .stroke(this.accentRgb(this.themeRevision).rgba(this.isConnected ? 0.65 : 0.42))
        .strokeWidth(1.3)
        .scale({
          x: 0.28 + this.ripple1Phase * (this.isConnected ? 1.15 : 0.85),
          y: 0.28 + this.ripple1Phase * (this.isConnected ? 1.15 : 0.85)
        })
        .opacity(Math.max(0, 1 - this.ripple1Phase))

      Circle({ width: 32, height: 32 })
        .fill(Color.Transparent)
        .stroke(this.accentRgb(this.themeRevision).rgba(this.isConnected ? 0.52 : 0.30))
        .strokeWidth(1.1)
        .scale({
          x: 0.28 + this.ripple2Phase * (this.isConnected ? 1.15 : 0.85),
          y: 0.28 + this.ripple2Phase * (this.isConnected ? 1.15 : 0.85)
        })
        .opacity(Math.max(0, 1 - this.ripple2Phase))

      Circle({ width: 16, height: 16 })
        .fill(this.accentRgb(this.themeRevision).rgba(this.isConnected ? 0.26 : 0.18))

      Circle({ width: 7, height: 7 })
        .fill(this.accentRgb(this.themeRevision).rgba(0.96))

      Circle({ width: 2.8, height: 2.8 })
        .fill('rgba(255, 255, 255, 0.94)')
    }
    .width(36)
    .height(36)
    .position({ x: this.beaconX - 18, y: this.beaconY - 18 })
  }

  @Builder
  private NativeGpuParticles() {
    // 1. 全域漂浮环境微尘（RECTANGLE 覆盖世界地图带）
    Particle({
      particles: [
        {
          emitter: {
            particle: {
              type: ParticleType.POINT,
              config: { radius: 2.1 },
              count: -1,
              lifetime: 5200,
              lifetimeRange: 1800
            },
            emitRate: this.isConnected ? 9 : 5,
            shape: ParticleEmitterShape.RECTANGLE,
            position: ['6%', '14%'],
            size: ['88%', '72%']
          },
          color: {
            range: [this.particleColorStart(), this.particleColorEnd()]
          },
          opacity: {
            range: [0.0, 0.0],
            updater: {
              type: ParticleUpdater.CURVE,
              config: [
                { from: 0.0, to: this.ambientPeakAlpha(), startMillis: 0, endMillis: 1400, curve: Curve.EaseOut },
                { from: this.ambientPeakAlpha(), to: this.ambientPeakAlpha() * 0.72, startMillis: 1400, endMillis: 3400, curve: Curve.Linear },
                { from: this.ambientPeakAlpha() * 0.72, to: 0.0, startMillis: 3400, endMillis: 5200, curve: Curve.EaseIn }
              ]
            }
          },
          scale: {
            range: [0.45, 1.15],
            updater: {
              type: ParticleUpdater.CURVE,
              config: [
                { from: 0.5, to: 1.0, startMillis: 0, endMillis: 1600, curve: Curve.EaseOut },
                { from: 1.0, to: 0.35, startMillis: 1600, endMillis: 5200, curve: Curve.EaseIn }
              ]
            }
          },
          velocity: {
            speed: this.isConnected ? [9, 19] : [5, 12],
            angle: [-112, -68]
          }
        }
      ]
    })
      .width('100%')
      .height('100%')

    // 2. 轨域环绕光粒（ANNULUS 贴着 CelestialPowerOrb 外轨轻柔逸散）
    Particle({
      particles: [
        {
          emitter: {
            particle: {
              type: ParticleType.POINT,
              config: { radius: 1.8 },
              count: -1,
              lifetime: 3000,
              lifetimeRange: 900
            },
            emitRate: this.isConnected ? 10 : 4,
            shape: ParticleEmitterShape.ANNULUS,
            annulusRegion: {
              center: { x: LengthMetrics.vp(this.centerX()), y: LengthMetrics.vp(this.centerY()) },
              innerRadius: LengthMetrics.vp(Math.max(36, Math.round(94 * this.orbDiameter / TunBoxGeometry.orbGlow))),
              outerRadius: LengthMetrics.vp(Math.max(48, Math.round(114 * this.orbDiameter / TunBoxGeometry.orbGlow))),
              startAngle: 0,
              endAngle: 360
            }
          },
          color: {
            range: [this.particleColorStart(), this.particleColorEnd()]
          },
          opacity: {
            range: [0.0, 0.0],
            updater: {
              type: ParticleUpdater.CURVE,
              config: [
                { from: 0.0, to: this.orbitalPeakAlpha(), startMillis: 0, endMillis: 700, curve: Curve.EaseOut },
                { from: this.orbitalPeakAlpha(), to: 0.0, startMillis: 700, endMillis: 3000, curve: Curve.EaseIn }
              ]
            }
          },
          scale: {
            range: [0.5, 1.1],
            updater: {
              type: ParticleUpdater.CURVE,
              config: [
                { from: 0.6, to: 1.05, startMillis: 0, endMillis: 800, curve: Curve.EaseOut },
                { from: 1.05, to: 0.3, startMillis: 800, endMillis: 3000, curve: Curve.EaseIn }
              ]
            }
          },
          velocity: {
            speed: this.isConnected ? [10, 22] : [4, 10],
            angle: [0, 360]
          }
        }
      ]
    })
      .width('100%')
      .height('100%')
  }

  build() {
    Stack({ alignContent: Alignment.TopStart }) {
      // 1. 静态点阵世界地图 + 航线光弧（Canvas 仅在状态变更时重绘一次）
      Canvas(this.mapCtx)
        .width('100%')
        .height('100%')
        .onReady((): void => {
          this.mapReady = true;
          this.syncBeaconPosition(false);
          this.redrawMap();
        })

      // 2. 原生 GPU 粒子层（仅在主页可见且前台时挂载，切页/退后台彻底零功耗）
      if (this.effectsActive && this.boxW > 0 && this.boxH > 0) {
        ForEach([this.particleKey()], (_k: string): void => {
          this.NativeGpuParticles()
        }, (k: string): string => k)
      }

      // 3. 已连接航线流光珠 + 当前节点地区脉冲信标（渲染线程插帧，零 JS 定时器）
      if (this.effectsActive && this.hasBeacon && this.boxW > 0 && this.boxH > 0) {
        if (this.isConnected) {
          this.ArcPulseBead(0.28, 0)
          this.ArcPulseBead(0.55, 1)
          this.ArcPulseBead(0.80, 2)
        }
        this.ActiveRegionBeacon()
      }
    }
    .width('100%')
    .height('100%')
    .clip(true)
    .hitTestBehavior(HitTestMode.None)
    .accessibilityLevel('no')
    .onAreaChange((_old: Area, cur: Area): void => {
      const w: number = Number(cur.width);
      const h: number = Number(cur.height);
      if (!Number.isNaN(w) && !Number.isNaN(h) && w > 0 && h > 0
        && (Math.abs(w - this.boxW) > 1 || Math.abs(h - this.boxH) > 1)) {
        this.boxW = w;
        this.boxH = h;
        this.syncBeaconPosition(false);
        this.redrawMap();
      }
    })
    .onVisibleAreaChange([0.05, 0.95], (isVisible: boolean): void => {
      this.areaVisible = isVisible;
      this.syncActivity();
    })
  }
}

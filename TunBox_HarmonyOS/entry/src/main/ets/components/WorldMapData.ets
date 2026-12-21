/**
 * 主页上半区点阵世界地图几何数据与节点地区映射 —— 纯数据 + 纯函数（无 @kit 依赖）。
 *
 * 坐标系：等距圆柱投影（Equirectangular），经度 [-168°, +180°] → u ∈ [0, 1]，
 * 纬度 [+72°, -54°] → v ∈ [0, 1]。
 * 首页把整张地图投影到启动按钮左侧，国家信标与地图共用归一化坐标。
 */

export class MapDot {
  readonly u: number;
  readonly v: number;

  constructor(u: number, v: number) {
    this.u = u;
    this.v = v;
  }
}

export class GeoRegionPoint {
  readonly code: string;
  readonly u: number;
  readonly v: number;

  constructor(code: string, u: number, v: number) {
    this.code = code;
    this.u = u;
    this.v = v;
  }
}

export class RgbTriple {
  readonly r: number;
  readonly g: number;
  readonly b: number;

  constructor(r: number, g: number, b: number) {
    this.r = r;
    this.g = g;
    this.b = b;
  }

  rgba(alpha: number): string {
    const clamped: number = alpha < 0 ? 0 : (alpha > 1 ? 1 : alpha);
    return `rgba(${this.r}, ${this.g}, ${this.b}, ${clamped.toFixed(3)})`;
  }

  mix(other: RgbTriple, t: number): RgbTriple {
    const k: number = t < 0 ? 0 : (t > 1 ? 1 : t);
    return new RgbTriple(
      Math.round(this.r + (other.r - this.r) * k),
      Math.round(this.g + (other.g - this.g) * k),
      Math.round(this.b + (other.b - this.b) * k)
    );
  }
}

class RegionSpec {
  readonly code: string;
  readonly lon: number;
  readonly lat: number;
  readonly keywords: string[];

  constructor(code: string, lon: number, lat: number, keywords: string[]) {
    this.code = code;
    this.lon = lon;
    this.lat = lat;
    this.keywords = keywords;
  }
}

const LON_MIN: number = -168;
const LON_SPAN: number = 348; // -168 .. +180
const LAT_MAX: number = 72;
const LAT_SPAN: number = 126; // +72 .. -54
const GRID_COLS: number = 76;
const GRID_ROWS: number = 34;

/** 简化但地理轮廓清晰的大陆多边形 [lon, lat] */
const CONTINENT_POLYGONS: number[][][] = [
  // 北美洲
  [[-166, 65], [-152, 70], [-130, 69], [-110, 67], [-94, 63], [-80, 62], [-65, 58], [-55, 51],
    [-66, 44], [-75, 38], [-81, 25], [-88, 21], [-97, 22], [-105, 19], [-90, 14], [-83, 9],
    [-79, 9], [-84, 15], [-96, 18], [-106, 23], [-115, 31], [-124, 41], [-132, 54], [-148, 60], [-162, 58]],
  // 格陵兰
  [[-54, 60], [-42, 60], [-24, 70], [-22, 78], [-48, 79], [-60, 72]],
  // 南美洲
  [[-78, 10], [-64, 10], [-50, 2], [-35, -6], [-39, -18], [-48, -28], [-58, -39], [-67, -54],
    [-74, -48], [-72, -28], [-81, -6]],
  // 英国与爱尔兰
  [[-8, 52], [-1, 51], [1, 54], [-4, 58], [-8, 56]],
  // 欧洲大陆与北欧
  [[-9, 37], [-9, 43], [-2, 48], [6, 53], [10, 58], [5, 62], [18, 70], [32, 70], [42, 66],
    [52, 65], [50, 50], [40, 46], [29, 41], [23, 37], [16, 40], [12, 44], [5, 43], [-1, 37]],
  // 非洲
  [[-17, 15], [-12, 28], [-5, 35], [10, 37], [25, 32], [33, 31], [43, 12], [51, 11],
    [41, -3], [35, -24], [25, -34], [18, -34], [12, -16], [9, 4], [-6, 5], [-15, 10]],
  // 马达加斯加
  [[44, -25], [48, -24], [50, -14], [46, -15]],
  // 亚欧大陆（中东 / 俄罗斯 / 印度 / 中国 / 东南亚）
  [[35, 36], [46, 42], [60, 55], [75, 68], [105, 73], [140, 70], [168, 66], [162, 56],
    [142, 54], [136, 44], [129, 35], [124, 38], [120, 34], [122, 25], [114, 22], [108, 16],
    [104, 2], [100, 6], [98, 16], [90, 22], [82, 16], [77, 8], [72, 20], [66, 25],
    [57, 25], [59, 21], [50, 14], [44, 13], [36, 27]],
  // 日本列岛
  [[130, 32], [136, 34], [141, 38], [145, 44], [141, 44], [138, 39], [132, 34]],
  // 台湾
  [[120, 22], [122, 25], [121, 25], [120, 23]],
  // 菲律宾
  [[120, 18], [126, 10], [124, 6], [119, 13]],
  // 印度尼西亚 / 马来群岛
  [[96, 5], [106, -6], [116, -8], [118, -2], [105, 1]],
  [[110, 1], [118, 5], [117, -3], [110, -3]],
  // 澳大利亚
  [[114, -22], [124, -16], [136, -12], [144, -14], [153, -26], [149, -37], [138, -35], [129, -32], [115, -34]],
  // 新西兰
  [[167, -46], [174, -41], [178, -36], [173, -36], [168, -44]]
];

const REGION_SPECS: RegionSpec[] = [
  new RegionSpec('HK', 114.2, 22.3, ['香港', 'hong kong', 'hongkong', '🇭🇰', 'hk']),
  new RegionSpec('TW', 121.5, 25.0, ['台湾', '台灣', '台北', 'taiwan', '🇹🇼', 'tw']),
  new RegionSpec('JP', 139.7, 35.7, ['日本', '东京', '大阪', 'japan', 'tokyo', 'osaka', '🇯🇵', 'jp']),
  new RegionSpec('SG', 103.8, 1.35, ['新加坡', '狮城', 'singapore', '🇸🇬', 'sg']),
  new RegionSpec('KR', 127.0, 37.6, ['韩国', '韓國', '首尔', 'korea', 'seoul', '🇰🇷', 'kr']),
  new RegionSpec('US', -118.2, 34.0, ['美国', '美國', '洛杉矶', '硅谷', '圣何塞', '西雅图', '纽约', 'united states', 'usa', '🇺🇸', 'us']),
  new RegionSpec('GB', -0.1, 51.5, ['英国', '英國', '伦敦', 'united kingdom', 'london', '🇬🇧', 'uk', 'gb']),
  new RegionSpec('DE', 8.7, 50.1, ['德国', '德國', '法兰克福', 'germany', 'frankfurt', '🇩🇪', 'de']),
  new RegionSpec('FR', 2.35, 48.85, ['法国', '法國', '巴黎', 'france', 'paris', '🇫🇷', 'fr']),
  new RegionSpec('NL', 4.9, 52.37, ['荷兰', '荷蘭', '阿姆斯特丹', 'netherlands', 'amsterdam', '🇳🇱', 'nl']),
  new RegionSpec('CA', -79.4, 43.65, ['加拿大', '多伦多', '温哥华', 'canada', '🇨🇦', 'ca']),
  new RegionSpec('AU', 151.2, -33.9, ['澳大利亚', '澳洲', '悉尼', 'australia', 'sydney', '🇦🇺', 'au']),
  new RegionSpec('MY', 101.7, 3.14, ['马来西亚', '吉隆坡', 'malaysia', '🇲🇾', 'my']),
  new RegionSpec('TH', 100.5, 13.75, ['泰国', '曼谷', 'thailand', '🇹🇭', 'th']),
  new RegionSpec('VN', 106.7, 10.8, ['越南', '胡志明', 'vietnam', '🇻🇳', 'vn']),
  new RegionSpec('PH', 121.0, 14.6, ['菲律宾', '马尼拉', 'philippines', '🇵🇭', 'ph']),
  new RegionSpec('IN', 72.88, 19.08, ['印度', '孟买', 'india', 'mumbai', '🇮🇳', 'in']),
  new RegionSpec('RU', 37.6, 55.75, ['俄罗斯', '莫斯科', 'russia', '🇷🇺', 'ru']),
  new RegionSpec('TR', 28.98, 41.0, ['土耳其', '伊斯坦布尔', 'turkey', '🇹🇷', 'tr']),
  new RegionSpec('CH', 8.54, 47.37, ['瑞士', '苏黎世', 'switzerland', '🇨🇭', 'ch']),
  new RegionSpec('SE', 18.07, 59.33, ['瑞典', '斯德哥尔摩', 'sweden', '🇸🇪', 'se']),
  new RegionSpec('IT', 12.5, 41.9, ['意大利', '米兰', 'italy', '🇮🇹', 'it']),
  new RegionSpec('ES', -3.7, 40.4, ['西班牙', '马德里', 'spain', '🇪🇸', 'es']),
  new RegionSpec('BR', -46.63, -23.55, ['巴西', '圣保罗', 'brazil', '🇧🇷', 'br']),
  new RegionSpec('AR', -58.38, -34.6, ['阿根廷', 'argentina', '🇦🇷', 'ar']),
  new RegionSpec('AE', 55.27, 25.2, ['阿联酋', '迪拜', 'dubai', '🇦🇪', 'ae']),
  new RegionSpec('ID', 106.85, -6.2, ['印尼', '印度尼西亚', '雅加达', 'indonesia', '🇮🇩', 'id']),
  new RegionSpec('CN', 116.4, 39.9, ['中国', '中國', '大陆', 'china', '🇨🇳', 'cn'])
];

function pointInPolygon(x: number, y: number, poly: number[][]): boolean {
  let inside: boolean = false;
  let j: number = poly.length - 1;
  for (let i: number = 0; i < poly.length; i++) {
    const xi: number = poly[i][0];
    const yi: number = poly[i][1];
    const xj: number = poly[j][0];
    const yj: number = poly[j][1];
    const intersects: boolean = ((yi > y) !== (yj > y))
      && (x < (xj - xi) * (y - yi) / (yj - yi + 1e-9) + xi);
    if (intersects) {
      inside = !inside;
    }
    j = i;
  }
  return inside;
}

function projectLonLat(code: string, lon: number, lat: number): GeoRegionPoint {
  const u: number = Math.max(0.03, Math.min(0.97, (lon - LON_MIN) / LON_SPAN));
  const v: number = Math.max(0.06, Math.min(0.94, (LAT_MAX - lat) / LAT_SPAN));
  return new GeoRegionPoint(code, u, v);
}

export class WorldMapData {
  private static cachedDots: MapDot[] | null = null;
  private static cachedHubs: GeoRegionPoint[] | null = null;

  /** 点阵陆地采样点（惰性生成一次后常驻内存） */
  static dots(): MapDot[] {
    if (WorldMapData.cachedDots !== null) {
      return WorldMapData.cachedDots;
    }
    const list: MapDot[] = [];
    for (let r: number = 0; r < GRID_ROWS; r++) {
      const v: number = r / (GRID_ROWS - 1);
      const lat: number = LAT_MAX - v * LAT_SPAN;
      for (let c: number = 0; c < GRID_COLS; c++) {
        const u: number = c / (GRID_COLS - 1);
        const lon: number = LON_MIN + u * LON_SPAN;
        let hit: boolean = false;
        for (let p: number = 0; p < CONTINENT_POLYGONS.length; p++) {
          if (pointInPolygon(lon, lat, CONTINENT_POLYGONS[p])) {
            hit = true;
            break;
          }
        }
        if (hit) {
          list.push(new MapDot(u, v));
        }
      }
    }
    WorldMapData.cachedDots = list;
    return list;
  }

  /** 全球关键网络枢纽微点（用于无具体国家匹配时提供微弱空间参照） */
  static ambientHubs(): GeoRegionPoint[] {
    if (WorldMapData.cachedHubs !== null) {
      return WorldMapData.cachedHubs;
    }
    const codes: string[] = ['HK', 'JP', 'SG', 'US', 'DE', 'GB'];
    const hubs: GeoRegionPoint[] = [];
    for (let i: number = 0; i < codes.length; i++) {
      const found: GeoRegionPoint | null = WorldMapData.byCode(codes[i]);
      if (found !== null) {
        hubs.push(found);
      }
    }
    WorldMapData.cachedHubs = hubs;
    return hubs;
  }

  static byCode(code: string): GeoRegionPoint | null {
    const upper: string = code.trim().toUpperCase();
    if (upper.length === 0) {
      return null;
    }
    for (let i: number = 0; i < REGION_SPECS.length; i++) {
      const spec: RegionSpec = REGION_SPECS[i];
      if (spec.code === upper) {
        return projectLonLat(spec.code, spec.lon, spec.lat);
      }
    }
    return null;
  }

  /**
   * 解析当前应点亮的地区坐标：
   *  1. 已连接且拿到真实出口国家码（exitCountryCode）时优先用出口国；
   *  2. 否则按节点名关键词识别（兼容中文/英文/旗帜 Emoji/常见 2 字母代码）。
   */
  static resolveRegion(exitCountryCode: string, nodeName: string): GeoRegionPoint | null {
    const fromExit: GeoRegionPoint | null = WorldMapData.byCode(exitCountryCode);
    if (fromExit !== null) {
      return fromExit;
    }
    const lower: string = nodeName.toLowerCase();
    if (lower.length === 0) {
      return null;
    }
    // 第一轮：优先匹配多字符非两字母关键词（中文、完整国名、城市名、旗帜），避免 "us" 误命中 "plus"
    for (let i: number = 0; i < REGION_SPECS.length; i++) {
      const spec: RegionSpec = REGION_SPECS[i];
      for (let k: number = 0; k < spec.keywords.length; k++) {
        const kw: string = spec.keywords[k];
        if (kw.length > 2 && lower.includes(kw)) {
          return projectLonLat(spec.code, spec.lon, spec.lat);
        }
        // 非 ASCII 的 2 字中文（如「香港」「日本」「美国」）直接包含匹配
        if (kw.length === 2 && kw.charCodeAt(0) > 127 && lower.includes(kw)) {
          return projectLonLat(spec.code, spec.lon, spec.lat);
        }
      }
    }
    // 第二轮：2 字母 ASCII 国家码按词边界匹配（如 "HK-01" / "[US]" / "JP 02"）
    for (let i: number = 0; i < REGION_SPECS.length; i++) {
      const spec: RegionSpec = REGION_SPECS[i];
      for (let k: number = 0; k < spec.keywords.length; k++) {
        const kw: string = spec.keywords[k];
        if (kw.length === 2 && kw.charCodeAt(0) <= 127 && WorldMapData.hasAsciiToken(lower, kw)) {
          return projectLonLat(spec.code, spec.lon, spec.lat);
        }
      }
    }
    return null;
  }

  private static hasAsciiToken(text: string, token: string): boolean {
    let idx: number = text.indexOf(token);
    while (idx >= 0) {
      const prevOk: boolean = idx === 0 || !WorldMapData.isAsciiLetter(text.charCodeAt(idx - 1));
      const nextPos: number = idx + token.length;
      const nextOk: boolean = nextPos >= text.length || !WorldMapData.isAsciiLetter(text.charCodeAt(nextPos));
      if (prevOk && nextOk) {
        return true;
      }
      idx = text.indexOf(token, idx + 1);
    }
    return false;
  }

  private static isAsciiLetter(code: number): boolean {
    return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
  }

  /** 解析 #RRGGBB 为 RGB 三元组（解析失败回落品牌蓝） */
  static parseHexRgb(hex: string, fallbackR: number = 10, fallbackG: number = 89, fallbackB: number = 247): RgbTriple {
    const clean: string = hex.trim();
    if (clean.length === 7 && clean.charAt(0) === '#') {
      const r: number = parseInt(clean.substring(1, 3), 16);
      const g: number = parseInt(clean.substring(3, 5), 16);
      const b: number = parseInt(clean.substring(5, 7), 16);
      if (!Number.isNaN(r) && !Number.isNaN(g) && !Number.isNaN(b)) {
        return new RgbTriple(r, g, b);
      }
    }
    return new RgbTriple(fallbackR, fallbackG, fallbackB);
  }
}

/**
 * 出口探测与归属查询分开：先显示已确认的 IP，再按同一地址补齐缺失字段。
 * 连接态所有请求固定使用本次会话的代理端口，切换会话后丢弃旧结果。
 */
import { http } from '@kit.NetworkKit';
import { AppProxyRoute } from './AppProxyRoute';
import { util } from '@kit.ArkTS';
import { PublicIpInfo } from '../models/PublicIpInfo';
import { AppLogger } from '../utils/AppLogger';

const TAG = 'PublicIp';

/** 单次请求预算：连接 5s / 读 8s（0.3.3 口径，未改）。 */
const CONNECT_TIMEOUT_MS = 5000;
const READ_TIMEOUT_MS = 8000;
const META_CONNECT_TIMEOUT_MS = 2500;
const META_READ_TIMEOUT_MS = 3500;
/** 响应体上限：正常应答 <1KB，超过即视为异常（防解析大对象）。 */
const MAX_RESPONSE_BYTES = 64 * 1024;
/** 网络类失败（超时/断连）的重试间隔；`status=fail` 不重试（见文件头）。 */
const RETRY_DELAY_MS = 400;
/**
 * 出口查询结果缓存：Smart 按站点选路，同一次会话内主页/数据页查询同一个
 * 端点（ip-api.com），连续各查一次会各拿到不同节点的出口，表现为
 * 「主页 A、数据页 B」。TTL 内复用同一答案；会话变更时自然失效。
 */
const EXIT_CACHE_TTL_MS = 4000;
export interface ExitIpv6Query {
  key: string;
  query: () => Promise<string>;
}

class ExitIpCache {
  private key: string = '';
  private revision: number = -1;
  private proxied: boolean = false;
  private expiresAt: number = 0;
  private info: PublicIpInfo = PublicIpInfo.empty();

  hit(revision: number, proxied: boolean, now: number, key: string): PublicIpInfo | null {
    if (revision !== this.revision || proxied !== this.proxied || key !== this.key || now >= this.expiresAt) {
      return null;
    }
    return this.info;
  }

  store(revision: number, proxied: boolean, now: number, info: PublicIpInfo, key: string): void {
    this.key = key;
    this.revision = revision;
    this.proxied = proxied;
    this.expiresAt = now + EXIT_CACHE_TTL_MS;
    this.info = info;
  }
}

/** 查询结果类别：只用于日志与 UI 文案，不参与逻辑判断。 */
export enum IpQueryOutcome {
  OK = 'ok',
  /** ip-api 明确拒绝（限流 / 内网地址 / 保留地址 / 无效查询） */
  REJECTED = 'rejected',
  /** 网络层失败（超时、DNS、连接被拒） */
  NETWORK = 'network',
  /** HTTP 非 200 */
  HTTP = 'http',
  /** 200 但响应体无法解析 */
  MALFORMED = 'malformed'
}

/** 一次查询的完整结果（内部用；对外仍是 PublicIpInfo，保持调用方零改动）。 */
class IpQueryResult {
  proxyPort: number = 0;
  info: PublicIpInfo = PublicIpInfo.empty();
  outcome: IpQueryOutcome = IpQueryOutcome.NETWORK;
  /** 端点标识（ip-api / ipify），用于日志。 */
  endpoint: string = '';
  /** ip-api 的 status 字段（ok / fail）；ipify 无此字段，留空。 */
  status: string = '';
  /** ip-api 失败时的 message（已脱敏，仅取前 80 字符）。 */
  message: string = '';
  elapsedMs: number = 0;
}

export interface CountryDef {
  code: string;
  nameZh: string;
  flagEmoji: string;
  keywords: string[];
}

/** 国家关键词表（与 upstream node_country_policy 的识别词一致的核心子集） */
export const COUNTRY_TABLE: CountryDef[] = [
  { code: 'HK', nameZh: '香港', flagEmoji: '🇭🇰', keywords: ['香港', 'hong kong', 'hongkong', 'hk'] },
  { code: 'TW', nameZh: '台湾', flagEmoji: '🇹🇼', keywords: ['台湾', '台灣', 'taiwan', 'tw'] },
  { code: 'JP', nameZh: '日本', flagEmoji: '🇯🇵', keywords: ['日本', 'japan', 'jp'] },
  { code: 'SG', nameZh: '新加坡', flagEmoji: '🇸🇬', keywords: ['新加坡', '狮城', 'singapore', 'sg'] },
  { code: 'US', nameZh: '美国', flagEmoji: '🇺🇸', keywords: ['美国', '美國', 'united states', 'usa', 'us'] },
  { code: 'KR', nameZh: '韩国', flagEmoji: '🇰🇷', keywords: ['韩国', '韓國', 'korea', 'kr'] },
  { code: 'DE', nameZh: '德国', flagEmoji: '🇩🇪', keywords: ['德国', '德國', 'germany', 'de'] },
  { code: 'GB', nameZh: '英国', flagEmoji: '🇬🇧', keywords: ['英国', '英國', 'united kingdom', 'uk', 'gb'] },
  { code: 'MY', nameZh: '马来西亚', flagEmoji: '🇲🇾', keywords: ['马来西亚', 'malaysia', 'my'] },
  { code: 'TH', nameZh: '泰国', flagEmoji: '🇹🇭', keywords: ['泰国', 'thailand', 'th'] },
  { code: 'VN', nameZh: '越南', flagEmoji: '🇻🇳', keywords: ['越南', 'vietnam', 'vn'] },
  { code: 'PH', nameZh: '菲律宾', flagEmoji: '🇵🇭', keywords: ['菲律宾', 'philippines', 'ph'] }
];

export class NodeCountryPolicy {
  /** 从节点名识别国家（小写包含匹配，与 upstream 顺序一致：先匹配中文关键词再英文） */
  static detect(nodeName: string): CountryDef {
    const lower = nodeName.toLowerCase();
    for (const c of COUNTRY_TABLE) {
      for (const k of c.keywords) {
        if (lower.includes(k)) {
          return c;
        }
      }
    }
    return { code: 'XX', nameZh: '其他', flagEmoji: '🌐', keywords: [] };
  }

  /** 展示名规整（对应 node_display_policy.dart）：去协议前缀/线路数字之外的冗余 */
  static displayName(nodeName: string): string {
    return nodeName.replace(/^(ssr?|ss|vmess|trojan)\s*[:|]\s*/i, '').trim();
  }

  /** 排序：按国家表顺序，再按名称（对应 upstream 节点排序） */
  static compare(a: string, b: string): number {
    const ca = COUNTRY_TABLE.findIndex((c) => c.code === NodeCountryPolicy.detect(a).code);
    const cb = COUNTRY_TABLE.findIndex((c) => c.code === NodeCountryPolicy.detect(b).code);
    if (ca !== cb) {
      return ca - cb;
    }
    return a.localeCompare(b);
  }
}

export class PublicIpService {
  /** 会话内出口查询缓存（TTL 见 EXIT_CACHE_TTL_MS）。 */
  private static readonly cache: ExitIpCache = new ExitIpCache();
  /**
   * 查询当前出口公网 IP。
   *
   * @param trigger 触发来源（只用于日志定位：home-bootstrap / after-connect / retry …）
   */
  static async query(trigger: string = 'unknown', requireProxy: boolean = true,
    isCurrent: () => boolean = (): boolean => true, ipv6?: ExitIpv6Query,
    onIp?: (address: string) => void): Promise<PublicIpInfo> {
    const revision = AppProxyRoute.revision();
    const port = requireProxy ? AppProxyRoute.activePort() : 0;
    const key = requireProxy ? (ipv6?.key ?? '') : '';
    const current = (): boolean => isCurrent() && revision === AppProxyRoute.revision();
    if (!current()) { return PublicIpInfo.empty(); }
    // 只缓存「经隧道」的出口查询：直连（未连接）结果不是出口，缓存它只会掩盖会话切换。
    const cached: PublicIpInfo | null = requireProxy
      ? PublicIpService.cache.hit(revision, true, Date.now(), key) : null;
    if (cached !== null) { return cached; }
    if (requireProxy && (port <= 0 || !await AppProxyRoute.waitUntilReady(1500))) {
      AppLogger.warn(TAG, `ip query deferred: trigger=${trigger} proxy channel not ready`);
      return PublicIpInfo.empty();
    }
    if (!current()) { return PublicIpInfo.empty(); }
    if (requireProxy && ipv6 !== undefined) {
      const started = Date.now();
      const address = (await ipv6.query()).trim();
      if (!current()) { return PublicIpInfo.empty(); }
      const found = PublicIpService.normalizeIpv6(address).length > 0;
      AppLogger.info(TAG, `exit IPv6 probe: trigger=${trigger} found=${found} elapsed=${Date.now() - started}ms`);
      if (found) {
        const info = PublicIpInfo.empty();
        info.ip = address;
        info.queryTime = Date.now();
        onIp?.(address);
        const enriched = await PublicIpService.enrich(trigger, port, info, current, true);
        if (!current()) { return PublicIpInfo.empty(); }
        PublicIpService.cache.store(revision, true, Date.now(), enriched, key);
        return enriched;
      }
    }

    const first = await PublicIpService.queryPrimary(trigger, port);
    if (!current()) { return PublicIpInfo.empty(); }
    let result = first;
    // 明确拒绝（例如限流）不重试。
    if (first.outcome === IpQueryOutcome.NETWORK) {
      await PublicIpService.delay(RETRY_DELAY_MS);
      if (!current()) { return PublicIpInfo.empty(); }
      result = await PublicIpService.queryPrimary(`${trigger}/retry`, port);
      if (!current()) { return PublicIpInfo.empty(); }
    }
    if (result.info.ip.length === 0) {
      result = await PublicIpService.queryFallback(trigger, port);
      if (!current()) { return PublicIpInfo.empty(); }
    }
    if (result.info.ip.length === 0) {
      AppLogger.warn(TAG, `ip query exhausted: trigger=${trigger} primary=${first.outcome} fallback=${result.outcome}`);
      return PublicIpInfo.empty();
    }
    if (!requireProxy) { return result.info; }
    onIp?.(result.info.ip);
    const info = await PublicIpService.enrich(trigger, port, result.info, current, false);
    if (!current()) { return PublicIpInfo.empty(); }
    PublicIpService.cache.store(revision, true, Date.now(), info, key);
    return info;
  }

  /** 查归属失败不等于出口失效。只合并同一 IP 的结果，不覆盖已有字段。 */
  private static async enrich(trigger: string, port: number, info: PublicIpInfo,
    current: () => boolean, tryLegacy: boolean): Promise<PublicIpInfo> {
    if (!current() || PublicIpService.hasFullMetadata(info)) { return info; }
    const meta = await PublicIpService.queryMetadata(`${trigger}/meta`, port, info.ip);
    if (!current()) { return info; }
    PublicIpService.mergeMetadata(info, meta.info);
    // IPv6 已由内核确认，之前没有查过 ip-api；仅在 HTTPS 来源不完整时使用旧来源。
    if (tryLegacy && !PublicIpService.hasFullMetadata(info)) {
      const legacy = await PublicIpService.queryPrimary(`${trigger}/ipv6-meta`, port, info.ip);
      if (current()) { PublicIpService.mergeMetadata(info, legacy.info); }
    }
    return info;
  }

  private static hasFullMetadata(info: PublicIpInfo): boolean {
    return info.country.length > 0 && info.countryCode.length > 0 && info.city.length > 0
      && info.isp.length > 0 && info.asn.length > 0 && info.timezone.length > 0;
  }

  private static mergeMetadata(info: PublicIpInfo, meta: PublicIpInfo): void {
    if (!PublicIpService.sameIp(info.ip, meta.ip)) { return; }
    const sameRegion = info.countryCode.length === 0 || meta.countryCode.length === 0
      || info.countryCode === meta.countryCode;
    if (sameRegion) {
      if (info.country.length === 0) { info.country = meta.country; }
      if (info.countryCode.length === 0) { info.countryCode = meta.countryCode; }
      if (info.city.length === 0) { info.city = meta.city; }
      if (info.timezone.length === 0) { info.timezone = meta.timezone; }
    }
    if (info.isp.length === 0) { info.isp = meta.isp; }
    if (info.asn.length === 0) { info.asn = meta.asn; }
  }

  private static async queryMetadata(trigger: string, proxyPort: number, targetIp: string): Promise<IpQueryResult> {
    const result = new IpQueryResult();
    result.proxyPort = proxyPort;
    result.endpoint = 'ipwho.is';
    const started = Date.now();
    const req = http.createHttp();
    try {
      const resp = await req.request(
        `https://ipwho.is/${encodeURIComponent(targetIp)}?fields=success,ip,country,country_code,city,connection,timezone`, {
          method: http.RequestMethod.GET,
          connectTimeout: META_CONNECT_TIMEOUT_MS,
          readTimeout: META_READ_TIMEOUT_MS,
          usingCache: false,
          usingProxy: PublicIpService.proxyOption(proxyPort)
        });
      if (resp.responseCode !== 200) {
        result.outcome = IpQueryOutcome.HTTP;
        return result;
      }
      let json: Record<string, Object>;
      try {
        json = JSON.parse(PublicIpService.bodyText(resp.result)) as Record<string, Object>;
      } catch (_e) {
        result.outcome = IpQueryOutcome.MALFORMED;
        return result;
      }
      if (json === null || json['success'] !== true) {
        result.outcome = IpQueryOutcome.REJECTED;
        return result;
      }
      const ip = PublicIpService.field(json, 'ip');
      if (!PublicIpService.sameIp(targetIp, ip)) {
        result.outcome = IpQueryOutcome.MALFORMED;
        return result;
      }
      result.info.ip = ip;
      result.info.country = PublicIpService.field(json, 'country');
      result.info.countryCode = PublicIpService.field(json, 'country_code').toUpperCase();
      result.info.city = PublicIpService.field(json, 'city');
      const connection = json['connection'] as Record<string, Object> | undefined;
      if (connection !== undefined && connection !== null) {
        result.info.isp = PublicIpService.field(connection, 'isp');
        const asn = connection['asn'];
        if (typeof asn === 'number' && Number.isInteger(asn) && asn > 0) {
          const org = PublicIpService.field(connection, 'org');
          result.info.asn = org.length > 0 ? `AS${asn} ${org}` : `AS${asn}`;
        }
      }
      const timezone = json['timezone'] as Record<string, Object> | undefined;
      if (timezone !== undefined && timezone !== null) {
        result.info.timezone = PublicIpService.field(timezone, 'id');
      }
      result.outcome = IpQueryOutcome.OK;
      return result;
    } catch (_e) {
      return result;
    } finally {
      result.elapsedMs = Date.now() - started;
      PublicIpService.log(trigger, result, PublicIpService.hasFullMetadata(result.info) ? 'metadata=full' : 'metadata=incomplete');
      req.destroy();
    }
  }

  private static field(json: Record<string, Object>, key: string): string {
    return typeof json[key] === 'string' ? (json[key] as string).trim() : '';
  }

  /** 主端点：ip-api（免费版仅 HTTP）。带地址时只查该地址的归属。 */
  private static async queryPrimary(trigger: string, proxyPort: number, targetIp: string = ''): Promise<IpQueryResult> {
    const result = new IpQueryResult();
    result.proxyPort = proxyPort;
    result.endpoint = 'ip-api';
    const t0 = Date.now();
    const req = http.createHttp();
    const targetPath = targetIp.length > 0 ? encodeURIComponent(targetIp) : '';
    try {
      const resp = await req.request(`http://ip-api.com/json/${targetPath}?fields=status,message,query,country,countryCode,city,isp,as,timezone`, {
        method: http.RequestMethod.GET,
        connectTimeout: targetIp.length > 0 ? META_CONNECT_TIMEOUT_MS : CONNECT_TIMEOUT_MS,
        readTimeout: targetIp.length > 0 ? META_READ_TIMEOUT_MS : READ_TIMEOUT_MS,
        usingCache: false,
        // 出口 IP 必须经由隧道查询，否则拿到的是本机物理出口（或直接失败）
        usingProxy: PublicIpService.proxyOption(proxyPort)
      });
      result.elapsedMs = Date.now() - t0;
      if (resp.responseCode !== 200) {
        result.outcome = IpQueryOutcome.HTTP;
        PublicIpService.log(trigger, result, `http=${resp.responseCode}`);
        return result;
      }
      const body = PublicIpService.bodyText(resp.result);
      if (body.length === 0) {
        result.outcome = IpQueryOutcome.MALFORMED;
        PublicIpService.log(trigger, result, 'empty body');
        return result;
      }
      let json: Record<string, Object>;
      try {
        json = JSON.parse(body) as Record<string, Object>;
      } catch (parseError) {
        result.outcome = IpQueryOutcome.MALFORMED;
        PublicIpService.log(trigger, result, 'json parse failed');
        return result;
      }
      const status = typeof json['status'] === 'string' ? json['status'] as string : '';
      result.status = status;
      const message = typeof json['message'] === 'string' ? json['message'] as string : '';
      result.message = message.length > 80 ? message.substring(0, 80) : message;
      // 免费版限流 / 内网 / 保留地址 / 非法查询：HTTP 200 但 status=fail
      if (status === 'fail') {
        result.outcome = IpQueryOutcome.REJECTED;
        PublicIpService.log(trigger, result, `status=fail msg=${result.message}`);
        return result;
      }
      const ip = typeof json['query'] === 'string' ? (json['query'] as string).trim() : '';
      if (!PublicIpService.isPlausibleIp(ip)) {
        result.outcome = IpQueryOutcome.MALFORMED;
        PublicIpService.log(trigger, result, 'no plausible ip in payload');
        return result;
      }
      result.info.ip = ip;
      result.info.country = PublicIpService.field(json, 'country');
      result.info.countryCode = PublicIpService.field(json, 'countryCode').toUpperCase();
      result.info.city = PublicIpService.field(json, 'city');
      result.info.isp = PublicIpService.field(json, 'isp');
      // 数据页「出口 IP」卡片需要 ASN 与时区（对齐 ClashPlus _IpInfoContent 的四行信息）
      result.info.asn = PublicIpService.field(json, 'as');
      result.info.timezone = PublicIpService.field(json, 'timezone');
      result.info.queryTime = Date.now();
      result.outcome = IpQueryOutcome.OK;
      PublicIpService.log(trigger, result,
        PublicIpService.hasFullMetadata(result.info) ? 'metadata=full' : 'metadata=incomplete');
      return result;
    } catch (e) {
      result.elapsedMs = Date.now() - t0;
      result.outcome = IpQueryOutcome.NETWORK;
      PublicIpService.log(trigger, result, `error=${AppLogger.errText(e)}`);
      return result;
    } finally {
      req.destroy();
    }
  }

  /** 备用端点：ipify（HTTPS，只返回 IP）。与桌面卡片同源，已在真机长期可用。 */
  private static async queryFallback(trigger: string, proxyPort: number): Promise<IpQueryResult> {
    const result = new IpQueryResult();
    result.proxyPort = proxyPort;
    result.endpoint = 'ipify';
    const t0 = Date.now();
    const req = http.createHttp();
    try {
      const resp = await req.request('https://api64.ipify.org?format=json', {
        method: http.RequestMethod.GET,
        connectTimeout: CONNECT_TIMEOUT_MS,
        readTimeout: READ_TIMEOUT_MS,
        usingCache: false,
        // 出口 IP 必须经由隧道查询，否则拿到的是本机物理出口（或直接失败）
        usingProxy: PublicIpService.proxyOption(proxyPort)
      });
      result.elapsedMs = Date.now() - t0;
      if (resp.responseCode !== 200) {
        result.outcome = IpQueryOutcome.HTTP;
        PublicIpService.log(trigger, result, `http=${resp.responseCode}`);
        return result;
      }
      const body = PublicIpService.bodyText(resp.result);
      if (body.length === 0) {
        result.outcome = IpQueryOutcome.MALFORMED;
        PublicIpService.log(trigger, result, 'empty body');
        return result;
      }
      let json: Record<string, Object>;
      try {
        json = JSON.parse(body) as Record<string, Object>;
      } catch (parseError) {
        result.outcome = IpQueryOutcome.MALFORMED;
        PublicIpService.log(trigger, result, 'json parse failed');
        return result;
      }
      const ip = typeof json['ip'] === 'string' ? (json['ip'] as string).trim() : '';
      if (!PublicIpService.isPlausibleIp(ip)) {
        result.outcome = IpQueryOutcome.MALFORMED;
        PublicIpService.log(trigger, result, 'no plausible ip in payload');
        return result;
      }
      result.info.ip = ip;
      result.info.queryTime = Date.now();
      result.outcome = IpQueryOutcome.OK;
      PublicIpService.log(trigger, result, '');
      return result;
    } catch (e) {
      result.elapsedMs = Date.now() - t0;
      result.outcome = IpQueryOutcome.NETWORK;
      PublicIpService.log(trigger, result, `error=${AppLogger.errText(e)}`);
      return result;
    } finally {
      req.destroy();
    }
  }

  /** 响应体转字符串（string / ArrayBuffer 两种返回形态都处理，超限返回空）。 */
  private static bodyText(raw: Object | string | ArrayBuffer): string {
    if (typeof raw === 'string') {
      const encoded = util.TextEncoder.create('utf-8').encodeInto(raw);
      return encoded.length > MAX_RESPONSE_BYTES ? '' : raw;
    }
    if (raw instanceof ArrayBuffer) {
      return raw.byteLength > MAX_RESPONSE_BYTES
        ? '' : util.TextDecoder.create('utf-8').decodeToString(new Uint8Array(raw));
    }
    return '';
  }

  /** IP 字面量粗校验（IPv4/IPv6 字符集；不做严格语义校验，交给服务端）。 */
  private static isPlausibleIp(value: string): boolean {
    if (value.length < 3 || value.length > 45) {
      return false;
    }
    return /^[0-9a-fA-F:.]+$/.test(value);
  }

  /** 展开 IPv6 为 8 组 4 位小写十六进制；非纯 IPv6 字面量返回空串。 */
  private static normalizeIpv6(ip: string): string {
    const lower = ip.trim().toLowerCase();
    if (!lower.includes(':') || lower.includes('.')) {
      return '';
    }
    const parts = lower.split('::');
    if (parts.length > 2) {
      return '';
    }
    const left = parts[0].length > 0 ? parts[0].split(':') : [];
    const right = parts.length === 2 && parts[1].length > 0 ? parts[1].split(':') : [];
    const groups: string[] = [];
    if (parts.length === 1) {
      if (left.length !== 8) { return ''; }
      for (let i = 0; i < left.length; i++) { groups.push(left[i]); }
    } else {
      const missing = 8 - left.length - right.length;
      if (missing < 1) { return ''; }
      for (let i = 0; i < left.length; i++) { groups.push(left[i]); }
      for (let i = 0; i < missing; i++) { groups.push('0'); }
      for (let i = 0; i < right.length; i++) { groups.push(right[i]); }
    }
    const out: string[] = [];
    for (let i = 0; i < groups.length; i++) {
      const g = groups[i];
      if (g.length === 0 || g.length > 4 || !/^[0-9a-f]+$/.test(g)) {
        return '';
      }
      out.push(g.padStart(4, '0'));
    }
    return out.join(':');
  }

  private static sameIp(a: string, b: string): boolean {
    if (!a.includes(':')) { return a.length > 0 && a === b; }
    const na = PublicIpService.normalizeIpv6(a);
    return na.length > 0 && na === PublicIpService.normalizeIpv6(b);
  }

  /**
   * 记一行可定案的日志。**刻意不打印 IP 本身**（AppLogger 的 LogRedactor 也会把它
   * 打成 <ip>，这里不依赖那层，直接不写），只记录端点/耗时/结果类别/失败原因。
   */
  private static log(trigger: string, result: IpQueryResult, detail: string): void {
    const tail = detail.length > 0 ? ` ${detail}` : '';
    const line = `ip query: trigger=${trigger} endpoint=${result.endpoint} `
      + `outcome=${result.outcome} elapsed=${result.elapsedMs}ms `
      + `route=${result.proxyPort > 0 ? 'proxy:' + result.proxyPort : 'direct'}${tail}`;
    if (result.outcome === IpQueryOutcome.OK) {
      AppLogger.info(TAG, line);
    } else {
      AppLogger.warn(TAG, line);
    }
  }

  /** 每次查询固定路由，重试/备用端点也不能随全局状态变化退回直连。 */
  private static proxyOption(port: number): boolean | http.HttpProxy {
    if (port <= 0) { return false; }
    return { host: '127.0.0.1', port: port, exclusionList: [] };
  }

  private static delay(ms: number): Promise<void> {
    return new Promise<void>((resolve) => setTimeout(() => resolve(), ms));
  }
}

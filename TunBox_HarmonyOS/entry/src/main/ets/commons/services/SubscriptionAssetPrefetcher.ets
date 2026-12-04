/**
 * 订阅资产按需预下载器（适配 Meow + Paws 架构）。
 *
 * 按订阅配置实际声明的内容决定准备范围：
 *  1. Meow GEO 资产（meow_native.rs 自动挂接 geoip.metadb 与 geosite.dat）：
 *     - 优先通过 GeoDataInstaller.ensure() 离线解压 HAP 内置的 geoip.metadb / geosite.dat；
 *     - 缺失时按「订阅自定义 geox-url（如有）→ CDN/代理多镜像（GEOIP_MIRRORS / GEOSITE_MIRRORS）」
 *       顺序回退下载，避免未开启 VPN 时直连 GitHub 必然超时；
 *     - 不再下载 Meow 未自动消费的 GeoIP.dat / ASN.mmdb。
 *  2. 订阅规则集/节点集（rule-providers / proxy-providers）：
 *     - 仅当订阅配置了 http 型 provider 且本地尚无有效缓存时并发预下载，
 *       落盘路径与 TunBoxProfileBuilder.compose() 及 meow_native.rs provider_root 完全同源（md5(name@url)）。
 *  3. 前台预算 + 后台续传：
 *     - 离线解压完成后，网络下载在前台最多等待 FOREGROUND_PREFETCH_BUDGET_MS（8s）；
 *     - 超出预算立刻放行订阅保存/刷新，剩余下载继续在后台静默完成，并按 profileId 去重避免重复拉取。
 */
import { http } from '@kit.NetworkKit';
import { fileIo as fs } from '@kit.CoreFileKit';
import { coreBridge } from '../../core/CoreBridge';
import { ProfileRepository } from '../tunbox/ProfileRepository';
import { md5Hex } from '../tunbox/TunBoxProfileBuilder';
import { GeoDataInstaller } from './GeoDataInstaller';
import { AssetMirror, GEOIP_MIRRORS, GEOSITE_MIRRORS, GeoAssetManager, ZSTD_MAGIC } from './GeoAssetManager';
import { AppProxyRoute } from './AppProxyRoute';
import { tunboxUserAgent } from './SubscriptionFetchPolicy';
import { ensurePrivateDir } from './PrivateFileStore';
import { AppLogger } from '../utils/AppLogger';

const TAG = 'SubscriptionAssetPrefetcher';
const PROVIDER_PREFETCH_CONCURRENCY = 4;
const PROVIDER_CONNECT_TIMEOUT_MS = 8000;
const PROVIDER_READ_TIMEOUT_MS = 15000;
const PROVIDER_MAX_BYTES = 32 * 1024 * 1024;
/** 前台最多等待网络预下载的时间（ms）；超时后不阻断订阅保存，剩余任务转后台继续完成。 */
const FOREGROUND_PREFETCH_BUDGET_MS = 8000;

export class ProviderAssetTarget {
  section: string = '';
  name: string = '';
  url: string = '';
  format: string = '';
  cachePath: string = '';
  legacyPath: string = '';
  cacheDir: string = '';
}

export class ProfileAssetNeeds {
  needsGeoipMmdb: boolean = false;
  needsGeositeDat: boolean = false;
  geoxUrls: Record<string, string> = {};
  providers: ProviderAssetTarget[] = [];

  hasAny(): boolean {
    return this.needsGeoipMmdb || this.needsGeositeDat || this.providers.length > 0;
  }
}

export class AssetPrefetchSummary {
  geoDownloaded: number = 0;
  geoFailed: number = 0;
  providersDownloaded: number = 0;
  providersSkipped: number = 0;
  providersFailed: number = 0;
  backgrounded: boolean = false;
}

function mapOf(value: Object | undefined): Record<string, Object> | null {
  if (value !== null && value !== undefined && typeof value === 'object' && !Array.isArray(value)) {
    return value as Record<string, Object>;
  }
  return null;
}

function stringListOf(value: Object | undefined): string[] {
  const out: string[] = [];
  if (Array.isArray(value)) {
    const items = value as Object[];
    for (const item of items) {
      if (typeof item === 'string') {
        out.push(item);
      }
    }
  }
  return out;
}

function fileNonEmpty(path: string): boolean {
  try {
    return Number(fs.statSync(path).size) > 0;
  } catch (_e) {
    return false;
  }
}

function ensureDirRecursive(dir: string): void {
  const parts = dir.split('/');
  let current = '';
  for (const part of parts) {
    if (part.length === 0) {
      current = '/';
      continue;
    }
    current = current === '/' ? `/${part}` : (current.length > 0 ? `${current}/${part}` : part);
    try {
      fs.statSync(current);
    } catch (_e) {
      try {
        ensurePrivateDir(current);
      } catch (_mkErr) {
        // 并发或已存在时忽略
      }
    }
  }
}

function buildGeoMirrors(customUrl: string | undefined, defaults: AssetMirror[]): AssetMirror[] {
  if (typeof customUrl === 'string' && customUrl.length > 0) {
    const hasDup = defaults.some((m: AssetMirror): boolean => m.url === customUrl);
    if (!hasDup) {
      // 优先尝试多镜像 CDN/代理，若订阅自定义了非 GitHub 源则置前，避免未开 VPN 时直连 GitHub 阻塞
      const isRawGithub = customUrl.indexOf('https://github.com/') === 0
        || customUrl.indexOf('https://raw.githubusercontent.com/') === 0;
      const customMirror = new AssetMirror(customUrl, 'geox');
      return isRawGithub ? defaults.concat([customMirror]) : [customMirror].concat(defaults);
    }
  }
  return defaults.slice();
}

/**
 * 纯函数：根据已解析的订阅配置 map，精确分析该订阅在 Meow 内核下实际需要的 GEO 文件和 http provider 列表。
 * 未启用的 GEO 与未配置的规则集不会出现在结果中。
 */
export function analyzeProfileAssetNeeds(config: Record<string, Object>,
  profileId: string, profilesDir: string): ProfileAssetNeeds {
  const needs = new ProfileAssetNeeds();
  let usesGeoip = false;
  let usesGeosite = false;

  const rawGeox = mapOf(config['geox-url']);
  if (rawGeox !== null) {
    for (const key of ['mmdb', 'geosite']) {
      const value = rawGeox[key];
      if (typeof value === 'string') {
        const trimmed = value.trim();
        if (trimmed.startsWith('http://') || trimmed.startsWith('https://')) {
          needs.geoxUrls[key] = trimmed;
        }
      }
    }
  }

  const scanRules = (rules: string[]): void => {
    for (const line of rules) {
      const upper = line.trim().toUpperCase();
      if (upper.startsWith('GEOIP,') || upper.indexOf('(GEOIP,') >= 0) {
        usesGeoip = true;
      }
      if (upper.startsWith('GEOSITE,') || upper.indexOf('(GEOSITE,') >= 0) {
        usesGeosite = true;
      }
    }
  };

  scanRules(stringListOf(config['rules']));
  const subRules = mapOf(config['sub-rules']);
  if (subRules !== null) {
    for (const name of Object.keys(subRules)) {
      scanRules(stringListOf(subRules[name]));
    }
  }

  const dns = mapOf(config['dns']);
  if (dns !== null && dns['enable'] === true) {
    const fallback = stringListOf(dns['fallback']);
    const ff = mapOf(dns['fallback-filter']);
    if (fallback.length > 0) {
      if (ff === null || ff['geoip'] !== false) {
        usesGeoip = true;
      }
      if (ff !== null && stringListOf(ff['geosite']).length > 0) {
        usesGeosite = true;
      }
    }
    for (const policyKey of ['nameserver-policy', 'proxy-server-nameserver-policy']) {
      const policy = mapOf(dns[policyKey]);
      if (policy !== null) {
        for (const key of Object.keys(policy)) {
          if (key.toLowerCase().indexOf('geosite:') >= 0) {
            usesGeosite = true;
            break;
          }
        }
      }
    }
    for (const filterItem of stringListOf(dns['fake-ip-filter'])) {
      const lower = filterItem.trim().toLowerCase();
      if (lower.startsWith('geosite:') || lower.startsWith('geosite,')) {
        usesGeosite = true;
        break;
      }
    }
  }

  // Meow（meow_native.rs）统一挂载 geoip.metadb 与 geosite.dat，不区分 geodata-mode
  needs.needsGeoipMmdb = usesGeoip;
  needs.needsGeositeDat = usesGeosite;

  const sections: string[][] = [['proxy-providers', 'proxies'], ['rule-providers', 'rules']];
  for (const pair of sections) {
    const section = pair[0];
    const type = pair[1];
    const providers = mapOf(config[section]);
    if (providers === null) {
      continue;
    }
    for (const name of Object.keys(providers)) {
      const entry = mapOf(providers[name]);
      if (entry === null) {
        continue;
      }
      const rawType = entry['type'];
      if (typeof rawType !== 'string' || rawType.trim().toLowerCase() !== 'http') {
        continue;
      }
      const rawUrl = entry['url'];
      if (typeof rawUrl !== 'string') {
        continue;
      }
      const url = rawUrl.trim();
      if (!url.startsWith('http://') && !url.startsWith('https://')) {
        continue;
      }
      const key = `${name}@${url}`;
      const cacheDir = `${profilesDir}/providers/${profileId}/${type}`;
      const target = new ProviderAssetTarget();
      target.section = section;
      target.name = name;
      target.url = url;
      const rawFormat = entry['format'];
      target.format = typeof rawFormat === 'string' ? rawFormat.trim().toLowerCase() : '';
      target.cacheDir = cacheDir;
      target.cachePath = `${cacheDir}/${md5Hex(key)}`;
      target.legacyPath = `${cacheDir}/${md5Hex(url)}`;
      needs.providers.push(target);
    }
  }
  return needs;
}

function buildProviderCandidateUrls(target: ProviderAssetTarget, useProxy: boolean): string[] {
  // 仅对公开无查询串的 GitHub rule-providers 提供镜像回退；proxy-providers 可能携带私有 token，绝不走第三方代理。
  if (target.section === 'rule-providers' && target.url.indexOf('?') < 0) {
    const isPublicGithub = target.url.startsWith('https://raw.githubusercontent.com/')
      || target.url.startsWith('https://github.com/');
    if (isPublicGithub) {
      const mirrors: string[] = [
        `https://gh-proxy.com/${target.url}`,
        `https://ghfast.top/${target.url}`
      ];
      return useProxy ? [target.url].concat(mirrors) : mirrors.concat([target.url]);
    }
  }
  return [target.url];
}

function isProviderPayloadValid(target: ProviderAssetTarget, buf: ArrayBuffer): boolean {
  if (buf.byteLength <= 0 || buf.byteLength > PROVIDER_MAX_BYTES) {
    return false;
  }
  const isMrs = target.format === 'mrs' || target.url.toLowerCase().endsWith('.mrs');
  if (isMrs) {
    return GeoAssetManager.bufferMagicOk(buf, ZSTD_MAGIC);
  }
  // 拒绝把 HTML 错误页 / 认证门户误存为 YAML/text 规则集，避免启动期解析失败
  const bytes = new Uint8Array(buf, 0, Math.min(buf.byteLength, 128));
  let start = 0;
  if (bytes.length >= 3 && bytes[0] === 0xEF && bytes[1] === 0xBB && bytes[2] === 0xBF) {
    start = 3;
  }
  while (start < bytes.length && (bytes[start] === 0x20 || bytes[start] === 0x09
    || bytes[start] === 0x0A || bytes[start] === 0x0D)) {
    start += 1;
  }
  let head = '';
  const end = Math.min(bytes.length, start + 16);
  for (let i = start; i < end; i++) {
    head += String.fromCharCode(bytes[i]);
  }
  const lower = head.toLowerCase();
  if (lower.startsWith('<!doctype') || lower.startsWith('<html')) {
    return false;
  }
  return true;
}

async function downloadProviderFile(target: ProviderAssetTarget): Promise<boolean> {
  ensureDirRecursive(target.cacheDir);
  const useProxy = AppProxyRoute.isReady();
  const candidates = buildProviderCandidateUrls(target, useProxy);
  for (let i = 0; i < candidates.length; i++) {
    const candidateUrl = candidates[i];
    const tempPath = `${target.cachePath}.prefetch-${Date.now()}-${i}.tmp`;
    const client = http.createHttp();
    try {
      const headers: Record<string, string> = {};
      headers['User-Agent'] = tunboxUserAgent();
      const resp = await client.request(candidateUrl, {
        method: http.RequestMethod.GET,
        header: headers,
        expectDataType: http.HttpDataType.ARRAY_BUFFER,
        connectTimeout: PROVIDER_CONNECT_TIMEOUT_MS,
        readTimeout: PROVIDER_READ_TIMEOUT_MS,
        usingProxy: useProxy,
        maxLimit: PROVIDER_MAX_BYTES
      });
      const buf = resp.result as ArrayBuffer;
      if (resp.responseCode >= 200 && resp.responseCode < 300
        && buf instanceof ArrayBuffer && isProviderPayloadValid(target, buf)) {
        const file = fs.openSync(tempPath,
          fs.OpenMode.READ_WRITE | fs.OpenMode.CREATE | fs.OpenMode.TRUNC);
        try {
          const written = fs.writeSync(file.fd, buf);
          if (written !== buf.byteLength) {
            throw new Error('short provider write');
          }
          fs.fsyncSync(file.fd);
        } finally {
          fs.closeSync(file);
        }
        fs.renameSync(tempPath, target.cachePath);
        return true;
      }
      AppLogger.warn(TAG, `provider prefetch ${target.name} attempt=${i} status=${resp.responseCode}`);
    } catch (e) {
      AppLogger.warn(TAG, `provider prefetch ${target.name} attempt=${i} failed: ${AppLogger.errText(e)}`);
    } finally {
      client.destroy();
      try { fs.unlinkSync(tempPath); } catch (_e) { /* ignore */ }
    }
  }
  return false;
}

export class SubscriptionAssetPrefetcher {
  private static inFlight: Map<string, Promise<AssetPrefetchSummary>> = new Map<string, Promise<AssetPrefetchSummary>>();

  /**
   * 按需预准备该订阅实际需要的 Meow GEO 资产与 http 规则集/节点集。
   * - 离线内置 GEO 解压在前台完成；
   * - 网络下载在前台最多等待 FOREGROUND_PREFETCH_BUDGET_MS（8s），超时即返回不阻断订阅保存，
   *   剩余下载继续在后台完成；同一 profileId 并发调用自动复用在途任务。
   */
  static async prefetchForProfile(context: Context | null, profileId: string): Promise<AssetPrefetchSummary> {
    const empty = new AssetPrefetchSummary();
    if (context === null || profileId.length === 0) {
      return empty;
    }
    const flightKey = `${profileId}@${ProfileRepository.revisionOf(profileId)}`;
    const existing = SubscriptionAssetPrefetcher.inFlight.get(flightKey);
    if (existing !== undefined) {
      return await SubscriptionAssetPrefetcher.awaitWithBudget(existing, profileId);
    }

    const profilePath = ProfileRepository.pathOf(profileId);
    let config: Record<string, Object>;
    try {
      const base = await coreBridge.getProfileBase(profilePath);
      config = base.config;
    } catch (e) {
      AppLogger.warn(TAG, `prefetch skipped: getProfileBase failed (${AppLogger.errText(e)})`);
      return empty;
    }

    const needs = analyzeProfileAssetNeeds(config, profileId, ProfileRepository.dir());
    if (!needs.hasAny()) {
      return empty;
    }

    // 1. 优先离线解压 HAP 内置的 geoip.metadb / geosite.dat（无网络依赖）
    if (needs.needsGeoipMmdb || needs.needsGeositeDat) {
      await GeoDataInstaller.ensure(context);
    }

    const needsNetworkGeoip = needs.needsGeoipMmdb && !GeoAssetManager.isGeoipReady(context);
    const needsNetworkGeosite = needs.needsGeositeDat && !GeoAssetManager.isGeositeReady(context);
    const pendingProviders: ProviderAssetTarget[] = [];
    let skippedProviders = 0;
    for (const item of needs.providers) {
      if (fileNonEmpty(item.cachePath) || (item.legacyPath.length > 0 && fileNonEmpty(item.legacyPath))) {
        skippedProviders += 1;
      } else {
        pendingProviders.push(item);
      }
    }
    if (!needsNetworkGeoip && !needsNetworkGeosite && pendingProviders.length === 0) {
      empty.providersSkipped = skippedProviders;
      return empty;
    }

    const task = SubscriptionAssetPrefetcher.runNetworkPrefetch(
      context, profileId, needs, needsNetworkGeoip, needsNetworkGeosite, pendingProviders, skippedProviders
    );
    SubscriptionAssetPrefetcher.inFlight.set(flightKey, task);
    task.finally((): void => {
      if (SubscriptionAssetPrefetcher.inFlight.get(flightKey) === task) {
        SubscriptionAssetPrefetcher.inFlight.delete(flightKey);
      }
    });

    return await SubscriptionAssetPrefetcher.awaitWithBudget(task, profileId);
  }

  private static async awaitWithBudget(task: Promise<AssetPrefetchSummary>,
    profileId: string): Promise<AssetPrefetchSummary> {
    let timerId = -1;
    const budget = new Promise<AssetPrefetchSummary>((resolve: (v: AssetPrefetchSummary) => void): void => {
      timerId = setTimeout((): void => {
        const partial = new AssetPrefetchSummary();
        partial.backgrounded = true;
        AppLogger.info(TAG, `prefetch budget (${FOREGROUND_PREFETCH_BUDGET_MS}ms) reached for profile=${profileId}; continuing in background`);
        resolve(partial);
      }, FOREGROUND_PREFETCH_BUDGET_MS);
    });
    try {
      return await Promise.race([task, budget]);
    } finally {
      if (timerId >= 0) {
        clearTimeout(timerId);
      }
    }
  }

  private static async runNetworkPrefetch(
    context: Context,
    profileId: string,
    needs: ProfileAssetNeeds,
    needsNetworkGeoip: boolean,
    needsNetworkGeosite: boolean,
    pendingProviders: ProviderAssetTarget[],
    skippedProviders: number
  ): Promise<AssetPrefetchSummary> {
    const summary = new AssetPrefetchSummary();
    summary.providersSkipped = skippedProviders;
    const startedAt = Date.now();
    AppLogger.info(TAG, `prefetch network start profile=${profileId} geoip=${needsNetworkGeoip} `
      + `geosite=${needsNetworkGeosite} providers=${pendingProviders.length} skipped=${skippedProviders}`);

    const tasks: Promise<void>[] = [];

    if (needsNetworkGeoip) {
      tasks.push((async (): Promise<void> => {
        const mirrors = buildGeoMirrors(needs.geoxUrls['mmdb'], GEOIP_MIRRORS);
        const ok = await GeoAssetManager.downloadAsset(
          mirrors,
          `${context.cacheDir}/geoip.metadb`,
          1024 * 1024,
          (buf: ArrayBuffer): boolean => GeoAssetManager.bufferTailMagicOk(buf),
          'auto',
          'geoip.metadb'
        );
        if (ok) { summary.geoDownloaded += 1; } else { summary.geoFailed += 1; }
      })());
    }

    if (needsNetworkGeosite) {
      tasks.push((async (): Promise<void> => {
        const mirrors = buildGeoMirrors(needs.geoxUrls['geosite'], GEOSITE_MIRRORS);
        const ok = await GeoAssetManager.downloadAsset(
          mirrors,
          `${context.cacheDir}/geosite.dat`,
          64 * 1024,
          (buf: ArrayBuffer): boolean => buf.byteLength >= 64 * 1024 && GeoAssetManager.bufferGeositeOk(buf),
          'auto',
          'geosite.dat'
        );
        if (ok) { summary.geoDownloaded += 1; } else { summary.geoFailed += 1; }
      })());
    }

    if (pendingProviders.length > 0) {
      tasks.push((async (): Promise<void> => {
        let cursor = 0;
        const workerCount = Math.min(PROVIDER_PREFETCH_CONCURRENCY, pendingProviders.length);
        const workers: Promise<void>[] = [];
        for (let w = 0; w < workerCount; w++) {
          workers.push((async (): Promise<void> => {
            while (cursor < pendingProviders.length) {
              const idx = cursor;
              cursor += 1;
              const ok = await downloadProviderFile(pendingProviders[idx]);
              if (ok) {
                summary.providersDownloaded += 1;
              } else {
                summary.providersFailed += 1;
              }
            }
          })());
        }
        await Promise.all(workers);
      })());
    }

    await Promise.all(tasks);
    AppLogger.info(TAG, `prefetch network done profile=${profileId} in ${Date.now() - startedAt}ms `
      + `geo(ok=${summary.geoDownloaded},fail=${summary.geoFailed}) `
      + `providers(ok=${summary.providersDownloaded},skip=${summary.providersSkipped},fail=${summary.providersFailed})`);
    return summary;
  }
}

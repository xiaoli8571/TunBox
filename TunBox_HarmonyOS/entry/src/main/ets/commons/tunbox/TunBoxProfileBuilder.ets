/**
 * FlClash 同构 profile 构建器（map 级，零文本手术）。
 *
 * 对齐 FlClash（upstream main）的 apply 链：
 *   `setup.dart getProfile` → `_makeRealProfileTask`（lib/common/task.dart）→
 *   写 `homeDir/config.yaml` → `core applyConfig`（executor.Parse + patchSelectGroup）。
 *
 * 本仓对应流程（2026-11-05 全量照抄改造）：
 *   1. **内核解析 profile**：`coreBridge.getProfileBase(profilePath)` —— mihomo 自己的
 *      解析器（`config.UnmarshalRawConfig`），锚点/合并键/类型与最终加载完全一致。
 *      这是 FlClash `CoreController.getConfig` 的等价物。App 侧**不再**解析/切片 YAML。
 *   2. **overlay = patch 源**：ClashConfigGenerator.generate() 的产物（本仓
 *      patchClashConfig 等价物：端口/secret/mode/tun/dns/hosts/sniffer），经内核
 *      `decodeYaml` 解成 map（ArkTS 无 YAML 解析器，由内核同一 yaml 库承担
 *      FlClash Dart loadYaml 的角色）。
 *   3. **patch 链**：按 upstream `_makeRealProfileTask` 的逐键顺序落在 profile map 上
 *      （端口清零/keep-alive/find-process-mode=off(ohos)/tun/dns/hosts/provider path
 *      收容/global-ua/geox-url/store-selected=false/sniffer ports 归一化…）。
 *   4. **dump**：`JSON.stringify(map)`。JSON 是 YAML 的子集，内核用同一解析器加载
 *      （mihomo `-t` 实测通过）；等价 FlClash 的 `_encodeYaml` 步骤。
 *
 * provider 语义（任务1「provider 交给内核拉」）：App 把**全部**非 inline provider 条目
 * `path` 收容到本仓 provider 缓存目录（FlClash `confineProviders` +
 * `getProvidersFilePathInner` 语义：有 URL key=name@url，无 URL key=section/name），
 * **从不**预取/解析 provider 内容 —— 由 mihomo 按 `url/interval/health-check` 自己
 * 拉取与缓存（`global-ua` 与 FlClash 同为单一 UA）。旧 URL-only 缓存 best-effort 迁移。
 * overlay 注入声明（injected）先铺、profile 后铺，同名 profile 赢；注入声明路径原样。
 *
 * 规则语义：附加规则不设目标白名单，全部保留前置；仅 target=MATCH 的项替换为
 * 选定 matchTarget（缺省 = 最后 profile MATCH），no-resolve 等参数原样。
 * DNS 来源开关 → 用户按键覆盖 → system DNS → 鸿蒙 IPv6 地址池兼容约束。
 * TunBox 的可选 Smart 增强在同一 map 上执行，仅在当前订阅明确选中 AUTO 且模型就绪时启用。
 */
import lazy { coreBridge } from '../../core/CoreBridge';
import { fileIo as fs } from '@kit.CoreFileKit';
import { tunboxUserAgent } from '../services/SubscriptionFetchPolicy';
import { AppLogger } from '../utils/AppLogger';
import { ClashConfigGenerator } from '../services/ClashConfigGenerator';
import { LatencyTestUrl } from '../latency/LatencyTestUrl';

const TAG = 'TunBoxProfileBuilder';

/** FlClash `defaultGeoXUrl`（MetaCubeX meta-rules-dat release 镜像）。 */
const GEOX_URL: Record<string, string> = {
  'mmdb': 'https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.metadb',
  'asn': 'https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/GeoLite2-ASN.mmdb',
  'geoip': 'https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.dat',
  'geosite': 'https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat'
};

/** FlClash `defaultKeepAliveInterval`（PatchClashConfig 默认 30）。 */
const KEEP_ALIVE_INTERVAL = 30;
/** FlClash ohos 专用：find-process-mode 恒为 off（FlClash ohos task.dart 同款）。 */
const FIND_PROCESS_MODE_OHOS = 'off';
/** FlClash `defaultDnsHijack`（Tun.safeFormJson 默认 ['any:53']）。 */
const DEFAULT_DNS_HIJACK = 'any:53';
const LEAK_PROTECTION_GROUP = 'TunBox 防泄露';
const LEAK_PROTECTION_EXCLUDED_TYPES = 'Direct|Compatible|Pass|PassRule|Dns|Rematch|RejectDrop';
const LEAK_PROTECTION_NON_EGRESS_TYPES = ['direct', 'compatible', 'pass', 'passrule', 'pass-rule',
  'dns', 'rematch', 'reject', 'rejectdrop', 'reject-drop'];
const LEAK_PROTECTION_RESERVED_NAMES = ['DIRECT', 'COMPATIBLE', 'REJECT', 'REJECT-DROP', 'PASS',
  'PASS-RULE', 'GLOBAL', 'BLOCK', '__TUNBOX_OVERLAY__'];
const WEBRTC_STUN_UDP = 'AND,((NETWORK,UDP),(DST-PORT,3478-3479/5349/19302-19309))';

/** 构建入参（两种 mode 用同一份）。 */
export class TunBoxProfileInput {
  /** 订阅 id（= FlClash profileId；provider 缓存目录用它隔离）。 */
  profileId: string = '';
  /** profile 文件绝对路径（`<filesDir>/profiles/<id>.yaml`）。 */
  profilePath: string = '';
  /** 同一 profile 的 prepared 原文；只由内核解码，用于区分显式字段与 native 默认值。 */
  profileYaml: string = '';
  /** profile 目录（provider 缓存根：`<profilesDir>/providers/<id>/<type>/<md5>`）。 */
  profilesDir: string = '';
  /** App-owned loopback DNS socket; ignore per-profile public listener binds. */
  dnsPort: number = 0;
  /** 生成器 overlay（本仓 patchClashConfig 等价物；仅取运行期键）。 */
  overlayYaml: string = '';
  /** 每 profile 覆盖层（effectiveOverride：per-profile > 全局；空串 = 无）。 */
  overrideYaml: string = '';
  /** true 使用应用 DNS；false（默认）优先使用已启用的订阅 DNS，不关闭 DNS 接管。 */
  dnsOverrideEnabled: boolean = false;
  dnsLeakProtectionEnabled: boolean = false;
  /** TUN 开关（测速核 false）。 */
  tunEnabled: boolean = true;
  /** 鸿蒙双栈开关（默认 false）；fake IPv6 池必须与 VPN on-link /64 同源。 */
  ipv6Enabled: boolean = false;
  sniffingEnabled: boolean = true;
  /** TUN mtu（与 VpnExtensionAbility 同源）。 */
  mtu: number = 0;
  useSmart: boolean = false;
  smartTestUrl: string = '';
  smartPolicyPriority: string = '';
  /** 选定 matchTarget（FlClash setupState.matchTarget；空 = 回退最后 profile MATCH）。 */
  matchTarget: string = '';
  /** 是否向 dns.nameserver 追加 system://（FlClash networkSetting.appendSystemDns，默认 false）。 */
  appendSystemDns: boolean = false;
  /** global-ua 设置值（FlClash realPatchConfig.globalUa；空 = 默认 UA）。 */
  globalUa: string = '';
  /**
   * 测速核专用（隧道恒 false）：订阅自带的 http 规则集**本地还没缓存**时，
   * 换成同名的空 inline 规则集，让内核启动时不去联网下载它。
   *
   * 为什么（2026-11-11 真机，cfnew 订阅）：内核启动要**同步**等所有规则集加载完，
   * 没缓存就联网拉、每个最多等 20s。14 个规则集全部 `TLS handshake timeout` ⇒
   * 点了测速 21 秒后才开始测。而测速只是逐节点打 `/proxies/{name}/delay`，
   * 不经过分流规则 —— 这 21 秒等来的东西测速根本用不上。
   *
   * 名字和 behavior 原样保留，所以 `RULE-SET,名字,…` 规则和 DNS 里的 `rule-set:名字`
   * 引用照样能解析。已经有缓存的规则集不动（本地加载是毫秒级，且与隧道一致）。
   */
  skipUncachedRuleProviders: boolean = false;
}

/** 构建结果（ok=false 时 error 说明原因，调用方必须拒绝启动）。 */
export class TunBoxProfileResult {
  ok: boolean = false;
  smartGroupName: string = '';
  smartParentGroupName: string = '';
  /** 最终配置文本（JSON 形态，可直接落盘交给内核）。 */
  yaml: string = '';
  error: string = '';
  /** patch 链落过的键（诊断日志用，逗号分隔）。 */
  applied: string = '';
  /** 收容了 path 的 provider 数（proxy + rule）。 */
  confinedProviders: number = 0;
  /** 本次构建里尚未命中本地缓存、启动时需联网拉取的远端 provider 数。 */
  uncachedProviders: number = 0;
  /** 测速核里被换成空 inline 的规则集数（见 TunBoxProfileInput.skipUncachedRuleProviders）。 */
  offlineRuleProviders: number = 0;
  /** legacy→新 provider 缓存迁移（旧 URL-only MD5 → name@url MD5；build best-effort 改名）。 */
  providerMigrations: TunBoxProviderMigration[] = [];
  /** 内核解析出的节点/组/规则计数（ProfileBase，节点数显示用）。 */
  profileProxies: number = 0;
  profileGroups: number = 0;
  profileRules: number = 0;
  /** 最终配置的组投影（name/type/成员，保留 profile 原有 Smart 策略）。 */
  groups: TunBoxGroupInfo[] = [];
  /** 最终规则序列（按序；钉选反查组名用）。 */
  rules: string[] = [];
  /** 静态 proxies 名（内核 map 原样顺序）。 */
  proxyNames: string[] = [];
}

/** legacy provider 缓存迁移（旧 md5(url) → 新 md5(name@url)；build 侧 best-effort 改名）。 */
export class TunBoxProviderMigration {
  from: string = '';
  to: string = '';
}

/** proxy-groups 一项的只读投影（ArkTS 显式类，满足 strict 规则）。 */
export class TunBoxGroupInfo {
  name: string = '';
  type: string = '';
  members: string[] = [];
}

/**
 * compose 的基座数据（内核 `getProfileBase` 的解耦形态）。
 * 生产路径由 CoreBridge.getProfileBase 填充；门禁/测试直接构造。
 */
export class TunBoxBaseData {
  config: Record<string, Object> = {} as Record<string, Object>;
  /** 无 native 默认填充的 DNS；null 表示调用方只提供了原始 map。 */
  profileDns: Record<string, Object> | null = null;
  digest: string = '';
  proxies: number = 0;
  proxyGroups: number = 0;
  rules: number = 0;
  matchRules: string[] = [];
}

/** UTF-8 编码（纯 ArkTS；md5Hex 自包含，不依赖 kit——门禁在 Node 里真跑同一实现）。 */
function utf8Bytes(text: string): Uint8Array {
  const out: number[] = [];
  for (let i = 0; i < text.length; i++) {
    let code = text.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff && i + 1 < text.length) {
      const lo = text.charCodeAt(i + 1);
      if (lo >= 0xdc00 && lo <= 0xdfff) {
        code = 0x10000 + ((code - 0xd800) << 10) + (lo - 0xdc00);
        i++;
      }
    }
    if (code < 0x80) {
      out.push(code);
    } else if (code < 0x800) {
      out.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f));
    } else if (code < 0x10000) {
      out.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
    } else {
      out.push(0xf0 | (code >> 18), 0x80 | ((code >> 12) & 0x3f),
        0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
    }
  }
  return Uint8Array.from(out);
}

/** md5(str) -> 小写 hex（FlClash `toMd5()` 等价；UTF-8 编码）。 */
export function md5Hex(text: string): string {
  const md5 = new Md5();
  md5.update(utf8Bytes(text));
  return md5.hex();
}

/** MD5 实现（RFC 1321；provider 缓存键与 FlClash `toMd5()` 完全同值）。 */
class Md5 {
  private a: number = 1732584193;
  private b: number = -271733879;
  private c: number = -1732584194;
  private d: number = 271733878;
  private buffer: number[] = [];
  private length: number = 0;

  private static rotl(x: number, n: number): number {
    return ((x << n) | (x >>> (32 - n))) | 0;
  }

  private static add(x: number, y: number): number {
    return (x + y) | 0;
  }

  private ff(a: number, b: number, c: number, d: number, x: number, s: number, t: number): number {
    return Md5.add(Md5.rotl(Md5.add(Md5.add(a, (b & c) | (~b & d)), Md5.add(x, t)), s), b);
  }

  private gg(a: number, b: number, c: number, d: number, x: number, s: number, t: number): number {
    return Md5.add(Md5.rotl(Md5.add(Md5.add(a, (b & d) | (c & ~d)), Md5.add(x, t)), s), b);
  }

  private hh(a: number, b: number, c: number, d: number, x: number, s: number, t: number): number {
    return Md5.add(Md5.rotl(Md5.add(Md5.add(a, b ^ c ^ d), Md5.add(x, t)), s), b);
  }

  private ii(a: number, b: number, c: number, d: number, x: number, s: number, t: number): number {
    return Md5.add(Md5.rotl(Md5.add(Md5.add(a, c ^ (b | ~d)), Md5.add(x, t)), s), b);
  }

  private static wordsOf(bytes: number[]): number[] {
    const words: number[] = [];
    for (let i = 0; i < 16; i++) {
      words.push((bytes[i * 4]) | (bytes[i * 4 + 1] << 8) | (bytes[i * 4 + 2] << 16) | (bytes[i * 4 + 3] << 24));
    }
    return words;
  }

  private block(words: number[]): void {
    let a = this.a;
    let b = this.b;
    let c = this.c;
    let d = this.d;
    a = this.ff(a, b, c, d, words[0], 7, -680876936);
    d = this.ff(d, a, b, c, words[1], 12, -389564586);
    c = this.ff(c, d, a, b, words[2], 17, 606105819);
    b = this.ff(b, c, d, a, words[3], 22, -1044525330);
    a = this.ff(a, b, c, d, words[4], 7, -176418897);
    d = this.ff(d, a, b, c, words[5], 12, 1200080426);
    c = this.ff(c, d, a, b, words[6], 17, -1473231341);
    b = this.ff(b, c, d, a, words[7], 22, -45705983);
    a = this.ff(a, b, c, d, words[8], 7, 1770035416);
    d = this.ff(d, a, b, c, words[9], 12, -1958414417);
    c = this.ff(c, d, a, b, words[10], 17, -42063);
    b = this.ff(b, c, d, a, words[11], 22, -1990404162);
    a = this.ff(a, b, c, d, words[12], 7, 1804603682);
    d = this.ff(d, a, b, c, words[13], 12, -40341101);
    c = this.ff(c, d, a, b, words[14], 17, -1502002290);
    b = this.ff(b, c, d, a, words[15], 22, 1236535329);
    a = this.gg(a, b, c, d, words[1], 5, -165796510);
    d = this.gg(d, a, b, c, words[6], 9, -1069501632);
    c = this.gg(c, d, a, b, words[11], 14, 643717713);
    b = this.gg(b, c, d, a, words[0], 20, -373897302);
    a = this.gg(a, b, c, d, words[5], 5, -701558691);
    d = this.gg(d, a, b, c, words[10], 9, 38016083);
    c = this.gg(c, d, a, b, words[15], 14, -660478335);
    b = this.gg(b, c, d, a, words[4], 20, -405537848);
    a = this.gg(a, b, c, d, words[9], 5, 568446438);
    d = this.gg(d, a, b, c, words[14], 9, -1019803690);
    c = this.gg(c, d, a, b, words[3], 14, -187363961);
    b = this.gg(b, c, d, a, words[8], 20, 1163531501);
    a = this.gg(a, b, c, d, words[13], 5, -1444681467);
    d = this.gg(d, a, b, c, words[2], 9, -51403784);
    c = this.gg(c, d, a, b, words[7], 14, 1735328473);
    b = this.gg(b, c, d, a, words[12], 20, -1926607734);
    a = this.hh(a, b, c, d, words[5], 4, -378558);
    d = this.hh(d, a, b, c, words[8], 11, -2022574463);
    c = this.hh(c, d, a, b, words[11], 16, 1839030562);
    b = this.hh(b, c, d, a, words[14], 23, -35309556);
    a = this.hh(a, b, c, d, words[1], 4, -1530992060);
    d = this.hh(d, a, b, c, words[4], 11, 1272893353);
    c = this.hh(c, d, a, b, words[7], 16, -155497632);
    b = this.hh(b, c, d, a, words[10], 23, -1094730640);
    a = this.hh(a, b, c, d, words[13], 4, 681279174);
    d = this.hh(d, a, b, c, words[0], 11, -358537222);
    c = this.hh(c, d, a, b, words[3], 16, -722521979);
    b = this.hh(b, c, d, a, words[6], 23, 76029189);
    a = this.hh(a, b, c, d, words[9], 4, -640364487);
    d = this.hh(d, a, b, c, words[12], 11, -421815835);
    c = this.hh(c, d, a, b, words[15], 16, 530742520);
    b = this.hh(b, c, d, a, words[2], 23, -995338651);
    a = this.ii(a, b, c, d, words[0], 6, -198630844);
    d = this.ii(d, a, b, c, words[7], 10, 1126891415);
    c = this.ii(c, d, a, b, words[14], 15, -1416354905);
    b = this.ii(b, c, d, a, words[5], 21, -57434055);
    a = this.ii(a, b, c, d, words[12], 6, 1700485571);
    d = this.ii(d, a, b, c, words[3], 10, -1894986606);
    c = this.ii(c, d, a, b, words[10], 15, -1051523);
    b = this.ii(b, c, d, a, words[1], 21, -2054922799);
    a = this.ii(a, b, c, d, words[8], 6, 1873313359);
    d = this.ii(d, a, b, c, words[15], 10, -30611744);
    c = this.ii(c, d, a, b, words[6], 15, -1560198380);
    b = this.ii(b, c, d, a, words[13], 21, 1309151649);
    a = this.ii(a, b, c, d, words[4], 6, -145523070);
    d = this.ii(d, a, b, c, words[11], 10, -1120210379);
    c = this.ii(c, d, a, b, words[2], 15, 718787259);
    b = this.ii(b, c, d, a, words[9], 21, -343485551);
    this.a = Md5.add(this.a, a);
    this.b = Md5.add(this.b, b);
    this.c = Md5.add(this.c, c);
    this.d = Md5.add(this.d, d);
  }

  update(bytes: Uint8Array): void {
    this.length += bytes.length;
    for (let i = 0; i < bytes.length; i++) {
      this.buffer.push(bytes[i] & 0xff);
      if (this.buffer.length === 64) {
        this.block(Md5.wordsOf(this.buffer));
        this.buffer = [];
      }
    }
  }

  private padding(): number[] {
    const tail: number[] = this.buffer.slice();
    tail.push(0x80);
    while (tail.length % 64 !== 56) {
      tail.push(0);
    }
    const bits = this.length * 8;
    // 64-bit little-endian bit length（JS 位运算 32 位，分两段写）
    const low = bits | 0;
    const high = Math.floor(bits / 4294967296) | 0;
    for (let i = 0; i < 4; i++) {
      tail.push((low >>> (i * 8)) & 0xff);
    }
    for (let i = 0; i < 4; i++) {
      tail.push((high >>> (i * 8)) & 0xff);
    }
    return tail;
  }

  hex(): string {
    const tail = this.padding();
    for (let i = 0; i < tail.length; i += 64) {
      this.block(Md5.wordsOf(tail.slice(i, i + 64)));
    }
    let hexStr = '';
    for (const word of [this.a, this.b, this.c, this.d]) {
      for (let i = 0; i < 4; i++) {
        const byte = (word >>> (i * 8)) & 0xff;
        hexStr += (byte < 16 ? '0' : '') + byte.toString(16);
      }
    }
    return hexStr;
  }
}

/** 严格模式收窄：字符串数组读取（非数组/含非字符串元素一律跳过）。 */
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

/** 严格模式收窄：map 读取（数组/标量返回 null）。 */
function mapOf(value: Object | undefined): Record<string, Object> | null {
  if (value !== null && value !== undefined && typeof value === 'object' && !Array.isArray(value)) {
    return value as Record<string, Object>;
  }
  return null;
}

export class TunBoxProfileBuilder {

  /** 只处理最终配置，避免订阅或覆写将受保护流量重新指向直连。 */
  static applyLeakProtection(raw: Record<string, Object>, dnsOn: boolean, webRtcOn: boolean,
    requestedMode: string, dnsPort: number, smartGroupName: string): string {
    if (!dnsOn && !webRtcOn) { return ''; }
    const groups: Object[] = Array.isArray(raw['proxy-groups']) ? raw['proxy-groups'] as Object[] : [];
    const proxies: Object[] = Array.isArray(raw['proxies']) ? raw['proxies'] as Object[] : [];
    const providers = mapOf(raw['proxy-providers']);
    const names: Set<string> = new Set<string>(providers === null ? [] : Object.keys(providers));
    for (const entry of [...groups, ...proxies]) {
      const item = mapOf(entry);
      const name = item === null ? undefined : item['name'];
      if (typeof name === 'string') { names.add(name); }
    }
    const name = TunBoxProfileBuilder.uniqueGroupName(LEAK_PROTECTION_GROUP, names);
    // 两个内核均按显式成员顺序兜底；REJECT 必须排在动态 provider 和所有静态出口之前。
    const members: string[] = ['REJECT'];
    const staticEgresses: Set<string> = new Set<string>();
    for (const entry of proxies) {
      const proxy = mapOf(entry);
      if (proxy === null) { continue; }
      const proxyName = proxy['name'];
      const proxyType = proxy['type'];
      if (typeof proxyName === 'string' && proxyName.length > 0
        && !LEAK_PROTECTION_RESERVED_NAMES.includes(proxyName.toUpperCase())
        && typeof proxyType === 'string' && proxyType.trim().length > 0
        && !LEAK_PROTECTION_NON_EGRESS_TYPES.includes(proxyType.trim().toLowerCase())) {
        staticEgresses.add(proxyName);
      }
    }
    // 只允许引用 TunBox 自己生成、已过滤非代理出口的 Smart 组；订阅策略组可能含 DIRECT。
    if (smartGroupName.length > 0) {
      for (const entry of groups) {
        const group = mapOf(entry);
        if (group !== null && group['name'] === smartGroupName && group['type'] === 'smart') {
          group['empty-fallback'] = 'REJECT';
          group['exclude-type'] = LEAK_PROTECTION_EXCLUDED_TYPES + '|Reject';
          const safeMembers = stringListOf(group['proxies']).filter((member: string): boolean => staticEgresses.has(member));
          const hasProviders = stringListOf(group['use']).length > 0;
          // Go 预检要求至少一个声明成员；两端都通过 exclude-type 排除此占位项。
          group['proxies'] = safeMembers.length > 0 || hasProviders ? safeMembers : ['REJECT'];
          if (safeMembers.length > 0 || hasProviders) { members.push(smartGroupName); }
          break;
        }
      }
    }
    const guard: Record<string, Object> = {};
    guard['name'] = name;
    guard['type'] = 'select';
    guard['hidden'] = true;
    staticEgresses.forEach((member: string): void => { members.push(member); });
    guard['proxies'] = members;
    guard['include-all-providers'] = true;
    guard['exclude-type'] = LEAK_PROTECTION_EXCLUDED_TYPES;
    guard['empty-fallback'] = 'REJECT';
    groups.push(guard);
    raw['proxy-groups'] = groups;

    if (dnsOn) {
      const source = mapOf(raw['dns']);
      const dns: Record<string, Object> = {};
      if (source !== null) {
        for (const key of ['ipv6', 'enhanced-mode', 'fake-ip-range', 'fake-ip-range6',
          'fake-ip-filter', 'fake-ip-filter-mode', 'cache-algorithm', 'disable-cache',
          'use-hosts', 'use-system-hosts']) {
          const value = source[key];
          if (value !== undefined && value !== null) { dns[key] = value; }
        }
        const usableProxyNs = TunBoxProfileBuilder.filterUsableProfileDnsList(
          stringListOf(source['proxy-server-nameserver'])
        );
        if (usableProxyNs.length > 0) {
          dns['proxy-server-nameserver'] = usableProxyNs;
        }
        const usableProxyPolicy = TunBoxProfileBuilder.filterUsableProfileDnsPolicy(
          mapOf(source['proxy-server-nameserver-policy'])
        );
        if (usableProxyPolicy !== null) {
          dns['proxy-server-nameserver-policy'] = usableProxyPolicy;
        }
        // 只保留拒绝策略，不让订阅的业务 DNS 策略绕过受保护上游。
        const sourcePolicy = mapOf(source['nameserver-policy']);
        if (sourcePolicy !== null) {
          const refusalPolicy: Record<string, Object> = {};
          for (const key of Object.keys(sourcePolicy)) {
            if (sourcePolicy[key] === 'rcode://refused') { refusalPolicy[key] = sourcePolicy[key]; }
          }
          if (Object.keys(refusalPolicy).length > 0) { dns['nameserver-policy'] = refusalPolicy; }
        }
      }
      const bootstrap: string[] = ['tls://223.5.5.5:853', 'tls://1.12.12.12:853'];
      dns['enable'] = true;
      dns['listen'] = `127.0.0.1:${dnsPort}`;
      dns['default-nameserver'] = bootstrap;
      if (stringListOf(dns['proxy-server-nameserver']).length === 0) {
        dns['proxy-server-nameserver'] = bootstrap;
      }
      // 裸 IP 的 DoT 不需再引导解析；显式组名不受规则、直连、全局模式影响。
      dns['nameserver'] = [TunBoxProfileBuilder.protectedDnsUpstream(name)];
      raw['dns'] = dns;
      const tun = mapOf(raw['tun']);
      if (tun === null) { throw new Error('DNS 防泄露要求配置启用 TUN 接管'); }
      const hijack = stringListOf(tun['dns-hijack']);
      if (!hijack.includes(DEFAULT_DNS_HIJACK)) { tun['dns-hijack'] = [DEFAULT_DNS_HIJACK, ...hijack]; }
    }

    if (webRtcOn) {
      // 内核 Global/Direct 不读 rules；在规则模式中保留对应的普通流量尾规则。
      // 全局的 UDP 不得因 GLOBAL 不支持而滑到 mihomo 的隐式 DIRECT。
      const ordinary = requestedMode === 'global' ? ['MATCH,GLOBAL', 'MATCH,REJECT']
        : (requestedMode === 'direct' ? ['MATCH,DIRECT'] : stringListOf(raw['rules']));
      raw['mode'] = 'rule';
      raw['rules'] = [`${WEBRTC_STUN_UDP},${name}`, `${WEBRTC_STUN_UDP},REJECT`, ...ordinary];
    }
    return name;
  }

  private static protectedDnsUpstream(groupName: string): string {
    return `tls://1.1.1.1:853?proxy=${encodeURIComponent(groupName)}`;
  }

  /** 恢复会话时从已应用的配置认定保护组，不另存运行模式标记。 */
  static leakProtectionGroup(raw: Record<string, Object>): string {
    const groups = Array.isArray(raw['proxy-groups']) ? raw['proxy-groups'] as Object[] : [];
    for (const entry of groups) {
      const group = mapOf(entry);
      if (group === null || typeof group['name'] !== 'string' || group['type'] !== 'select'
        || group['exclude-type'] !== LEAK_PROTECTION_EXCLUDED_TYPES
        || group['empty-fallback'] !== 'REJECT' || stringListOf(group['proxies'])[0] !== 'REJECT'
        || group['hidden'] !== true) { continue; }
      const name = group['name'];
      const rules = stringListOf(raw['rules']);
      const dns = mapOf(raw['dns']);
      if ((rules[0] === `${WEBRTC_STUN_UDP},${name}` && rules[1] === `${WEBRTC_STUN_UDP},REJECT`)
        || (dns !== null && (stringListOf(dns['nameserver'])[0] === TunBoxProfileBuilder.protectedDnsUpstream(name)
          || stringListOf(dns['nameserver'])[0] === `tls://1.1.1.1:853#${name}`))) {
        return name;
      }
    }
    return '';
  }

  static protectedProxyMode(raw: Record<string, Object>, group: string): string {
    const rules = stringListOf(raw['rules']);
    if (raw['mode'] === 'rule' && group.length > 0 && rules[0] === `${WEBRTC_STUN_UDP},${group}`
      && rules[1] === `${WEBRTC_STUN_UDP},REJECT`) {
      if (rules.length === 3 && rules[2] === 'MATCH,DIRECT') { return 'direct'; }
      if (rules.length === 4 && rules[2] === 'MATCH,GLOBAL' && rules[3] === 'MATCH,REJECT') { return 'global'; }
    }
    const mode = raw['mode'];
    return typeof mode === 'string' && (mode === 'rule' || mode === 'direct' || mode === 'global') ? mode : '';
  }
  static smartAvailable(config: Record<string, Object>): boolean {
    const input = new TunBoxProfileInput();
    input.useSmart = true;
    const result = new TunBoxProfileResult();
    const copy = JSON.parse(JSON.stringify(config)) as Record<string, Object>;
    TunBoxProfileBuilder.addSmart(copy, input, result);
    return result.error.length === 0 && result.smartGroupName.length > 0;
  }

  static async enhanceStandalone(yaml: string, input: TunBoxProfileInput): Promise<TunBoxProfileResult> {
    const raw = await coreBridge.decodeYaml(yaml);
    const result = new TunBoxProfileResult();
    TunBoxProfileBuilder.addSmart(raw, input, result);
    return TunBoxProfileBuilder.finish(raw, result);
  }

  private static uniqueGroupName(base: string, names: Set<string>): string {
    let name = base;
    let suffix = 2;
    while (names.has(name)) { name = `${base} (TunBox ${suffix++})`; }
    names.add(name);
    return name;
  }

  /**
   * 仅切出顶层 `dns:` 段供 `decodeYaml` 解码；若存在锚点/别名或顶层 JSON 则退回全文。
   */
  private static extractTopLevelDnsYaml(yaml: string): string {
    const trimmed = yaml.trimStart();
    if (trimmed.length === 0) {
      return '';
    }
    if (trimmed.startsWith('{') || yaml.indexOf('&') >= 0 || yaml.indexOf('*') >= 0) {
      return yaml;
    }
    const lines = yaml.split('\n');
    const out: string[] = [];
    let inDns = false;
    for (let i = 0; i < lines.length; i++) {
      const rawLine = lines[i];
      const line = rawLine.endsWith('\r') ? rawLine.substring(0, rawLine.length - 1) : rawLine;
      if (!inDns) {
        if (/^dns\s*:/.test(line)) {
          out.push(line);
          const rest = line.substring(line.indexOf(':') + 1).trim();
          if (rest.length > 0 && !rest.startsWith('#')) {
            return out.join('\n');
          }
          inDns = true;
        }
        continue;
      }
      if (/^[A-Za-z0-9_-]+\s*:/.test(line) || /^\.\.\.\s*$/.test(line) || /^---\s*$/.test(line)) {
        break;
      }
      out.push(line);
    }
    return out.length > 0 ? out.join('\n') : '';
  }

  private static addSmart(raw: Record<string, Object>, input: TunBoxProfileInput,
    result: TunBoxProfileResult): void {
    if (!input.useSmart) { return; }
    const names: Set<string> = new Set<string>(['GLOBAL', 'DIRECT', 'REJECT', 'PASS']);
    const candidates: string[] = [];
    const excluded = new RegExp(ClashConfigGenerator.SMART_INFO_NODE_FILTER, 'i');
    if (Array.isArray(raw['proxies'])) {
      for (const item of raw['proxies'] as Object[]) {
        const proxy = mapOf(item);
        const name = proxy === null ? undefined : proxy['name'];
        if (typeof name !== 'string' || name.length === 0) { continue; }
        const reserved = names.has(name);
        names.add(name);
        const type = proxy !== null && typeof proxy['type'] === 'string' ? proxy['type'] as string : '';
        if (!reserved && !excluded.test(name) && !name.startsWith('__')
          && !['direct', 'reject', 'reject-drop', 'pass', 'compatible'].includes(type.toLowerCase())) { candidates.push(name); }
      }
    }
    const providers = mapOf(raw['proxy-providers']);
    const providerNames = providers === null ? [] : Object.keys(providers);
    if (candidates.length < 2 && providerNames.length === 0) {
      // 单个有效节点不需要智能选点，仍沿用订阅原有的代理组与规则。
      if (candidates.length === 0) {
        result.error = '本订阅没有足够的智能选点候选节点';
      }
      return;
    }
    const groups: Object[] = Array.isArray(raw['proxy-groups']) ? raw['proxy-groups'] as Object[] : [];
    let primary: Record<string, Object> | null = null;
    for (const item of groups) {
      const group = mapOf(item);
      if (group === null || typeof group['name'] !== 'string') { continue; }
      names.add(group['name'] as string);
      if (primary === null && group['type'] === 'select' && group['name'] !== 'GLOBAL') { primary = group; }
    }
    const catchall = TunBoxProfileBuilder.lastMatchTarget(stringListOf(raw['rules']));
    if (catchall.length > 0 && !['DIRECT', 'REJECT', 'REJECT-DROP', 'PASS'].includes(catchall)) {
      primary = null;
      for (const item of groups) {
        const group = mapOf(item);
        if (group !== null && group['name'] === catchall && group['type'] === 'select') { primary = group; break; }
      }
    }
    const smartName = TunBoxProfileBuilder.uniqueGroupName(ClashConfigGenerator.SMART_GROUP_NAME, names);
    const smart: Record<string, Object> = {};
    smart['name'] = smartName;
    smart['type'] = 'smart';
    smart['hidden'] = true;
    smart['proxies'] = candidates;
    if (providerNames.length > 0) { smart['use'] = providerNames; }
    smart['url'] = input.smartTestUrl || LatencyTestUrl.DEFAULT_URL;
    smart['exclude-type'] = 'Direct|Reject|RejectDrop|Pass|Compatible';
    smart['exclude-filter'] = ClashConfigGenerator.SMART_INFO_NODE_FILTER;
    if (input.smartPolicyPriority.length > 0) { smart['policy-priority'] = input.smartPolicyPriority; }
    if (primary !== null) {
      primary['proxies'] = [smartName, ...stringListOf(primary['proxies'])];
      result.smartParentGroupName = primary['name'] as string;
    } else {
      const rules = stringListOf(raw['rules']);
      let target = TunBoxProfileBuilder.lastMatchTarget(rules);
      if (target.length === 0 && groups.length > 0) {
        const first = mapOf(groups[0]);
        if (first !== null && typeof first['name'] === 'string') { target = first['name'] as string; }
      }
      const bareGlobal = target === 'GLOBAL'
        || (target.length === 0 && groups.length === 0 && rules.length === 0);
      if (!bareGlobal && (target.length === 0 || ['DIRECT', 'REJECT', 'REJECT-DROP', 'PASS'].includes(target))) {
        result.error = '本订阅没有可用于智能选择的代理出口';
        return;
      }
      const parentName = TunBoxProfileBuilder.uniqueGroupName('TunBox 代理选择', names);
      const parent: Record<string, Object> = {};
      parent['name'] = parentName;
      parent['type'] = 'select';
      parent['hidden'] = true;
      // Built-in GLOBAL contains all proxy-groups; placing GLOBAL inside a select
      // group would create a cycle (`parent -> GLOBAL -> parent`). Wrap Smart and
      // the eligible proxies directly instead.
      parent['proxies'] = bareGlobal ? [smartName, ...candidates] : [smartName, target];
      if (bareGlobal && providerNames.length > 0) { parent['use'] = providerNames; }
      groups.unshift(parent);
      if (bareGlobal && rules.length === 0) {
        raw['rules'] = [`MATCH,${parentName}`];
      } else {
        raw['rules'] = rules.map((rule: string): string => {
          const parts = rule.split(',');
          const index = TunBoxProfileBuilder.ruleTargetIndex(rule);
          if (index > 0 && parts[index].trim() === target) { parts[index] = parentName; }
          return parts.join(',');
        });
      }
      result.smartParentGroupName = parentName;
    }
    groups.push(smart);
    for (const item of groups) {
      const group = mapOf(item);
      if (group !== null && group['name'] === 'GLOBAL' && group['type'] === 'select') {
        group['proxies'] = [smartName, ...stringListOf(group['proxies'])];
      }
    }
    raw['proxy-groups'] = groups;
    result.smartGroupName = smartName;
  }

  /**
   * FlClash 同构构建（异步壳）：内核解析 profile + overlay 解码 → 纯函数 compose。
   * 任何一步失败都返回 ok=false（调用方拒绝启动内核，与 FlClash applyProfile 抛错一致）。
   */
  static async build(input: TunBoxProfileInput): Promise<TunBoxProfileResult> {
    if (input.profilePath.length === 0 || input.overlayYaml.trim().length === 0) {
      const empty = new TunBoxProfileResult();
      empty.error = 'profile 路径或 overlay 为空';
      return empty;
    }
    // ① 内核解析 profile（FlClash getConfig；解析失败 = 订阅坏，如实上抛）
    const base = await coreBridge.getProfileBase(input.profilePath);
    // ② overlay（生成器产物）→ map：本仓 patchClashConfig 等价物
    const overlay = await coreBridge.decodeYaml(input.overlayYaml);
    // 每 profile 覆盖层（FlClash generalOverrideJson 语义：先于显式 patch 键）
    let overrides: Record<string, Object> | null = null;
    if (input.overrideYaml.trim().length > 0) {
      overrides = await coreBridge.decodeYaml(input.overrideYaml);
    }
    const data = new TunBoxBaseData();
    data.config = base.config;
    if (input.profileYaml.trim().length > 0) {
      // RawConfig 已填 redir-host/ipv6=false 等默认值，不能用它判断用户是否写过该键。
      // 无 YAML 锚点引用时仅切片顶层 dns 段解码，避免将上万条 rules/proxies 再次反序列化到 ArkTS 堆。
      const dnsYaml = TunBoxProfileBuilder.extractTopLevelDnsYaml(input.profileYaml);
      if (dnsYaml.length > 0) {
        const source = await coreBridge.decodeYaml(dnsYaml);
        data.profileDns = mapOf(source['dns']) ?? {} as Record<string, Object>;
      } else {
        data.profileDns = {} as Record<string, Object>;
      }
    }
    data.digest = base.digest;
    data.proxies = base.proxies;
    data.proxyGroups = base.proxyGroups;
    data.rules = base.rules;
    data.matchRules = base.matchRules;
    const result = TunBoxProfileBuilder.compose(data, overlay, overrides, input);
    // legacy provider 缓存迁移（FlClash `_migrateLegacyProviderFile`：best-effort，
    // 失败只留文件下次重下；新路径已存在或源不存在都跳过）。
    for (const migration of result.providerMigrations) {
      try {
        if (migration.from === migration.to) {
          continue;
        }
        if (fs.accessSync(migration.to)) {
          continue;
        }
        if (!fs.accessSync(migration.from)) {
          continue;
        }
        const slash = migration.to.lastIndexOf('/');
        if (slash > 0) {
          fs.mkdirSync(migration.to.substring(0, slash), true);
        }
        fs.renameSync(migration.from, migration.to);
      } catch (e) {
        AppLogger.warn(TAG, `provider cache migrate skipped: ${AppLogger.errText(e)}`);
      }
    }
    return result;
  }

  /**
   * 纯函数 compose：map patch 链 + JSON dump（build 的同步主体）。
   * 单独拆出来是为了让门禁在 Node 里直接喂 map 真跑（内核桥打桩），
   * 与生产路径共用同一份实现 —— 门禁测的就是上线代码。
   */
  static compose(base: TunBoxBaseData, overlay: Record<string, Object>,
    overrides: Record<string, Object> | null, input: TunBoxProfileInput): TunBoxProfileResult {
    const out = new TunBoxProfileResult();
    const raw = base.config;
    out.profileProxies = base.proxies;
    out.profileGroups = base.proxyGroups;
    out.profileRules = base.rules;
    const applied: string[] = [];
    // overrides 顶层键先进 raw（FlClash generalOverrideJson 语义）；
    // dns/tun/sniffer/ntp 四段**按按键合并**（同 mergeDnsOverride/mergeSnifferOverride，
    // 不能整段替换），各在本段处理时读 overrides，不在这里整段铺。
    if (overrides !== null) {
      const top: Record<string, Object> = {};
      for (const key of Object.keys(overrides)) {
        if (key === 'dns' || key === 'tun' || key === 'sniffer' || key === 'ntp') {
          continue;
        }
        const value = overrides[key];
        if (value !== undefined && value !== null) {
          top[key] = value;
        }
      }
      TunBoxProfileBuilder.setAll(raw, top);
    }
    // ③ patch 链（upstream _makeRealProfileTask 逐键顺序）
    // 3.1 控制器 / 端口 / 杂项运行期键（overlay 值 + FlClash 清零默认）
    for (const key of ['external-controller', 'secret', 'mixed-port', 'mode', 'log-level',
      'ipv6', 'unified-delay', 'tcp-concurrent', 'allow-lan', 'bind-address']) {
      const value = overlay[key];
      if (value !== undefined && value !== null) {
        raw[key] = value;
        applied.push(key);
      }
    }
    raw['external-ui'] = '';
    raw['external-ui-url'] = '';
    raw['external-ui-name'] = '';
    raw['external-controller-tls'] = '';
    raw['external-controller-unix'] = '';
    raw['external-controller-pipe'] = '';
    // iptables 多接口（FlClash task.dart:172-178）：inbound-interface 含空格 ⇒
    // 内核无法确定入口接口，整段禁用，不留歧义。
    const iptables = mapOf(raw['iptables']);
    if (iptables !== null) {
      const inboundInterface = iptables['inbound-interface'];
      if (typeof inboundInterface === 'string' && inboundInterface.indexOf(' ') >= 0) {
        const iptablesOff: Record<string, Object> = {};
        iptablesOff['enable'] = false;
        raw['iptables'] = iptablesOff;
      }
    }
    raw['interface-name'] = '';
    raw['port'] = 0;
    raw['socks-port'] = 0;
    raw['redir-port'] = 0;
    raw['tproxy-port'] = 0;
    raw['keep-alive-interval'] = KEEP_ALIVE_INTERVAL;
    raw['routing-mark'] = 0;
    raw['find-process-mode'] = FIND_PROCESS_MODE_OHOS;
    raw['allow-lan'] = false;
    raw['authentication'] = [];
    raw['skip-auth-prefixes'] = [];
    // FlClash patch 默认（PatchClashConfig @Default(true)）
    if (raw['unified-delay'] === undefined || raw['unified-delay'] === null) {
      raw['unified-delay'] = true;
    }
    if (raw['tcp-concurrent'] === undefined || raw['tcp-concurrent'] === null) {
      raw['tcp-concurrent'] = true;
    }
    // meow-rs Issue #1062 将未声明 strict 时的 rules 准入改为了默认严格模式，
    // 导致机场订阅中常见的非 ASCII 域名等规则直接阻断启动或热重载；
    // 除非订阅或用户覆盖层显式声明 strict，否则默认按宽容模式加载。
    if (raw['strict'] === undefined || raw['strict'] === null) {
      raw['strict'] = false;
    }
    raw['geo-auto-update'] = false;
    raw['geo-update-interval'] = 24;

    // 3.2 tun（FlClash task.dart:214-227）：{...profile tun, dns-hijack: default,
    //     ...overrides.tun 按键, ...patch tun coreJson, auto-detect-interface: true}
    //     —— dns-hijack 在 overrides 之前，用户可改；auto-detect-interface 恒 true 压轴。
    const tunPatch = mapOf(overlay['tun']);
    const tun: Record<string, Object> = {};
    const rawTun = mapOf(raw['tun']);
    if (rawTun !== null) {
      TunBoxProfileBuilder.setAll(tun, rawTun);
    }
    tun['dns-hijack'] = [DEFAULT_DNS_HIJACK];
    const overridesTun = overrides !== null ? mapOf(overrides['tun']) : null;
    if (overridesTun !== null) {
      TunBoxProfileBuilder.setAll(tun, overridesTun);
    }
    if (tunPatch !== null) {
      TunBoxProfileBuilder.setAll(tun, tunPatch);
    }
    tun['enable'] = input.tunEnabled;
    tun['auto-detect-interface'] = true;
    if (input.mtu > 0) {
      tun['mtu'] = input.mtu;
    }
    raw['tun'] = tun;
    applied.push('tun');

    // 3.3 sniffer（FlClash task.dart:230-248）：mergeSnifferOverride 按键合并
    //     （sniff 子表按协议名大小写无关替换），ports 归一化为字符串。
    //     overlay sniffer = App 设置块；overrides sniffer 再在其后按键合并。
    const rawSniffer = mapOf(raw['sniffer']);
    const overlaySniffer = mapOf(overlay['sniffer']);
    const overridesSniffer = overrides !== null ? mapOf(overrides['sniffer']) : null;
    if (overlaySniffer !== null || overridesSniffer !== null || (!input.sniffingEnabled && rawSniffer !== null)) {
      const sniffer: Record<string, Object> = {};
      if (rawSniffer !== null) {
        TunBoxProfileBuilder.setAll(sniffer, rawSniffer);
        if (!input.sniffingEnabled && overlaySniffer === null) {
          sniffer['enable'] = false;
        }
      }
      if (overlaySniffer !== null) {
        TunBoxProfileBuilder.mergeSnifferOverride(sniffer, overlaySniffer);
      }
      if (overridesSniffer !== null) {
        TunBoxProfileBuilder.mergeSnifferOverride(sniffer, overridesSniffer);
      }
      raw['sniffer'] = sniffer;
    }
    const snifferMap = mapOf(raw['sniffer']);
    if (snifferMap !== null) {
      const sniff = mapOf(snifferMap['sniff']);
      if (sniff !== null) {
        for (const key of Object.keys(sniff)) {
          const entry = mapOf(sniff[key]);
          if (entry === null || entry['ports'] === undefined || !Array.isArray(entry['ports'])) {
            continue;
          }
          const ports: string[] = [];
          for (const item of entry['ports'] as Object[]) {
            ports.push(TunBoxProfileBuilder.scalarText(item));
          }
          entry['ports'] = ports;
        }
      }
    }

    // 3.4 profile.store-selected = false（FlClash；选择由 App 的 selectedMap 恢复）
    const existingProfileSection = mapOf(raw['profile']);
    const profileSection: Record<string, Object> =
      existingProfileSection !== null ? existingProfileSection : {} as Record<string, Object>;
    profileSection['store-selected'] = false;
    raw['profile'] = profileSection;
    applied.push('profile');

    // 3.5 provider 全部收容（FlClash task.dart:135-160 confineProviders）：
    //     全部非 inline（含 file 型）→ path = <profiles>/providers/<id>/<type>/<md5(key)>
    //     有 URL：key = name@url；无 URL：key = section/name（proxies/rules 归属）。
    //     有 URL 的旧 URL-only 缓存记一笔迁移（build 侧 best-effort 改名）。
    //
    //     测速核例外（input.skipUncachedRuleProviders）：http 规则集的缓存文件还不在盘上时，
    //     换成同名空 inline —— 内核不为它联网，测速不必先等规则集下载（每个最多 20s）。
    //     只动 rule-providers；proxy-providers 是节点来源，必须照常加载。
    let confined = 0;
    let uncached = 0;
    let offlineRules = 0;
    const providerSections: string[][] = [['proxy-providers', 'proxies'], ['rule-providers', 'rules']];
    for (const pair of providerSections) {
      const section = pair[0];
      const type = pair[1];
      const providers = mapOf(raw[section]);
      if (providers === null) {
        continue;
      }
      for (const name of Object.keys(providers)) {
        const provider = mapOf(providers[name]);
        if (provider === null) {
          continue;
        }
        if (provider['type'] === 'inline') {
          continue;
        }
        const url = provider['url'];
        const hasUrl = typeof url === 'string' && url.length > 0;
        const headers = mapOf(provider['header']);
        const hasCustomHeaders = headers !== null && Object.keys(headers).length > 0;
        const sharedRuleCache = section === 'rule-providers'
          && provider['type'] === 'http' && hasUrl && !hasCustomHeaders;
        const key = hasUrl ? `${name}@${url}` : `${section}/${name}`;
        const perProfilePath = `${input.profilesDir}/providers/${input.profileId}/${type}/${md5Hex(key)}`;
        const legacyUrlPath = hasUrl
          ? `${input.profilesDir}/providers/${input.profileId}/${type}/${md5Hex(url as string)}` : '';
        const cachePath = sharedRuleCache
          ? `${input.profilesDir}/providers/shared/rules/${md5Hex(url as string)}`
          : perProfilePath;
        const migrationSources: string[] = [];
        if (sharedRuleCache) {
          migrationSources.push(perProfilePath);
          if (legacyUrlPath.length > 0 && legacyUrlPath !== perProfilePath) {
            migrationSources.push(legacyUrlPath);
          }
        } else if (hasUrl && legacyUrlPath.length > 0 && legacyUrlPath !== cachePath) {
          migrationSources.push(legacyUrlPath);
        }
        let hasCache = TunBoxProfileBuilder.fileExists(cachePath);
        if (!hasCache) {
          for (const source of migrationSources) {
            if (TunBoxProfileBuilder.fileExists(source)) {
              hasCache = true;
              break;
            }
          }
        }
        // behavior 不是字符串的条目不碰：内核本来就会拒它，报错要保持是内核的原话。
        const behavior = provider['behavior'];
        if (input.skipUncachedRuleProviders && section === 'rule-providers'
          && provider['type'] === 'http' && typeof behavior === 'string' && !hasCache) {
          const placeholder: Record<string, Object> = {};
          const emptyPayload: string[] = [];
          placeholder['type'] = 'inline';
          placeholder['behavior'] = behavior;
          placeholder['payload'] = emptyPayload;
          providers[name] = placeholder;
          offlineRules += 1;
          continue;
        }
        provider['path'] = cachePath;
        for (const source of migrationSources) {
          const migration = new TunBoxProviderMigration();
          migration.from = source;
          migration.to = cachePath;
          out.providerMigrations.push(migration);
        }
        confined += 1;
        if (provider['type'] === 'http' && hasUrl && !hasCache) {
          uncached += 1;
        }
      }
      applied.push(section);
    }
    out.confinedProviders = confined;
    out.uncachedProviders = uncached;
    out.offlineRuleProviders = offlineRules;

    // 3.6 geox-url / global-ua（FlClash task.dart:280-281）：
    //     geox-url 整段取补丁值（profile 自己的值丢弃）；
    //     global-ua 取设置值，空 = 默认 UA（provider 拉取 UA 同样取此值）。
    const geox: Record<string, Object> = {};
    for (const key of Object.keys(GEOX_URL)) {
      geox[key] = GEOX_URL[key];
    }
    raw['geox-url'] = geox;
    raw['global-ua'] = input.globalUa.trim().length > 0 ? input.globalUa.trim() : tunboxUserAgent();
    applied.push('global-ua');

    // 3.7 hosts：profile hosts + overlay hosts per-key 覆盖（FlClash hosts 语义）
    const overlayHosts = mapOf(overlay['hosts']);
    if (overlayHosts !== null) {
      const hosts: Record<string, Object> = {};
      const rawHosts = mapOf(raw['hosts']);
      if (rawHosts !== null) {
        TunBoxProfileBuilder.setAll(hosts, rawHosts);
      }
      TunBoxProfileBuilder.setAll(hosts, overlayHosts);
      raw['hosts'] = hosts;
      applied.push('hosts');
    } else if (raw['hosts'] === undefined || raw['hosts'] === null) {
      raw['hosts'] = {} as Record<string, Object>;
    }

    // 3.8 DNS：恢复 0.8 的来源开关；用户覆盖仍最后按键应用。
    const baseDns = mapOf(raw['dns']);
    const sourceDns = base.profileDns ?? baseDns;
    const isEnableDns = baseDns !== null && baseDns['enable'] === true;
    const overlayDns = mapOf(overlay['dns']);
    const useAppDns = overlayDns !== null
      && (input.dnsOverrideEnabled || input.dnsLeakProtectionEnabled || !isEnableDns);
    const sanitizedBaseDns = baseDns !== null
      ? TunBoxProfileBuilder.sanitizeProfileDnsUpstreams(baseDns, overlayDns, !useAppDns) : null;
    let rawDns: Record<string, Object> = {};
    if (useAppDns && overlayDns !== null) {
      TunBoxProfileBuilder.setAll(rawDns, overlayDns);
      // 机场入口解析不能被公共 DNS 抢答；专用上游替换，不拼接公共列表。
      if (isEnableDns && sanitizedBaseDns !== null) {
        const usableProxyNs = stringListOf(sanitizedBaseDns['proxy-server-nameserver']);
        if (usableProxyNs.length > 0) {
          rawDns['proxy-server-nameserver'] = usableProxyNs;
        }
        // 默认应用策略与机场策略按域名合并，同域名由机场值覆盖。
        const policyKeys: string[] = input.dnsLeakProtectionEnabled
          ? ['proxy-server-nameserver-policy'] : ['nameserver-policy', 'proxy-server-nameserver-policy'];
        for (const key of policyKeys) {
          const policy = mapOf(sanitizedBaseDns[key]);
          const inheritedPolicy = key === 'proxy-server-nameserver-policy'
            && usableProxyNs.length === 0
            && stringListOf(rawDns['proxy-server-nameserver']).length > 0
            ? mapOf(sanitizedBaseDns['nameserver-policy']) : null;
          if (policy !== null || inheritedPolicy !== null) {
            const merged: Record<string, Object> = {};
            const appPolicy = mapOf(rawDns[key]);
            if (appPolicy !== null) { TunBoxProfileBuilder.setAll(merged, appPolicy); }
            // 应用首次引入专用 proxy resolver 时，保住原通用解析器的入口策略。
            if (inheritedPolicy !== null) { TunBoxProfileBuilder.setAll(merged, inheritedPolicy); }
            if (policy !== null) { TunBoxProfileBuilder.setAll(merged, policy); }
            rawDns[key] = merged;
          }
        }
      }
    } else if (sanitizedBaseDns !== null) {
      TunBoxProfileBuilder.setAll(rawDns, sanitizedBaseDns);
      const authored = sourceDns !== null ? Object.keys(sourceDns) : [];
      // 旧 ensureFakeIpForProfileDns：只补未声明的模式/IPv4 池/最小过滤表。
      // 已声明的模式沿用 native 规范值，不能把默认填充的 redir-host 当用户选择。
      if (isEnableDns && !authored.includes('enhanced-mode')) {
        rawDns['enhanced-mode'] = 'fake-ip';
        if (!authored.includes('fake-ip-range')) { rawDns['fake-ip-range'] = '198.18.0.1/16'; }
        if (!authored.includes('fake-ip-filter')) {
          rawDns['fake-ip-filter'] = ['*.lan', '*.local', 'localhost.ptlogin2.qq.com',
            '+.msftconnecttest.com', '+.msftncsi.com'];
        }
      }
      // native 的 ipv6=false 是默认值；仅原文显式 false 才代表用户关闭 DNS IPv6。
      if (!authored.includes('ipv6')) { rawDns['ipv6'] = input.ipv6Enabled === true; }
    }
    const overridesDns = overrides !== null ? mapOf(overrides['dns']) : null;
    if (overridesDns !== null && !input.dnsLeakProtectionEnabled) {
      rawDns = TunBoxProfileBuilder.mergeDnsOverride(rawDns, overridesDns);
    } else if (overridesDns !== null) {
      for (const key of ['proxy-server-nameserver', 'proxy-server-nameserver-policy']) {
        const value = overridesDns[key];
        if (value !== undefined && value !== null) { rawDns[key] = value; }
      }
    }
    if (input.appendSystemDns && !input.dnsLeakProtectionEnabled) {
      const nameserver = stringListOf(rawDns['nameserver']);
      if (!nameserver.includes('system://')) {
        rawDns['nameserver'] = [...nameserver, 'system://'];
      }
    }
    // 与旧 enforceTunnelContract 相同的平台约束，只处理 map，不改任何解析上游。
    const dnsMode = rawDns['enhanced-mode'];
    const fake = typeof dnsMode === 'string' && dnsMode.toLowerCase() === 'fake-ip';
    const dns6 = input.ipv6Enabled === true && fake && rawDns['ipv6'] !== false;
    rawDns['ipv6'] = dns6;
    if (dns6) {
      rawDns['fake-ip-range6'] = 'fdfe:dcba:9876::/64';
    } else {
      const withoutPool: Record<string, Object> = {};
      for (const key of Object.keys(rawDns)) {
        if (key !== 'fake-ip-range6') { withoutPool[key] = rawDns[key]; }
      }
      rawDns = withoutPool;
    }
    // DNS listen is app-owned. Bind only the reserved loopback port for this core;
    // preserve profile upstreams and all other DNS policy without exposing a socket.
    if (input.dnsPort > 0) { rawDns['listen'] = `127.0.0.1:${input.dnsPort}`; }
    raw['dns'] = rawDns;
    applied.push('dns');

    // 3.8b ntp（FlClash task.dart:307-313）：仅 overrides 非空时按键合并进 raw.ntp。
    const overridesNtp = overrides !== null ? mapOf(overrides['ntp']) : null;
    if (overridesNtp !== null && Object.keys(overridesNtp).length > 0) {
      const rawNtp: Record<string, Object> = {};
      const existingNtp = mapOf(raw['ntp']);
      if (existingNtp !== null) {
        TunBoxProfileBuilder.setAll(rawNtp, existingNtp);
      }
      TunBoxProfileBuilder.setAll(rawNtp, overridesNtp);
      raw['ntp'] = rawNtp;
      applied.push('ntp');
    }

    // 3.9 providers 声明段合并（FlClash injectUnconfinedProviders: injected 先铺，
    //     profile 后铺，同名 profile 赢；injected 路径保持落盘原值，不二次收容）。
    for (const key of ['proxy-providers', 'rule-providers']) {
      const injected = mapOf(overlay[key]);
      if (injected === null || Object.keys(injected).length === 0) {
        continue;
      }
      const merged: Record<string, Object> = {};
      TunBoxProfileBuilder.setAll(merged, injected);
      const rawProviders = mapOf(raw[key]);
      if (rawProviders !== null) {
        TunBoxProfileBuilder.setAll(merged, rawProviders);
      }
      raw[key] = merged;
    }

    // 3.10 rules（FlClash task.dart:338-373）：保留全部附加规则，不设目标白名单；
    //     仅把附加规则里 target=MATCH 的项替换为选定 matchTarget（缺省 = 最后 profile MATCH）。
    //     [...added, ...profile] 前置；no-resolve 等参数原样保留。
    //     例外（裸节点订阅）：订阅没有任何自定义策略组且没有任何规则（仅 proxies / proxy-providers，
    //     例如 Sub-Store 节点清单或分享链接列表），在 rule 模式下内核无规则可命中会全部落到 DIRECT，
    //     且启动确认找不到规则出口。此时不合成伪造策略组，直接补一条尾规则 `MATCH,GLOBAL`，
    //     让内核内置 GLOBAL 组承担出口与热切换。
    const profileRules = stringListOf(raw['rules']);
    const rawGroupsList = Array.isArray(raw['proxy-groups']) ? raw['proxy-groups'] as Object[] : [];
    let hasNonGlobalGroup = false;
    for (const item of rawGroupsList) {
      const g = mapOf(item);
      if (g !== null && typeof g['name'] === 'string' && g['name'] !== 'GLOBAL') {
        hasNonGlobalGroup = true;
        break;
      }
    }
    const rawProxiesCount = Array.isArray(raw['proxies']) ? (raw['proxies'] as Object[]).length : 0;
    const rawProxyProviders = mapOf(raw['proxy-providers']);
    const hasOutbounds = rawProxiesCount > 0
      || (rawProxyProviders !== null && Object.keys(rawProxyProviders).length > 0);
    const bareProxies = !hasNonGlobalGroup && profileRules.length === 0 && hasOutbounds;
    // The producer emits only intentional additions in profile mode, with MATCH
    // as the app's proxy-policy placeholder. Never silently drop user rules here.
    const addedRules = stringListOf(overlay['rules']);
    let replacementTarget = input.matchTarget.trim();
    if (replacementTarget.length === 0) {
      replacementTarget = TunBoxProfileBuilder.lastMatchTarget(profileRules);
    }
    if (replacementTarget.length === 0 && bareProxies) {
      replacementTarget = 'GLOBAL';
    }
    const finalAddedRules: string[] = [];
    for (const rule of addedRules) {
      if (replacementTarget.length > 0 && TunBoxProfileBuilder.ruleTargetIsMatch(rule)) {
        finalAddedRules.push(TunBoxProfileBuilder.replaceMatchTarget(rule, replacementTarget));
      } else {
        finalAddedRules.push(rule);
      }
    }
    const bareFallback: string[] = bareProxies && TunBoxProfileBuilder.lastMatchTarget(finalAddedRules).length === 0
      ? ['MATCH,GLOBAL'] : [];
    raw['rules'] = [...finalAddedRules, ...profileRules, ...bareFallback];
    applied.push('rules');

    // Meow's top-level `lan-*-ips` accepts only a CIDR list. mihomo configs
    // commonly carry `lan-allowed-ips: null` / `lan-disallowed-ips: null`,
    // which the kernel rejects ("lan-*-ips must be a list of CIDRs, not
    // null"). A null value means unset, so drop the key instead of guessing
    // a range and silently widening inbound access.
    TunBoxProfileBuilder.addSmart(raw, input, out);
    // 3.11 为用户自定义规则 / 规则集引用的「自定义策略组」（如 AI 服务、流媒体、Telegram）
    //      按需自动合成 select 策略组，保证跨订阅导入规则不会触发内核 "proxy not found"。
    TunBoxProfileBuilder.synthesizeMissingRuleGroups(raw, finalAddedRules, replacementTarget);
    out.applied = applied.join(',');
    return TunBoxProfileBuilder.finish(raw, out);
  }

  private static finish(raw: Record<string, Object>, out: TunBoxProfileResult): TunBoxProfileResult {
    if (out.error.length > 0) { return out; }
    // ④ 结构化投影：组/规则/proxies（JSON dump 后的文本不再给 App 解析；
    //    钉选解析直接吃 map 数据）
    const groupInfos: TunBoxGroupInfo[] = [];
    if (Array.isArray(raw['proxy-groups'])) {
      for (const item of raw['proxy-groups'] as Object[]) {
        const group = mapOf(item);
        if (group === null || typeof group['name'] !== 'string') {
          continue;
        }
        const info = new TunBoxGroupInfo();
        info.name = group['name'];
        info.type = typeof group['type'] === 'string' ? group['type'] : '';
        for (const member of stringListOf(group['proxies'])) {
          info.members.push(member);
        }
        groupInfos.push(info);
      }
    }
    out.groups = groupInfos;
    out.rules = stringListOf(raw['rules']);
    const proxyNames: string[] = [];
    if (Array.isArray(raw['proxies'])) {
      for (const item of raw['proxies'] as Object[]) {
        const proxy = mapOf(item);
        const name = proxy !== null ? proxy['name'] : undefined;
        if (typeof name === 'string' && name.length > 0) {
          proxyNames.push(name);
        }
      }
    }
    out.proxyNames = proxyNames;

    // ⑤ dump：JSON（JSON ⊂ YAML；内核同一解析器加载，mihomo -t 实测通过）
    try {
      // Meow 的顶层 `lan-*-ips` 只接受 CIDR 列表；mihomo 配置常见
      // `lan-allowed-ips: null` / `lan-disallowed-ips: null`，内核直接拒绝。
      // null 即未设置，序列化时丢键（ArkTS 禁用 delete）。
      const dump: Record<string, Object> = {};
      for (const name of Object.keys(raw)) {
        if ((name === 'lan-allowed-ips' || name === 'lan-disallowed-ips') && raw[name] === null) {
          continue;
        }
        dump[name] = raw[name];
      }
      out.yaml = JSON.stringify(dump);
      out.ok = true;
    } catch (e) {
      out.error = `配置序列化失败：${String(e)}`;
    }
    return out;
  }

  /**
   * provider 缓存文件是否已经在盘上且非空（查不了一律按「没有」，不抛）。
   * 空文件按「没有」：内核解析它会失败，然后照样回落到联网下载。
   */
  private static fileExists(path: string): boolean {
    try {
      return fs.statSync(path).size > 0;
    } catch (e) {
      return false;
    }
  }

  /** 目标键覆盖（浅合并；undefined 值跳过）。 */
  private static setAll(target: Record<string, Object>, source: Record<string, Object>): void {
    for (const key of Object.keys(source)) {
      const value = source[key];
      if (value !== undefined && value !== null) {
        target[key] = value;
      }
    }
  }

  /** 标量 → 文本（sniffer ports 归一化用；FlClash `item.toString()` 同款）。 */
  private static scalarText(value: Object): string {
    if (typeof value === 'string') {
      return value;
    }
    if (typeof value === 'number' || typeof value === 'boolean') {
      return String(value);
    }
    return '';
  }

  /**
   * 判断单个 DNS 上游是否指向本机回环或未指定地址（127.0.0.0/8、0.0.0.0、::1、::、localhost）。
   * 常见于订阅把 `proxy-server-nameserver` 指回自身 `dns.listen`（如 `udp://127.0.0.1:7874`）
   * 或路由器 OpenClash/SmartDNS 端口；应用接管 `dns.listen` 并在移动端沙箱运行后，
   * 这些回环地址必然不可达（ECONNREFUSED）或引发自回环/FakeIP 死锁。
   */
  static isLoopbackOrUnspecifiedDnsUpstream(entry: string): boolean {
    const trimmed = entry.trim();
    if (trimmed.length === 0) { return false; }
    let end = trimmed.length;
    const q = trimmed.indexOf('?');
    if (q >= 0 && q < end) { end = q; }
    const h = trimmed.indexOf('#');
    if (h >= 0 && h < end) { end = h; }
    const core = trimmed.substring(0, end).trim().toLowerCase();
    if (core.length === 0 || core === 'system' || core.startsWith('system://')
      || core.startsWith('dhcp://') || core.startsWith('rcode://')) {
      return false;
    }
    const schemeSep = core.indexOf('://');
    let authority = schemeSep >= 0 ? core.substring(schemeSep + 3) : core;
    const slash = authority.indexOf('/');
    if (slash >= 0) { authority = authority.substring(0, slash); }
    const at = authority.lastIndexOf('@');
    if (at >= 0) { authority = authority.substring(at + 1); }
    authority = authority.trim();
    if (authority.length === 0) { return false; }

    let host = '';
    if (authority.startsWith('[')) {
      const close = authority.indexOf(']');
      if (close < 0) { return false; }
      host = authority.substring(1, close);
    } else {
      const firstColon = authority.indexOf(':');
      const lastColon = authority.lastIndexOf(':');
      if (firstColon >= 0 && firstColon === lastColon) {
        const portPart = authority.substring(lastColon + 1);
        host = /^\d+$/.test(portPart) ? authority.substring(0, lastColon) : authority;
      } else {
        host = authority;
      }
    }
    while (host.endsWith('.')) { host = host.substring(0, host.length - 1); }
    if (host.length === 0) { return false; }
    if (host === 'localhost' || host.endsWith('.localhost')) { return true; }
    if (TunBoxProfileBuilder.isLoopbackOrUnspecifiedIpv4(host)) { return true; }
    return TunBoxProfileBuilder.isLoopbackOrUnspecifiedIpv6(host);
  }

  private static isLoopbackOrUnspecifiedIpv4(host: string): boolean {
    const parts = host.split('.');
    if (parts.length !== 4) { return false; }
    const octets: number[] = [];
    for (const part of parts) {
      if (!/^\d{1,3}$/.test(part)) { return false; }
      const n = Number(part);
      if (n < 0 || n > 255) { return false; }
      octets.push(n);
    }
    return octets[0] === 127 || (octets[0] === 0 && octets[1] === 0 && octets[2] === 0 && octets[3] === 0);
  }

  private static isLoopbackOrUnspecifiedIpv6(rawHost: string): boolean {
    if (rawHost.indexOf(':') < 0) { return false; }
    const zone = rawHost.indexOf('%');
    let host = zone >= 0 ? rawHost.substring(0, zone) : rawHost;
    if (host.length === 0) { return false; }
    let trailingIpv4: number[] | null = null;
    const lastColon = host.lastIndexOf(':');
    if (lastColon >= 0 && host.indexOf('.', lastColon + 1) >= 0) {
      const v4 = host.substring(lastColon + 1);
      const parts = v4.split('.');
      if (parts.length !== 4) { return false; }
      const octets: number[] = [];
      for (const part of parts) {
        if (!/^\d{1,3}$/.test(part)) { return false; }
        const n = Number(part);
        if (n < 0 || n > 255) { return false; }
        octets.push(n);
      }
      trailingIpv4 = octets;
      host = host.substring(0, lastColon);
      if (host.endsWith(':')) { host = host + ':'; }
    }
    const targetGroups = trailingIpv4 !== null ? 6 : 8;
    const halves = host.split('::');
    if (halves.length > 2) { return false; }
    const left = halves[0].length > 0 ? halves[0].split(':') : [];
    const right = halves.length === 2 && halves[1].length > 0 ? halves[1].split(':') : [];
    if (halves.length === 1 && left.length !== targetGroups) { return false; }
    if (halves.length === 2 && left.length + right.length >= targetGroups) { return false; }
    const groups: number[] = [];
    for (const seg of left) {
      if (!/^[0-9a-f]{1,4}$/.test(seg)) { return false; }
      groups.push(parseInt(seg, 16));
    }
    if (halves.length === 2) {
      const zeros = targetGroups - left.length - right.length;
      for (let i = 0; i < zeros; i++) { groups.push(0); }
      for (const seg of right) {
        if (!/^[0-9a-f]{1,4}$/.test(seg)) { return false; }
        groups.push(parseInt(seg, 16));
      }
    }
    if (trailingIpv4 !== null) {
      groups.push((trailingIpv4[0] << 8) | trailingIpv4[1]);
      groups.push((trailingIpv4[2] << 8) | trailingIpv4[3]);
    }
    if (groups.length !== 8) { return false; }
    for (let i = 0; i < 5; i++) {
      if (groups[i] !== 0) { return false; }
    }
    if (groups[5] === 0 && groups[6] === 0 && (groups[7] === 0 || groups[7] === 1)) { return true; }
    if (groups[5] === 0xffff) {
      const firstOctet = (groups[6] >> 8) & 0xff;
      if (firstOctet === 127) { return true; }
      if (groups[6] === 0 && groups[7] === 0) { return true; }
    }
    return false;
  }

  private static filterUsableProfileDnsList(entries: string[]): string[] {
    const out: string[] = [];
    for (const entry of entries) {
      if (!TunBoxProfileBuilder.isLoopbackOrUnspecifiedDnsUpstream(entry)) {
        out.push(entry);
      }
    }
    return out;
  }

  private static filterUsableProfileDnsPolicy(policy: Record<string, Object> | null): Record<string, Object> | null {
    if (policy === null) { return null; }
    const out: Record<string, Object> = {};
    let count = 0;
    for (const key of Object.keys(policy)) {
      const value = policy[key];
      if (typeof value === 'string') {
        if (!TunBoxProfileBuilder.isLoopbackOrUnspecifiedDnsUpstream(value)) {
          out[key] = value;
          count += 1;
        }
      } else if (Array.isArray(value)) {
        const filtered = TunBoxProfileBuilder.filterUsableProfileDnsList(stringListOf(value));
        if (filtered.length > 0) {
          out[key] = filtered;
          count += 1;
        }
      }
    }
    return count > 0 ? out : null;
  }

  private static hasNonDirectProxyTag(entry: string): boolean {
    const s = entry.trim();
    if (s.length === 0) { return false; }
    const lower = s.toLowerCase();
    if (lower === 'system' || lower.startsWith('system://') || lower.startsWith('dhcp://')
      || lower.startsWith('rcode://')) {
      return false;
    }
    const isEncrypted = lower.startsWith('https://') || lower.startsWith('tls://')
      || lower.startsWith('quic://') || lower.startsWith('h3://');
    if (isEncrypted) {
      const qIdx = s.lastIndexOf('?');
      if (qIdx >= 0) {
        const afterQ = s.substring(qIdx + 1);
        const hInQ = afterQ.indexOf('#');
        const qPart = hInQ >= 0 ? afterQ.substring(0, hInQ) : afterQ;
        for (const seg of qPart.split('&')) {
          const eq = seg.indexOf('=');
          if (eq > 0 && seg.substring(0, eq).trim().toLowerCase() === 'proxy') {
            const tag = seg.substring(eq + 1).trim();
            if (tag.length > 0 && tag.toUpperCase() !== 'DIRECT') { return true; }
          }
        }
      }
      const hIdx = s.indexOf('#');
      if (hIdx >= 0) {
        const afterH = s.substring(hIdx + 1);
        const qInH = afterH.indexOf('?');
        const frag = qInH >= 0 ? afterH.substring(0, qInH) : afterH;
        for (const rawTok of frag.split('&')) {
          const tok = rawTok.trim();
          if (tok.length === 0) { continue; }
          const eq = tok.indexOf('=');
          if (eq > 0) {
            if (tok.substring(0, eq).trim().toLowerCase() === 'proxy') {
              const tag = tok.substring(eq + 1).trim();
              if (tag.length > 0 && tag.toUpperCase() !== 'DIRECT') { return true; }
            }
          } else if (tok.indexOf('.') < 0 && tok.toUpperCase() !== 'DIRECT') {
            return true;
          }
        }
      }
      return false;
    }
    const hIdx = s.indexOf('#');
    if (hIdx < 0) { return false; }
    const rawTag = s.substring(hIdx + 1).split('&')[0].trim();
    return rawTag.length > 0 && rawTag.indexOf('=') < 0 && rawTag.toUpperCase() !== 'DIRECT';
  }

  /**
   * 清洗订阅自带的 DNS 上游（不改动原 `baseDns` 对象）：剔除在移动沙箱不可达的
   * 本机回环/未指定上游（如 `udp://127.0.0.1:7874`），并在核心列表因此变空时兜底。
   */
  private static sanitizeProfileDnsUpstreams(
    baseDns: Record<string, Object>,
    overlayDns: Record<string, Object> | null,
    recoverProxyNsForProfileMode: boolean
  ): Record<string, Object> {
    const out: Record<string, Object> = {};
    const listKeys: string[] = ['nameserver', 'default-nameserver', 'fallback',
      'proxy-server-nameserver', 'direct-nameserver'];
    const policyKeys: string[] = ['nameserver-policy', 'proxy-server-nameserver-policy'];
    let nameserverEmptied = false;
    let defaultNsEmptied = false;
    let proxyNsEmptied = false;

    for (const key of Object.keys(baseDns)) {
      const value = baseDns[key];
      if (value === undefined || value === null) { continue; }
      if (listKeys.includes(key)) {
        const orig = stringListOf(value);
        const filtered = TunBoxProfileBuilder.filterUsableProfileDnsList(orig);
        if (filtered.length > 0) {
          out[key] = filtered;
        } else if (orig.length > 0) {
          if (key === 'nameserver') { nameserverEmptied = true; }
          else if (key === 'default-nameserver') { defaultNsEmptied = true; }
          else if (key === 'proxy-server-nameserver') { proxyNsEmptied = true; }
        }
        continue;
      }
      if (policyKeys.includes(key)) {
        const filteredPolicy = TunBoxProfileBuilder.filterUsableProfileDnsPolicy(mapOf(value));
        if (filteredPolicy !== null) {
          out[key] = filteredPolicy;
        }
        continue;
      }
      out[key] = value;
    }

    const fallbackBootstrap: string[] = ['tls://223.5.5.5:853', 'tls://1.12.12.12:853'];
    const overlayNameservers = overlayDns !== null ? stringListOf(overlayDns['nameserver']) : [];
    const overlayDefaultNs = overlayDns !== null ? stringListOf(overlayDns['default-nameserver']) : [];
    const overlayProxyNs = overlayDns !== null ? stringListOf(overlayDns['proxy-server-nameserver']) : [];

    if (nameserverEmptied) {
      out['nameserver'] = overlayNameservers.length > 0 ? overlayNameservers : fallbackBootstrap;
    }
    if (defaultNsEmptied) {
      out['default-nameserver'] = overlayDefaultNs.length > 0 ? overlayDefaultNs : ['223.5.5.5', '119.29.29.29'];
    }
    if (recoverProxyNsForProfileMode && proxyNsEmptied) {
      const mainNs = stringListOf(out['nameserver']);
      const needsDedicatedProxyNs = out['respect-rules'] === true
        || mapOf(out['proxy-server-nameserver-policy']) !== null
        || mainNs.length === 0
        || mainNs.some((u: string): boolean => TunBoxProfileBuilder.hasNonDirectProxyTag(u));
      if (needsDedicatedProxyNs) {
        const defaultNs = stringListOf(out['default-nameserver']);
        out['proxy-server-nameserver'] = defaultNs.length > 0
          ? defaultNs
          : (overlayProxyNs.length > 0 ? overlayProxyNs : fallbackBootstrap);
      }
    }
    return out;
  }

  /**
   * DNS 覆盖合并（FlClash clash_config.dart mergeDnsOverride）：
   * 逐键覆盖，仅 `fallback-filter` 子表为浅合并（{...raw, ...override}）。
   */
  private static mergeDnsOverride(
    raw: Record<string, Object>, override: Record<string, Object>): Record<string, Object> {
    const merged: Record<string, Object> = {};
    TunBoxProfileBuilder.setAll(merged, raw);
    for (const key of Object.keys(override)) {
      const value = override[key];
      if (value === undefined || value === null) {
        continue;
      }
      if (key === 'fallback-filter') {
        const current = mapOf(merged[key]);
        const next = mapOf(value);
        if (current !== null && next !== null) {
          const ff: Record<string, Object> = {};
          TunBoxProfileBuilder.setAll(ff, current);
          TunBoxProfileBuilder.setAll(ff, next);
          merged[key] = ff;
          continue;
        }
      }
      merged[key] = value;
    }
    return merged;
  }

  /**
   * Sniffer 覆盖合并（FlClash mergeSnifferOverride）：逐键覆盖；
   * `sniff` 子表按协议名大小写无关替换（mihomo 大小写无关匹配）。
   */
  private static mergeSnifferOverride(
    merged: Record<string, Object>, override: Record<string, Object>): void {
    for (const key of Object.keys(override)) {
      const value = override[key];
      if (value === undefined || value === null) {
        continue;
      }
      if (key !== 'sniff') {
        merged[key] = value;
        continue;
      }
      const next = mapOf(value);
      if (next === null) {
        continue;
      }
      const overridden = new Set<string>();
      for (const name of Object.keys(next)) {
        overridden.add(name.toUpperCase());
      }
      const nextSniff: Record<string, Object> = {};
      const rawSniff = mapOf(merged['sniff']);
      if (rawSniff !== null) {
        for (const name of Object.keys(rawSniff)) {
          if (!overridden.has(name.toUpperCase())) {
            nextSniff[name] = rawSniff[name];
          }
        }
      }
      TunBoxProfileBuilder.setAll(nextSniff, next);
      merged[key] = nextSniff;
    }
  }

  /** 最后一条 MATCH 规则的 target（FlClash lastMatchTarget：Rule.parse 语义，MATCH 取首字段）。
   * MATCH 行无 target 时继续往前找，找不到返回空串。 */
  private static lastMatchTarget(rules: string[]): string {
    for (let i = rules.length - 1; i >= 0; i--) {
      const parts = rules[i].split(',');
      if (parts.length < 2 || parts[0].trim().toUpperCase() !== 'MATCH') {
        continue;
      }
      const target = parts[1].trim();
      if (target.length > 0) {
        return target;
      }
    }
    return '';
  }

  /**
   * 规则 target 的字段下标（FlClash Rule.parse 语义，字符串级等价）：
   * 尾部 `src` / `no-resolve` 是 params 不是 target，跳过它们取第一个非参数字段。
   * MATCH 行 target 恒为字段 1，同样落在这个规律上。
   */
  private static ruleTargetIndex(rule: string): number {
    const parts = rule.split(',');
    let index = parts.length - 1;
    while (index > 1) {
      const field = parts[index].trim().toUpperCase();
      if (field === 'SRC' || field === 'NO-RESOLVE') {
        index -= 1;
      } else {
        break;
      }
    }
    return index;
  }

  private static ruleTargetIsMatch(rule: string): boolean {
    const index = TunBoxProfileBuilder.ruleTargetIndex(rule);
    const parts = rule.split(',');
    return index >= 0 && index < parts.length && parts[index].trim().toUpperCase() === 'MATCH';
  }

  /** 把规则里 target=MATCH 的字段替换为 replacement（参数原样保留）。 */
  private static replaceMatchTarget(rule: string, replacement: string): string {
    const index = TunBoxProfileBuilder.ruleTargetIndex(rule);
    const parts = rule.split(',').map((p: string): string => p.trim());
    if (index >= 0 && index < parts.length) {
      parts[index] = replacement;
    }
    return parts.join(',');
  }

  /**
   * 当用户附加规则/规则集引用了当前订阅不存在的自定义策略组（如 `AI 服务`、`流媒体`、`Telegram`）时，
   * 自动合成一个 `type: select` 策略组挂到 `proxy-groups` 尾部：
   * - 首个成员为订阅的主出口组（`fallbackTarget`），使导入规则后开箱即用；
   * - 其余成员包含订阅的真实节点（以及 `proxy-providers` 对应的 `use:`），便于用户在节点面板里为每个分流场景独立选点；
   * - 若订阅原本已有同名策略组，则直接复用，绝不重复覆盖。
   */
  private static synthesizeMissingRuleGroups(
    raw: Record<string, Object>,
    addedRules: string[],
    fallbackTarget: string
  ): void {
    if (addedRules.length === 0) {
      return;
    }
    const reserved = new Set<string>([
      'DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'PASS-RULE', 'COMPATIBLE', 'GLOBAL', 'MATCH'
    ]);
    const existingNames = new Set<string>();
    const rawGroups: Object[] = Array.isArray(raw['proxy-groups']) ? (raw['proxy-groups'] as Object[]).slice() : [];
    for (const item of rawGroups) {
      const g = mapOf(item);
      if (g !== null && typeof g['name'] === 'string' && g['name'].length > 0) {
        existingNames.add(g['name']);
      }
    }
    const staticProxyNames: string[] = [];
    if (Array.isArray(raw['proxies'])) {
      for (const item of raw['proxies'] as Object[]) {
        const p = mapOf(item);
        const name = p !== null ? p['name'] : undefined;
        if (typeof name === 'string' && name.length > 0) {
          existingNames.add(name);
          const pType = typeof p?.['type'] === 'string' ? (p['type'] as string).toLowerCase() : '';
          if (!reserved.has(name.toUpperCase())
            && !['direct', 'reject', 'reject-drop', 'pass', 'compatible'].includes(pType)
            && !staticProxyNames.includes(name)) {
            staticProxyNames.push(name);
          }
        }
      }
    }
    const providers = mapOf(raw['proxy-providers']);
    const providerNames = providers !== null ? Object.keys(providers) : [];

    const missingTargets: string[] = [];
    for (const rule of addedRules) {
      const parts = rule.split(',').map((p: string): string => p.trim());
      if (parts.length < 2) {
        continue;
      }
      const targetIdx = TunBoxProfileBuilder.ruleTargetIndex(rule);
      if (targetIdx < 1 || targetIdx >= parts.length) {
        continue;
      }
      const target = parts[targetIdx];
      if (target.length === 0 || reserved.has(target.toUpperCase())
        || existingNames.has(target) || missingTargets.includes(target)) {
        continue;
      }
      missingTargets.push(target);
    }
    if (missingTargets.length === 0) {
      return;
    }
    const cleanFallback = fallbackTarget.trim();
    const fallbackValid = cleanFallback.length > 0
      && cleanFallback.toUpperCase() !== 'MATCH'
      && (existingNames.has(cleanFallback) || cleanFallback === 'GLOBAL');

    for (const target of missingTargets) {
      const members: string[] = [];
      if (fallbackValid && cleanFallback !== target) {
        members.push(cleanFallback);
      }
      for (const name of staticProxyNames) {
        if (name !== target && !members.includes(name)) {
          members.push(name);
        }
      }
      if (!members.includes('DIRECT')) {
        members.push('DIRECT');
      }
      const group: Record<string, Object> = {};
      group['name'] = target;
      group['type'] = 'select';
      group['proxies'] = members;
      if (providerNames.length > 0) {
        group['use'] = providerNames.slice();
      }
      rawGroups.push(group);
      existingNames.add(target);
    }
    raw['proxy-groups'] = rawGroups;
  }

}

/** TunBox native Concord session interface. */
import native from 'libtunbox_core_napi.so';
import { AppLogger } from '../commons/utils/AppLogger';
import { PersistentLogStore } from '../commons/services/PersistentLogStore';

const TAG = 'CoreBridge';
const CORE_LIB = 'libtunbox_core_napi.so';
/** NAPI 原生模块显式接口（.so 无类型声明，避免 arkts-no-any-unknown） */
interface NativeCoreModule {
  setPhysicalNetId(netId: number, dnsJson: string): boolean;
  attachTunFd(fd: number, mtu: number): boolean;
  startCore(configPath: string, tunFd: number): Promise<string>;
  stopCore(): Promise<void>;
  updateNetwork(dnsJson: string, resetFlows: boolean): Promise<boolean>;
  prepareProfile(text: string, runtimeDocument?: boolean): Promise<string>;

  /** Concord 解析 profile 文件 -> JSON {"config","digest","proxies","proxyGroups","rules","matchRules","error"} */
  getProfileBase(path: string, overrideYaml?: string): Promise<string>;
  /** 内核同一 yaml 库解码 -> JSON {"map","error"} */
  decodeYaml(text: string): Promise<string>;
  /**
   * FlClash `Profile.saveFile` + controller `validateProfile` 原生等价物。
   * 成功返回静态节点数，失败返回 error；age 键缺失返回 AgeSecretKeyRequired。
   */
  validateProfile(text: string, ageSecretKey: string, profilePath: string): Promise<string>;
  /** FlClash handleGetProfileOutbounds 移植 -> JSON {"proxies","proxy-groups","error"} */
  getProfileOutbounds(path: string): Promise<string>;
  /** Concord HTTP/TLS 取回，返回 JSON {"body","error"} */
  fetchText(url: string, userAgent: string, authHeader: string, proxyPort: number, physicalNetId?: number): Promise<string>;
  isCoreAlive(): boolean;
  coreVersion(): string;
  lastError(): string;
  sampleProcessPss(): Promise<number>;
  reclaimNativeMemory?(): boolean;
}
const nativeModule: NativeCoreModule = native as NativeCoreModule;
/** 内核侧取回结果：正文 + 语义响应头（配额 / 条件请求 / 文件名） */
export class CoreFetchResult {
  body: string = '';
  etag: string = '';
  userInfo: string = '';
  disposition: string = '';
  profileTitle: string = '';
  contentType: string = '';
  status: number = 0;
}

/**
 * 内核解析后的 profile 基座（FlClash `ProfileBase` 同构）。
 * `config` 是 RawConfig 的 JSON map（`rule` 已由内核改名为 `rules`）；
 * counts 与 matchRules 供节点计数与 matchTarget 语义使用。
 */
export class CoreProfileBase {
  config: Record<string, Object> = {};
  platformOverrides: Record<string, Object> | null = null;
  digest: string = '';
  proxies: number = 0;
  proxyGroups: number = 0;
  rules: number = 0;
  matchRules: string[] = [];
}


/** name/type 投影子项（FlClash core ProfileOutbound）。 */
export class CoreOutboundName {
  name: string = '';
  type: string = '';
}

/** FlClash `ProfileOutbounds` 投影（handleGetProfileOutbounds 的 ArkTS 载体）。 */
export class CoreOutboundsResult {
  proxies: CoreOutboundName[] = [];
  proxyGroups: CoreOutboundName[] = [];
}

export class CoreBridgeImpl {
  private loaded: boolean = false;
  private tunFd: number = -1;


  async prepareProfile(text: string, runtimeDocument: boolean = false): Promise<string> {
    const result = await nativeModule.prepareProfile(text, runtimeDocument);
    if (result.length === 0) {
      throw new Error('内核订阅校验器不可用');
    }
    const reply = JSON.parse(result) as Record<string, Object>;
    const error = reply['error'];
    if (typeof error === 'string' && error.length > 0) {
      throw new Error(error);
    }
    const yaml = reply['yaml'];
    if (typeof yaml !== 'string' || yaml.length === 0) {
      throw new Error('内核未返回有效订阅');
    }
    return yaml;
  }

  /**
   * FlClash `CoreController.getConfig` / `getProfileBase` 同构：内核用 Concord 的
   * 解析器读 profile，返回 map（App 侧拿它做 patch，绝不再做文本级 YAML 手术）。
   * 同时带回 digest 与 proxies/proxyGroups/rules/matchRules（ProfileBase 语义）。
   */
  async getProfileBase(path: string, overrideYaml: string = ''): Promise<CoreProfileBase> {
    const raw = overrideYaml.trim().length > 0 ? await nativeModule.getProfileBase(path, overrideYaml)
      : await nativeModule.getProfileBase(path);
    if (raw.length === 0) {
      throw new Error('内核 profile 解析器不可用');
    }
    const reply = JSON.parse(raw) as Record<string, Object>;
    const error = reply['error'];
    if (typeof error === 'string' && error.length > 0) {
      throw new Error(error);
    }
    const config = reply['config'];
    if (config === null || config === undefined || typeof config !== 'object') {
      throw new Error('内核未返回 profile 配置');
    }
    const out = new CoreProfileBase();
    out.config = config as Record<string, Object>;
    const platform = reply['platformOverrides'];
    if (platform !== null && typeof platform === 'object') {
      out.platformOverrides = platform as Record<string, Object>;
    } else if (overrideYaml.trim().length > 0) {
      throw new Error('内核未确认配置覆写');
    }
    const digest = reply['digest'];
    if (typeof digest === 'string') { out.digest = digest; }
    const proxies = reply['proxies'];
    if (typeof proxies === 'number') { out.proxies = proxies; }
    const proxyGroups = reply['proxyGroups'];
    if (typeof proxyGroups === 'number') { out.proxyGroups = proxyGroups; }
    const rules = reply['rules'];
    if (typeof rules === 'number') { out.rules = rules; }
    const matchRules = reply['matchRules'];
    if (Array.isArray(matchRules)) {
      const items = matchRules as Object[];
      for (const item of items) {
        if (typeof item === 'string') { out.matchRules.push(item); }
      }
    }
    return out;
  }

  /** Concord 校验并原子写入成功后，返回该次校验的静态节点数。 */
  async validateProfile(text: string, ageSecretKey: string, profilePath: string): Promise<number> {
    const raw = await nativeModule.validateProfile(text, ageSecretKey, profilePath);
    if (raw.length === 0) {
      throw new Error('内核 profile 校验器不可用');
    }
    const reply = JSON.parse(raw) as Record<string, Object>;
    const error = reply['error'];
    if (typeof error === 'string' && error.length > 0) {
      throw new Error(error);
    }
    const count = reply['nodeCount'];
    return typeof count === 'number' && count >= 0 ? count : 0;
  }

  /**
   * FlClash `core/profile_base.go handleGetProfileOutbounds` 移植：只投影
   * name/type + 组名，供预览构造 `core:<name>` 影子节点（§5.5）。
   */
  async getProfileOutbounds(path: string): Promise<CoreOutboundsResult> {
    const raw = await nativeModule.getProfileOutbounds(path);
    if (raw.length === 0) {
      throw new Error('内核 outbounds 投影不可用');
    }
    const reply = JSON.parse(raw) as Record<string, Object>;
    const error = reply['error'];
    if (typeof error === 'string' && error.length > 0) {
      throw new Error(error);
    }
    const out = new CoreOutboundsResult();
    const readList = (key: string): CoreOutboundName[] => {
      const items: CoreOutboundName[] = [];
      const value = reply[key];
      if (Array.isArray(value)) {
        for (const item of value as Object[]) {
          if (item === null || item === undefined || typeof item !== 'object') { continue; }
          const rec = item as Record<string, Object>;
          const entry = new CoreOutboundName();
          const name = rec['name'];
          const type = rec['type'];
          entry.name = typeof name === 'string' ? name : '';
          entry.type = typeof type === 'string' ? type : '';
          if (entry.name.length > 0) { items.push(entry); }
        }
      }
      return items;
    };
    out.proxies = readList('proxies');
    out.proxyGroups = readList('proxy-groups');
    return out;
  }

  /** YAML 文本 -> map（内核同一 yaml 库；ArkTS 无 YAML 解析器的 FlClash loadYaml 等价物）。 */
  async decodeYaml(text: string): Promise<Record<string, Object>> {
    const raw = await nativeModule.decodeYaml(text);
    if (raw.length === 0) {
      throw new Error('内核 YAML 解码器不可用');
    }
    const reply = JSON.parse(raw) as Record<string, Object>;
    const error = reply['error'];
    if (typeof error === 'string' && error.length > 0) {
      throw new Error(error);
    }
    const map = reply['map'];
    if (map === null || map === undefined || typeof map !== 'object') {
      throw new Error('内核未返回解码结果');
    }
    return map as Record<string, Object>;
  }

  async fetchText(url: string, userAgent: string, authHeader: string, proxyPort: number = 0, physicalNetId: number = 0): Promise<CoreFetchResult> {
    const raw = await nativeModule.fetchText(url, userAgent, authHeader, proxyPort, physicalNetId);
    if (raw.length === 0) {
      throw new Error('内核取回模块不可用');
    }
    const reply = JSON.parse(raw) as Record<string, Object>;
    const error = reply['error'];
    if (typeof error === 'string' && error.length > 0) {
      throw new Error(error);
    }
    const body = reply['body'];
    if (typeof body !== 'string' || body.length === 0) {
      throw new Error('内核未返回内容');
    }
    const out = new CoreFetchResult();
    out.body = body;
    const etag = reply['etag'];
    if (typeof etag === 'string') { out.etag = etag; }
    const userInfo = reply['userInfo'];
    if (typeof userInfo === 'string') { out.userInfo = userInfo; }
    const disposition = reply['disposition'];
    if (typeof disposition === 'string') { out.disposition = disposition; }
    const profileTitle = reply['profileTitle'];
    if (typeof profileTitle === 'string') { out.profileTitle = profileTitle; }
    const contentType = reply['contentType'];
    if (typeof contentType === 'string') { out.contentType = contentType; }
    const status = reply['status'];
    if (typeof status === 'number') { out.status = status; }
    return out;
  }

  setPhysicalNetId(netId: number, dnsServers: string[] = []): boolean {
    return this.ensureLoaded() && nativeModule.setPhysicalNetId(netId, JSON.stringify(dnsServers));
  }

  private ensureLoaded(): boolean {
    if (this.loaded) {
      return true;
    }
    this.loaded = true;
    AppLogger.info(TAG, `${CORE_LIB} bridge module registered`);
    AppLogger.info(TAG, `native module attachTunFd=${typeof nativeModule.attachTunFd}, startCore=${typeof nativeModule.startCore}`);
    return true;
  }

  /** VpnExtensionAbility 在 TUN 建立后调用：注入 fd */
  async attachTun(fd: number, mtu: number): Promise<boolean> {
    if (!this.ensureLoaded()) {
      return false;
    }
    this.tunFd = -1;
    const attached = nativeModule.attachTunFd(fd, mtu);
    AppLogger.info(TAG, `attachTunFd(fd=${fd}, mtu=${mtu}) -> ${attached}`);
    if (attached) {
      this.tunFd = fd;
    }
    return attached;
  }

  /** Keep the outer boolean contract; log this attempt's native diagnostic before cleanup. */
  async startCore(configPath: string): Promise<boolean> {
    if (!this.ensureLoaded()) { return false; }
    const mode = this.tunFd >= 0 ? 'tunnel' : 'headless';
    const raw = await nativeModule.startCore(configPath, this.tunFd);
    let diagnosis: string = 'stage=bridge; reason=native startup result missing or invalid';
    if (typeof raw === 'string') {
      try {
        const result = JSON.parse(raw) as Record<string, Object> | null;
        if (result !== null && result['ok'] === true) { return true; }
        if (result !== null && result['ok'] === false && typeof result['diagnostic'] === 'string') {
          diagnosis = result['diagnostic'] as string;
        }
      } catch (_e) { /* never log a malformed native payload */ }
    }
    if (diagnosis.length > 0) {
      AppLogger.error(TAG, `Concord start failed: mode=${mode}; ${diagnosis}`);
      PersistentLogStore.flush();
    }
    return false;
  }

  async stopCore(): Promise<void> {
    this.tunFd = -1;
    await nativeModule.stopCore();
  }

  /** Refresh resolver and stale flows in place, without rebuilding TUN. */
  async updateNetwork(dnsServers: string[], resetFlows: boolean): Promise<boolean> {
    return nativeModule.updateNetwork(JSON.stringify(dnsServers), resetFlows);
  }

  async isCoreAlive(): Promise<boolean> {
    return nativeModule.isCoreAlive();
  }

  async coreVersion(): Promise<string> {
    return nativeModule.coreVersion();
  }

  async lastError(): Promise<string> {
    return nativeModule.lastError();
  }

  /** Sample current process PSS+SwapPss (in KiB) via native worker thread without spawning an ArkTS TaskPool EcmaVM. */
  async sampleProcessPss(): Promise<number> {
    const kb = await nativeModule.sampleProcessPss();
    return Number(kb);
  }

  /** Flush musl/jemalloc thread cache on the calling thread to return idle native pages to OS. */
  reclaimNativeMemory(): boolean {
    if (typeof nativeModule.reclaimNativeMemory === 'function') {
      return nativeModule.reclaimNativeMemory();
    }
    return false;
  }
}

export const coreBridge: CoreBridgeImpl = new CoreBridgeImpl();

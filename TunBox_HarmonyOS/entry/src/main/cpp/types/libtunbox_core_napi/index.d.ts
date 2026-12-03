/**
 * NAPI 原生模块（Rust `tunbox_core_napi` + C 入口）的 ArkTS 类型声明
 * 实现: entry/src/main/rust/ (libtunbox_core_napi.so)
 */

// ── Meow 会话生命周期与订阅兼容接口 ───────────────────────────────────────

/** 异步启动 Core。tunFd 仅用于选择有 TUN/无 TUN 模式，native 会使用 attachTunFd 保存的私有副本。 */
export const startCore: (configPath: string, tunFd: number) => Promise<boolean>;
export const stopCore: () => Promise<void>;
/** Physical DNS refresh and optional stale-flow reset; never rebuilds the TUN. */
export const updateNetwork: (dnsJson: string, resetFlows: boolean) => Promise<boolean>;
export const prepareProfile: (text: string) => Promise<string>;
export const getProfileBase: (path: string) => Promise<string>;
export const validateProfile: (text: string, ageSecretKey: string, profilePath: string) => Promise<string>;
export const getProfileOutbounds: (path: string) => Promise<string>;
export const decodeYaml: (text: string) => Promise<string>;
export const fetchText: (url: string, userAgent: string, authHeader: string, proxyPort: number) => Promise<string>;
export const isCoreAlive: () => boolean;
export const coreVersion: () => string;
export const lastError: () => string;
export const attachTunFd: (fd: number, mtu: number) => boolean;
/** Bind Meow egress and bootstrap DNS to a physical network; a nonpositive ID retires it. */
export const setPhysicalNetId: (netId: number, dnsJson: string) => boolean;
/** Sample current process PSS+SwapPss (in KiB) on a native worker thread without spawning an ArkTS TaskPool EcmaVM. */
export const sampleProcessPss: () => Promise<number>;
/** Flush musl/jemalloc thread cache on the calling thread to return idle native pages to OS. */
export const reclaimNativeMemory: () => boolean;

// ── Phase 2: 加密备份 / 智能选路 / HTTP 压缩解码 / 订阅分派 / URI 解析 ───────

export const backupEncrypt: (plainJson: string, password: string) => string;
export const backupEncryptAsync: (plainJson: string, password: string) => Promise<string>;
export const backupDecrypt: (envelopeJson: string, password: string) => string;
export const backupDecryptAsync: (envelopeJson: string, password: string) => Promise<string>;
export const backupIsEncrypted: (text: string) => boolean;

export const httpBodyLooksCompressed: (bytes: Uint8Array) => boolean;
export const httpBodyDecompress: (bytes: Uint8Array) => Uint8Array;

export const bodyDispatchClassify: (body: string) => string;

export const uriParse: (uri: string, subscriptionId: string) => string;
export const uriBase64Decode: (input: string) => string;
export const uriIsBase64Text: (input: string) => boolean;
export const uriPercentDecode: (input: string) => string;
export const uriSplitPortHopping: (rawPortText: string) => string;

export const smartScoreOf: (candidateJson: string, nowMs: number, optsJson: string) => number;
export const smartRankNodes: (listJson: string, nowMs: number, optsJson: string) => string;
export const smartNextBestNode: (curJson: string, listJson: string, nowMs: number, optsJson: string) => string;
export const smartFailoverAllowed: (curJson: string, consecutiveFailures: number, nowMs: number, optsJson: string) => boolean;
export const smartMarkSuccess: (candidateJson: string, nowMs: number) => string;
export const smartMarkFailure: (candidateJson: string, nowMs: number, optsJson: string) => string;

// ── Phase 3: YAML 合并 / 订阅转换 / Clash 配置生成 ──────────────────────────

export const yamlSequenceItemNames: (yaml: string, section: string) => string;
export const yamlExtractSection: (yaml: string, sectionName: string) => string;
export const yamlExtractDnsProxyServers: (dnsText: string) => string;
export const yamlExtractDnsPolicyPairs: (dnsText: string) => string;
export const yamlRemoveSection: (yaml: string, sectionName: string) => string;
export const yamlProxyItemGroups: (yaml: string) => string;
export const yamlUnescapeDoubleQuoted: (inner: string) => string;
export const yamlHasStructuredSlots: (proxyType: string) => boolean;
export const yamlIsRelayType: (proxyType: string) => boolean;
export const yamlSupportsAlpn: (proxyType: string) => boolean;
export const yamlUsesSniKey: (proxyType: string) => boolean;
export const yamlIsSafeExtraKey: (key: string) => boolean;
export const yamlParseExtraOpts: (extraOpts: string) => string;
export const yamlDialerProxyTarget: (proxyJson: string) => string;
export const yamlParseProxyItem: (itemLinesJson: string) => string;
export const yamlNormalizeBandwidth: (value: string) => string;
export const yamlNormalizeAlpnList: (value: string) => string;
export const yamlIdentityFingerprint: (proxyJson: string) => string;
export const yamlToYaml: (proxiesJson: string) => string;
export const yamlMerge: (yamlsJson: string, sourceName: string, previousYaml: string) => string;

export const subConvert: (text: string) => string;
export const subConvertToJson: (text: string) => string;
export const subCount: (text: string) => number;

export const clashGenerate: (requestJson: string) => string;
export const clashValidateYamlOverride: (text: string) => boolean;
export const clashNormalizeRuleLine: (rule: string) => string;
export const clashParseProviderBlocks: (linesJson: string) => string;
export const clashProviderBlockKeyNames: (linesJson: string) => string;
export const clashNormalizeProviderBlock: (rawLinesJson: string) => string;
export const clashSplitKeyValue: (text: string) => string;
export const clashSplitTopLevelBlocks: (linesJson: string) => string;
export const clashStripTopLevelBlocks: (linesJson: string, keysJson: string) => string;
export const clashNormalizeOverrideBooleans: (linesJson: string) => string;
export const clashProxyGroupKey: (groupJson: string) => string;
export const clashSafeGroupUrl: (raw: string) => string;
export const clashClampGroupInterval: (intervalSec: number) => number;
export const clashParseProxyGroupSelections: (raw: string) => string;
export const clashUsesName: (nodesJson: string, groupsJson: string, name: string) => boolean;
export const clashPlanProxyGroups: (groupsJson: string, validNodesJson: string) => string;
export const clashNormalizeCustomRules: (valuesJson: string) => string;
export const clashValidateCustomRuleDetailed: (rule: string) => string;
export const clashDebugDomainMatch: (domain: string, rulesJson: string) => string;
export const clashDropReasonFor: (nodeJson: string) => string;
export const clashCountDroppedNodes: (nodesJson: string) => string;
export const clashEnsureUniqueProxyNames: (nodesJson: string) => string;
export const clashProxyYamlLine: (nodeJson: string) => string;
export const clashNormalizeNameservers: (valuesJson: string) => string;
export const clashNormalizeNameserver: (raw: string) => string;
export const clashNormalizeDnsUpstreams: (upstreamsJson: string, nodesJson: string) => string;
export const clashNormalizeDnsPolicies: (pairsJson: string, nodesJson: string) => string;
export const clashEscapeYaml: (value: string) => string;
export const clashSanitizeFileKey: (name: string) => string;
export const clashSanitizeControlChars: (value: string) => string;
export const clashRequiredPorts: () => string;

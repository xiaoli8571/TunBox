/**
 * Rust 原生能力统一桥（libtunbox_core_napi.so）
 *
 * 供 Phase 2（BackupCrypto / SmartSelector / BodyDispatch / HttpBodyCodec / UriNodeParser）
 * 与 Phase 3（YamlMerger / SubConverter / ClashConfigGenerator）ArkTS 外观层调用。
 * 严格遵循 ArkTS 静态类型纪律（无 any/unknown、无 @ts-ignore）。
 */
import native from 'libtunbox_core_napi.so';
import { BackupCrypto, BackupCryptoNativeBackend } from '../commons/services/BackupCrypto';
import { ClashConfigGenerator, ClashConfigGeneratorNativeBackend } from '../commons/services/ClashConfigGenerator';
import { setSmartSelectorNativeBackend, SmartSelectorNativeBackend } from '../commons/services/SmartSelector';
import { YamlMerger, YamlMergerNativeBackend } from '../commons/services/YamlMerger';
import { BodyDispatch, BodyDispatchNativeBackend } from '../commons/subscription/BodyDispatch';
import { HttpBodyCodec, HttpBodyCodecNativeBackend } from '../commons/subscription/HttpBodyCodec';
import { UriNodeParser, UriNodeParserNativeBackend } from '../commons/subscription/UriNodeParser';
import { SubConverter, SubConverterNativeBackend } from '../commons/tunbox/SubConverter';

export interface RustNativeModule extends
  BackupCryptoNativeBackend,
  HttpBodyCodecNativeBackend,
  BodyDispatchNativeBackend,
  UriNodeParserNativeBackend,
  SmartSelectorNativeBackend,
  YamlMergerNativeBackend,
  SubConverterNativeBackend,
  ClashConfigGeneratorNativeBackend {
  // ── Phase 2 ───────────────────────────────────────────────────────────────
  backupEncrypt(plainJson: string, password: string): string;
  backupEncryptAsync(plainJson: string, password: string): Promise<string>;
  backupDecrypt(envelopeJson: string, password: string): string;
  backupDecryptAsync(envelopeJson: string, password: string): Promise<string>;
  backupIsEncrypted(text: string): boolean;

  httpBodyLooksCompressed(bytes: Uint8Array): boolean;
  httpBodyDecompress(bytes: Uint8Array): Uint8Array;

  bodyDispatchClassify(body: string): string;

  uriParse(uri: string, subscriptionId: string): string;
  uriBase64Decode(input: string): string;
  uriIsBase64Text(input: string): boolean;
  uriPercentDecode(input: string): string;
  uriSplitPortHopping(rawPortText: string): string;

  smartScoreOf(candidateJson: string, nowMs: number, optsJson: string): number;
  smartRankNodes(listJson: string, nowMs: number, optsJson: string): string;
  smartNextBestNode(curJson: string, listJson: string, nowMs: number, optsJson: string): string;
  smartFailoverAllowed(curJson: string, consecutiveFailures: number, nowMs: number, optsJson: string): boolean;
  smartMarkSuccess(candidateJson: string, nowMs: number): string;
  smartMarkFailure(candidateJson: string, nowMs: number, optsJson: string): string;

  // ── Phase 3 ───────────────────────────────────────────────────────────────
  yamlSequenceItemNames(yaml: string, section: string): string;
  yamlExtractSection(yaml: string, sectionName: string): string;
  yamlExtractDnsProxyServers(dnsText: string): string;
  yamlExtractDnsPolicyPairs(dnsText: string): string;
  yamlRemoveSection(yaml: string, sectionName: string): string;
  yamlProxyItemGroups(yaml: string): string;
  yamlParseProxyItem(itemLinesJson: string): string;
  yamlToYaml(proxiesJson: string): string;
  yamlMerge(yamlsJson: string, sourceName: string, previousYaml: string): string;

  subConvert(text: string): string;
  subConvertToJson(text: string): string;
  subCount(text: string): number;

  clashGenerate(requestJson: string): string;
  clashValidateYamlOverride(text: string): boolean;
  clashNormalizeRuleLine(rule: string): string;
  clashSafeGroupUrl(raw: string): string;
  clashClampGroupInterval(intervalSec: number): number;
  clashNormalizeCustomRules(valuesJson: string): string;
  clashValidateCustomRuleDetailed(rule: string): string;
  clashDebugDomainMatch(domain: string, rulesJson: string): string;
  clashProxyYamlLine(nodeJson: string): string;
  clashEscapeYaml(value: string): string;
  clashSanitizeFileKey(name: string): string;
  clashSanitizeControlChars(value: string): string;
}

export const rustNative: RustNativeModule = native as RustNativeModule;

let rustBackendsInitialized: boolean = false;

/**
 * 将 Phase 2 与 Phase 3 的 8 个核心业务模块统一挂载到 Rust N-API 原生实现（libtunbox_core_napi.so）。
 * 幂等调用，在 CoreBridge 加载时自动触发。
 */
export function initRustNativeBackends(): void {
  if (rustBackendsInitialized) {
    return;
  }
  rustBackendsInitialized = true;
  BackupCrypto.setNativeBackend(rustNative);
  HttpBodyCodec.setNativeBackend(rustNative);
  BodyDispatch.setNativeBackend(rustNative);
  UriNodeParser.setNativeBackend(rustNative);
  setSmartSelectorNativeBackend(rustNative);
  YamlMerger.setNativeBackend(rustNative);
  SubConverter.setNativeBackend(rustNative);
  ClashConfigGenerator.setNativeBackend(rustNative);
}

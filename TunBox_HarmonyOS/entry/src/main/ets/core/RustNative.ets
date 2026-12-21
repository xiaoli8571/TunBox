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
  // 模块允许省略异步实现，完整原生桥要求这些方法全部可用。
  httpBodyDecompressAsync(bytes: Uint8Array): Promise<Uint8Array>;
  uriParseBatchAsync(urisJson: string, subscriptionId: string): Promise<string>;
  yamlParseAllProxiesAsync(yaml: string): Promise<string>;
  yamlToYamlAsync(proxiesJson: string): Promise<string>;
  yamlMergeAsync(yamlsJson: string, sourceName: string, previousYaml: string): Promise<string>;
  subConvertAsync(text: string): Promise<string>;
  subConvertToJsonAsync(text: string): Promise<string>;
  clashGenerateAsync(requestJson: string): Promise<string>;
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

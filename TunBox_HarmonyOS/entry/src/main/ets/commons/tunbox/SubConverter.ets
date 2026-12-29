/** Concord handles share links, Base64 bundles, naming and protocol options. */
export class SubConvertOutcome {
  /** 是否至少转换出 1 个节点 */
  ok: boolean = false;
  /** ok 时为 `proxies:` 块（2 空格缩进，块式；末尾带换行） */
  proxiesYaml: string = '';
  /** 节点数 */
  count: number = 0;
  /** 失败原因（对应 Go 的 "convert v2ray subscribe error: format invalid"） */
  error: string = '';
}

export interface SubConverterNativeBackend {
  subConvert(text: string): string;
  subConvertAsync?(text: string): Promise<string>;
  subConvertToJson(text: string): string;
  subConvertToJsonAsync?(text: string): Promise<string>;
  subCount(text: string): number;
}

export class SubConverter {
  private static nativeBackend: SubConverterNativeBackend | null = null;

  static setNativeBackend(backend: SubConverterNativeBackend | null): void {
    SubConverter.nativeBackend = backend;
  }

  private static parseNativeOutcome(raw: string): SubConvertOutcome {
    const parsed = JSON.parse(raw) as Record<string, Object>;
    const out = new SubConvertOutcome();
    const count = typeof parsed['count'] === 'number' ? parsed['count'] as number : 0;
    const err = typeof parsed['error'] === 'string' ? parsed['error'] as string : '';
    const yaml = typeof parsed['yaml'] === 'string' ? parsed['yaml'] as string : '';
    out.ok = count > 0 && err.length === 0;
    out.count = count;
    out.proxiesYaml = yaml;
    out.error = err;
    return out;
  }

  /** 异步转换 v2ray 订阅正文：将大订阅转换移出 UI 线程。 */
  static async convertAsync(text: string): Promise<SubConvertOutcome> {
    if (SubConverter.nativeBackend !== null && SubConverter.nativeBackend.subConvertAsync !== undefined) {
      const raw = await SubConverter.nativeBackend.subConvertAsync(text);
      return SubConverter.parseNativeOutcome(raw);
    }
    return SubConverter.convert(text);
  }

  private static backend(): SubConverterNativeBackend {
    const backend = SubConverter.nativeBackend;
    if (backend === null) { throw new Error('Concord 订阅转换模块尚未加载'); }
    return backend;
  }

  static convert(text: string): SubConvertOutcome {
    return SubConverter.parseNativeOutcome(SubConverter.backend().subConvert(text));
  }

  static convertToJson(text: string): string {
    return SubConverter.backend().subConvertToJson(text);
  }

  static async convertToJsonAsync(text: string): Promise<string> {
    if (SubConverter.nativeBackend !== null && SubConverter.nativeBackend.subConvertToJsonAsync !== undefined) {
      return await SubConverter.nativeBackend.subConvertToJsonAsync(text);
    }
    return SubConverter.convertToJson(text);
  }

  /** 只数节点（不想解析 YAML 的调用方用） */
  static count(text: string): number {
    return SubConverter.backend().subCount(text);
  }
}

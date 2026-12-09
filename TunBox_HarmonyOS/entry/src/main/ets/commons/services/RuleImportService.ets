/**
 * 规则文件导入与剪贴板服务（HarmonyOS 文件选择器 + 原生 zlib ZIP 解压 + 剪贴板）。
 *
 * 纯解析逻辑全部位于 RuleImportCore.ets，本文件只负责系统 I/O 与安全清理。
 */
import { common } from '@kit.AbilityKit';
import { picker, fileIo as fs } from '@kit.CoreFileKit';
import { pasteboard, zlib } from '@kit.BasicServicesKit';
import { util } from '@kit.ArkTS';
import { CustomRuleSet } from '../models/AppSettings';
import { AppLogger } from '../utils/AppLogger';
import { RuleImportCore, RuleImportResult } from './RuleImportCore';

const TAG = 'RuleImportService';
/** .bowel ZIP 上限 16 MB（含规则集缓存），纯文本规则文件上限 2 MB */
const MAX_ARCHIVE_BYTES = 16 * 1024 * 1024;
const MAX_TEXT_BYTES = 2 * 1024 * 1024;

export class RuleFileImportOutcome {
  cancelled: boolean = false;
  fileName: string = '';
  result: RuleImportResult = new RuleImportResult();
}

export class RuleImportService {
  /**
   * 调起系统文件选择器，支持 `.bowel`（ZIP 归档）、`.yaml` / `.yml`、`.list` / `.txt` / `.json`。
   */
  static async pickAndParseRuleFile(context: common.Context, defaultTarget: string = 'PROXY'): Promise<RuleFileImportOutcome> {
    const outcome = new RuleFileImportOutcome();
    try {
      const docPicker = new picker.DocumentViewPicker(context);
      const options = new picker.DocumentSelectOptions();
      options.maxSelectNumber = 1;
      const uris: string[] = await docPicker.select(options);
      if (uris.length === 0 || uris[0].trim().length === 0) {
        outcome.cancelled = true;
        return outcome;
      }
      const uri = uris[0];
      outcome.fileName = RuleImportService.extractFileName(uri);
      outcome.result = await RuleImportService.parseFromUri(context, uri, defaultTarget);
      return outcome;
    } catch (e) {
      AppLogger.warn(TAG, `pickAndParseRuleFile failed: ${AppLogger.errText(e)}`);
      outcome.result.ok = false;
      outcome.result.error = `读取规则文件失败：${AppLogger.errText(e)}`;
      return outcome;
    }
  }

  /** 从已授权文件 URI 读取并自动按魔数识别 ZIP（.bowel）或文本规则 */
  static async parseFromUri(context: common.Context, uri: string, defaultTarget: string = 'PROXY'): Promise<RuleImportResult> {
    const fail = new RuleImportResult();
    let file: fs.File | null = null;
    let rawBytes: Uint8Array;
    try {
      file = fs.openSync(uri, fs.OpenMode.READ_ONLY);
      const stat = fs.statSync(file.fd);
      if (stat.size <= 0) {
        fail.error = '所选文件为空';
        return fail;
      }
      if (stat.size > MAX_ARCHIVE_BYTES) {
        fail.error = '文件超过 16 MB 限制，无法导入';
        return fail;
      }
      const buf = new ArrayBuffer(stat.size);
      const readLen = fs.readSync(file.fd, buf);
      rawBytes = new Uint8Array(buf, 0, readLen);
    } catch (e) {
      fail.error = `打开文件失败：${AppLogger.errText(e)}`;
      return fail;
    } finally {
      if (file !== null) {
        try { fs.closeSync(file); } catch (err) { /* ignore */ }
      }
    }

    // ZIP 魔数 `PK\x03\x04` → 按 `.bowel` 压缩包解压提取 settings.json + rulesets/index.json
    if (rawBytes.length >= 4 && rawBytes[0] === 0x50 && rawBytes[1] === 0x4B
      && rawBytes[2] === 0x03 && rawBytes[3] === 0x04) {
      return await RuleImportService.parseBowelArchive(context, rawBytes);
    }

    if (rawBytes.length > MAX_TEXT_BYTES) {
      fail.error = '文本规则文件超过 2 MB 限制';
      return fail;
    }
    try {
      const decoder = util.TextDecoder.create('utf-8');
      const text = decoder.decodeToString(rawBytes);
      return RuleImportCore.parseTextOrYaml(text, defaultTarget);
    } catch (e) {
      fail.error = `解码文本规则失败：${AppLogger.errText(e)}`;
      return fail;
    }
  }

  /** 将当前规则与规则集导出为 Clash YAML 文本并写入系统剪贴板 */
  static async copyRulesToClipboard(rules: string[], ruleSets: CustomRuleSet[]): Promise<boolean> {
    try {
      const text = RuleImportCore.formatClashRulesExport(rules, ruleSets);
      await pasteboard.getSystemPasteboard().setData(
        pasteboard.createData(pasteboard.MIMETYPE_TEXT_PLAIN, text)
      );
      return true;
    } catch (e) {
      AppLogger.warn(TAG, `copyRulesToClipboard failed: ${AppLogger.errText(e)}`);
      return false;
    }
  }

  private static async parseBowelArchive(context: common.Context, bytes: Uint8Array): Promise<RuleImportResult> {
    const fail = new RuleImportResult();
    const token = `${Date.now()}_${Math.floor(Math.random() * 100000)}`;
    const tmpZip = `${context.cacheDir}/rule_import_${token}.zip`;
    const tmpDir = `${context.cacheDir}/rule_import_dir_${token}`;
    try {
      RuleImportService.writeBytes(tmpZip, bytes);
      fs.mkdirSync(tmpDir);
      await zlib.decompressFile(tmpZip, tmpDir);
      const settingsPath = `${tmpDir}/settings.json`;
      if (!RuleImportService.fileExists(settingsPath)) {
        fail.error = '压缩包中未找到 Bowel 规则配置（settings.json）';
        return fail;
      }
      const settingsText = RuleImportService.readUtf8File(settingsPath, MAX_TEXT_BYTES);
      const indexPath = `${tmpDir}/rulesets/index.json`;
      const indexText = RuleImportService.fileExists(indexPath)
        ? RuleImportService.readUtf8File(indexPath, 512 * 1024) : '';
      return RuleImportCore.parseBowelSettingsJson(settingsText, indexText);
    } catch (e) {
      AppLogger.warn(TAG, `parseBowelArchive failed: ${AppLogger.errText(e)}`);
      fail.error = `解压规则包失败：${AppLogger.errText(e)}`;
      return fail;
    } finally {
      try { fs.unlinkSync(tmpZip); } catch (err) { /* ignore */ }
      try { fs.rmdirSync(tmpDir); } catch (err) { /* ignore */ }
    }
  }

  private static writeBytes(path: string, bytes: Uint8Array): void {
    const file = fs.openSync(path, fs.OpenMode.CREATE | fs.OpenMode.TRUNC | fs.OpenMode.WRITE_ONLY);
    try {
      fs.writeSync(file.fd, bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength));
    } finally {
      fs.closeSync(file);
    }
  }

  private static fileExists(path: string): boolean {
    try {
      return fs.statSync(path).size > 0;
    } catch (e) {
      return false;
    }
  }

  private static readUtf8File(path: string, maxBytes: number): string {
    const file = fs.openSync(path, fs.OpenMode.READ_ONLY);
    try {
      const stat = fs.statSync(file.fd);
      const len = Math.min(stat.size, maxBytes);
      const buf = new ArrayBuffer(len);
      const readLen = fs.readSync(file.fd, buf);
      const decoder = util.TextDecoder.create('utf-8');
      return decoder.decodeToString(new Uint8Array(buf, 0, readLen));
    } finally {
      fs.closeSync(file);
    }
  }

  private static extractFileName(uri: string): string {
    const decoded = decodeURIComponent(uri);
    const slash = Math.max(decoded.lastIndexOf('/'), decoded.lastIndexOf('\\'));
    return slash >= 0 ? decoded.substring(slash + 1) : decoded;
  }
}

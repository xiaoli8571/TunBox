import { SubscriptionRefreshStatus } from '../models/Subscription';
import { CoreCatalogModel, CoreNode } from './CoreCatalog';
import { CoreNodeBridge } from './CoreNodeBridge';
import { ProxyPanelMembers } from './ProxyPanelMembers';
import { LatencyChannel, LatencyPolicy, LatencyRecord } from '../services/LatencyState';
import type { SubscriptionApplyState } from '../services/ConnectionOrchestrator';

export class SubscriptionCompatibilityRow {
  key: string = '';
  name: string = '';
  detail: string = '';

  constructor(key: string, name: string, detail: string) {
    this.key = key;
    this.name = name;
    this.detail = detail;
  }
}

export class SubscriptionCompatibilityReport {
  summary: string = '';
  rows: SubscriptionCompatibilityRow[] = [];
}

export class SubscriptionCompatibilityInput {
  refreshStatus: string = '';
  rawEstimate: number = 0;
  storedProfile: boolean = false;
  applyState: SubscriptionApplyState = 'unconfirmed';
  selectionFeedback: string = '';
  profileConfig: Record<string, Object> | null = null;
  catalog: CoreCatalogModel | null = null;
  groupName: string = '';
  liveCatalog: boolean = false;
  providersJson: string | null = null;
  nowMs: number = 0;
}

/** Project available evidence without revalidating, starting or altering the core. */
export class SubscriptionCompatibility {
  private static object(value: Object | undefined | null): Record<string, Object> | null {
    if (value === null || value === undefined || typeof value !== 'object' || Array.isArray(value)) { return null; }
    return value as Record<string, Object>;
  }

  static refreshText(status: string): string {
    switch (status) {
      case SubscriptionRefreshStatus.OK: return '成功';
      case SubscriptionRefreshStatus.NOT_MODIFIED: return '原文未变（304）';
      case SubscriptionRefreshStatus.NETWORK_ERROR: return '网络错误';
      case SubscriptionRefreshStatus.HTTP_ERROR: return 'HTTP 请求失败';
      case SubscriptionRefreshStatus.EMPTY_RESPONSE: return '正文为空';
      case SubscriptionRefreshStatus.DECODE_ERROR: return '正文解码失败';
      case SubscriptionRefreshStatus.PARSE_ERROR: return '解析或校验失败';
      case SubscriptionRefreshStatus.LIMIT_EXCEEDED: return '超过导入限制';
      case SubscriptionRefreshStatus.PERSIST_ERROR: return '保存失败';
      case SubscriptionRefreshStatus.RATE_LIMITED: return '服务端限流或拒绝';
      case SubscriptionRefreshStatus.EMPTY_ENTRIES: return '未解析出条目';
      default: return '未观测';
    }
  }

  static applyText(state: SubscriptionApplyState): string {
    switch (state) {
      case 'applied': return '当前已生效';
      case 'pending': return '已保存，待应用';
      case 'offline': return '已保存，当前未连接';
      case 'rolled-back': return '应用失败，内核已回滚到上一份配置';
      default: return '已保存，内核生效未确认';
    }
  }

  static latencyText(record: LatencyRecord | null, nowMs: number): string {
    if (record === null || record.channel !== LatencyChannel.CORE || record.atMs <= 0) { return '未观测'; }
    if (record.hasValue() && record.delayMs > 0 && Number.isFinite(record.delayMs)) {
      return '通过 ' + record.delayMs + ' ms' + (LatencyPolicy.isStale(record, nowMs) ? '（历史）' : '');
    }
    if (record.isFailure() && record.source === 'manual' && !LatencyPolicy.isNonVerdictKind(record.failKind)) {
      return '未通过' + (LatencyPolicy.isStaleConclusion(record, nowMs) ? '（历史）' : '');
    }
    return '未观测';
  }

  static build(input: SubscriptionCompatibilityInput,
    readLatency: (name: string) => LatencyRecord | null): SubscriptionCompatibilityReport {
    const out = new SubscriptionCompatibilityReport();
    const config = input.profileConfig;
    const model = input.catalog;
    const group = model !== null && input.groupName.length > 0 ? model.findGroup(input.groupName) : null;
    const groupMembers: Set<string> = new Set<string>();
    if (group !== null) {
      for (const member of group.all) {
        if (!member.hidden) { groupMembers.add(member.name); }
      }
    }
    const declared = config === null ? undefined : config['proxies'];
    const sourceEntries = Array.isArray(declared) ? declared as Object[] : [];
    const staticNames: Set<string> = new Set<string>();
    const names: Set<string> = new Set<string>();
    const live = input.liveCatalog && model !== null;
    for (const item of sourceEntries) {
      const entry = SubscriptionCompatibility.object(item);
      const name = entry === null ? undefined : entry['name'];
      if (typeof name === 'string' && name.length > 0) { staticNames.add(name); names.add(name); }
    }
    const providers = config === null ? null : SubscriptionCompatibility.object(config['proxy-providers']);
    const providerNames = providers === null ? [] : Object.keys(providers);
    let runtimeProviders: Record<string, Object> | null = null;
    if (live && input.providersJson !== null) {
      try {
        const reply = SubscriptionCompatibility.object(JSON.parse(input.providersJson) as Object);
        runtimeProviders = reply === null ? null : SubscriptionCompatibility.object(reply['providers']);
      } catch (_error) {}
    }
    for (const provider of providerNames) {
      const view = runtimeProviders === null ? null : SubscriptionCompatibility.object(runtimeProviders[provider]);
      const members = view === null ? undefined : view['proxies'];
      let detail = '加载未观测';
      if (Array.isArray(members)) {
        const proxies = members as Object[];
        let count: number = 0;
        for (const item of proxies) {
          const entry = SubscriptionCompatibility.object(item);
          if (entry === null) { continue; }
          const name = entry['name'];
          if (typeof name === 'string' && name.length > 0 && typeof entry['type'] === 'string') {
            count++;
            names.add(name);
          }
        }
        detail = proxies.length === 0 ? '内核已报告，当前无节点' :
          (count > 0 ? '内核已报告 ' + count + ' 个成员' : '内核条目不可识别');
      }
      out.rows.push(new SubscriptionCompatibilityRow('provider:' + provider, provider, 'Provider · ' + detail));
    }
    const proxies: CoreNode[] = model === null ? [] : ProxyPanelMembers.coreProxies(model);
    const catalogNames: Set<string> = new Set<string>();
    for (const node of proxies) { catalogNames.add(node.name); names.add(node.name); }
    for (const name of names) {
      const proxy = catalogNames.has(name);
      const catalogText = model === null ? '未观测' : (proxy ? '已列出' : '未列为代理');
      let groupText = '未观测';
      if (group !== null) {
        if (!groupMembers.has(name)) { groupText = '未列入'; }
        else if (!proxy) { groupText = '列入但代理未证实'; }
        else { groupText = group.type === 'Selector' ? '选择组成员' : '策略组成员'; }
      }
      const record = proxy ? readLatency(name) : null;
      const source = staticNames.has(name) ? '静态条目 · ' : '';
      out.rows.push(new SubscriptionCompatibilityRow('node:' + name, name,
        source + '内核目录：' + catalogText + ' · 分组：' + groupText + ' · 代理测速：'
        + SubscriptionCompatibility.latencyText(record, input.nowMs)));
    }
    const lastRefresh = SubscriptionCompatibility.refreshText(input.refreshStatus);
    const source = input.rawEstimate > 0 ? '原文静态节点约 ' + input.rawEstimate + ' 个（已有估算）' : '原文静态节点数未观测';
    const accepted = config !== null ? '已保存且内核可读：静态条目 ' + sourceEntries.length + '，声明 provider ' + providerNames.length
      : (input.storedProfile ? '有已保存配置，内核本次未确认可读' : '未观测到已保存配置');
    const catalogText = model === null ? '未观测' : (live ? '当前内核' : '同一配置版本的历史快照') + '：' + proxies.length + ' 个代理';
    const scope = group === null ? '未观测' : group.name;
    const summary = ['最近导入/刷新：' + lastRefresh, '原文：' + source, '配置：' + accepted,
      '生效状态：' + (input.storedProfile ? SubscriptionCompatibility.applyText(input.applyState) : '未观测'),
      '内核目录：' + catalogText, '面板分组：' + scope];
    if (input.selectionFeedback.length > 0) { summary.push('刷新后选点：' + input.selectionFeedback); }
    out.summary = summary.join('\n');
    return out;
  }
}

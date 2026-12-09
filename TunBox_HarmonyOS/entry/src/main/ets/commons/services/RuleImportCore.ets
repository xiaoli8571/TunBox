/**
 * 规则可视化投影、内置场景预设、热门 GitHub 规则集目录与多格式规则导入解析（纯逻辑层，零 Kit 依赖）。
 *
 * 支持：
 * - 将 Clash 规则行投影为「我的规则」可视化条目（色点分类 + 规则值 + 中文类型/策略副标题）；
 * - 离线内置 GeoSite/GeoIP 场景预设（复用随包 geosite.dat / geoip.metadb，零联网）；
 * - 精选 GitHub 热门规则集目录（blackmatrix7 / Loyalsoldier / MetaCubeX，一键加入）；
 * - 解析 Bowel 规则配置（`.bowel` 压缩包内的 `settings.json` + `rulesets/index.json`，严格只取规则/策略组/规则集，绝不导入订阅与端口）；
 * - 解析 Clash YAML（`rules:` / `rule-providers:`）及 `.list` / `.txt` 纯文本规则，支持追加与覆盖合并。
 */
import { AppSettings, CustomRuleSet } from '../models/AppSettings';
import { ClashConfigGenerator } from './ClashConfigGenerator';

/** 「我的规则」单条可视化投影 */
export class ParsedRuleEntry {
  index: number = 0;
  raw: string = '';
  ruleType: string = '';
  value: string = '';
  target: string = '';
  noResolve: boolean = false;
  typeLabel: string = '';
  targetLabel: string = '';
  subtitle: string = '';
  /** 色点语义：ai / media / telegram / direct / reject / proxy / custom */
  dotKind: string = 'proxy';
  valid: boolean = true;
  error: string = '';
}

/** 离线内置分流场景预设 */
export class RuleScenePreset {
  id: string = '';
  title: string = '';
  subtitle: string = '';
  badge: string = '';
  dotKind: string = 'proxy';
  rules: string[] = [];

  static create(id: string, title: string, subtitle: string, badge: string,
    dotKind: string, rules: string[]): RuleScenePreset {
    const p = new RuleScenePreset();
    p.id = id;
    p.title = title;
    p.subtitle = subtitle;
    p.badge = badge;
    p.dotKind = dotKind;
    p.rules = rules;
    return p;
  }
}

/** 内置热门 GitHub 规则集条目 */
export class PopularRuleSetPreset {
  id: string = '';
  name: string = '';
  title: string = '';
  repo: string = '';
  description: string = '';
  url: string = '';
  behavior: string = 'classical';
  format: string = 'text';
  policy: string = 'PROXY';
  dotKind: string = 'proxy';

  static create(id: string, name: string, title: string, repo: string, description: string,
    url: string, behavior: string, format: string, policy: string, dotKind: string): PopularRuleSetPreset {
    const item = new PopularRuleSetPreset();
    item.id = id;
    item.name = name;
    item.title = title;
    item.repo = repo;
    item.description = description;
    item.url = url;
    item.behavior = behavior;
    item.format = format;
    item.policy = policy;
    item.dotKind = dotKind;
    return item;
  }

  toCustomRuleSet(): CustomRuleSet {
    const rs = new CustomRuleSet();
    rs.name = this.name;
    rs.url = this.url;
    rs.behavior = this.behavior;
    rs.format = this.format;
    rs.policy = this.policy;
    rs.interval = 86400;
    return rs;
  }
}

/** 多格式解析结果（供预览弹窗与最终写入共用） */
export class RuleImportResult {
  ok: boolean = false;
  sourceLabel: string = '';
  rules: string[] = [];
  ruleSets: CustomRuleSet[] = [];
  targetGroups: string[] = [];
  skippedCount: number = 0;
  error: string = '';
}

/** 常用策略选项（视觉编辑器 + 添加/编辑弹窗共用） */
export class RuleTargetChoice {
  value: string = '';
  label: string = '';
  dotKind: string = 'proxy';

  static create(value: string, label: string, dotKind: string): RuleTargetChoice {
    const c = new RuleTargetChoice();
    c.value = value;
    c.label = label;
    c.dotKind = dotKind;
    return c;
  }
}

/** YAML rule-provider 解析临时结构 */
class ParsedYamlProvider {
  name: string = '';
  url: string = '';
  behavior: string = '';
  format: string = '';
  interval: number = 86400;
}

export class RuleImportCore {
  static readonly RULE_TYPES: string[] = [
    'GEOSITE', 'GEOIP', 'DOMAIN-SUFFIX', 'DOMAIN', 'DOMAIN-KEYWORD', 'IP-CIDR', 'IP-CIDR6'
  ];

  static readonly GEOSITE_QUICK_VALUES: string[] = [
    'openai', 'anthropic', 'google-gemini', 'netflix', 'youtube',
    'disney', 'hbo', 'primevideo', 'telegram', 'private', 'cn', 'apple-cn', 'github'
  ];

  static readonly GEOIP_QUICK_VALUES: string[] = [
    'CN', 'private', 'telegram', 'US', 'HK', 'JP', 'SG'
  ];

  /** 内置默认目标选项（订阅现有组会按需追加在后面） */
  static defaultTargetChoices(): RuleTargetChoice[] {
    return [
      RuleTargetChoice.create('PROXY', '代理 (PROXY)', 'proxy'),
      RuleTargetChoice.create('DIRECT', '直连 (DIRECT)', 'direct'),
      RuleTargetChoice.create('REJECT', '拦截 (REJECT)', 'reject'),
      RuleTargetChoice.create('AI 服务', 'AI 服务', 'ai'),
      RuleTargetChoice.create('流媒体', '流媒体', 'media'),
      RuleTargetChoice.create('Telegram', 'Telegram', 'telegram')
    ];
  }

  /** 内置离线场景预设（所有 GEOSITE 分类均已验证内置于随包 geosite.dat） */
  static builtinScenePresets(): RuleScenePreset[] {
    return [
      RuleScenePreset.create(
        'all_in_one',
        '全场景一键分流套件',
        'AI 服务 + 国际流媒体 + Telegram + 国内与局域网直连（13 条离线规则）',
        '推荐一键',
        'ai',
        [
          'GEOSITE,openai,AI 服务',
          'GEOSITE,anthropic,AI 服务',
          'GEOSITE,google-gemini,AI 服务',
          'GEOSITE,netflix,流媒体',
          'GEOSITE,youtube,流媒体',
          'GEOSITE,disney,流媒体',
          'GEOSITE,hbo,流媒体',
          'GEOSITE,primevideo,流媒体',
          'GEOSITE,telegram,Telegram',
          'GEOSITE,private,DIRECT',
          'GEOIP,private,DIRECT,no-resolve',
          'GEOSITE,cn,DIRECT',
          'GEOIP,CN,DIRECT,no-resolve'
        ]
      ),
      RuleScenePreset.create(
        'ai',
        'AI 服务独立分流',
        'OpenAI、Claude (Anthropic)、Gemini 走独立「AI 服务」策略组',
        '离线 GeoSite',
        'ai',
        [
          'GEOSITE,openai,AI 服务',
          'GEOSITE,anthropic,AI 服务',
          'GEOSITE,google-gemini,AI 服务'
        ]
      ),
      RuleScenePreset.create(
        'media',
        '国际流媒体分流',
        'Netflix、YouTube、Disney+、HBO、Prime Video 走「流媒体」策略组',
        '离线 GeoSite',
        'media',
        [
          'GEOSITE,netflix,流媒体',
          'GEOSITE,youtube,流媒体',
          'GEOSITE,disney,流媒体',
          'GEOSITE,hbo,流媒体',
          'GEOSITE,primevideo,流媒体'
        ]
      ),
      RuleScenePreset.create(
        'telegram',
        'Telegram 专用分流',
        'Telegram 域名与 IP 段走独立「Telegram」策略组',
        '离线 Geo',
        'telegram',
        [
          'GEOSITE,telegram,Telegram',
          'GEOIP,telegram,Telegram,no-resolve'
        ]
      ),
      RuleScenePreset.create(
        'cn_direct',
        '国内与局域网直连',
        '私网与大陆域名 / IP 优先直连，减少国内网站绕路',
        '离线 Geo',
        'direct',
        [
          'GEOSITE,private,DIRECT',
          'GEOIP,private,DIRECT,no-resolve',
          'GEOSITE,cn,DIRECT',
          'GEOIP,CN,DIRECT,no-resolve'
        ]
      ),
      RuleScenePreset.create(
        'apple_ms',
        'Apple / 微软国内直连',
        'Apple 中国区与微软中国服务直连，提升下载与更新速度',
        '离线 GeoSite',
        'direct',
        [
          'GEOSITE,apple-cn,DIRECT',
          'GEOSITE,microsoft@cn,DIRECT'
        ]
      )
    ];
  }

  /** GitHub 热门规则集精选目录（全部支持自动更新，格式与 behavior 精确匹配） */
  static popularGitHubRuleSets(): PopularRuleSetPreset[] {
    return [
      PopularRuleSetPreset.create(
        'hyper_adrules',
        'HyperADRules',
        'HyperADRules 去广告（官方 MRS）',
        'Lynricsy/HyperADRules',
        '高频维护的二进制 MRS 去广告域名库，匹配极快、拦截全面',
        'https://github.com/Lynricsy/HyperADRules/releases/latest/download/hyper_adrules_ads.mrs',
        'domain', 'mrs', 'REJECT', 'reject'
      ),
      PopularRuleSetPreset.create(
        'bm7_ad_lite',
        'AdvertisingLite',
        '轻量广告拦截（AdvertisingLite）',
        'blackmatrix7/ios_rule_script',
        '高口碑轻量去广告规则，误杀率极低，适合日常长期开启',
        'https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/AdvertisingLite/AdvertisingLite.list',
        'classical', 'text', 'REJECT', 'reject'
      ),
      PopularRuleSetPreset.create(
        'bm7_telegram',
        'BM7-Telegram',
        'Telegram 完整规则',
        'blackmatrix7/ios_rule_script',
        '涵盖 Telegram 全量域名、CDN 与 IP CIDR 段',
        'https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/Telegram/Telegram.list',
        'classical', 'text', 'Telegram', 'telegram'
      ),
      PopularRuleSetPreset.create(
        'bm7_global_media',
        'BM7-GlobalMedia',
        '国际流媒体合集（GlobalMedia）',
        'blackmatrix7/ios_rule_script',
        '覆盖 Netflix / YouTube / Disney+ / Spotify / TikTok 等主流流媒体',
        'https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/GlobalMedia/GlobalMedia_Classical.yaml',
        'classical', 'yaml', '流媒体', 'media'
      ),
      PopularRuleSetPreset.create(
        'bm7_openai',
        'BM7-OpenAI',
        'OpenAI / ChatGPT 专用',
        'blackmatrix7/ios_rule_script',
        '精确覆盖 ChatGPT、OpenAI API 与认证域名',
        'https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/OpenAI/OpenAI.list',
        'classical', 'text', 'AI 服务', 'ai'
      ),
      PopularRuleSetPreset.create(
        'bm7_claude',
        'BM7-Claude',
        'Claude / Anthropic 专用',
        'blackmatrix7/ios_rule_script',
        '精确覆盖 Claude Web / API 域名，适合单独指定干净落地节点',
        'https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/Claude/Claude.list',
        'classical', 'text', 'AI 服务', 'ai'
      ),
      PopularRuleSetPreset.create(
        'metacubex_ai',
        'MetaCubeX-AI',
        'MetaCubeX AI 全家桶（MRS）',
        'MetaCubeX/meta-rules-dat',
        '二进制 MRS 高速域名库，覆盖海外主流 AI 平台（非中国区）',
        'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-ai-!cn.mrs',
        'domain', 'mrs', 'AI 服务', 'ai'
      ),
      PopularRuleSetPreset.create(
        'bm7_apple',
        'BM7-Apple',
        'Apple 服务直连',
        'blackmatrix7/ios_rule_script',
        'App Store / iCloud / 系统更新走直连，下载更稳更快',
        'https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/Apple/Apple.list',
        'classical', 'text', 'DIRECT', 'direct'
      ),
      PopularRuleSetPreset.create(
        'bm7_github',
        'BM7-GitHub',
        'GitHub 开发者分流',
        'blackmatrix7/ios_rule_script',
        'GitHub 主站、Raw、Releases 与静态资源统一走代理',
        'https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/GitHub/GitHub.list',
        'classical', 'text', 'PROXY', 'proxy'
      ),
      PopularRuleSetPreset.create(
        'loyalsoldier_reject',
        'Loyalsoldier-Reject',
        'Loyalsoldier 广告域名拦截',
        'Loyalsoldier/clash-rules',
        '经典高星广告与追踪域名规则集（domain / yaml）',
        'https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/reject.txt',
        'domain', 'yaml', 'REJECT', 'reject'
      ),
      PopularRuleSetPreset.create(
        'loyalsoldier_proxy',
        'Loyalsoldier-Proxy',
        'Loyalsoldier 代理域名列表',
        'Loyalsoldier/clash-rules',
        '常见海外站点域名合集（GFWList 增强，domain / yaml）',
        'https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/proxy.txt',
        'domain', 'yaml', 'PROXY', 'proxy'
      ),
      PopularRuleSetPreset.create(
        'loyalsoldier_direct',
        'Loyalsoldier-Direct',
        'Loyalsoldier 国内直连域名',
        'Loyalsoldier/clash-rules',
        '国内高频网站域名直连表（domain / yaml）',
        'https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/direct.txt',
        'domain', 'yaml', 'DIRECT', 'direct'
      ),
      PopularRuleSetPreset.create(
        'loyalsoldier_cncidr',
        'Loyalsoldier-CNCidr',
        'Loyalsoldier 国内 IP 网段',
        'Loyalsoldier/clash-rules',
        '中国大陆 IPv4/IPv6 CIDR 精确直连表（ipcidr / yaml）',
        'https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/cncidr.txt',
        'ipcidr', 'yaml', 'DIRECT', 'direct'
      )
    ];
  }

  /** 规则类型 → 中文可读标签 */
  static ruleTypeLabel(ruleType: string): string {
    const u = ruleType.trim().toUpperCase();
    if (u === 'GEOSITE') { return 'GeoSite 域名库'; }
    if (u === 'GEOIP') { return 'GeoIP 地址库'; }
    if (u === 'DOMAIN-SUFFIX') { return '域名后缀'; }
    if (u === 'DOMAIN') { return '完整域名'; }
    if (u === 'DOMAIN-KEYWORD') { return '域名关键字'; }
    if (u === 'IP-CIDR') { return 'IPv4 网段'; }
    if (u === 'IP-CIDR6') { return 'IPv6 网段'; }
    if (u === 'RULE-SET') { return '远程规则集'; }
    return u.length > 0 ? u : '规则';
  }

  /** 策略目标 → 中文可读展示名 */
  static targetDisplayLabel(target: string): string {
    const trimmed = target.trim();
    const u = trimmed.toUpperCase();
    if (u === 'DIRECT') { return '直连'; }
    if (u === 'PROXY') { return '代理'; }
    if (u === 'REJECT') { return '拦截'; }
    if (u === 'REJECT-DROP') { return '丢弃'; }
    if (u === 'PASS') { return '跳过'; }
    return trimmed;
  }

  /** 根据策略目标推断左侧圆点语义色 */
  static dotKindForTarget(target: string): string {
    const trimmed = target.trim();
    const lower = trimmed.toLowerCase();
    const upper = trimmed.toUpperCase();
    if (upper === 'DIRECT' || lower.includes('直连') || lower.includes('domestic') || lower === 'cn') {
      return 'direct';
    }
    if (upper === 'REJECT' || upper === 'REJECT-DROP' || lower.includes('拦截')
      || lower.includes('广告') || lower.includes('adblock')) {
      return 'reject';
    }
    if (lower.includes('ai') || lower.includes('openai') || lower.includes('claude') || lower.includes('gpt')) {
      return 'ai';
    }
    if (lower.includes('流媒体') || lower.includes('media') || lower.includes('netflix')
      || lower.includes('youtube') || lower.includes('video') || lower.includes('disney')) {
      return 'media';
    }
    if (lower.includes('telegram') || lower === 'tg') {
      return 'telegram';
    }
    if (upper === 'PROXY' || lower.includes('代理') || lower.includes('节点')) {
      return 'proxy';
    }
    return 'custom';
  }

  /** 把单行规则解析为可视化行对象 */
  static parseRuleEntry(line: string, index: number = 0): ParsedRuleEntry | null {
    const trimmed = line.trim();
    if (trimmed.length === 0) {
      return null;
    }
    const entry = new ParsedRuleEntry();
    entry.index = index;
    entry.raw = trimmed;
    const parts = trimmed.split(',').map((v: string) => v.trim());
    entry.ruleType = parts.length > 0 ? parts[0].toUpperCase() : '';
    entry.value = parts.length > 1 ? parts[1] : trimmed;
    entry.target = parts.length > 2 ? parts[2] : '';
    entry.noResolve = parts.length >= 4 && parts[3].toLowerCase() === 'no-resolve';
    entry.error = ClashConfigGenerator.validateCustomRuleDetailed(trimmed);
    entry.valid = entry.error.length === 0;
    entry.typeLabel = RuleImportCore.ruleTypeLabel(entry.ruleType);
    entry.targetLabel = RuleImportCore.targetDisplayLabel(entry.target);
    entry.subtitle = entry.targetLabel.length > 0
      ? `${entry.typeLabel} · ${entry.targetLabel}`
      : entry.typeLabel;
    entry.dotKind = RuleImportCore.dotKindForTarget(entry.target);
    return entry;
  }

  /** 把多行规则文本投影为可视化条目数组（跳过空行） */
  static parseRuleList(text: string): ParsedRuleEntry[] {
    const out: ParsedRuleEntry[] = [];
    const lines = text.split('\n');
    let idx = 0;
    for (const rawLine of lines) {
      const entry = RuleImportCore.parseRuleEntry(rawLine, idx);
      if (entry !== null) {
        out.push(entry);
        idx++;
      }
    }
    return out;
  }

  /** 将结构化表单拼接为合法 Clash 规则行 */
  static formatRuleLine(ruleType: string, value: string, target: string, noResolve: boolean): string {
    const type = ruleType.trim().toUpperCase();
    const val = value.trim();
    const normTarget = ClashConfigGenerator.normalizeRuleTarget(target);
    const finalTarget = normTarget.length > 0 ? normTarget : target.trim();
    const canNoResolve = noResolve && (type === 'IP-CIDR' || type === 'IP-CIDR6' || type === 'GEOIP');
    return canNoResolve ? `${type},${val},${finalTarget},no-resolve` : `${type},${val},${finalTarget}`;
  }

  /** 替换第 index 条非空规则的目标策略 */
  static updateRuleTarget(text: string, index: number, newTarget: string): string {
    const lines = text.split('\n').map((l: string) => l.trim()).filter((l: string) => l.length > 0);
    if (index < 0 || index >= lines.length) {
      return text;
    }
    const entry = RuleImportCore.parseRuleEntry(lines[index], index);
    if (entry === null) {
      return text;
    }
    lines[index] = RuleImportCore.formatRuleLine(entry.ruleType, entry.value, newTarget, entry.noResolve);
    return lines.join('\n');
  }

  /** 删除第 index 条非空规则 */
  static removeRuleAt(text: string, index: number): string {
    const lines = text.split('\n').map((l: string) => l.trim()).filter((l: string) => l.length > 0);
    if (index < 0 || index >= lines.length) {
      return text;
    }
    lines.splice(index, 1);
    return lines.join('\n');
  }

  /** 调整第 index 条非空规则的优先级顺序（delta = -1 上移，+1 下移） */
  static moveRule(text: string, index: number, delta: number): string {
    const lines = text.split('\n').map((l: string) => l.trim()).filter((l: string) => l.length > 0);
    const next = index + delta;
    if (index < 0 || index >= lines.length || next < 0 || next >= lines.length) {
      return text;
    }
    const tmp = lines[index];
    lines[index] = lines[next];
    lines[next] = tmp;
    return lines.join('\n');
  }

  /**
   * 解析 Bowel 导出的 `settings.json`（可选附带 `rulesets/index.json`）。
   * 仅提取 `rules`、`routing.groups` 与 `routing.services`，严格忽略 `providers` 订阅与端口/DNS 设置。
   */
  static parseBowelSettingsJson(settingsJsonText: string, rulesetsIndexJsonText: string = ''): RuleImportResult {
    const result = new RuleImportResult();
    result.sourceLabel = 'Bowel 规则包';
    let parsedObj: Object;
    try {
      parsedObj = JSON.parse(settingsJsonText) as Object;
    } catch (e) {
      result.error = 'Bowel 配置文件不是有效的 JSON';
      return result;
    }
    if (parsedObj === null || typeof parsedObj !== 'object' || Array.isArray(parsedObj)) {
      result.error = 'Bowel 配置结构异常';
      return result;
    }
    const root = parsedObj as Record<string, Object>;

    // 1) 构建 routeId -> 策略名映射表
    const routeMap: Map<string, string> = new Map<string, string>();
    routeMap.set('direct', 'DIRECT');
    routeMap.set('reject', 'REJECT');
    routeMap.set('default', 'PROXY');
    routeMap.set('proxy', 'PROXY');
    routeMap.set('ai', 'AI 服务');
    routeMap.set('media', '流媒体');
    routeMap.set('telegram', 'Telegram');

    const routingObj = root['routing'];
    let routingRec: Record<string, Object> | null = null;
    if (routingObj !== null && routingObj !== undefined && typeof routingObj === 'object' && !Array.isArray(routingObj)) {
      routingRec = routingObj as Record<string, Object>;
      const groupsRaw = routingRec['groups'];
      if (Array.isArray(groupsRaw)) {
        for (const item of groupsRaw as Object[]) {
          if (item === null || typeof item !== 'object' || Array.isArray(item)) {
            continue;
          }
          const g = item as Record<string, Object>;
          const id = typeof g['id'] === 'string' ? g['id'].trim().toLowerCase() : '';
          const name = typeof g['name'] === 'string' ? g['name'].trim() : '';
          if (id.length === 0) {
            continue;
          }
          if (id === 'direct' || id === 'reject' || id === 'default' || id === 'proxy') {
            continue;
          }
          if (name.length > 0 && ClashConfigGenerator.isValidCustomRuleTarget(name)) {
            routeMap.set(id, name);
          } else if (!routeMap.has(id) && ClashConfigGenerator.isValidCustomRuleTarget(id)) {
            routeMap.set(id, id);
          }
        }
      }
    }

    // 2) 可选读取 rulesets/index.json 中的 behavior 元数据
    const indexBehaviorMap: Map<string, string> = new Map<string, string>();
    if (rulesetsIndexJsonText.trim().length > 0) {
      try {
        const idxObj = JSON.parse(rulesetsIndexJsonText) as Object;
        if (idxObj !== null && typeof idxObj === 'object' && !Array.isArray(idxObj)) {
          const idxRec = idxObj as Record<string, Object>;
          for (const key of Object.keys(idxRec)) {
            const meta = idxRec[key];
            if (meta !== null && typeof meta === 'object' && !Array.isArray(meta)) {
              const metaRec = meta as Record<string, Object>;
              const beh = typeof metaRec['behavior'] === 'string' ? metaRec['behavior'].trim().toLowerCase() : '';
              if (beh === 'domain' || beh === 'ipcidr' || beh === 'classical') {
                indexBehaviorMap.set(key, beh);
              }
            }
          }
        }
      } catch (e) {
        // index.json 缺失或损坏不影响主规则提取
      }
    }

    // 3) 提取单条规则
    const rulesRaw = root['rules'];
    if (Array.isArray(rulesRaw)) {
      for (const item of rulesRaw as Object[]) {
        if (item === null || typeof item !== 'object' || Array.isArray(item)) {
          result.skippedCount++;
          continue;
        }
        const rec = item as Record<string, Object>;
        const kind = typeof rec['kind'] === 'string' ? rec['kind'].trim().toLowerCase() : '';
        const value = typeof rec['value'] === 'string' ? rec['value'].trim() : '';
        const route = typeof rec['route'] === 'string' ? rec['route'].trim() : '';
        const clashType = RuleImportCore.mapBowelRuleKind(kind);
        if (clashType.length === 0 || value.length === 0) {
          result.skippedCount++;
          continue;
        }
        const target = RuleImportCore.resolveBowelRoute(route, routeMap);
        const needNoResolve = clashType === 'GEOIP' || clashType === 'IP-CIDR' || clashType === 'IP-CIDR6';
        const line = RuleImportCore.formatRuleLine(clashType, value, target, needNoResolve);
        if (ClashConfigGenerator.validateCustomRuleDetailed(line).length === 0) {
          if (!result.rules.includes(line)) {
            result.rules.push(line);
          }
        } else {
          result.skippedCount++;
        }
      }
    }

    // 4) 提取远程规则集 services
    if (routingRec !== null) {
      const servicesRaw = routingRec['services'];
      if (Array.isArray(servicesRaw)) {
        for (const item of servicesRaw as Object[]) {
          if (item === null || typeof item !== 'object' || Array.isArray(item)) {
            continue;
          }
          const rec = item as Record<string, Object>;
          const source = typeof rec['source'] === 'string' ? rec['source'].trim() : '';
          if (!source.startsWith('https://') || source.length > 512) {
            continue;
          }
          const svcId = typeof rec['id'] === 'string' ? rec['id'].trim() : '';
          const rawName = typeof rec['name'] === 'string' ? rec['name'].trim() : svcId;
          const groupId = typeof rec['group'] === 'string' ? rec['group'].trim() : '';
          const safeName = RuleImportCore.sanitizeRuleSetName(rawName.length > 0 ? rawName : svcId);
          if (safeName.length === 0) {
            continue;
          }
          const rs = new CustomRuleSet();
          rs.name = safeName;
          rs.url = source;
          rs.format = RuleImportCore.inferRuleSetFormat(source);
          const idxBeh = indexBehaviorMap.get(svcId);
          rs.behavior = idxBeh !== undefined ? idxBeh : RuleImportCore.inferRuleSetBehavior(source, rs.format);
          rs.policy = RuleImportCore.resolveBowelRoute(groupId, routeMap);
          rs.interval = 86400;
          result.ruleSets.push(rs);
        }
      }
    }

    result.ruleSets = AppSettings.normalizeRuleSets(result.ruleSets);
    result.targetGroups = RuleImportCore.collectCustomTargets(result.rules, result.ruleSets);
    result.ok = result.rules.length > 0 || result.ruleSets.length > 0;
    if (!result.ok) {
      result.error = '该 Bowel 文件中未找到可导入的规则或规则集';
    }
    return result;
  }

  /**
   * 智能解析纯文本规则、`.list` 清单、Clash YAML（`rules:` / `rule-providers:`）或 Bowel `settings.json`。
   */
  static parseTextOrYaml(content: string, defaultTarget: string = 'PROXY'): RuleImportResult {
    const trimmed = content.trim();
    const result = new RuleImportResult();
    if (trimmed.length === 0) {
      result.error = '导入内容为空';
      return result;
    }
    // 兼容直接粘贴/选择 Bowel settings.json
    if (trimmed.startsWith('{') && trimmed.includes('"rules"')) {
      return RuleImportCore.parseBowelSettingsJson(trimmed);
    }
    const cleanDefault = ClashConfigGenerator.normalizeRuleTarget(defaultTarget);
    const fallbackTarget = cleanDefault.length > 0 ? cleanDefault : 'PROXY';

    const lines = trimmed.replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
    const hasYamlRules = lines.some((l: string) => /^rules\s*:\s*(#.*)?$/.test(l));
    const hasYamlProviders = lines.some((l: string) => /^rule-providers\s*:\s*(#.*)?$/.test(l));

    if (hasYamlRules || hasYamlProviders) {
      result.sourceLabel = 'Clash YAML 规则';
      const providers = RuleImportCore.extractYamlRuleProviders(lines);
      const providerPolicyMap: Map<string, string> = new Map<string, string>();
      const rawRuleLines = RuleImportCore.extractYamlSectionList(lines, 'rules');

      for (const rawItem of rawRuleLines) {
        const cleaned = RuleImportCore.cleanRuleItem(rawItem);
        if (cleaned.length === 0) {
          continue;
        }
        const parts = cleaned.split(',').map((p: string) => p.trim());
        const upperType = parts[0].toUpperCase();
        if (upperType === 'RULE-SET' && parts.length >= 3) {
          const provName = parts[1];
          const policy = ClashConfigGenerator.normalizeRuleTarget(parts[2]);
          if (provName.length > 0 && policy.length > 0 && !providerPolicyMap.has(provName)) {
            providerPolicyMap.set(provName, policy);
          }
          continue;
        }
        if (upperType === 'MATCH') {
          continue;
        }
        const candidate = RuleImportCore.normalizeIncomingRuleLine(cleaned, fallbackTarget);
        if (candidate.length > 0) {
          if (!result.rules.includes(candidate)) {
            result.rules.push(candidate);
          }
        } else {
          result.skippedCount++;
        }
      }

      for (const prov of providers) {
        if (!prov.url.startsWith('https://') || prov.url.length > 512) {
          continue;
        }
        const safeName = RuleImportCore.sanitizeRuleSetName(prov.name);
        if (safeName.length === 0) {
          continue;
        }
        const rs = new CustomRuleSet();
        rs.name = safeName;
        rs.url = prov.url;
        rs.format = prov.format.length > 0 ? prov.format : RuleImportCore.inferRuleSetFormat(prov.url);
        rs.behavior = prov.behavior.length > 0 ? prov.behavior : RuleImportCore.inferRuleSetBehavior(prov.url, rs.format);
        const mappedPolicy = providerPolicyMap.get(prov.name);
        rs.policy = mappedPolicy !== undefined ? mappedPolicy : fallbackTarget;
        rs.interval = prov.interval;
        result.ruleSets.push(rs);
      }

      result.ruleSets = AppSettings.normalizeRuleSets(result.ruleSets);
      result.targetGroups = RuleImportCore.collectCustomTargets(result.rules, result.ruleSets);
      result.ok = result.rules.length > 0 || result.ruleSets.length > 0;
      if (!result.ok) {
        result.error = 'YAML 中未识别到受支持的规则或 rule-providers';
      }
      return result;
    }

    // 纯文本 / .list / 域名列表
    result.sourceLabel = '规则文本 / 列表';
    for (const rawLine of lines) {
      const cleaned = RuleImportCore.cleanRuleItem(rawLine);
      if (cleaned.length === 0 || cleaned.toLowerCase() === 'payload:') {
        continue;
      }
      const upper = cleaned.toUpperCase();
      if (upper.startsWith('MATCH,') || upper.startsWith('RULE-SET,')) {
        result.skippedCount++;
        continue;
      }
      const candidate = RuleImportCore.normalizeIncomingRuleLine(cleaned, fallbackTarget);
      if (candidate.length > 0) {
        if (!result.rules.includes(candidate)) {
          result.rules.push(candidate);
        }
      } else {
        result.skippedCount++;
      }
    }
    result.targetGroups = RuleImportCore.collectCustomTargets(result.rules, result.ruleSets);
    result.ok = result.rules.length > 0;
    if (!result.ok) {
      result.error = '未解析到有效规则（请检查格式如 GEOSITE,openai,AI 服务 或 DOMAIN-SUFFIX,example.com,PROXY）';
    }
    return result;
  }

  /** 追加或覆盖合并自定义规则（去重，保留顺序，最多 500 条） */
  static mergeRules(existing: string[], incoming: string[], mode: string): string[] {
    const base = mode === 'replace' ? [] : existing.slice();
    const combined: string[] = [];
    for (const r of base) {
      const t = r.trim();
      if (t.length > 0 && !combined.includes(t)) {
        combined.push(t);
      }
    }
    for (const r of incoming) {
      const t = r.trim();
      if (t.length > 0 && !combined.includes(t)) {
        combined.push(t);
      }
    }
    return ClashConfigGenerator.normalizeCustomRules(combined);
  }

  /** 追加或覆盖合并自定义规则集（同名覆盖或保留） */
  static mergeRuleSets(existing: CustomRuleSet[], incoming: CustomRuleSet[], mode: string): CustomRuleSet[] {
    if (mode === 'replace') {
      return AppSettings.normalizeRuleSets(incoming);
    }
    const merged: CustomRuleSet[] = [];
    for (const e of existing) {
      merged.push(e);
    }
    for (const inc of incoming) {
      merged.push(inc);
    }
    return AppSettings.normalizeRuleSets(merged);
  }

  /** 导出当前规则与规则集为标准 Clash YAML 片段 */
  static formatClashRulesExport(rules: string[], ruleSets: CustomRuleSet[]): string {
    const lines: string[] = [];
    if (ruleSets.length > 0) {
      lines.push('rule-providers:');
      for (const rs of ruleSets) {
        lines.push(`  ${rs.name}:`);
        lines.push('    type: http');
        lines.push(`    behavior: ${rs.behavior}`);
        lines.push(`    format: ${rs.format}`);
        lines.push(`    interval: ${rs.interval}`);
        lines.push(`    url: "${rs.url}"`);
      }
      lines.push('');
    }
    lines.push('rules:');
    for (const rs of ruleSets) {
      lines.push(`  - RULE-SET,${rs.name},${rs.policy}`);
    }
    for (const rule of rules) {
      const trimmed = rule.trim();
      if (trimmed.length > 0) {
        lines.push(`  - ${trimmed}`);
      }
    }
    return lines.join('\n');
  }

  /** 统计本次导入涉及到的非内建策略组名（用于弹窗提示「将自动创建策略组：...」） */
  static collectCustomTargets(rules: string[], ruleSets: CustomRuleSet[]): string[] {
    const builtins = new Set<string>(['DIRECT', 'PROXY', 'REJECT', 'REJECT-DROP', 'PASS', 'GLOBAL', 'COMPATIBLE', 'MATCH']);
    const groups: string[] = [];
    for (const rs of ruleSets) {
      const t = rs.policy.trim();
      if (t.length > 0 && !builtins.has(t.toUpperCase()) && !groups.includes(t)) {
        groups.push(t);
      }
    }
    for (const rule of rules) {
      const entry = RuleImportCore.parseRuleEntry(rule);
      if (entry !== null && entry.target.length > 0 && !builtins.has(entry.target.toUpperCase())
        && !groups.includes(entry.target)) {
        groups.push(entry.target);
      }
    }
    return groups;
  }

  private static mapBowelRuleKind(kind: string): string {
    if (kind === 'geo' || kind === 'geosite') { return 'GEOSITE'; }
    if (kind === 'geoip') { return 'GEOIP'; }
    if (kind === 'domain') { return 'DOMAIN'; }
    if (kind === 'domain_suffix' || kind === 'domain-suffix') { return 'DOMAIN-SUFFIX'; }
    if (kind === 'domain_keyword' || kind === 'domain-keyword') { return 'DOMAIN-KEYWORD'; }
    if (kind === 'ip_cidr' || kind === 'ip-cidr') { return 'IP-CIDR'; }
    if (kind === 'ip_cidr6' || kind === 'ip-cidr6') { return 'IP-CIDR6'; }
    return '';
  }

  private static resolveBowelRoute(route: string, routeMap: Map<string, string>): string {
    const lower = route.trim().toLowerCase();
    if (lower.length === 0) {
      return 'PROXY';
    }
    const mapped = routeMap.get(lower);
    if (mapped !== undefined) {
      return mapped;
    }
    const norm = ClashConfigGenerator.normalizeRuleTarget(route);
    return norm.length > 0 ? norm : 'PROXY';
  }

  static sanitizeRuleSetName(raw: string): string {
    let out = '';
    for (let i = 0; i < raw.length; i++) {
      const ch = raw.charAt(i);
      const ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
        || (ch >= '0' && ch <= '9') || ch === '_' || ch === '-';
      if (ok) {
        out += ch;
      } else if (ch === ' ' || ch === '.' || ch === '/') {
        if (out.length > 0 && !out.endsWith('-')) {
          out += '-';
        }
      }
    }
    while (out.endsWith('-')) {
      out = out.substring(0, out.length - 1);
    }
    if (out.length > 48) {
      out = out.substring(0, 48);
    }
    return out;
  }

  static inferRuleSetFormat(url: string): string {
    const lower = url.toLowerCase().split('?')[0].split('#')[0];
    if (lower.endsWith('.mrs')) { return 'mrs'; }
    if (lower.endsWith('.yaml') || lower.endsWith('.yml')) { return 'yaml'; }
    if (lower.endsWith('.list')) { return 'text'; }
    if (lower.includes('loyalsoldier/clash-rules') && lower.endsWith('.txt')) { return 'yaml'; }
    return 'text';
  }

  static inferRuleSetBehavior(url: string, format: string): string {
    const lower = url.toLowerCase();
    if (lower.includes('ipcidr') || lower.includes('cncidr') || lower.includes('geoip')) {
      return 'ipcidr';
    }
    if (format === 'mrs') {
      return 'domain';
    }
    if (lower.includes('classical') || lower.endsWith('.list')) {
      return 'classical';
    }
    return 'domain';
  }

  private static cleanRuleItem(raw: string): string {
    let line = raw.trim();
    if (line.length === 0 || line.startsWith('#') || line.startsWith(';') || line.startsWith('//')) {
      return '';
    }
    if (line.startsWith('- ')) {
      line = line.substring(2).trim();
    }
    // 去掉行内注释（' #'）
    const commentIdx = line.indexOf(' #');
    if (commentIdx >= 0) {
      line = line.substring(0, commentIdx).trim();
    }
    if (line.length >= 2 && ((line.startsWith('"') && line.endsWith('"'))
      || (line.startsWith('\'') && line.endsWith('\'')))) {
      line = line.substring(1, line.length - 1).trim();
    }
    return line;
  }

  private static normalizeIncomingRuleLine(cleaned: string, fallbackTarget: string): string {
    const parts = cleaned.split(',').map((p: string) => p.trim());
    // 完整 3/4 段规则
    if (parts.length === 3 || parts.length === 4) {
      const upperType = parts[0].toUpperCase();
      // 若第三段直接是 no-resolve（来自 .list 文件里的 IP-CIDR,1.2.3.0/24,no-resolve）→ 补默认策略
      if (parts.length === 3 && parts[2].toLowerCase() === 'no-resolve') {
        const candidate = RuleImportCore.formatRuleLine(upperType, parts[1], fallbackTarget, true);
        return ClashConfigGenerator.validateCustomRuleDetailed(candidate).length === 0 ? candidate : '';
      }
      // GEOSITE 不需要 no-resolve，若外部文件自带则静默去掉
      const noResolve = parts.length === 4 && parts[3].toLowerCase() === 'no-resolve' && upperType !== 'GEOSITE';
      const candidate = RuleImportCore.formatRuleLine(upperType, parts[1], parts[2], noResolve);
      return ClashConfigGenerator.validateCustomRuleDetailed(candidate).length === 0 ? candidate : '';
    }
    // 2 段 .list 规则：DOMAIN-SUFFIX,example.com / GEOSITE,openai / IP-CIDR,10.0.0.0/8
    if (parts.length === 2) {
      const upperType = parts[0].toUpperCase();
      const autoNoResolve = upperType === 'IP-CIDR' || upperType === 'IP-CIDR6' || upperType === 'GEOIP';
      const candidate = RuleImportCore.formatRuleLine(upperType, parts[1], fallbackTarget, autoNoResolve);
      return ClashConfigGenerator.validateCustomRuleDetailed(candidate).length === 0 ? candidate : '';
    }
    // 裸域名条目（如 +.google.com / .google.com / *.google.com / example.com）
    if (parts.length === 1 && !cleaned.includes(' ') && cleaned.includes('.')) {
      let domain = cleaned;
      if (domain.startsWith('+.') || domain.startsWith('*.')) {
        domain = domain.substring(2);
      } else if (domain.startsWith('.')) {
        domain = domain.substring(1);
      }
      const candidate = RuleImportCore.formatRuleLine('DOMAIN-SUFFIX', domain, fallbackTarget, false);
      return ClashConfigGenerator.validateCustomRuleDetailed(candidate).length === 0 ? candidate : '';
    }
    return '';
  }

  private static extractYamlSectionList(lines: string[], sectionName: string): string[] {
    const out: string[] = [];
    let inSection = false;
    const headerRe = new RegExp(`^${sectionName}\\s*:\\s*(#.*)?$`);
    for (const raw of lines) {
      const trimmed = raw.trim();
      if (!inSection) {
        if (headerRe.test(raw)) {
          inSection = true;
        }
        continue;
      }
      if (trimmed.length === 0 || trimmed.startsWith('#')) {
        continue;
      }
      if (!raw.startsWith(' ') && !raw.startsWith('\t') && !trimmed.startsWith('-')) {
        break;
      }
      if (trimmed.startsWith('- ')) {
        out.push(trimmed);
      }
    }
    return out;
  }

  private static extractYamlRuleProviders(lines: string[]): ParsedYamlProvider[] {
    const out: ParsedYamlProvider[] = [];
    let inSection = false;
    let current: ParsedYamlProvider | null = null;
    for (const raw of lines) {
      const trimmed = raw.trim();
      if (!inSection) {
        if (/^rule-providers\s*:\s*(#.*)?$/.test(raw)) {
          inSection = true;
        }
        continue;
      }
      if (trimmed.length === 0 || trimmed.startsWith('#')) {
        continue;
      }
      if (!raw.startsWith(' ') && !raw.startsWith('\t')) {
        break;
      }
      const indent = RuleImportCore.leadingSpaces(raw);
      if (indent <= 2 && trimmed.endsWith(':')) {
        let key = trimmed.substring(0, trimmed.length - 1).trim();
        if (key.length >= 2 && ((key.startsWith('"') && key.endsWith('"'))
          || (key.startsWith('\'') && key.endsWith('\'')))) {
          key = key.substring(1, key.length - 1).trim();
        }
        if (key.length > 0) {
          current = new ParsedYamlProvider();
          current.name = key;
          out.push(current);
        }
        continue;
      }
      if (current === null) {
        continue;
      }
      const colon = trimmed.indexOf(':');
      if (colon <= 0) {
        continue;
      }
      const k = trimmed.substring(0, colon).trim().toLowerCase();
      let v = trimmed.substring(colon + 1).trim();
      const commentIdx = v.indexOf(' #');
      if (commentIdx >= 0) {
        v = v.substring(0, commentIdx).trim();
      }
      if (v.length >= 2 && ((v.startsWith('"') && v.endsWith('"'))
        || (v.startsWith('\'') && v.endsWith('\'')))) {
        v = v.substring(1, v.length - 1).trim();
      }
      if (k === 'url') {
        current.url = v;
      } else if (k === 'behavior') {
        const b = v.toLowerCase();
        if (b === 'domain' || b === 'ipcidr' || b === 'classical') {
          current.behavior = b;
        }
      } else if (k === 'format') {
        const f = v.toLowerCase();
        if (f === 'yaml' || f === 'text' || f === 'mrs') {
          current.format = f;
        }
      } else if (k === 'interval') {
        const n = Number(v);
        if (Number.isFinite(n) && n >= 3600) {
          current.interval = Math.floor(n);
        }
      }
    }
    return out;
  }

  private static leadingSpaces(line: string): number {
    let n = 0;
    while (n < line.length) {
      const ch = line.charAt(n);
      if (ch === ' ') {
        n++;
      } else if (ch === '\t') {
        n += 2;
      } else {
        break;
      }
    }
    return n;
  }
}

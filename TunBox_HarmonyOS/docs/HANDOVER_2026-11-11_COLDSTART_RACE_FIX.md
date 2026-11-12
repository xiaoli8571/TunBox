# 冷启动测速失败 + 首次测速等 21 秒：修复交接

> 2026-11-11 · 分支 `rollback-0.8.3` · 0.8.8 / 572 · **未提交、未编译、未真机验证**
> 对应证据：`docs/evidence/2026-11-11-coldstart-race/`（`ANALYSIS_AND_HANDOVER.md` 是上一位代理的分析）
> 只改了应用侧 ArkTS 和门禁脚本；没动 Go / 内核库 / `build-profile.json5`。

## 1. 结论

| 问题 | 状态 | 说明 |
|---|---|---|
| 测速 → 冷启动 → 再点测速报「测速内核启动失败」 | 已修，待真机确认 | 测速配置改为每次启动一个文件名 |
| 错误文案套了两层「测速内核启动失败:」 | 已修 | |
| cfnew 点测速后 21 秒才开始测 | 已修，**属行为变更**，待真机确认 | 测速核不再为没缓存的规则集联网 |

## 2. 冷启动测速失败

### 根因（比上一份分析多一条）

上一份分析说对了主因：UI 先写 `cache/mihomo_test_config.yaml`，再停旧扩展，旧扩展退出时把同名文件删了。

日志里还有一条它没覆盖的：13:33:19 / :24 / :35 这三次重试，`app.log` 都打了 `no running extension to tear down`（`extWasRunning=false`），照样失败。`vpn.log` 显示每次新 `onCreate` 之前都有一条 `vpn onDestroy`，也就是**上一次启动失败的扩展实例还活着**，被停时又删了一次文件。

所以方案 B（调换写/停顺序）堵不住：`stopVpnExtensionAbility` 返回不等于旧实例的 `onDestroy` 已跑完，而且没有心跳的失败实例不会触发那 600ms 等待。采用方案 A。

### 改法

每次启动写 `mihomo_test_config.<时间>-<代次>-<随机>.yaml`，把这个路径交给扩展。扩展的 `removePrivateConfig` 本来就只删 `configPathForCleanup`（实例启动时拿到的路径），文件名不同之后，它只可能删到自己那份。

| 文件 | 改动 |
|---|---|
| `commons/services/RuntimeFilePolicy.ets` | 新增 `testConfigFileName(token)` / `isTestConfigFileName(name)` / `isTestConfigPath(path)`；`PRIVATE_TEST_CONFIG_FILE` 保留，只用于清理旧版本留下的文件 |
| `commons/services/PrivateFileStore.ets` | 新增 `removeTestConfigs(dir, keepName)`：按模式扫目录删测速配置 |
| `commons/services/ConnectionOrchestrator.ets` | `launchTestCore` 用唯一文件名；新核就绪后才清旧的测速配置（保留本次那份）；`clearTestCoreArtifacts` 与 `disconnectInternal` 的清理补上按模式扫描；新增 `testCoreStartFailure()` 去掉重复前缀 |
| `vpnability/VpnExtensionAbility.ets` | `isTransientConfig` 改用 `isTestConfigPath`；want 参数丢失时的恢复逻辑改为取目录里最新的测速配置（`newestTestConfig`） |

旧测速配置的清理放在「新核就绪之后」而不是「写完新配置之后」，是有意的：提前清可能删掉一个刚被拉起、还没读配置的实例的文件，它报的 `config file missing` 又会被本次轮询读到。

## 3. 首次测速等 21 秒（行为变更，请确认）

### 原因

测速核启动时内核同步加载 14 个 `rule-providers`，本地没缓存就联网，每个最多 20 秒。证据里 13 个 `TLS handshake timeout`、1 个 `context deadline exceeded`，`startCore` 用了 20155ms。

测速只是逐节点打 `/proxies/{name}/delay`，不经过分流规则，所以这 20 秒等来的东西测速用不上。

### 改法

仅测速核（`RuntimeConfigMode.TEST`）：订阅自带的 **http 型**规则集，如果本地缓存文件不存在或为空，就在配置里换成同名的 `{type: inline, behavior: <原值>, payload: []}`。

- 名字和 `behavior` 保留，`RULE-SET,名字,…` 规则和 DNS 的 `rule-set:名字` 引用照样能解析。
- 已有缓存的规则集、`file` 型、原本就是 `inline` 的、缺 `behavior` 的，全部不动。
- `proxy-providers` 不动（那是节点来源）。
- 隧道配置完全不变。

| 文件 | 改动 |
|---|---|
| `commons/tunbox/TunBoxProfileBuilder.ets` | `TunBoxProfileInput.skipUncachedRuleProviders`、`TunBoxProfileResult.offlineRuleProviders`；`compose` 3.5 段按上面规则替换 |
| `commons/config/RuntimeConfigBuilder.ets` | TEST 模式置 `skipUncachedRuleProviders = true`；日志多一个 `offlineRuleProviders=N` |

### 需要你知道的代价

1. **规则集缓存不再由测速顺带下载。** 以前测速核等的那 20 秒里，下载成功的规则集会落盘，之后隧道启动就快。现在要等第一次连接代理时由隧道自己拉（等待上限仍是已有的 55 秒，界面有「内核正在加载订阅规则集」提示）。
2. **隧道与测速核的配置在这一段有意不同**（仅限没缓存的规则集）。`RuntimeConfigBuilder.ets` 头注释的差异白名单已补说明。
3. 测速核里这些规则集是空的，所以经它走规则的流量（它自己的 provider 下载）匹配不到这些规则，落到后面的规则或 `MATCH`。测速结果不受影响。

**回退开关**：`RuntimeConfigBuilder.ets` 里 `input.skipUncachedRuleProviders = mode === RuntimeConfigMode.TEST;` 改成 `false`，行为即回到改动前。

## 4. 验证情况

### 已验证（沙箱 node v22，mock 平台边界）

- 97 个门禁：73 过 / 24 不过，不过的集合与上一轮（`gates-ui2`）完全相同，无回归。
- `verify-latency-startup-runtime.mjs`：13 → 20 项。新增的覆盖：
  - 每次启动的文件名唯一，且交给扩展的就是刚写的那份；
  - 按真机时序复现（先写新配置，旧实例随后退出并删自己的文件）：新核的配置还在；
  - 旧测速配置在新核就绪后才清，本次那份保留，隧道配置不碰；
  - 启动失败时不清理；
  - 错误前缀只有一层；
  - 命名策略与目录清理的边界（`mihomo_config.yaml{,.next,.lastgood}` 不会被认成测速配置）。
- `verify-tunbox-profile.mjs`：新增 `[4b]` 16 项，覆盖替换规则的每个分支和隧道不受影响。

### 没能验证

- **ArkTS 编译。** 沙箱没有 hvigor / DevEco，下面这些写法没过编译器：
  - `fs.listFileSync` 在 `PrivateFileStore.ets` 与 `VpnExtensionAbility.ets` 的新用法（`IsolatedLatencyCore.ets` 已有同样用法）；
  - `RuntimeFilePolicy.ets` 里的正则字面量与 `String.replace`；
  - `LogicTest.ets` 新增的用例与 import。
- **真实内核是否接受空 inline 规则集。** 我只读了内核源码（`rules/provider/parse.go` 的 inline 分支、`provider.go` 的 `NewInlineProvider`、三个 strategy 的空集行为、`config.go` 的 `rule-set` 引用检查），结论是可以。门禁里写了真实内核 `-t` 检查，但沙箱是 Linux，没有 `mihomo.exe`，这一项被跳过了。
- **真机。**

### 请下一位代理做的

1. 在 Windows 上用 DevEco 自带 node 跑一次，这会执行真实内核检查：
   ```
   node scripts/verify-tunbox-profile.mjs
   ```
   看 `[9]` 段里「空 inline 规则集（domain/ipcidr/classical）+ RULE-SET + dns rule-set: 通过真实内核 `-t`」是否为 ok。**这一项不过就先把第 3 节的回退开关关掉再打包。**
2. 构建、装机（`ANALYSIS_AND_HANDOVER.md` §6.5）。
3. 真机复测（同 §6.3）：
   - cfnew 测速成功 → 冷启动 App → 直接点测速，重复三次，都应成功；
   - `vpn.log` 不应再有 `headless start failed: config file missing`；
   - 测速核运行时，缓存目录里应只有一份 `mihomo_test_config.<token>.yaml`，停掉后没有；
   - 「等很久」那条：清掉 cfnew 的规则集缓存（或换一个没测过的带规则集订阅）后点测速，`app.log` 里 `flclash profile built: mode=test … offlineRuleProviders=N` 的 N 应大于 0，`delay dispatch … prepareMs` 应从两万多降到几百到一两千；
   - 之后连接一次代理，确认隧道仍能正常拉规则集并连上。

## 5. 其他

- `LogicTest.ets` 里 `cleanup_tolerates_partial_missing_files` 原来断言 `removeCalls == 5`，但清理目标早就是 8 个（2 个配置 + 6 个状态文件），这条用例在设备上本来就会挂。已改成按 `TUNNEL_STATE_FILES.length` 计算。
- `scripts/verify-runtime-lifecycle.ps1` 断言的 `PRIVATE_TEST_CONFIG_FILE = 'mihomo_test_config.yaml'` 字面量仍在，不受影响（沙箱没有 pwsh，没跑）。
- 上一轮留给你决定的两件事仍未处理：8 个无人 import 的文件是否删除；`ClashConfigGenerator` 指纹与钉住的值不一致是否有意。见 `docs/REVIEW_2026-11-11_UI_POLISH_AND_AUDIT.md`。

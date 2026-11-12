# UI 打磨 + 全项目审计：已改内容与待你审查的清单

> 2026-11-11 · 分支 `rollback-0.8.3` · **全部未提交、未编译、未装机**
> 执行环境没有 hvigor / DevEco / hdc，所以：ArkTS 真编译没跑，界面效果我没有亲眼看过。
> 下面「已改」的每一项都需要你构建后在真机上过一眼。

---

## 0. 验证做到了哪一步

| 检查 | 结果 |
|---|---|
| 离线门禁 97 个（`scripts/verify-*.mjs` + `test-*.js`） | 改动前 70 过 / 27 不过 → 现在 **73 过 / 24 不过**，没有任何门禁由过变不过 |
| 新转绿的 3 个 | `verify-smart-inject-unicode-names`（脚本指着已改名的目录，从未真正执行过）、`verify-startup-feedback-runtime`、`verify-startup-ui-performance`（原本就红） |
| 非 UI 文件的 TS 语法检查 | 10 个文件全部通过 |
| UI 文件括号配对 | 15 个文件全部配平 |
| **ArkTS 真编译（hvigor）** | **没跑** —— 这是最需要你先做的一步 |
| 真机观感 | **没看** |

仍不过的 24 个里：缺 go ×4、缺 DevEco tsc ×2、缺二进制/HAP/样本 ×6，其余 12 个是原本就红的断言（见第 3.2 节）。

本轮用到、但我无法编译确认的 API：`clickEffect`、`bindContentCover` 的 `transition` 选项、
`TransitionEffect.scale/translate/move(...).animation(...)`、`AnimateParam` 作为返回类型。
都是 API 12 以内的通用能力，项目 `compatibleSdkVersion` 是 6.1.1(24)，理论上没问题；如果编译报错，把报错贴给我。

---

## 1. 已改：沉浸光感 / 材质

**原则**：同一块屏上的几片玻璃必须是同一种材料。之前底栏、快捷启动钮、首页圆盘、诊断面板各写各的
模糊半径和饱和度（26 / 22 / 40 / 28，饱和度有的写有的不写）。

| 位置 | 改动 |
|---|---|
| `theme/TunBoxTokens.ets` | 新增 `TunBoxGlass`：模糊半径四档（控件 22 / 底栏 26 / 弹层 28 / 圆盘 40）+ 全应用唯一一组饱和度、亮度（就是底栏真机调定的那组，**底栏观感不变**）；新增 `sheetGlassTint` |
| 底栏 `FloatingBottomBar` | 只把内联数字换成令牌，数值未变 |
| 快捷启动钮 `FloatingQuickLaunchButton` | 补上与底栏相同的上沿镜面高光（之前只有模糊，放在底栏旁边像塑料扣）；连接中的颜色从 `Color.Orange` 换成主题的警示色；三态换色有过渡；按下有回弹 |
| 首页圆盘 `CelestialPowerOrb` | 玻璃盘补上饱和度/亮度（之前只模糊不提饱和度，背后的光晕被糊成灰雾） |
| 诊断面板 `DiagnosticsSheet` | 去掉 `backgroundBlurStyle(COMPONENT_THICK)` + 82% 白填充 —— 它们把后面的模糊整个盖掉，这块弹层实际是实心板。现在是单层 `backgroundEffect` + 能保证小字对比度的染色（约 72%），上沿加受光棱线；面板里的小按钮不再各开一层背板模糊 |
| 实时连接 / 节点编辑 / 节点选择 三页 | 背景从平色改成与其它页相同的渐变（转场时底部颜色不再跳） |
| 顶栏 `TopNavBar` | 只清理了注释：注释说「渐变模糊由 linearGradientBlur 完成」，实际代码里早已撤掉该 API（门禁还锁着不许用）；对应的两个无人调用的令牌 `topBlurStops/topBlurRadius` 已删 |

**需要你看的**：诊断面板现在会透出一点背后内容，浅色/深色下小字是否仍然清楚；圆盘是否比之前更「透」。
觉得太透就把 `sheetGlassTint` 的 alpha（0.72 / 0.74）调高。

## 2. 已改：切换与展开动画

新增统一节奏（`TunBoxMotion`）：原地换色 180ms、出现/消失/位移沿用原有 260ms 基线，组件不再各写各的毫秒数。

| 位置 | 之前 | 现在 |
|---|---|---|
| 订阅节点面板 | 靠 `setTimeout(24ms)` 翻标志位做假入场动画；**收起没有动画** | 交给系统转场（淡入 + 0.92→1 缩放），展开收起同一条曲线，定时器删除 |
| 诊断面板 | 直接弹出 / 消失 | 蒙层淡入淡出，面板从底边升起、原路落回 |
| 备份 / DNS 查询 / 配置编辑 三页 | 没声明转场，走系统默认，与其它子页不一致 | 补齐统一的水平滑动转场，并纳入 `verify-agc-ui-fixes` 门禁（29 → 35 项） |
| 代理模式三段按钮、分组 chip、应用/网站分流的分段 | 选中态硬切 | 底色、描边、字色一起过渡 |
| 订阅卡拖动排序 | 拿起/放下瞬间跳变 | 缩放、投影有过渡；跟手位移不受动画影响 |
| 首页错误条、内核慢启动提示、数据页「添加」输入行、节点页多选操作栏、备份页成功提示 | 直接出现，下方内容跟着跳 | 淡入轻落，离场原路返回 |
| 订阅卡、返回键、模式按钮等 | 按下无反馈 | 系统按压回弹（卡片 0.985、小控件 0.94） |

**没改的动效**（需要你定）：
- 节点列表「单列/双列」「按延迟/原始」切换仍是瞬间重排。加动画要给列表项加位移过渡，600 节点时有掉帧风险。
- 节点页多选时每行前面的勾选圆点仍是直接出现。
- 底栏的波纹 / 96 粒粒子 / 滑行光影我没动 —— 那是你逐轮调定的。

## 3. 已改：确认无疑的缺陷

| 问题 | 证据 | 修复 |
|---|---|---|
| **监听泄漏** | `ConnectionOrchestrator.init()` 每次调用都注册一个新闭包，去重按引用比较所以永远不命中；`init()` 有 16 个调用点。真机日志同一毫秒 4 条 `headless test core ready`、8 条 `negative cache cooling down` 就是它 | 改成稳定引用，只注册一次 |
| 日志刷屏 | `RawSubscriptionStore.setEnabled` 每次设置读写都打一条（`load()` 有 39 个调用点），真机一次进页面刷 7~11 条 | 只在开关真的变化时打印；顺带删掉写了从不读的 `lastRawProviderFlag` |
| 定时器泄漏 | `SubscriptionSection` 冷启动补重载的两个 `setTimeout` 没存句柄，组件销毁后仍会执行 | 存句柄，销毁时取消 |
| 设备单测必挂 ×2 | `VpnArchTest` 断言「蜂窝 MTU < Wi-Fi」，但 MTU 早已统一为 1360；`LogicTest` 断言 `maySendCustomHeader(https)` 为 true，实现恒为 false | 按现行实现改断言 |
| 用户看到不存在的版本号 | 三条错误提示里写着「5.5.5 起…」「5.5.6 起…」，应用是 0.8.3 | 去掉版本号 |
| 门禁从未执行 | `verify-smart-inject-unicode-names` 指着 `commons/flclash`（已改名 `commons/tunbox`），一启动就 ENOENT | 改路径，17 项全过 |
| 死代码 | `beginManualPriority / endManualPriority / isManualPriorityActive`（无调用方）、`testCoreActive`（只写不读）及其回调 | 删除 |

---

## 4. 待你审查（我没动）

### 4.1 可以直接删，但需要你点头（删除不可逆）

**没有任何文件 import 的源码，共 7 个 + 1 个连带**：

- `commons/services/connection/VpnErrorCode.ets`（87 行）
- `commons/services/UpdateChecker.ets`（97 行）
- `components/RateChart.ets`（86 行）
- `theme/AppTheme.ets`（113 行）
- `widgets/NodeCard.ets`、`widgets/SubscriptionCard.ets`、`widgets/SurfaceCard.ets`
- `theme/NexusTokens.ets`（238 行）—— 唯一使用者是上面的 `RateChart`

**没被引用的资源**：图标 `ic_menu_dots / ic_minus / ic_more / ic_rules`；颜色 `brand_primary`；
约 45 个字符串键（`settings_failover_*`、`settings_health_*`、`node_sort_mode_*` 等）。
其中 `vpn_permission_reason`、`notification_reason` 像是权限说明文案，删之前请确认 `module.json5` 确实不需要。

### 4.2 原本就红的门禁（12 个，改动前后逐字相同）

| 门禁 | 现象 | 我的判断 |
|---|---|---|
| `verify-generator-fingerprint`、`test-latency-engine`（其中 1 项） | 配置生成器指纹应为 `8685bc31…`，实际 `82b2097b…` | 生成器改过但没重新钉指纹。**需要你确认那次改动是有意的**，再更新 `latency-gen-fingerprint.json` |
| `verify-vpn-architecture`（39 项） | 几乎全是 `gen.smart.*` / `page.smart.*` 找不到源码片段 | Smart 组注入已在 11-05 整体删除，断言没跟着删 |
| `test-latency-engine`（另 17 项） | 断言「页面用 LatencyEngine 批测」等 | 批测早已换成 `TunBoxLatencyService`，断言过时 |
| `verify-ad-rules-independence`、`verify-config-generation-integrity` | `subscriptionRules is not iterable` | 生成器签名变了，测试夹具没跟 |
| `verify-provider-selection-runtime` | `AppSettings is not defined` | 沙箱缺桩（上一份交接已记） |
| `verify-proxy-panel-members`、`verify-p1-parity`、`verify-single-source-nodes`、`verify-site-routing`、`verify-mihomo-alignment`、`verify-latency-display`、`verify-conversion-output-runtime` | 各 1 项源码片段断言不命中 | 逐个看是代码回退了还是断言过时 |

另：`tools/verify_subscription_import_regressions.mjs` 读的 `pages/SubscriptionPage.ets` 已不存在（并入了 `SubscriptionSection`）；
`tools/verify-config-sanitize.mjs` 15 过 / 10 不过，不过的都不在我动过的代码上。

这些门禁长期红着，真正的回归会被噪音盖住。建议专门花一轮把过时断言删掉或改对。

### 4.3 还在但已经没用的代码（有脚本引用，删它要连脚本一起改）

- **`LatencyEngine.ets`（1206 行）**：应用里没有任何地方启动它，`isRunning()` 恒为 false，
  只剩 `LatencyProgress` 这个类在被用。但 4 个门禁脚本还在测它。
- `BackgroundLatencyService.runKernelGroupTest` / `runNames`：应用里无调用方。
- `ProxyProviderParser.ets`（645 行）、`RuntimeProfile.ets`（282 行）：应用不 import，只有脚本在加载。
- `SubscriptionFetchPolicy.maySendCustomHeader` 恒返回 false；`SubscriptionService.ensureUniqueNames` 恒返回 false（4 处调用成了空操作）；
  `legacyEnsureUniqueNames`、`ClashConfigGenerator.requiredPorts` 无调用方。
- `fetch(headerName, headerValue)` 两个参数被忽略，但 3 个调用点还在传。
- `TunBoxProfileInput.dnsOverrideEnabled / ipv6Enabled`：写入但构建器从不读。

### 4.4 不一致（不影响功能，但会埋坑）

- **两套主题令牌并存**：节点选择 / 节点编辑 / 实时连接 / 诊断面板用 `UiTokens`，其余页面用 `TunBoxTokens`，
  同一概念取值不同（卡片底色 82% 白 vs 纯白、卡片描边、页边距 20 vs 16、卡片圆角 24 vs 22）。
  统一要逐页过一遍观感，我没敢盲改。
- 卡片圆角到处是字面量：12 用了 36 次、10 用了 17 次、18 用了 13 次。
- `Color.White` 写死 15 处，而 `TunBoxColors.textOnPrimary` 就是为它准备的。
- 弹窗材质分两派：应用/网站分流、节点批量删除、备份密码用系统材质；订阅相关弹窗用实色卡片（注释写明「不要沉浸材质」）。
- 同一个常量多处各写一份：`vpn_heartbeat.txt` 等 6 个文件名在 3 个文件里各定义一次（目前取值一致）；
  `HEARTBEAT_STALE_MS` 两处；默认端口 9090/7890/1053 五处；测速地址三处。
- `CORE_DEATH_CONFIRMATIONS` 同名不同值（编排器 3、扩展 2），注释说是两层各自的口径，但名字相同容易看错。
- `entry/src/main/cpp/bridge/*.go` 不参与构建；其中 `protect_policy.go` 与 `mihomo-build` 里的版本已经不同（逻辑等价）。
  `README_HarmonyOS.md` 还在说要把它拷进来。
- `module.json5` 里的注释说快捷方式已下线，但 `QuickToggleAbility` 仍在声明且被卡片使用 —— 注释过时还是能力该删，需要你定。

### 4.5 产品决定

- 测速进行中切换订阅会让在途节点显示 `--`（上一轮已定位）。要不要在测速期间禁止或推迟切换？
- 144 处空 `catch`。最值得看的几处：模式切换失败被吞（`ConnectionOrchestrator` 约 1427 行）、
  设置保存失败被吞（`SubscriptionSection` 两处 `patchSettings`）、流量统计落盘失败被吞。
- 用户可见文案里还有一处过时说明：`VpnExtensionAbility` 约 705 行注释写「Wi-Fi 下 MTU=1400」（仅注释）。

### 4.6 过时文档

`PORTING_STATUS.md`、`SPEC.md` 仍把已删除的 `SubscriptionPage`、`LatencyController`、`AppTheme` 列为在用；
`docs/latency-v2.md` 等 5 份把 `LatencyEngine` 写成现行批测引擎；
`docs/FLCLASH_FEATURE_PARITY_2026-11-04.md` 声称 `RateChart`、`UpdateChecker` 支撑着已上线功能，实际两个文件无人引用。

---

## 5. 建议的下一步

1. 构建。编译报错贴给我。
2. 真机过一遍第 1、2 节列的位置，尤其诊断面板的可读性和订阅面板的展开/收起。
3. 回复第 4.1 节要不要删、第 4.2 节指纹那次改动是否有意。

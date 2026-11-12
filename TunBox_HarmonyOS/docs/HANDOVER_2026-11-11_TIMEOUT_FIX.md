# 交接：启动超时对齐内核原生时限 + 内核日志通道 + 测速 `--` 定位

> 2026-11-11（接 `HANDOVER_2026-11-11_DEVICE_FINDINGS.md`）· 分支 `rollback-0.8.3` · **改动全部未提交**
> 口径同前：只写已验证的事实；推断标「推断」；没做的标「未验证」。

---

## 0. 一句话

上一份交接里的第 1、2、3 项已在代码里修掉，**但本会话没有编译、没有装机**（执行环境没有 hvigor / hdc / go）。
离线门禁前后对比无回归；真机效果需要按第 5 节验证。

---

## 1. 本会话新确认的事实（来自 `%TEMP%\tunbox-probe-devlogs` 原始日志 + 源码）

### 1.1 `/logs` 报空错误 = 连错了端口（已确证，已修）

`startCoreLogStream` 连的是 `ws://127.0.0.1:${this.apiPort}/logs`，而测速核的端口是
`pickPorts(this.apiPort)` 选出来的 —— 该函数**刻意跳过** `this.apiPort`（`ConnectionOrchestrator.ets` pickPorts 的
`excludeApiPort`）。所以测速核永远不在 `this.apiPort` 上，WebSocket 每次连接被拒，
系统错误对象只有 code 没有 message，日志里就是一条空的 `core log stream error:`。
内核侧 `hub/route/server.go` 的 `?token=` 鉴权本身没有问题。

### 1.2 「5 个节点 30 秒无响应显示 `--`」= 批测中途测速核被作废（已确证，已修等待时长）

上一份交接猜的是 QUIC 协议不遵守 ctx / `unified-delay` 双轮 / 传输层漏读，**都不是**。时间线：

```
app.log 09:02:08.045  delay batch start: targets=47
app.log 09:02:12.219  test core invalidated by subscription change (profile:home-subscription-section)
vpn.log 09:02:12.231  vpn onDestroy                         ← 测速核在批测第 4 秒被停
app.log 09:02:38~39   tcp transport incomplete: bytes=0 peerClosed=true  ×5
```

用户在测速进行中点了另一张订阅卡 → `activateProfile` → `ensureProfileApplied` →
`invalidateTestCoreForSubscriptionChange` → 停扩展。5 个在途请求的连接被对端关闭，
但旧传输层收到 close 后继续等满 30s 守护才收尾。**内核和传输层都没有 bug**，白等的是应用。

### 1.3 内核启动的原生最坏耗时（源码核对）

| 来源 | 值 |
|---|---|
| `component/resource/vehicle.go:20` `DefaultHttpTimeout` | 20s / 每个 provider 一次拉取，非配置项 |
| `hub/executor/executor.go` `ApplyConfig` | `loadProvider(Providers)` → `loadProvider(RuleProviders)` 串行两段 |
| `hub/executor/concurrent_load_unlimit.go` | arm64 上段内全并发 ⇒ 每段最坏 = 20s |
| `bridge/bridge.go` `Start()` | ApplyConfig 之后再等 controller 监听，上限 10s |

⇒ 原生上界 = 20×2 + 10 = 50s。

---

## 2. 代码改动

| 文件 | 改动 |
|---|---|
| `commons/services/VpnRecoveryPolicy.ets` | 新增内核时限常量（唯一真源）：`CORE_PROVIDER_FETCH_TIMEOUT_MS`=20s、`CORE_PROVIDER_LOAD_PHASES`=2、`CORE_CONTROLLER_WAIT_MS`=10s、`CORE_START_TIMEOUT_MS`=**55s**（20×2+10+5 余量）、`CORE_READY_WAIT_MS`=**60s** |
| `vpnability/VpnExtensionAbility.ets` | 删掉本地 `CORE_START_TIMEOUT_MS = 20000`，改用上面的派生值（隧道 / 热恢复 / TUN 重建 / headless 四条路径同源）；超时文案里的秒数随常量生成；新增 `logCoreTailIfNeeded`：启动**失败 / 超时 / 超过 3s** 时把 `cache/core.log` 尾部（≤6KB、≤24 行）写进 `vpn.log`，tag 为 `CoreLogTail` |
| `commons/services/ConnectionOrchestrator.ets` | 测速单航班外层超时 `15000` → `TEST_CORE_FLIGHT_TIMEOUT_MS`（15s 准备 + 60s 就绪 = **75s**）；测速就绪轮询 `+20000` → `CORE_READY_WAIT_MS`；隧道就绪轮询 `+30000` → `CORE_READY_WAIT_MS`；`startCoreLogStream(port, secret)` 改用测速核**实际端口**，错误日志带端口和错误码；新增 `startupHint()`：等内核超过 3s 且配置里有 provider 时返回「内核正在加载订阅规则集（N 个），首次较慢…」，出现/消失各 `notify()` 一次 |
| `commons/config/RuntimeConfigBuilder.ets` | `RuntimeConfigResult.providerCount`（= 最终配置里由内核加载的 provider 数） |
| `commons/tunbox/TunBoxDelay.ets` | 对端关闭后只再等 `TUNBOX_DELAY_PEER_CLOSE_GRACE_MS`=1s（给已排队的 message 留宽限），到点按「没拿到响应」收尾，不再等满 30s。结论口径不变（仍不作结论） |
| `pages/HomePage.ets` | 启动按钮下方显示 `startupHint()` |
| `pages/NodeSelectionPage.ets` | 「准备测速通道…」在慢启动时换成 `startupHint()` |
| `quicktoggleability/QuickToggleAbility.ets` | 寿命守护 `60000` → `CORE_READY_WAIT_MS + 30000`（90s）。否则卡片/快捷方式连接带规则集的订阅时，守护会在连接进行中把宿主终止 |

**没有动的**（上一份交接第 6 节列的回退清单全部保持）：uTLS 取回、手写 TCP 测速传输层的整体结构、
`SingleFlight` 包装（只改了它的超时取值）、订阅解析、内核叶子过滤。Go 侧没有任何改动。

### 行为变化（需要知道）

- 正常启动（实测 84~116ms）完全不受影响，窗口只是上限。
- 内核真的挂死时，用户要等 55~60s 才看到错误（原来 15~30s）。这是有意的：在此之前无法区分「挂死」和「在下载」。
- 测速批次中途切换订阅：受影响的节点现在 1s 内收尾（原来 30s），仍显示 `--`。
  「测速进行中是否应该禁止/推迟切换订阅」是产品决定，**没有改**。

---

## 3. 门禁

执行环境：Linux 沙箱，node v22（`stripTypeScriptTypes` transform 可用），**无 go / pwsh / DevEco**。
做法：把两棵源码树只读拷到临时目录，跑全部 `scripts/verify-*.mjs` + `scripts/test-*.js`（97 个）。

| | 通过 | 不过 |
|---|---|---|
| 改动前 | 70 | 27 |
| 改动后 | 70 | 27 |

- 退出码变化的门禁：**0 个**；不过的 27 个前后日志逐字相同（缺 go ×4、缺 DevEco tsc ×2、缺二进制/HAP/样本 ×6、其余为原本就红的源码断言）。
  这 27 个里有一部分在你本机（有 go、有 DevEco）是能过的，本数字**不等于**上一份交接里的「25 个相关门禁 22 过」。
- 新增断言（都在通过的门禁里）：
  - `verify-latency-startup-runtime.mjs` 8 → 13 项：时限常量与 Go 源码逐项对账（`DefaultHttpTimeout`、`controllerDeadline`、`loadProvider` 段数）；内核 30s 才就绪时等得到且有提示；快启动不出提示；永不上报时在 60s 窗口后给出原因；扩展报错立即结束；日志流挂在测速核端口。
  - `verify-delay-tcp-runtime.mjs` 9 → 11 项：对端关闭无回包 ≈1s 收尾；宽限内晚到的回包仍然兑现。
- 配套更新：`orchestrator-runtime-harness.mjs`、`verify-network-runtime.mjs`（导出新常量）、`tools/verify-config-sanitize.mjs`（原断言写死了 `const CORE_START_TIMEOUT_MS = \d+` 和「20s 无响应」）。
  后者整体 15 过 / 10 不过，我改的那一项通过；其余 10 项不在我动过的代码上，**改动前是否就红未核对**（它不在 97 个之内，没有基线）。

**没有跑的**：`verify-arkts-compile.mjs`（真 hvigor 编译）、`verify-types.mjs`。六个非 UI 文件过了 TS 语法剥离检查，
但 ArkTS 专属规则（`arkts-no-*`）只有 hvigor 能判，**编译通过与否未验证**。

---

## 4. 没有解决 / 没有验证

1. **订阅 `dash.pqjc.site` 导入失败** —— 未改。结论同上一份：DNS 污染 + 疑似按 SNI 阻断，未连接时直连必然失败。
   要改善只能在取回层加可信解析（DoH 取 IP 后直连），那是 Go 侧 `bridge/fetch.go` 的改动，受工具链限制进不了产物；
   且真实 Cloudflare 地址也被 RST，加了大概率仍然失败（推断）。
2. **IPv6 疑点**（`ipv6: true` 时 15s 下 0 个规则集，关掉后 12 个）—— 未改，证据不足。
   现在有了 `CoreLogTail`：用 `cfnew.xy.kg`、IPv6 开着测一次，`vpn.log` 里会有内核对每个 provider 的报错原文，可直接判断。
3. **真实启动代理是否因同一超时失败** —— 代码已同源修掉，真机未验证。
4. **release 包沙箱 / `bridge/profile.go` 临时目录** —— 未动。
5. **go1.24.5-ohos 工具链缺失** —— 未动。

---

## 5. 真机验证步骤

构建与安装按上一份交接第 9 节（临时注入签名块、`cmd /c` 跑 hvigor、`bm install -d`）。然后：

1. 导入 `cfnew.xy.kg`（14 个 rule-provider），未连接状态点测速。
   - 预期：首页按钮下方约 3s 后出现「内核正在加载订阅规则集（14 个），首次较慢…」，随后测速正常出结果。
   - `vpn.log` 预期：`stage headless startCore starting` → 若干秒后 `done: ok=true`，并且因为超过 3s 会跟着一段 `CoreLogTail` 行。
   - `app.log` 预期：不再有 `core log stream error`；出现 `CoreLog` 开头的内核日志行。
2. 同一订阅点连接。预期能连上；`vpn.log` 里 `stage startCore done: ok=true`。
3. 第二次测速/连接应明显变快（规则集已落盘到 `files/profiles/providers/<id>/rules/`）。
4. 若第 1 步仍失败：把 `vpn.log` 里 `CoreLogTail` 那段发回来，那是内核自己的报错，足以定位。

```powershell
$b='/data/app/el2/100/base/com.tunbox.client/haps/entry'
hdc file recv $b/files/diagnostics/app.log  $env:TEMP\tunbox-probe-devlogs\app.log
hdc file recv $b/files/diagnostics/vpn.log  $env:TEMP\tunbox-probe-devlogs\vpn.log
```

# 交接：0.8.3 三条基础链路（订阅 / 测速 / 启动）真机取证与结论

> 2026-11-11 · 分支 `rollback-0.8.3` @ `611014e` · **工作区改动全部未提交**
> 本文只写**已验证的事实**。推断会标「推断」，被推翻的会标「已排除」。
> 下个会话请先读本文，再读 `HANDOVER_2026-11-04_SUBSCRIPTION_FULLPORT.md`（取回层的历史证据）。

---

## 0. 一句话结论

用户报的三件事，在真机上只复现出一件，而且**根因是应用自己的超时比内核的原生时限还短**：

> 带 `rule-providers` 的订阅，测速内核启动时被 **15s** 外层超时掐掉，而 mihomo 自己的单个规则集下载超时是 **20s** —— 内核还在按自己的规则等，应用已经把扩展销毁了。表现为「测速通道未就绪」，永远重试永远失败。

订阅导入失败的那条，是**域名在你当前网络上被 DNS 污染 + 疑似被按域名阻断**，不是解析代码的问题（同一台设备、另一个订阅导入成功）。

代理启动失败这一条，**本次未在真机复现**（用户只测了导入和测速）。按同一机制推断，启动路径的 20s 硬超时与内核 20s 单次下载超时正面冲突，很可能同源——**未验证**。

---

## 1. 环境（复现本文结论需要）

| 项 | 值 |
|---|---|
| 设备 | HUAWEI MatePad Mini 悦读版 MLR-AL00，HarmonyOS 7.0.0.111 |
| 连接 | 曾为 `192.168.10.7:39933`（**收尾时已断开**，`hdc list targets` 为空） |
| 应用 | debug 签名，`com.tunbox.client` `0.8.3` / 571，UID 20020366 |
| 分支 | `rollback-0.8.3`，工作区改动未提交 |
| 内核库 | `entry/libs/arm64-v8a/libgojni.so` = **仓库原版**，66,237,760 B，`go1.24.5`，sha256 前缀 `25D1A364…` |

### 1.1 Node 运行时（门禁必须用它）

系统 node 是 v26，**不支持** `stripTypeScriptTypes(..., {mode:'transform'})`，多数门禁会直接报 `options.mode must be one of: 'strip'`。
必须用 DevEco 自带 node：

```powershell
$env:Path = 'C:\Program Files\Huawei\DevEco Studio\tools\node;' + $env:Path   # node v24.14.1
```

### 1.2 Go 侧回归

```powershell
$env:GOMODCACHE='C:\Worker\TunBox\.tooling\ohos-gomodcache'
$env:GOPROXY='https://goproxy.cn,https://proxy.golang.org,direct'
$env:GOOS='linux'; $env:GOARCH='amd64'; $env:CGO_ENABLED='0'
cd C:\Worker\TunBox\mihomo-build\mihomo-smart-462455136157a760937c666bba71afe33b1a809e
go test -c -tags with_gvisor,cmfa -o "$env:TEMP\tunbox-probe-bridge.test" ./bridge
# 在 WSL 里跑（本机 Windows 无 CGO 链接条件）
wsl.exe -d Ubuntu -- env TUNBOX_REAL_PROFILE_DIR=/mnt/c/Worker/TunBox/_local-captures/profiles `
  /mnt/c/Users/1/AppData/Local/Temp/tunbox-probe-bridge.test '-test.timeout=120s'
```
当前：**37 PASS / 0 FAIL**（含 5 份真实订阅普查）。

---

## 2. 真机复现结果（本次唯一一次装上设备）

安装的是当前工作区构建的 debug 包，用户自己操作：导入 3 条订阅 + 测速。

| 订阅 | 导入 | 测速 | 结论 |
|---|---|---|---|
| `dash.pqjc.site` | **失败** | — | 域名被污染/阻断（第 3.1 节） |
| `cfnew.xy.kg`（80 节点 / 15 组 / 14 个 rule-provider） | 成功 | **「测速通道未就绪」** | 应用超时掐断内核启动（第 3.2 节） |
| `r45b9.no-mad-sub.one`（46 节点 / 11 组 / 0 个 rule-provider） | 成功 | 成功（41/47） | 正常 |

相关日志已取回本机：`%TEMP%\tunbox-probe-devlogs\{app.log,vpn.log}`。

---

## 3. 已确证的问题

### 3.1 订阅导入失败 = 该域名在当前网络不可直连（**不是解析 bug**）

**现象**：`dash.pqjc.site` 导入报错，日志一行：

```
W SubscriptionFetchPolicy: subscription fetch failed: Get "<url>": read tcp <ip>:44340-><ip>:443: read: connection reset by peer
```

**证据**（同一局域网，PC 与手机共用路由器 DNS `192.168.10.1`）：

| 解析来源 | 结果 |
|---|---|
| PC 系统 DNS | `46.82.174.69` |
| 手机 `ping`（hdc shell） | `46.82.174.69`（同一污染结果） |
| 阿里 DoH | `93.46.8.90` |
| 腾讯 DoH（doh.pub） | `172.67.135.41`、`104.21.26.21`（Cloudflare） |

三个解析器给出三组互不相干的地址 = 典型 DNS 污染；真实站点在 Cloudflare 之后。

从 PC 直连各候选地址做 TLS 握手（SNI=`dash.pqjc.site`）：

| 目标 | 结果 |
|---|---|
| `46.82.174.69`（污染地址） | 8085ms 超时 |
| `93.46.8.90`（污染地址） | 8039ms 超时 |
| `172.67.135.41`（真实 CF） | **276ms 被对端强制关闭** |
| `104.21.26.21`（真实 CF） | **1244ms 被对端强制关闭**，重复两次退化为 TCP 连不上 |

**判定**：
- DNS 污染**已确证**（三方解析结果互斥，手机与 PC 一致）。
- 「按域名阻断」**为高概率推断**：真实 Cloudflare 地址在收到该 SNI 后 0.3～1.2s 内 RST。同一 IP 换 `www.cloudflare.com` 未出现该快速 RST，但该 IP 本就不是那个域名的源站，所以这不是严格对照。

**结论**：这条订阅在**不开代理**时，任何客户端在同一网络上都拿不到；FlClash 等只能靠**自身已连通的代理**去拉。TunBox 未连接时走直连（`AppProxyRoute.isReady()` 为 false → `TunBoxFetchText(..., proxyPort=0)`），因此必然失败。
→ 这**不是**「其他软件能解析而 TunBox 不能」，是网络层拦截。真要改善，方向是「未连接时的拉取是否有可信 DNS/可用代理」，而不是改解析。

### 3.2 测速「通道未就绪」= 应用 15s 外层超时 < 内核 20s 原生下载超时（**已确证，主 bug**）

**真机时间线**（`vpn.log`，扩展进程视角）：

```
09:01:39.543  VpnExtensionAbility: stage headless startCore starting
（此后 14.5 秒没有任何 startCore done）
09:01:54.053  VpnExtensionAbility: vpn onDestroy          ← 被外层超时销毁
```

`app.log` 对应：

```
09:01:39.170  RuntimeConfigBuilder: runtime config built: mode=test bytes=50796 ... ruleProviderReady=false
09:01:54.048  W ConnectionOrchestrator: ensureTestCore failed; negative cache 45000ms
09:01:54.049  W BackgroundLatency: delay batch failed: 测速通道未就绪，请稍后重试
```

用户重试一次（09:04:46 → 09:05:01），**又是 15 秒**，同样失败。

对照组（同一台设备、同一个测速内核）：

```
09:00:56.342  stage headless startCore starting
09:00:56.426  stage headless startCore done: ok=true      ← 84ms
09:01:37.142  stage headless startCore starting
09:01:37.231  stage headless startCore done: ok=true      ← 89ms
```

**两组的差别只有一个**：失败那组配置里带 **14 个 `rule-providers`**（`applied=...,rule-providers,... providers=14`），成功那组 0 个。

**应用侧的四层超时**（都短于或等于内核自己的时限）：

| 位置 | 值 | 作用 |
|---|---|---|
| `ConnectionOrchestrator.ets:2892` | `timeoutMs: 15000` | **SingleFlightTestCore 外层包装，就是掐断点** |
| `ConnectionOrchestrator.ets:3446/3478` | `+20000`，`测速内核就绪超时(20s)` | UI 侧轮询就绪 |
| `VpnExtensionAbility.ets:156/508` | `CORE_START_TIMEOUT_MS = 20000` | 扩展内 `startCoreWithTimeout` |
| `ConnectionOrchestrator.ets:4462/4536` | `+30000`，`Clash API 未就绪（30s 超时）` | 真实隧道就绪 |

**内核侧的原生行为**（`hub/executor/executor.go`）：

```go
85:  func ApplyConfig(cfg *config.Config, force bool) {
117:     loadProvider(cfg.Providers)          // 代理解析，同步阻塞
119:     loadProvider(cfg.RuleProviders)      // 规则集，同步阻塞
121:     tunnel.OnRunning()                   // 到这里才算启动完成
323: func loadProvider[T P.Provider](providers map[string]T) {
332:     if err := pv.Initial(); err != nil { // 失败只记日志，不阻断
357:     wg.Wait()                            // 等全部下载完成或超时
```

每次下载的超时是内核常量，**不是配置项**：

```go
component/resource/vehicle.go:20    DefaultHttpTimeout = time.Second * 20
adapter/provider/parser.go:94       resource.NewHTTPVehicle(..., resource.DefaultHttpTimeout, ...)
rules/provider/parse.go:59          同上
```

**根因**：`20s > 15s`。只要**有一个**规则集地址慢或不通，内核就合法地等满 20 秒；应用在 15 秒时把扩展连同内核一起销毁。内核永远走不到 `tunnel.OnRunning()`，所以：

- 测速：`ensureTestCore failed` → 「测速通道未就绪」；
- 启动代理：`startCoreWithTimeout` 的 20s 与内核 20s 单次下载**正面相撞**，且两个阶段（provider → rule-provider）串行，最坏 40s → 报「内核启动失败 / 启动超时」。**这一条本会话未在真机验证**（用户没测启动）。

**一个仍未解释的细节**（下一会话优先查）：第一次尝试（配置 `bytes=50796`，`ipv6=true`）15 秒内**一个**规则集都没下下来；第二次（`bytes=50797`，用户在设置里把 IPv6 关了）15 秒内下了 **12 个**（`files/profiles/providers/<id>/rules/` 现有 12 个文件，274 B ~ 2.27 MB）。怀疑与本机 IPv6 不可用、内核 `ipv6: true` 下的拨号被拖住有关，**未证实**。

**为什么其他客户端不出这个问题**：它们启动内核时用的是同一段同步阻塞代码，但**没有 15s 外层包装**，UI 显示「正在加载」等内核自己走完；规则集下载失败也只是少一份规则，不会让内核起不来。即：差距在**应用侧多出来的超时**，不在内核。

### 3.3 部分节点测完显示 `--`（已确证现象，未定位）

正常那组批次结果：

```
total=47 measured=41 timeout=0 failed=1 cancelled=5 wall=31698ms conc=32 peak=32
W TunBoxLatencyService: delay failed: 🇯🇵 免费-日本1-Ver.7 http=503 value=-2
W TunBoxDelay: request error for 🇺🇲 美国Z01 | IEPL | x1.5: tcp transport incomplete: bytes=0 peerClosed=true
（同类还有 德国Z01、免费-日本2-Ver.8 ×3）
```

5 个请求在 30s 守护期内**一个字节都没收到**，被计为 `cancelled`（UI 显示 `--`）。内核的 `/proxies/{name}/delay` 自带 5s ctx 超时，正常应回 504，因此「30 秒无任何响应」不是节点慢，而是**控制器没回包**。

疑点（未验证）：部分协议（hysteria2/tuic 等 QUIC 系）的 `URLTest` 不严格遵守 ctx；`unified-delay: true` 会让单次探测发两轮请求；手写 TCP 传输层（`ArkTcpDelayHttpTransport`）是否在该场景下漏读/提前关闭。

---

## 4. 已排除的假设（**不要再重复**）

| 假设 | 为什么排除 |
|---|---|
| **订阅导入失败是「内核校验用了 Go 默认临时目录 `/data/local/tmp`」** | `bridge/profile.go` 的 `os.CreateTemp("", ...)` 确实存在（0.8.3 新增，全链路唯一一处用 Go 默认临时目录），但**真机实测导入成功**（`r45b9…` 394,335 B 落盘、11 组解析完成）。**注意**：装的是 debug 包，release 包沙箱是否不同未验证。 |
| 手写 YAML/组解析器与内核不一致 | 5 份真实订阅逐项对账：内核解析、`ValidateProfile`、`strict PrepareProfile`、手写 `parseProxyGroups` **全部一致**，包括含 10,744 处 `\U` 转义的订阅。 |
| 用 Go 标准库 TLS 替换 uTLS | `HANDOVER_2026-11-04:35` 有实测：同 URL 同 IP，PC curl(OpenSSL) 200、**Go 默认 TLS 403**、手机 `@ohos.net.http` 403、**utls-Chrome 200**。换掉 uTLS 等于把 403 改回来。 |
| 0.8.2 的 `SIGILL(ILL_ILLOPC)` 崩溃是代码缺陷 | 崩溃页内存全 0；`HANDOVER_2026-11-04:23` 记录当时装的是被截断的 `libgojni.so`（45,746,368 B，正常约 66 MB），「用它启动必 SIGILL」。 |
| 用 RCP 重写测速传输层 | 未在真机验证。原手写 TCP 层有 2026-10-26 真机取证（见 5.2）。 |

---

## 5. 关键实现事实（改之前必须知道）

### 5.1 订阅取回必须保留 uTLS

调用链：`SubscriptionFetchPolicy.fetch` → `coreBridge.fetchText` → NAPI `fetchText` → `TunBoxFetchText` → `bridge/fetch.go`（`utls.HelloChrome_Auto` + http2）。
11-04 真机日志里 **110 次 `HTTP 403` 全部发生在改造前**；改造后 `subscription fetched via core` 成功。**不要把这段换成标准库**。

### 5.2 测速传输层是手写 TCP，有真机理由

`TunBoxDelay.ets` 的 `ArkTcpDelayHttpTransport` 注释（2026-10-26 真机取证）：

> `@ohos.net.http` 对同一个 host 的并发连接只有个位数容量：80 个并发 delay 请求时 hilog 出现 285 次 `code=2300028 Operation timeout`，批次画像 `p50=10000ms p90=10001ms`，`measured=23 cancelled=46` —— 并发越高反而越测不出来。

参数：并发 32、单节点 5000ms（FlClash 口径）、守护 30000ms。

### 5.3 内核库只能用源码重建，且工具链不一致

- 仓库里的 0.8.3 库是 **go1.24.5**（`GOOS=openharmony`，`vcs.revision=2e0e161`，`modified=true`）。
- 本机**没有**这套工具链；只有 `.tooling\ohos-go-src` 的 **go1.27.3-ohos**（为 0.9.0 引入）。
- 用 go1.27.3-ohos 重编出的库：`.noptrbss` **+33 MB**、`.data.rel.ro` **−16 MB**，与 0.8.3 不等价。**不要直接发这个库。**
- 产物 ~66 MB 才算完整；45 MB 是截断，装上必 SIGILL。

### 5.4 诊断盲区：内核日志看不到

- 内核把 stdout/stderr 写进 `cache/core.log`（0600，属主为应用 UID），**hdc 读不到**；`hdc shell -b <bundle>` 仍是 `uid=2000(shell)`，也读不到。
- 应用订阅的 `/logs` WebSocket 每次都在「测速内核就绪」后立刻报 `core log stream error:`（**消息为空**）→ **内核启动卡在哪一步，UI 和应用日志都看不到**。
- 这条不修，以后所有内核侧问题都只能靠时间戳猜。**建议优先修**。

---

## 6. 当前代码状态（未提交）

```
 M TunBox_HarmonyOS/entry/src/main/ets/commons/services/ClashApiService.ets        (+14/−10 区域内)
 M TunBox_HarmonyOS/entry/src/main/ets/commons/services/ConnectionOrchestrator.ets (+5/−1)
 M TunBox_HarmonyOS/entry/src/main/ets/commons/services/IsolatedLatencyCore.ets    (+5/−1)
 M TunBox_HarmonyOS/scripts/verify-startup-selection-runtime.mjs                   （测试更新）
 M mihomo-build/.../bridge/profile.go                                              （仅源码）
?? mihomo-build/.../bridge/profile_native_test.go                                   （新增测试）
```

| 改动 | 内容 | 状态 |
|---|---|---|
| `ClashApiService.ets` | 选点链路允许穿过 **URLTest/Fallback/Smart**（内核 `outboundgroup/util.go:31-39` 的 `SelectAble` 四个实现都有 `Set`）。旧代码只认 `Selector`，导致「自动组里的节点被选中 → 启动时报节点选择未生效」。 | 已用真实内核验证（`verify-startup-selection-runtime` 19 项全过） |
| `ConnectionOrchestrator.ets` | 45s 负缓存只拦自动预热，**用户手点测速不再被拦** | 真机侧证：09:04:46 手点确实发起了新的启动 |
| `IsolatedLatencyCore.ets` | 启动失败时把 `coreBridge.lastError()` 带进错误文案 | 仅改善可观测性 |
| `bridge/profile.go` | 校验落盘改为「目标目录内写临时文件 + rename」，不再用 `os.TempDir()` | **仅在源码里，未编进任何产物**（因为工具链问题） |
| `bridge/profile_native_test.go` | 新增：临时目录独立性、原子替换、权限、真实订阅普查 | 37 PASS |

**回退过的改动**（有真机/证据支撑，别再加回来）：uTLS → 标准库 HTTP、RCP 重写测速传输、`GetProfileBase` 改读原始文档、连接前的 ArkTS 配置修复器删除、订阅刷新路径的整段重写、订阅级测速默认分组改变、内核叶子过滤删除、`SingleFlight` 15s 包装删除。

---

## 7. 门禁现状（当前代码，DevEco node v24）

25 个相关门禁：**22 通过 / 3 失败**，失败原因均与本次改动无关：

| 门禁 | 退出码 | 原因 |
|---|---|---|
| `verify-headless-socket-bind` | 1 | WSL Ubuntu 内**没有 `g++`**（脚本要编译 native 夹具）；Go 部分本身通过 |
| `verify-provider-selection-runtime` | 1 | 脚本沙箱缺 `AppSettings` 桩（HEAD 也缺，`TunBoxDelay` 模块级就读它）→ **原本就坏** |
| `verify-subscription-fidelity` | 1 | 按设计需要显式传真实订阅文件 |

构建侧：`node scripts/verify-ui-resource-bindings.mjs` 4/4 PASS；`verify-build-profile.mjs` 13/13 PASS。

---

## 8. 真机测试资产

| 资产 | 路径 | 用途 |
|---|---|---|
| 5 份真实订阅 | `C:\Worker\TunBox\_local-captures\profiles\*.yaml` | 导入/解析普查（含 2 份上万处 `\U` 转义） |
| 0.8.2 真机日志 | `_local-captures\app.log`（6792 行） | 403 取证、`yaml item not produced` 计数 |
| 崩溃转储 | `_local-captures\tunbox-probe-cppcrash.log` | SIGILL 取证 |
| 协议样本 | `TunBox_HarmonyOS\scripts\fixtures\subs\*.txt` | 各协议分享链接 |
| Smart 模型 | `C:\Worker\TunBox\TunBox-Window\extra\files\Model.bin` | 真实内核 Smart 测试（`TUNBOX_SMART_MODEL_FIXTURE`） |
| 本次真机日志 | `%TEMP%\tunbox-probe-devlogs\{app.log,vpn.log}` | 第 3 节的原始证据 |

---

## 9. 构建 / 签名 / 安装（本次实测可用）

### 9.1 签名材料

- 调试证书：`C:\Users\1\.ohos\config\default_TunBox_HarmonyOS_dxKCNw3….{cer,p7b,p12}`，bundle `com.tunbox.client`，`type=debug`，有效期至 **2027-11-10**，**含本机设备 UDID**。
- 带加密口令串的 `signingConfigs` 块**只存在于**：
  `C:\Worker\TunBox_backups\TunBox_HarmonyOS_0.9.0-wip_2026-11-11_1423\TunBox_HarmonyOS\build-profile.json5`
  （分支 `backup-wip-0.9.0-20261111` / `publish-0.8.3` / `test-debug-sign` 里也有。）
- **绝不提交** `signingConfigs`；仓库里的 `build-profile.json5` 必须保持 `"signingConfigs": []`（`verify-build-profile.mjs` 会拦）。

### 9.2 构建（临时注入签名块，结束必须还原）

要点：
- 只从捐赠文件里取 `signingConfigs` 数组 + 在产品上加 `"signingConfig": "default"`，**其余设置（尤其 `compatibleSdkVersion`）保持 0.8.3 的值**；
- **必须用 `cmd /c` 跑 hvigor 并合并输出流**，否则 PowerShell 会把 hvigor 的 stderr 警告当致命错误；
- `finally` 里无条件还原 `build-profile.json5`。

```powershell
# 关键命令（完整脚本见本次会话的 %TEMP%\tunbox-probe-device-build.ps1）
cmd /c "`"$hvigor`" --mode module -p module=entry@default -p product=default -p buildMode=debug clean assembleHap --no-daemon > `"$log`" 2>&1"
```
产物：`entry\build\default\outputs\default\entry-default-signed.hap`（本次 36,405,394 B）。

### 9.3 安装（**必须允许降级**）

设备上留有 0.9.0 的版本记录（606），`hdc install -r` 直接报 `code:9568263 install version downgrade`。
`hdc install` 没有降级开关，改用 `bm install`：

```powershell
hdc file send entry-default-signed.hap /data/local/tmp/tunbox-probe-entry.hap
hdc shell "bm install -d -p /data/local/tmp/tunbox-probe-entry.hap"
hdc shell "rm -f /data/local/tmp/tunbox-probe-entry.hap"
hdc shell 'aa start -a EntryAbility -b com.tunbox.client'
```

### 9.4 看日志

```powershell
$b='/data/app/el2/100/base/com.tunbox.client/haps/entry'
hdc file recv $b/files/diagnostics/app.log  .\app.log     # 可读
hdc file recv $b/files/diagnostics/vpn.log  .\vpn.log     # 可读，扩展进程视角，最关键
hdc shell 'hilog -x -D 0x5256'                            # 应用日志域，注意 hilog 会把 IP 打成 <ip>
# cache/core.log 读不到（0600 + shell 身份）
```

---

## 10. 遗留问题（按优先级）

1. **【主因·必做】把应用侧启动超时对齐到内核原生时限**，让内核自己走完或自己失败：
   - 测速：`ConnectionOrchestrator.ets:2892` 的 `15000`、`:3446` 的 `+20000`；
   - 启动：`VpnExtensionAbility.ets:156` 的 `20000`（内核最坏 20s×2 阶段=40s 量级）；
   - 建议**从内核常量派生**（`resource.DefaultHttpTimeout = 20s`、两阶段），不要拍新数字；同时把「内核在加载规则集」这件事透出到 UI，否则用户会以为卡死。
   - 验证方法：用 `cfnew.xy.kg` 复现，改后应能测速成功。
2. **修内核日志通道**（`/logs` WebSocket 报空错误），否则第 1 项的效果只能靠时间戳判断。
3. **查 3.3 的「5 个节点 30 秒无响应」**：确认是内核不回包还是手写 TCP 传输层漏读；`core.log` 能读到之后即可判断。
4. **查 3.2 末尾的 IPv6 疑点**：`ipv6: true`（应用默认开）时 15 秒下载 0 个规则集，关掉后 12 个。若成立，则「默认开 IPv6」在网络不支持 v6 时是全局性拖慢源。
5. **未验证：真实启动代理是否因同一超时失败**（用户本次未测）。测试方式：用 `cfnew.xy.kg` 连接，看 `vpn.log` 是否在 20s 处被 `startCoreWithTimeout` 打断。
6. **未验证：release 包沙箱与 debug 包是否不同**（关系到 `bridge/profile.go` 的临时目录风险是否需要立刻处理）。
7. 若要重编内核库：**先解决 go1.24.5-ohos 工具链缺失**，否则库与 0.8.3 不等价（见 5.3）。

---

## 11. 收尾状态

- 未提交任何代码；未推送任何远端；未发布任何产物。
- 设备上留着一个 debug 包（`0.8.3`/571）；**设备当前已断连**。
- 会话中临时创建的两个 git worktree 与分支（`fix-native-basics`、`fix-native-basics-portable`）已删除；`.agents/` 目录已清理。
- 一次性探针（Go 组对比程序、`verify-native-basics.mjs`、临时 JSON/MJS）已删除，未留在仓库内。

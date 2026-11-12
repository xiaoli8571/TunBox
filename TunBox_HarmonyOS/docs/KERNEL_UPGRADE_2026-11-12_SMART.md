# Smart 内核升级：2e6fc107（2026-11-12）

## 范围与来源

用户批准：升级至最新 Smart 源码，完整保留鸿蒙适配和本地修复，先构建测试；补齐缺少的工具。此阶段不安装真机、不发布、不改变 UI/UX、保活或网络策略。

- 仓库：<https://github.com/vernesong/mihomo>，分支 Alpha。
- 固定目标：`2e6fc107c403ca607714f1613a758e66f12d16e9`（2026-11-11 21:48:56 +08:00）。
- 上游稳定代码：包含 mihomo `v1.19.34`（tag `0455d0d28c4526937380505153e65a843d8612e8` 是目标祖先）。
- 原基线：`462455136157a760937c666bba71afe33b1a809e`。
- 增量：23 个提交，34 个 rename-aware 文件（GeoData rename 按旧/新路径分别计则为35路径）。
- 保留 `mihomo-build/mihomo-smart-462455136157a760937c666bba71afe33b1a809e/` 目录名：它是既有集成路径，不代表仍停留在旧版本。精确来源登记在 `scripts/smart-core-source.json`。
- 新构建版本标记：`TunBox-smart-2e6fc107`。未以现成 Android/Linux 二进制代替 OHOS c-shared。

## 备份与合入证明

- 本机归档：`C:/Worker/TunBox-kernel-backups/20261112-smart-2e6fc107/pre-upgrade.tgz`，包含整个集成内核源码、gvisor、原 so/header/hash、构建脚本及未跟踪测试。
- 归档 SHA256：`6b7b238131ce47fa9f11de28b69596b45f236dab1ecd2c2ccc64a9a9cd513a6e`。
- 原 so SHA256：`25d1a36440873b17e3d9ee9fbca5d4deef4396f430f9967c4e381c9632804f4c`。
- 用户原有 `bridge/profile.go` 工作区修改、`bridge/profile_native_test.go` 未跟踪测试，均从工作区整体保留；未重置、未stash、未替换为HEAD版本。
- 对精确旧/新上游归档与本地升级前/后进行逐文件比较：37 个本地补丁文件中，36 个字节不变；仅 `go.mod` 与上游增量重叠，gvisor本地replace仍保留。证据在本机 `preservation-audit.json`，错误数0。
- 不修改 Windows 子仓。升级构建及设备推送阶段未做git commit/push；用户验收后另行授权整理本地提交并合入main，不推送远端。

## 保留矩阵（未改动文件）

以下路径均相对上面的集成内核目录；不是只凭编译成功推断已保留。

| 范围 | 文件及关键入口 |
| --- | --- |
| 生命周期/protect | `bridge/bridge.go:48-80,90-159,217-318,343-437,439-459,462-571`，逐fd/seq回执、headless binder、TUN与UpdateNetwork；整个bridge包及测试保留 |
| 原生订阅 | `bridge/profile.go:108-161` 内存校验、目标目录CreateTemp+Rename/0600；未跟踪 `bridge/profile_native_test.go` 保留；`bridge/fetch.go:52-285` uTLS/HTTP2/显式代理契约保留 |
| C ABI | `cshared_main.go:58-225,264-359` 全部TunBox导出及CString释放契约；应用 `tunbox_core_napi.cpp` 与CMake不改 |
| REALITY | `component/tls/reality.go`、`reality_legacy*.go` 全保留，含会话布局/proof/cache及平台erase helper |
| 嗅探/TUIC | `component/sniffer/dispatcher.go:224-255` 读deadline；`transport/tuic/v4/packet.go:77-93`、`v5/packet.go:81-97` deadline修复 |
| 纯校验/Smart | `config/profile_prepare.go`、config parse validateOnly、`adapter/outboundgroup/parser.go`/`smart.go` 校验不初始化store/model等；Smart统计与模型机制不改 |
| 鸿蒙网络 | `dns/platform_system.go`/`system_common.go`、`component/loopback/detector.go`；`../gvisor-patched/pkg/tcpip/link/fdbased/endpoint.go:474-481` Fstat失败时Readv兼容 |
| provider | `tunnel/tunnel.go:222-258` AllProxies，`hub/route/proxies.go:48,62` 合并动态节点及 `provider_delay_test.go` 保留 |

## 工具链

- 旧工具链缺失后恢复官方源：<https://gitcode.com/openharmony-sig/ohos_golang_go>。
- Tag：`go1.24.5.ohosv1r1`，SHA：`2d8b23f6923100d8c90d8add9299da2c9d032a20`。
- 隔离安装：`C:/Worker/TunBox-kernel-backups/toolchains/go1.24.5-ohos-2d8b23f6`；未更改原1.27.3工具链或全局PATH。
- 上游 `make.bat` 自举完成，exit0；实际运行 `go version` = `go1.24.5 windows/amd64`，`go tool dist list` 含 `openharmony/arm64`。
- 使用进程级 `GOROOT`、`GOTOOLCHAIN=local` 和隔离tmp/cache。Go1.27.3宿主CLI只用于宿主功能回归，不冒充OHOS产物工具链。
- NDK：本机 API26 native clang/musl。标签保持 `with_gvisor,cmfa`，不裁剪协议。
- dsh-ops执行树错误通过正式plugin_manager从0.5.2更新至0.5.4恢复；未通过换shell绕过拒绝。

## 构建与测试结果（本阶段完成；未做真机验收）

| 层 | 结果/边界 |
| --- | --- |
| Windows Go1.27.3 上游修复 | adapter/inbound、common/convert、Snell、hub/route 全通过；GeoData包编译通过但无测试文件 |
| Windows本地补丁 | outboundgroup、REALITY/TLS、sniffer、tcpstats、DNS、age 全通过；Smart/lightgbm、TUIC部分包无直接测试，不能称已验证全部行为 |
| WSL Linux Go1.24.5 | bridge、config、outboundgroup、TLS、sniffer、tcpstats、DNS、hub/route 全通过；包含现有私有profile survey环境变量，不提交样本或URL |
| 应用逻辑门禁 | smart-injection 25/25、network-runtime 21/21、review-runtime 22/22；包含模拟OS边界，非真机证明 |
| 配置校验 × fresh core | 显式MIHOMO_BIN指向本次编译的2e6fc107 host CLI，37/37通过，无旧sidecar冒充 |
| OHOS c-shared | 构建成功并集成：66,182,112 bytes；Go1.24.5、openharmony/arm64、with_gvisor,cmfa；18个旧TunBox导出全部保留，旧头文件声明无变化（新头补齐5个源码已有声明） |
| Smart实际流量/选点 | 显式--kernel指向fresh host core；25/25 E2E（Smart LightGBM开/关、url-test、app-smart、app-provider）；独立原生controller PUT/GET选点8/8，无外网下载 |
| Native生命周期 | verify-headless-socket-bind：3个Go回执/序号测试、真实C++逻辑fixture及旧实现负对照通过；WSL已补装g++/make，仍非OHOS系统API实跑 |
| 更新的入站协议 | Linux Go1.24.5针对Snell/Shadowsocks/Mieru：21个顶层测试、816个含子项PASS，0失败/0跳过；adapter/outbound包测试也通过 |
| HAP | clean assembleHap BUILD SUCCESSFUL（42.260s）；UI资源绑定4/4、build-profile护栏13/13；未签名、未安装，应用版本仍0.8.8(575) |

## 已知门禁与验收边界

- `verify-provider-selection-runtime.mjs` 运行前置失败：VM未注入AppSettings，模块求值ReferenceError，尚未启动核心；其后续旧断言还期待provider节点不在/proxies并返回404，与AllProxies修复矛盾，未运行到该段。`verify-conversion-output-runtime.mjs` 也在前置fixture失败：未注入looksLikeShareLinkBody，首例imports=0。两脚本及相关生产文件与升级前HEAD字节一致；未改门禁让它们变绿，不计为本次内核通过用例。
- `verify-all.mjs` 会启动clean打包，且多个脚本默认用旧Windows sidecar；不能把一次全量绿当此次候选的验证。
- 首轮Go下载超时属于依赖取回失败，尚未编译；之后使用既有本地代理取回、保持checksum验证并成功测试。
- 完整listener/inbound包离线测试有3个V2Ray interop用例因尝试下载未缓存的v2ray-core/v5@v5.51.2、但GOPROXY=off而失败；不是对应协议断言失败。随后仅重跑本次更新的Snell/Shadowsocks/Mieru测试，全部通过；未把它当全协议互操作验收。
- 临时目录访问拒绝经官方ACL诊断未发现该类权限问题，0修改/0回滚；使用工具链既有隔离tmp/cache完成构建。构建脚本现尊重TEMP，避免固定复用系统Temp下旧stage文件。
- 在把候选作为日用升级装机前，必须另做鸿蒙实际装载、VPN TUN/protect、Wi-Fi/蜂窝切换、DNS/IPv6、后台/休眠恢复、REALITY/TUIC真实服务以及Smart流量回归。本阶段不声称完成这些真机测试。

## 最终产物与包内核验

- 集成库：`entry/libs/arm64-v8a/libgojni.so`，SHA256 `9f8e484e4c61a1a737954da08c81d83c8248dcd3c8329a29509341e5c97872c6`。
- HAP：`entry/build/default/outputs/default/entry-default-unsigned.hap`，36,251,532 bytes，SHA256 `ad1fb9f42a3ba9433d1cba200771c20b61e65fe6b1bb781ea5e47376fcaa4d49`。
- 包内恰好1个 `libs/arm64-v8a/libgojni.so`，66,181,920 bytes，SHA256 `ce3e4d208d0d0381edee3bcabcab7f5983b26a0b0b8a76cfe0974b5bc0742eb5`。
- 包内hash不同不是混入旧库：HAP的DoNativeStrip删除非装载的`.comment`节。独立执行NDK `llvm-objcopy --remove-section=.comment` 对候选库转换，hash与包内完全一致；27个SHF_ALLOC节地址/大小/类型/字节均一致（NOBITS比较声明）。证据：本机 `hap-verification.json`、`hap-elf-equivalence.json`、`candidate-inspection.json`。
- 日用旧库另存 `C:/Worker/TunBox-kernel-backups/20261112-smart-2e6fc107/libgojni-previous.so`，原header/hash同目录保留；整树回滚归档也保留。

实际命令：`powershell -File scripts/build-ohos-core.ps1`（MIHOMO_SRC固定、OHOS_CORE_OUT隔离、官方Go1.24.5）；`hvigorw --mode module -p module=entry@default -p product=default clean assembleHap --no-daemon`（DevEco Node24/JBR）；随后 `verify-ui-resource-bindings.mjs`、`verify-build-profile.mjs` 与 `verify-slim-kernel-contract.mjs`。完整日志归档在本机升级备份目录。

## 后续用户授权：设备推送（2026-11-12）

用户在构建阶段完成后另行要求推送设备。已用既有 `push-device.ps1 -Device <hdc目标> -NoLaunch` 对MLR-AL00进行device-debug签名clean构建，79.005s完成，资源4/4与签名配置护栏13/13通过；临时签名配置已还原。

- `hdc install -r` 返回 `install bundle successfully`；设备确认 `com.tunbox.client 0.8.8(575)`，UID与firstInstallTime未变，未卸载/清数据。
- 签名包SHA256 `e2be9006c8cf07ad9365c51812ecca4eaa1de206c9c60495030c77872526ab2f`；包内唯一内核hash仍为上述 `ce3e4d20…0742eb5`，与已验证候选相同。未直接读取设备安装目录的so（系统权限限制），不能声称设备文件hash已实测。
- 启动前设置、订阅、配置索引及凭据4项Preferences校验值前后一致，已备份可读Preferences；私有YAML因权限无法取hash，不绕过。
- `aa start`成功；TunBox限定的UI布局和进程表确认启动，日志显示原生桥接注册、TUN创建、attachTunFd/initProtect与startCore成功。应用按原有持久连接意图自动恢复VPN，Agent没有点击连接或更改网络/选点。
- 不等同于完整真机性能/切网/后台稳定性验收；签名包仅保留本机，不发布。部署证据在本机升级备份目录 `device-deploy/RESULT.md`。

## 用户验收与本地归档

设备覆盖安装后，用户确认「没问题了」，授权整理改动提交本地并合入主线。按如下边界归档：

1. 将原已存在、且本次真实构建使用的 `bridge/profile.go` 修复与 `bridge/profile_native_test.go` 作为独立前置修复提交，确保源码与验收二进制对应。
2. 单独提交Smart上游增量、OHOS预编译库/头/校验值、来源manifest、构建脚本及升级验收记录；不包含Windows子仓脏状态、设备私有数据、签名材料、签名包或原始日志。
3. 正常合并至本地 `main`，保留分叉历史，不reset/rebase强改主线。main旧提交仅新增的两个已被当前规则忽略的build输出不应重新入库，合并时仅解除其Git跟踪，不删除本机当前构建产物。
4. 本阶段不push远端、不发Release；`0.8.8(575)`应用版本不变。用户验收不等于已覆盖全部真机网络及后台场景，上述未完成验证边界仍保留。
5. 提交审查命中上游 `docs/config.yaml` 的假私钥占位示例（`MIIE...example`）；该块与旧HEAD及精确上游归档一致，不是真实密钥。用户明确批准本次公开示例例外，用于本次升级本地提交与main整合；不删除上游示例、不修改永久hook规则，真实密钥/签名包/设备私有数据仍不得入库。

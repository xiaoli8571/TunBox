# TunBox HarmonyOS：Meow 与 Smart 迁移

## 源码边界

- Meow 以 [v0.30.0（8e4e948）](https://github.com/meow-rs/meow-rs/tree/8e4e948464656380f46f3a98cb168fc35d7708db) 为基线， vendored Cargo 源码入口在 [vendor/meow/Cargo.toml](../entry/src/main/rust/vendor/meow/Cargo.toml)。TunBox 在原生代理分组、配置解析、TCP 连接报告和控制器中增加 Smart。
- Paws 来源固定为 [f94350b](https://github.com/richerfu/Paws/tree/f94350bd5c497e140b1a8b6693aefb92c6c9ef28)。完整复用 [paws_engine](../entry/src/main/rust/vendor/paws/crates/paws_engine/Cargo.toml)、[paws_engine_meow](../entry/src/main/rust/vendor/paws/crates/paws_engine_meow/Cargo.toml)、[paws_model](../entry/src/main/rust/vendor/paws/crates/paws_model/Cargo.toml) 与 [paws_vpn](../entry/src/main/rust/vendor/paws/crates/paws_vpn/Cargo.toml) 四个 crate。物理绑定源自上游 [network_binding.rs](https://github.com/richerfu/Paws/blob/f94350bd5c497e140b1a8b6693aefb92c6c9ef28/crates/paws_core/src/network_binding.rs#L1-L202)，网络选择源自上游 [UnderlyingNetwork.ets](https://github.com/richerfu/Paws/blob/f94350bd5c497e140b1a8b6693aefb92c6c9ef28/entry/src/main/ets/vpnability/UnderlyingNetwork.ets#L1-L25)。不包含 Paws UI、Go 内核或独立应用。
- [TunBox 原生会话](../entry/src/main/rust/src/meow_native.rs)持有系统 TUN 描述符的副本、Meow 控制器与 DNS 监听；[物理网络绑定](../entry/src/main/rust/src/paws_network.rs)与 OpenHarmony 提供的 BindSocket / GetAddrInfo 集成。现有页面、组件及视觉资源不随迁移改动。
- [旧 ABI](../entry/src/main/rust/src/core_bridge.rs)仍为订阅解析、age 导入及文本下载按需加载 Mihomo 兼容库。Meow 不借用它转发 TUN 流量或做无 TUN 测速。当前不是彻底移除 Go 的版本；现有订阅可能用到 Meow 尚不支持的协议或字段。

## Smart 行为

[Smart 实现](../entry/src/main/rust/vendor/meow/crates/meow-proxy/src/group/smart.rs)参考 [Stash Smart 策略组](https://stash.wiki/proxy-protocols/smart-group)的行为：按站点和 TCP/UDP 独立评分，用真实连接首个回复和拨号结果更新评分，线路失效时供新连接切换，恢复后少量复试。网络切换清空学习范围，旧网络和已移除 provider 节点的迟到结果不计入新范围。按配置支持 provider、筛选与正则权重；无全局固定出口，不运行合成探测，不依赖 LightGBM，不重放已发出的业务数据。

## 验收

已通过：Windows 应用侧 Rust 单测 45/45；Smart 配置与选择回归 25/25；网络生命周期与物理网络选择回归 29/29；隔离测速/生命周期 25/25；Smart 自动选择控制器回归 14/14；Smart 模型独立性回归 8/8；provider 合并回归 7/7；Meow 原生 Smart 组合回归 8/8（[verify-smart-e2e.mjs](../scripts/verify-smart-e2e.mjs)，已改为 Meow 组合检查，不再启动旧内核）；profile 全量门禁 160/160（Smart 模型断言改为内核解析检查）；DevEco SDK 仓库类型/语法检查 0 错误；ARM64 clean `assembleHap` BUILD SUCCESSFUL（Meow/Paws 静态库编译并入 `libtunbox_core_napi.so`，产物 [entry-default-unsigned.hap](../entry/build/default/outputs/default/entry-default-unsigned.hap)）；资源编号门禁 4/4 PASS；锁定的 Cargo 依赖图（Meow/Paws）。这些模拟系统或控制器的测试不替代真实转发。

真机已装并跑通：`scripts/push-device.ps1 -Wireless <设备IP>:39933` 临时注入本机 device-debug 签名、`clean assembleHap`、资源门禁、覆盖安装（保留数据）与启动校验；设备上 `com.tunbox.client 0.9.6 (583)` 正常运行，Meow 承接 TUN 流量（Telegram 可用），出口 IP 经本机 mixed 端口出代理可查。release 签名包（`sign-nexus-package.ps1 -Kind hap`）只用于上架；真机只信任 device-debug 签名，覆盖装 release 包报 9568322。旧 Mihomo 的启动选择回归只通过主机用例；它不是 Meow 验收证据。

剩余步骤：在 DevEco Studio 内用本地调试签名打包并安装（或提供已签名 HAP），然后真机检查 TCP/UDP、TCP/UDP DNS 与 IPv6、Wi-Fi/蜂窝切换不重建 TUN、无 TUN 测速，以及带 provider 的原有订阅。必须用本地可控的多出口流量确认 Smart 的实际落点。主机侧 vendored Meow Smart 单测（`cargo test --locked -p meow-proxy --lib group::smart`）在 Windows 宿主因 MSVC 工具链 D8050（命令行过长，cc 调试记录写入失败）暂未跑通，待工具链恢复后补跑；ARM64 交叉编译里的同一 Smart 代码已通过 HAP 构建编译。

## 真机验证与修复记录（2026-12-02）

装机后逐项复现并修复的问题，全部在真机（MLR-AL00，`com.tunbox.client 0.9.6 (583)`）确认：

1. **配置解析被拒**：`Meow config load failed … lan-disallowed-ips: lan-*-ips must be a list of CIDRs, not null`。mihomo 订阅模板常带 `lan-allowed-ips: null` / `lan-disallowed-ips: null`，Meow 只接受 CIDR 列表。修复在 [TunBoxProfileBuilder](../entry/src/main/ets/commons/tunbox/TunBoxProfileBuilder.ets) 的 dump 阶段丢掉 null 值的 `lan-*-ips`（`null` 即未设置；ArkTS 禁用 `delete`，因此复制键集合时跳过）。
2. **启动失败无原因**：[meow_native.rs](../entry/src/main/rust/src/meow_native.rs) 现在把 `load_raw_config` / `build_config` 的真实错误写 hilog（tag `TunBoxCoreNapi`），启动状态仍只回传通用文案，避免节点/口令泄漏到 UI。
3. **出口 IP 拿不到**：`AppProxyRoute.waitUntilReady` 原来用 `http://127.0.0.1:<mixed>/version` 探测，Meow 把该请求当代理流量走规则（`MATCH` → 代理组 → 节点），首包要等 TLS/WS 握手，500ms 超时下真机一直 `2300028 Operation timeout`，于是所有出口查询被挂起。改为 **TCP 连接探测**（连接成功即监听就绪），真机立即 `mixed-port ready`。
4. **主页/数据页出口不一致**：Stash 语义下 Smart 按站点选路，且 Meow 的 Smart 组原先不回报 `current()`（`/proxies.now` 为空），应用无法感知自动换出口；主页只在 `public_ip_revision` bump 时重查，于是停在旧节点。现在：Smart 组回报「最近一次真实拨号的成员」；[ClashApiService](../entry/src/main/ets/commons/services/ClashApiService.ets) 在链尾是 Smart 时取该值作为当前出口，并在值变化时 bump `public_ip_revision`；[PublicIpService](../entry/src/main/ets/commons/services/PublicIpService.ets) 对「经隧道」查询加 4s TTL 缓存，两页在同一时间窗内拿到同一答案。真机日志：`kernel selection: group="PROXY" now="AWS-日本-VLESS-WS-TLS" nowIsLeaf=true`，`ip query: trigger=reconnect-recover … outcome=ok`。

## 构建要点（Windows + DevEco SDK）

[CMakeLists.txt](../entry/src/main/cpp/CMakeLists.txt) 里这几条是 ARM64 构建能过的前提，改动前先确认：

- `CARGO_TARGET_<TARGET>_RUSTFLAGS=-Clink-arg=--target=<triple>`：rustc 不向 gcc 风格链接器转发 `--target`，`meow-lwip` 的 cdylib 会退到宿主 mingw 目标并执行 `ld` 失败。
- `BINDGEN_EXTRA_CLANG_ARGS_<target>` 必须带 `--target`、`--sysroot`、`-resource-dir`（shlex 解析，路径含空格要用单引号）：libclang 按调用进程推算资源目录，否则 `stddef.h` / `endian.h` 找不到。
- `CMAKE_TOOLCHAIN_FILE_<target>` 指向 SDK 自带的 `openharmony/native/build/cmake/ohos.toolchain.cmake`（HMS 包装工具链依赖 `OHOS_SDK_NATIVE` 缓存变量，嵌套 cmake 拿不到）。
- 给 cargo 子进程单独指定 `TMP`/`TEMP`/`TMPDIR`（Windows 路径），避免继承 MSYS 的 `/c/...` 临时目录。

## 工作区

- 修改前基线备份保留在 `C:\Worker\TunBox-backups\TunBox-HarmonyOS-before-Meow-20261202-133216-74a43da.zip`（2353 文件 / 36.5 MB / sha256 `374d0d52…b2422`），同目录 `acl-diagnostic/` 是本次权限修复报告。
- 2026-12-02 清理：删除探针目录 `tunbox-probe-meow-configure/`、构建缓存 `entry/.cxx`、`rust/target`、`vendor/*/target`、`.hvigor`，以及上游参考副本 `_tunbox_meow_reference_030` / `_tunbox_paws_reference`（vendored 源码已在 `entry/src/main/rust/vendor/`）。签名材料 `AGC通用证书/` 与 `dist/` 保留在本机，不入库。
## 本机实测记录（2026-12-02 19:29，设备 192.168.3.146:39933）

```
TunBoxCoreNapi: Meow network handoff: net=100 dns=2
TunBoxCoreNapi: Meow started: tun=true mtu=1360 net=100
$ ping -c 1 www.example.com
Ping www.example.com (2606:4700:10::6814:179a): 56(84) bytes.
64 bytes from 2606:4700:10::6814:179a: icmp_seq=1 ttl=0 time=208 ms
```

说明：DNS 经 TUN 被 Meow 的 dns-hijack 接管（解析出 IPv6 且可达），`Meow started`/`Meow network handoff` 是原生侧新增的诊断行——它们把「同一 TUN 只换物理绑定」这件事变成可读证据。

蜂窝/Wi-Fi 切换的验收步骤（设备侧 `svc wifi disable|enable` 可用，但无线调试会随 Wi-Fi 断开，需在设备上手动切换或改用 USB）：

1. 连接后先记录 `Meow started: tun=…`；
2. 切换网络（关/开 Wi-Fi 或飞行模式里切换蜂窝）；
3. 观察是否只出现 `Meow network handoff: net=<新网络>` 与 `Meow network refresh`，**不应**出现 `Meow stopped` 紧跟新的 `Meow started`（那代表重建了 TUN）。
以上步骤已脚本化：[verify-meow-device.ps1](../scripts/verify-meow-device.ps1)。

```powershell
powershell -ExecutionPolicy Bypass -File scripts/verify-meow-device.ps1 -Device <设备IP>:39933              # 基础：版本/进程/诊断行/DNS 经 TUN
powershell -ExecutionPolicy Bypass -File scripts/verify-meow-device.ps1 -Device <设备IP>:39933 -Handoff   # 切网：断言不重建 TUN
```

基础模式实测输出（2026-12-02 19:32）：

```
-> device: 192.168.3.146:39933
-> version 0.9.6; process running
-> Meow started=2 handoff=2 refresh=0
-> DNS via TUN: Ping www.example.com (2606:4700:10::6814:179a): 56(84) bytes.
```


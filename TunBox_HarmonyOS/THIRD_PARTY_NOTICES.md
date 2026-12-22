# Third-Party Notices

> TunBox 自有源码采用 MITNC-1.0（见仓库根目录 `LICENSE`）；本文件列出的 upstream、Meow、Paws、Mihomo、gVisor 等第三方组件仍适用其各自许可，不在 MITNC-1.0 覆盖范围内。

本工程为 TunBox 的 HarmonyOS 移植。upstream 项目的第三方声明（`TunBox-upstream/third_party/THIRD_PARTY_NOTICES.md`）在此整体适用，包括其中登记的 Mihomo 内核与 GeoIP 数据的 GPL-3.0 许可与来源记录。

鸿蒙移植新增/替换的第三方来源：

- **Meow Rust 内核** — 鸿蒙 VPN、控制器和无 TUN 测速会话的新数据面。上游 [meow-rs v0.30.0 / 8e4e948](https://github.com/meow-rs/meow-rs/tree/8e4e948464656380f46f3a98cb168fc35d7708db)，[随附 MIT 许可](entry/src/main/rust/vendor/meow/LICENSE)。TunBox 本地修改增加按真实连接学习的 Smart 分组和鸿蒙嵌入边界；不包含 Stash 源码，不依赖 Mihomo LightGBM 模型。
- **Paws 鸿蒙接入** — 上游 [Paws f94350b](https://github.com/richerfu/Paws/tree/f94350bd5c497e140b1a8b6693aefb92c6c9ef28)，[随附许可](entry/src/main/rust/vendor/paws/LICENSE)。复用 Paws 自有的 Rust VPN/Meow 适配器和物理网络绑定，不引入 Paws UI 或 Go 引擎。Paws 自有源码为 MIT，其第三方组件仍适用原许可。

- **Mihomo 兼容库 (libgojni.so)** — 仍随当前工程使用，用于旧订阅解析、age 导入校验及订阅文本下载；不承担新 VPN/TUN 数据面。以下是旧内核及兼容库的溯源：
  - 上游模块：`github.com/metacubex/mihomo`
  - **内核分支**：**[vernesong/mihomo](https://github.com/vernesong/mihomo)，分支 `Alpha`，commit `2e6fc107c403ca607714f1613a758e66f12d16e9`**（包含上游 mihomo `v1.19.34` 稳定版代码 + Smart 策略组层；已弃用停更的 lux5am/mihomo-smart）
  - 许可：GPL-3.0
  - 集成源码位于仓库的 `mihomo-build/mihomo-smart-462455136157a760937c666bba71afe33b1a809e/`。目录名是沿用的集成路径，不是当前声明的上游提交。集成源码包含本地 `bridge/`、`cshared_main.go`、TLS/sniffer/tuic 等补丁和 `../gvisor-patched` 替换。
  - [历史上游登记](scripts/smart-core-source.json) 和 [2026-11-12 升级审计](docs/KERNEL_UPGRADE_2026-11-12_SMART.md) 仍保留原构建记录（包括 Go 1.24.5）。它们不能用来断言当前预置库或 0.9.4 包使用了该工具链。
  - **0.9.4（581）现存归档与当前预置库的实测记录**见[发布说明](docs/releases/v0.9.4.md#内核与本地归档溯源2026-11-26-补核)。当前预置 Go 库与包内库均报告 `go1.27.3-ohos`、`GOOS=openharmony`、`GOARCH=arm64`、`c-shared`、`with_gvisor,cmfa`。预置库 SHA-256 见[校验文件](entry/libs/arm64-v8a/libgojni.sha256)；包内库哈希与剥离前不同；已用 NDK `llvm-strip --strip-all` 复核 Go 库及桥接库的转换，结果分别与包内哈希一致。
  - **ABI 范围**：当前 [C ABI 头](entry/libs/arm64-v8a/libgojni.h#L102-L119) 声明的 18 个 TunBox 函数，在预置 Go 库与匹配包内哈希的剥离库中均存在。新 [CMake 目标](entry/src/main/cpp/CMakeLists.txt) 不直接链接 Go 共享库；[Rust 桥](entry/src/main/rust/src/core_bridge.rs) 仅为兼容功能按需加载，旧 C++ 文件不是当前 CMake 构建目标。静态符号存在不等于运行时 ABI 或隧道已验证。
  - **对应源码与分发**：上游登记、现有集成源码和构建脚本是溯源资料，不是已有归档的精确对应源码证明。Go 库嵌入的父仓库提交为 `f852b2392855b0c11c95c8e472b25fb4d63341ca`，且 `vcs.modified=true`。分发时应按 GPL-3.0 提供对应源码或明确获取方式；在找回且验证实际脏树快照、补丁和构建输入之前，不把上游提交或当前脏树单独标注成已证明对应的源码，也不宣称字节级可复现。

- **gVisor（用户态协议栈，仅 TUN 的 gvisor stack 使用）**
  - 模块：`github.com/metacubex/gvisor`，版本 `v0.0.0-20260922041103-e2cbcd6e7400`
  - 许可：Apache-2.0
  - 源码树：`mihomo-build/gvisor-patched/`（相对同版本原始模块只改 1 处：
    `pkg/tcpip/link/fdbased/endpoint.go` 的 `IsSocketFD`，HarmonyOS VPN fd 拒绝 `Fstat`
    时回退到可移植的 Readv dispatcher，而不是直接报错）

- **upstream Android 版内核（仅作对照，不参与鸿蒙构建）**
  - `zeyugao/mihomo@7031b7569831677a8d89ad8a8a3347db116ba1a8`，见 upstream
    `TunBox_Android/assets/libgojni-source.txt`；鸿蒙端已不再使用。

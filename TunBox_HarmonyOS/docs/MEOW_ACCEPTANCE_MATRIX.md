# Meow + Paws 后续优化与真机验收清单

本文档记录在具备完整工具链（`vendor/meow` + `vendor/paws` + `cargo` + DevEco SDK + 鸿蒙真机）的构建机上需要完成的后续步骤与验收门禁。

## 一、已完成（当前分支）

1. **订阅资产按需预下载与完整性校验**（`SubscriptionAssetPrefetcher.ets` + `GeoAssetManager.ets` + `SubscriptionService.ets` + `ProfileEditorPage.ets`）：
   - 对齐 `meow_native.rs` 实际挂载的 `geoip.metadb` 与 `geosite.dat`，优先离线解压内置资产，缺失时通过 `GEOIP_MIRRORS` / `GEOSITE_MIRRORS` 多镜像回退下载；
   - 新增 `geosite.dat` protobuf 帧校验、`.mrs` ZSTD 魔数校验并拦截 HTML 错误页，为未连 VPN 时的公开 GitHub `rule-providers` 提供镜像回退（含凭据的 `proxy-providers` 绝不走第三方代理）；
   - 前台最多等待 `8s` 网络预算，超时放行保存/刷新并转后台静默续传，按 `profileId@revision` 去重，覆盖远程订阅添加/刷新、本地 YAML 导入与配置编辑器保存三条入口。
2. **Meow + Paws 数据面与运行时性能优化**（`Cargo.toml` + `meow_native.rs`）：
   - Rust release 启用 `opt-level = 3`（保留 `lto = true`、`codegen-units = 1`、`strip = "symbols"`），释放包处理与加解密热路径的向量化与内联性能；
   - Tokio 多线程运行时收敛为 `2..=4` 个工作线程与 `32` 阻塞线程上限，降低 `:vpn` 进程内存占用与移动端大小核调度抖动；
   - 保持 `10s` 内存采样 / `15s` 新鲜度窗口与原生异步 `sampleProcessPss()` 对齐。
3. **Meow 配置 `null` 键递归清洗**（`TunBoxProfileBuilder.ets`）：
   - `stripNullMapEntries` 递归剔除配置对象中的 `null`/`undefined` 键及数组空项，防止旧 Mihomo 配置中的空列表/空对象字段被 Meow `serde` 拒载。
4. **跨平台构建与行尾符规范**（`CMakeLists.txt` + `.gitattributes`）：
   - 移除 `OHOS_CLANG_RESOURCE_ARG` 的 `CMAKE_HOST_WIN32` 限制，支持 Linux/macOS 与 Windows 统一探测 SDK clang resource-dir；
   - 根目录新增 `.gitattributes` 统一文本文件为 LF，避免后续跨平台协作产生整文件假冲突。

## 二、待在构建机（含 `vendor/meow` + `cargo` + DevEco SDK）实施

### 1. Meow 预检接口（阶段 1 闭环）
- 在 `entry/src/main/rust/src/meow_native.rs` 新增 `validate_meow_config(path)`，直接复用 `meow_config::load_raw_config` + `meow_config::build_config`，并通过 `napi_bridge.rs` 与 `CoreBridge.ets` 暴露。
- 在 `TunBoxProfileBuilder` 生成最终配置后或导入订阅时调用该预检，确保“校验口径 = 运行口径”。
- 补充 10~20 份脱敏机场样本（含 VLESS-XHTTP、REALITY、Hysteria2、AnyTLS、多 `rule-providers`、空值字段）纳入 `cargo test` 回归。

### 2. 彻底去 Go 化（阶段 2）
- 替换 `entry/src/main/rust/src/core_bridge.rs` 中仅存的 3 个旧 Go 兼容入口：
  1. `prepareProfile` / `getProfileBase` / `getProfileOutbounds` → 切换至仓内 Rust `sub_converter.rs` / `yaml_merger.rs` / `meow_config`；
  2. `fetchText` → 切换至 `@kit.NetworkKit` 或绑定 `paws_network` 的 Rust HTTP 客户端；
  3. `age` 加密导入 → 引入 Rust `age` crate 并重新生成 `Cargo.lock`（满足 `cargo build --locked`）。
- 确认全部测试通过后，删除不再参与编译的遗留文件 `entry/src/main/cpp/tunbox_core_napi.cpp` 及 `entry/libs` 中的旧 Go `.so`。

## 三、真机验收矩阵（阶段 4）

| 类别 | 验收项 | 通过标准 |
| :--- | :--- | :--- |
| **协议矩阵** | VLESS-XHTTP（`auto` / `packet-up` / `stream-up` + `reality-opts`）、VLESS-REALITY、Trojan、Hysteria2、AnyTLS | 均能正常握手、出网与测速，无配置解析报错 |
| **网络矩阵** | TCP/UDP 转发、UDP/TCP DNS 劫持、IPv6 双栈 | DNS 解析经 TUN 正常，UDP/IPv6 连通无丢包 |
| **切网矩阵** | Wi-Fi ↔ 蜂窝多次切换 | 日志仅出现 `Meow network handoff` 与 `Meow network refresh`，**不出现** `Meow stopped` + `Meow started`（不重建 TUN） |
| **Smart & 测速** | 无 TUN 测速 + 多出口 Smart 自动切换与故障恢复 | 故障节点自动切走，恢复后少量复试，主页与数据页出口一致 |
| **长稳压测** | 连续运行 12~24h（前后台切换 + 亮灭屏） | `:vpn` 进程 PSS 平稳无持续爬升、无 OOM/异常重启 |

# TunBox 鸿蒙 · Concord 1.0.0

`TunBox_HarmonyOS` 是 TunBox 的 HarmonyOS NEXT 客户端。1.0.0 起，HarmonyOS 数据面由随源码提供的 Concord Rust 内核承担；原 Meow/Paws 版本已归档为本地压缩包，不参与当前构建。TUIC、XHTTP 等协议使用 Concord 原生实现，TUN 生命周期、系统 VPN 授权、保活、订阅和界面由 TunBox 宿主提供。

## 源码范围

本仓库公开的是可审核的应用源码、必要的非敏感配置、资源源文件和第三方许可声明。按仓库发布边界，本地构建、测试、设备推送和签名脚本不提交；安装包、签名材料、构建缓存和日志也不提交。Release 中唯一的附件是未签名 HAP，仅供开发和测试，不能直接安装到普通设备。

## 构建

需要 DevEco Studio（自带 Node 24、JBR 和 HarmonyOS SDK，目标 API 26）、Rust 1.100 或更高版本，以及 `aarch64-unknown-linux-ohos` 目标。首次构建可能需要还原 OHPM 依赖并下载 Cargo 依赖。

```bash
cd TunBox_HarmonyOS
# 将 DevEco Studio 的 tools/node、jbr/bin 和 Rust 工具链加入 PATH，并设置 DEVECO_SDK_HOME。
node "<DevEco>/tools/hvigor/bin/hvigorw.js" \
  --mode module -p module=entry@default -p product=default -p buildMode=release \
  clean assembleHap --no-daemon
```

CMake 会从 `entry/src/main/rust/vendor/concord/` 的源码交叉编译 Concord 并生成 `libtunbox_core_napi.so`，不要放入原内核的预编译库。默认 Cargo 缓存在项目 `.cargo-target/`，可通过 `CARGO_TARGET_DIR` 覆盖。产物位于 `entry/build/default/outputs/default/entry-default-unsigned.hap`（ARM64）。

## 代码目录

- `entry/src/main/ets/`：ArkTS 界面、订阅与配置、服务和系统 VPN 生命周期。
- `entry/src/main/rust/src/`：TunBox 的鸿蒙 Rust 桥、配置投影和 N-API。
- `entry/src/main/rust/vendor/concord/`：Concord 内核及随附第三方许可声明。
- `entry/src/main/cpp/`：N-API 注册与鸿蒙工具链构建入口。
- `entry/src/ohosTest/`：鸿蒙测试源码。

原 TunBox 来源及许可见 [第三方声明](THIRD_PARTY_NOTICES.md)；Concord 许可见 [GPL-3.0 许可证](entry/src/main/rust/vendor/concord/LICENSE)。

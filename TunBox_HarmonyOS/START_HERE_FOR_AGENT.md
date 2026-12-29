# TunBox HarmonyOS 1.0.0

当前 `TunBox_HarmonyOS` 工程使用 Concord 内核。开始工作前请阅读 [README_HARMONYOS.md](README_HARMONYOS.md)、[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) 以及仓库根目录的 `LICENSE`。

- 应用版本来自 `AppScope/app.json5`，当前为 `1.0.0 (596)`。
- ArkTS 宿主位于 `entry/src/main/ets/`；Rust 桥位于 `entry/src/main/rust/src/`；vendored Concord 位于 `entry/src/main/rust/vendor/concord/`。
- 原 Meow/Paws 文档只保留在历史提交或本地归档中，不能作为当前构建依据。
- GitHub 提交和发布遵守仓库根目录的推送边界：只提交审核后的源码、非敏感配置和许可说明，不上传脚本、签名材料或已签名安装包。

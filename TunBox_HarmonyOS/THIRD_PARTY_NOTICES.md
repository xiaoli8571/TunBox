# Third-Party Notices

TunBox 自有代码采用 MITNC-1.0（见仓库根目录 `LICENSE`）；upstream `Elegying/TunBox` 的原始代码仍遵循 MIT。本文件列出的第三方组件适用其各自许可，不在 MITNC-1.0 覆盖范围内。

## Concord 内核

- 上游项目：[concord-net/concord](https://github.com/concord-net/concord)
- 固定基线：`v0.1.1+3`，提交 `fcd534e14290150415c52bff02509ad330499105`
- 许可：**GPL-3.0-or-later**。完整许可文本见 [Concord LICENSE](entry/src/main/rust/vendor/concord/LICENSE)。
- 第三方组件与数据来源声明见 [Concord THIRD_PARTY_NOTICES.md](entry/src/main/rust/vendor/concord/THIRD_PARTY_NOTICES.md)，以及随源码保留的各 vendored crate 的许可证和声明文件。
- TunBox 对该固定版本的本地适配包括 OHOS 嵌入与物理网络绑定、回环控制限制、旧订阅与分享链接兼容、配置投影、资源路径和宿主构建入口。这些修改及随附的 Concord 组件仍按 GPL-3.0-or-later 及其第三方许可分发；上游对应源码可从上述仓库和固定提交获取。

## 历史内核

原 Meow/Paws、Mihomo/Go 兼容库及 gVisor 相关代码与声明属于旧版本，已由 Concord 数据面替换；历史版本保留在仓库提交历史中。当前 HarmonyOS 工程不链接原 Meow、Paws 或 `libgojni.so` 数据面。

## 其他资源

`entry/src/main/resources/rawfile/` 下的 GeoIP、GeoSite 和广告规则数据，以及应用图标、字体等资源，其来源和许可遵循上游项目与数据提供方的声明；再分发时请保留相应声明并核对适用条款。

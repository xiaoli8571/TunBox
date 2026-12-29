![TunBox for HarmonyOS](docs/screenshots/banner.png)

# TunBox for HarmonyOS

TunBox 的 **HarmonyOS NEXT** 客户端。1.0.0 起，HarmonyOS 数据面使用 **Concord（Rust）** 内核，界面与交互按移动端重新设计，订阅、规则、分流与测速在本机完成。

> 本仓库包含 HarmonyOS 客户端（`TunBox_HarmonyOS/`）、Windows 客户端（`TunBox-Window/`，独立仓库形式的子目录）以及历史 Mihomo 内核构建资料（`kernel/`、`mihomo-build/`）。当前 HarmonyOS 客户端使用 `TunBox_HarmonyOS/entry/src/main/rust/vendor/concord/` 的 Concord 源码，不再使用 Meow/Paws 或 Mihomo 数据面。

---

## 功能

**连接与节点**
- 主页一键连接 / 断开，实时上下行速率、流量消耗、连接时长、公网出口 IP。
- 节点列表按订阅分组，支持单列 / 双列排布与逐节点测速、整组批量测速。
- 规则、全局、直连三种模式；订阅更新、节点健康检查与连接状态收敛由宿主管理。

**订阅**
- 支持 Clash YAML 原文和分享链接导入；节点与分组以当前内核的投影和控制器状态为准。
- 多订阅并存、单一当前订阅切换；订阅刷新支持 ETag、User-Agent 和自定义请求头兼容。
- 默认请求标识为 `clash-verge/v2.6.0 TunBox/v<版本> Platform/OpenHarmony`，保留用户自定义 UA 的优先级；兼容会按客户端版本下发 Mieru 节点的订阅服务。

**规则与内核**
- 配置先经 Concord 校验，再原子替换；启动失败自动回退并保留诊断信息。
- Concord 负责 TUN 转发、规则、DNS、Smart 分组和原生 TUIC/XHTTP 等协议；TunBox 负责鸿蒙系统 VPN 生命周期、物理网络绑定、订阅、规则编辑、测速展示和自动恢复。
- VPN 扩展进程守护、前后台状态核验、网络切换重绑定和有限次自动重连；用户主动断开不会被延迟恢复覆盖。
- 证书版 HTTPS 中间人解密在 HarmonyOS 构建中停用，广告域名规则拦截仍可使用。

**隐私**
- 无遥测、无统计上报、无第三方 SDK；除订阅、规则集等用户主动触发的请求外不上传任何数据。
- 节点密码和订阅凭据保存在系统凭据存储，不写入源码。

---

## 安装与发布

正式分发包通过 AppGallery 或自有证书签名安装。**GitHub Releases 只提供 `TunBox-<版本>-unsigned.hap` 未签名产物，仅供开发者与测试使用，不能直接安装到普通设备。**

自签安装概要：

1. 用 DevEco Studio 打开 `TunBox_HarmonyOS/`，配置自己的调试或发布签名。
2. 在 Signing Configs 中绑定自己的证书，或使用 `hap-sign-tool` 用自有证书签名。
3. 执行 `hdc install -r <signed.hap>` 覆盖安装。

> `ohos.permission.VPN` 等受限权限是否需要 ACL，以对应应用包名、设备和 SDK 的官方要求为准。

---

## 从源码构建

环境：DevEco Studio（自带 Node 24、JBR 与 HarmonyOS SDK）、HarmonyOS SDK API 26、Rust 1.100+ 和 `aarch64-unknown-linux-ohos` 目标。首次构建可能需要下载 Cargo 和 OHPM 依赖。

```bash
cd TunBox_HarmonyOS
export PATH="/path/to/DevEco Studio/tools/node:/path/to/DevEco Studio/jbr/bin:$PATH"
export DEVECO_SDK_HOME="/path/to/DevEco Studio/sdk"

node "/path/to/DevEco Studio/tools/hvigor/bin/hvigorw.js" \
  --mode module -p module=entry@default -p product=default -p buildMode=release \
  clean assembleHap --no-daemon
```

产物：`entry/build/default/outputs/default/entry-default-unsigned.hap`（ARM64）。CMake 会从 vendored Concord 源码交叉编译 `libtunbox_core_napi.so`，不要放入旧内核的预编译库。按仓库发布边界，构建、测试、设备推送和签名脚本不随 GitHub 源码提交；本地需要时请使用自己的工具链命令。详见 [HarmonyOS 工程说明](TunBox_HarmonyOS/README_HARMONYOS.md)。

---

## 目录结构

```
TunBox_HarmonyOS/            HarmonyOS 客户端（Concord 1.0）
  entry/src/main/ets/       ArkTS 界面、订阅、规则、测速和系统 VPN 生命周期
  entry/src/main/rust/      TunBox Rust 桥与 vendored Concord 内核源码
  entry/src/main/cpp/       N-API 注册与鸿蒙原生构建入口
  entry/src/ohosTest/       鸿蒙测试源码
  docs/                     历史审计与发布记录（旧内核文档仅作历史参考）
TunBox-Window/              Windows 客户端（独立仓库）
kernel/ , mihomo-build/     历史 Mihomo 内核构建资料
docs/                       项目级文档与素材
```

---

## 许可与第三方

- TunBox 自有代码采用 **MITNC-1.0**（见根目录 `LICENSE`）；upstream `Elegying/TunBox` 的原始代码仍遵循 **MIT**，本项目不撤销其许可。
- HarmonyOS 客户端内置的 Concord 内核遵循 **GPL-3.0-or-later**，固定基线为 `v0.1.1+3`（`fcd534e14290150415c52bff02509ad330499105`）。许可证和第三方组件声明见 [Concord LICENSE](TunBox_HarmonyOS/entry/src/main/rust/vendor/concord/LICENSE) 与 [THIRD_PARTY_NOTICES.md](TunBox_HarmonyOS/THIRD_PARTY_NOTICES.md)。
- 其他第三方组件与许可证见各自目录下的说明文件。

## 免责声明

本项目仅供学习网络代理协议、客户端工程实现与安全研究使用。请遵守所在地法律法规与网络服务提供方的使用条款，不要将本软件用于任何违法用途。

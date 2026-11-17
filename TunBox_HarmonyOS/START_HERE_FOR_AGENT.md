# START HERE — 给 DevEco Studio Agent 的接续说明

> 你（Agent）在本工程内的任务：继续完成 TunBox 的 HarmonyOS 移植。
> 本工程 **已经可以完整编译出 HAP**（ArkTS + 原生 NAPI 全部通过，BUILD SUCCESSFUL）。
> 开始任何修改前，先读完本文件和 `PORTING_STATUS.md`（真实进度账本）、`SPEC.md`（完整规格书：§1.4 功能清单、§1.5 UI 色值、§4 验收标准）。

## GitHub 推送边界

GitHub 发布前必须遵守 [`docs/GITHUB_PUSH_BOUNDARY.md`](docs/GITHUB_PUSH_BOUNDARY.md)：禁止推送敏感数据、任何脚本和签名文件/安装包；检查整个待推送历史；只从目标远程基线创建明确白名单提交。

## 工程现状（当前 0.9.0 / versionCode 577）

TunBox（Flutter/Mihomo 客户端）已在 HarmonyOS NEXT（ArkTS + ArkUI / Stage 模型 / API 26）完成完整客户端实现：
11 个路由页面（主页含订阅/数据/规则/设置标签页、节点选择、节点编辑、分流、实时连接、加密备份、配置编辑与覆写、DNS 诊断）+ widgets + 核心逻辑层 + `VpnExtensionAbility` + NAPI 内核桥（`libgojni.so`）+ 服务卡片 + `ohosTest` + zh/en 资源。

## 构建（命令行已验证，DevEco IDE 内直接 Run 即可）

```powershell
$env:DEVECO_SDK_HOME = 'C:\Program Files\Huawei\DevEco Studio\sdk'
$env:Path = 'C:\Program Files\Huawei\DevEco Studio\jbr\bin;' + $env:Path   # 打包需要 java
& 'C:\Program Files\Huawei\DevEco Studio\tools\hvigor\bin\hvigorw.bat' --mode module -p module=entry@default -p product=default assembleHap --no-daemon
```

- 产物：`entry\build\default\outputs\default\entry-default-unsigned.hap`
- SDK 基线：API 26（`compatibleSdkVersion: "26.0.0"`，**不要**写成 `6.0.0(21)` 这类带括号格式，hvigor 会校验失败）
- 权限：`ohos.permission.MANAGE_VPN`（本 SDK 中 VPN 权限的真实名称，`ohos.permission.VPN` 不存在）

## 最优先的下一步（按顺序）

1. ~~内核 libgojni.so~~ **已完成**，且**已换成 lux5am/mihomo-smart 内核**：`entry\libs\arm64-v8a\libgojni.so`
   （63.1MB，ELF64 AArch64，SHA256=E6973D88…FB903BC）已就位。
   仅当需要改 Go 内核代码时才重编：`powershell -ExecutionPolicy Bypass -File scripts\build-ohos-core.ps1`
   （脚本会在 `mihomo-build\mihomo-smart-*` 中自动选中内核源码树，GOPROXY 已设为 goproxy.cn；
   链接期约需 4GB+ 提交内存，脚本已用 `-p 1`）。换内核的完整记录见 `docs/KERNEL_UPGRADE_2026-10-23.md`。
2. **真机冒烟**（使用 `device-debug` 签名安装调试包后验证）：订阅导入 → 连接 → Clash API 9090 → TUN 流量（含 IPv6 双栈）→ 断开/恢复，并在设备上运行 `ohosTest`（`LogicTest`、`VpnArchTest`、`Feature090Test`）。
3. **当前实现状态**：见 `PORTING_STATUS.md`；已落地设置页、32 并发测速、TaskPool AES-256-GCM 加密备份、连接快照与恢复、应用/网站分流、配置编辑与覆写（`SettingsPage` → `ProfileEditorPage`）、内核资产与恢复编排；已移除 `UpdateChecker` 等未使用模块并拆出 `GeoAssetManager.ets` / `OrchestratorNetChecks.ets`。
4. **源码提交边界**：提交前遵守 [`docs/GITHUB_PUSH_BOUNDARY.md`](docs/GITHUB_PUSH_BOUNDARY.md)，只暂存白名单源码/资源/Clean 文档，禁止提交 `scripts/`、`docs/evidence/`、`.hap`/`.app` 与签名文件，保持 `build-profile.json5` 中 `"signingConfigs": []`。

## 硬性规则

- 所有修改保持 ArkTS 严格模式合规（无 any/unknown、无 @ts-ignore、对象字面量必须有显式类型、List 子组件必须 ListItem）
- 修改后必须重新执行上面的构建命令直到 BUILD SUCCESSFUL，再对照 `PORTING_STATUS.md` 打勾更新
- upstream 目录只读，不要改
- 不许留 TODO、不许占位实现

## 关键文件地图

| 文件 | 职责 |
|---|---|
| `entry/src/main/ets/vpnability/VpnExtensionAbility.ets` | VPN TUN 建立（vpnExtension.create→fd）→ 注入内核 |
| `entry/src/main/ets/core/CoreBridge.ets` + `cpp/tunbox_core_napi.cpp` | ArkTS ↔ libgojni.so 的 NAPI 桥（dlsym 符号见 cpp/types/） |
| `entry/src/main/cpp/bridge/bridge.go` | Go 桥占位说明（真实 bridge 包在 mihomo-build 源码树内） |
| `entry/src/main/ets/commons/services/ConnectionOrchestrator.ets` | 连接状态机：写配置 → 拉起 VPN/测速核 → Clash API → 恢复 |
| `entry/src/main/ets/commons/services/GeoAssetManager.ets` / `OrchestratorNetChecks.ets` | GeoIP / LightGBM Model.bin / MRS 资产管理与网络自检/格式化 |
| `entry/src/main/ets/commons/utils/ArrayDataSource.ets` | `IDataSource` 封装（供大列表 `LazyForEach` + `cachedCount(6)`） |
| `entry/src/main/ets/commons/services/` 其余 | 订阅解析/UA 协商/配置生成/设置/公网 IP/国家策略/加密备份 |
| `entry/src/main/ets/pages/` | 主页（含组件）/ 节点 / 编辑 / 分流 / 连接 / 备份 / 配置覆写 / DNS 诊断 |
| `entry/src/ohosTest/ets/test/` | hypium 单元测试（`LogicTest` / `VpnArchTest` / `Feature090Test`） |
| `scripts/build-ohos-core.ps1` | 内核交叉编译脚本（本机已验证路径） |

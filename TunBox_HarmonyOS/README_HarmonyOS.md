# TunBox for HarmonyOS

TunBox 的 HarmonyOS NEXT 移植版（1:1 复刻 upstream Android 版的 UI 与功能）。upstream：`Elegying/TunBox`（MIT），内核 Mihomo（Clash Meta，GPL-3.0）。

## 构建

1. DevEco Studio 5.0+（自带 Node 24 与 JBR）、HarmonyOS NEXT SDK（`compatibleSdkVersion: "26.0.0"`）、真机 arm64。
2. 如需重编 Go 内核（仓内 `entry/libs/arm64-v8a/libgojni.so` 已就位，通常无需重编）：
   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts\build-ohos-core.ps1
   ```
   脚本默认从 `..\mihomo-build\mihomo-smart-*` 交叉编译产物至 `entry/libs/arm64-v8a/libgojni.so`。
3. 命令行干净构建需设置 `DEVECO_SDK_HOME`、将 `DevEco Studio\jbr\bin` 加入 `PATH`，并使用 DevEco 自带 Node 24 执行 `hvigorw.bat --mode module -p module=entry@default -p product=default clean assembleHap --no-daemon`；IDE 调试请在 Project Structure 配置本地签名后 Run（请勿提交签名配置）。
4. 说明：
   - 本工程使用 `ohos.permission.MANAGE_VPN`（无 `ohos.permission.VPN` ACL 申请需求）。
   - 网络栈默认开启 IPv6 双栈（可在设置页关闭），TUN 与 `fake-ip` /规则联动。
   - 节点列表、订阅节点、实时连接与 DNS 日志等长列表采用 `ArrayDataSource` + `LazyForEach` + `cachedCount(6)`。
   - 详细演进记录与状态见 `PORTING_STATUS.md`。

### 一键推真机

```powershell
# 手机打开「无线调试」后先连一次（端口每次可能变）
hdc tconn <手机IP>:39933
powershell -ExecutionPolicy Bypass -File scripts\push-device.ps1
powershell -ExecutionPolicy Bypass -File scripts\push-device.ps1 -Wireless <手机IP>:39933   # 顺带 tconn
powershell -ExecutionPolicy Bypass -File scripts\push-device.ps1 -NoBuild                  # 只装上次构建
powershell -ExecutionPolicy Bypass -File scripts\push-device.ps1 -CopyToDist               # 顺带存 dist 归档
```

脚本按门禁走完整链路：`clean assembleHap`（DevEco 自带 Node 24）→ `verify-ui-resource-bindings.mjs` 资源编号门禁
→ `hdc install -r` 覆盖安装（保留数据）→ `bm dump` 核对设备版本与 `AppScope/app.json5` 一致 → 启动 `EntryAbility`；
构建结束必还原 `build-profile.json5` 并跑 `verify-build-profile.mjs`。任何一步门禁失败都不会安装。

两点硬约束：**真机只认 device-debug 签名**（AGC release 签名直装报 `code:9568322`）；**构建不能用系统 Node 26**
（hvigor `BuildNativeWithNinja` 会因 `fs.rmdir(recursive)` 移除而失败）。本机 debug 口令串存在
`.device-signing.local.json5`（已排除出 git，勿提交）。

## 目录

- `entry/src/main/ets/pages/` — 路由页面（`MainPage`、`NodeSelectionPage`、`NodeEditPage`、`RulesPage`、`SettingsPage`、`AppRoutingPage`、`SiteRoutingPage`、`ConnectionsPage`、`BackupPage`、`ProfileEditorPage`、`DnsQueryPage` 等）
- `entry/src/main/ets/components/` — 主页/订阅交互组件（含 `SubscriptionSection`）
- `entry/src/main/ets/commons/` — 模型、配置生成、测速引擎、连接编排（含 `GeoAssetManager`、`OrchestratorNetChecks`）及工具（`ArrayDataSource`）
- `entry/src/main/ets/vpnability/` — VPN 扩展能力（TUN、长时任务）
- `entry/src/main/cpp/` — NAPI 内核桥（`dlopen libgojni.so`）
- `entry/src/ohosTest/ets/test/` — hypium 单元测试（`LogicTest`、`VpnArchTest`、`Feature090Test`）

## 许可

TunBox 自有新增/修改代码采用 MITNC-1.0（见仓库根目录 `LICENSE`）；upstream `Elegying/TunBox` 的原始代码仍遵循 MIT，捆绑的 Mihomo 内核遵循 GPL-3.0，其他第三方组件见 `THIRD_PARTY_NOTICES.md`。无遥测、无数据上传。

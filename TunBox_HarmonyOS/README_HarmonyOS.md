# TunBox for HarmonyOS

TunBox 的 HarmonyOS NEXT 移植版（1:1 复刻 upstream Android 版的 UI 与功能）。upstream：`Elegying/TunBox`（MIT），内核 Mihomo（Clash Meta，GPL-3.0）。

## 构建

1. DevEco Studio 5.0+，HarmonyOS NEXT API 12+，真机 arm64。
2. 编译内核（先做一次）：
   ```bash
   # 先用 upstream 原文件覆盖占位桥接层
   cp ../TunBox-upstream/TunBox_Android/native/bridge/bridge.go entry/src/main/cpp/bridge/bridge.go
   OHOS_NDK=/path/to/ohos-sdk/native ./scripts/build-ohos-core.sh /path/to/mihomo-src
   ```
   产物 `entry/libs/arm64-v8a/libgojni.so`。详见 `PORTING_STATUS.md` P1-2。
3. DevEco Studio 打开工程 → File > Project Structure > Signing Configs 配置签名 → Run。
4. 注意事项：
   - `ohos.permission.VPN` 为受限开放权限，需在 AppGallery Connect 申请 ACL。
   - IPv4-only：与 upstream 一致，DNS 不解析 AAAA，TUN 只配 IPv4。
   - 详细剩余工作与移植映射表见 `PORTING_STATUS.md`。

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

- `entry/src/main/ets/pages/` — 三个主页面（主页/订阅/节点编辑）
- `entry/src/main/ets/commons/` — 与 upstream `packages/tunbox_shared` 一一对应的逻辑层
- `entry/src/main/ets/vpnability/` — VPN 扩展能力（TUN、长时任务）
- `entry/src/main/cpp/` — NAPI 内核桥（dlopen libgojni.so）
- `scripts/build-ohos-core.sh` — Mihomo 内核交叉编译脚本
- `scripts/push-device.ps1` — 一键构建 + 覆盖安装到真机

## 许可

本工程代码遵循 MIT（与 upstream 一致）；捆绑的 Mihomo 内核遵循 GPL-3.0，见 `THIRD_PARTY_NOTICES.md`。无遥测、无数据上传。

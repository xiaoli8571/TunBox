# VPN 启动冲突与空指针修复验收（2026-11-14）

## 范围

仅修复鸿蒙系统 TUN 的 auto-route/auto-redirect 运行时冲突及 listener 构造失败的空指针清理。用户原 YAML 未修改，仍为 stack=mips、auto-route=true、auto-redirect=true；没有卸载、清数据、切换协议栈、提交或推送。已有工作区改动保留。应用版本保持 0.8.9 / 576（本地修复验证包，不是新版本发布）。

## 根因与修改

- `../mihomo-build/mihomo-smart-462455136157a760937c666bba71afe33b1a809e/bridge/bridge.go:387-403`：仅在系统提供有效 TUN fd 时，与既有 AutoRoute=false 一起设置 AutoRedirect=false；保留 mips、MTU、地址及其他用户配置。
- `../mihomo-build/mihomo-smart-462455136157a760937c666bba71afe33b1a809e/listener/sing_tun/server.go:326-338`：defer 参数捕获实际已分配的 Listener。显式 return nil,error 不再把清理对象变成 nil，也不会用单纯 nil guard 遗漏已分配对象的清理。
- 两处生产语义 diff：6 行新增、3 行删除；LF 格式恢复，无整文件换行噪声。

## 回归

`node scripts/verify-tun-startup-contract.mjs`：通过。直接提取生产桥接分支及分配/defer逻辑执行，覆盖 fd=0/-1/正值、显式 nil/error、裸 error 返回、成功返回；检查 mips/MTU/congestion/StrictRoute 不变。三组负对照均检出：旧冲突、旧空指针、仅 nil guard 造成的清理遗漏。Close 为计数桩，不代表真实 OS close 验证。

新增内核 `listener/sing_tun/startup_error_test.go`：调用真实 New 的冲突分支。OHOS arm64 测试二进制编译成功，但设备禁止执行 /data/local/tmp 下该二进制（TEST_EXIT=126），**未执行通过，不记为 PASS**。没有绕过设备执行限制。

## 构建

原库工具链 go1.24.5-ohos 在本机连续无法创建 Temp/go-build 目录；权限诊断未发现可修复项、未更改权限或安全设置。用户明确确认使用本机 go1.27.3-ohos 后继续。生产内核版本/源码和协议栈没有另行升级。

内核构建使用现有 `scripts/build-ohos-core.ps1`，本轮设置 OHOS_GOROOT 指向 `.tooling/ohos-go-src`、OHOS_NDK 指向 DevEco 内置 native、MIHOMO_SRC 指向上述集成内核；构建成功。

HAP 实际命令：

```text
hvigorw.bat --mode module -p module=entry@default -p product=default -p buildMode=debug clean assembleHap --no-daemon
```

- entry:clean 完成；BUILD SUCCESSFUL，1 min 26 s 323 ms。
- UI 资源门禁：主页、数据、设置、电源 4 项 PASS，非 SKIP。
- 使用本机已有 debug 签名；构建后 build-profile.json5 恢复原始字节，签名材料护栏 13/13 PASS。没有把签名内容写进提交或报告。
- HAP 身份：com.tunbox.client，0.8.9，576，debug=true。
- 内核输入哈希与构建 libs 中间产物相同；HAP 内核哈希与 stripped_native_libs 相同；剥离前后 26 个非空可加载 ELF 节区的地址/长度/字节均一致，排除陈旧内核。

SHA-256：

| 对象 | 哈希 |
|---|---|
| 原 YAML，修前修后相同 | `26c0853570fe07eae875b01ab65142a9f06c76484bf3b65d4f1a01eefcbaf25c` |
| 原内核回滚副本 | `9f8e484e4c61a1a737954da08c81d83c8248dcd3c8329a29509341e5c97872c6` |
| 新内核（剥离前） | `95d2bc01a443ba5a7eccde6b8a0372d460fc1e32ae7015610efde2e109edd7b0` |
| HAP 内嵌内核（剥离后） | `84a3d0d25190b2d19127088f891ada370de52b5e73d65af83b4a72135a381c73` |
| 已安装签名 HAP | `46f2873ce77a5490fec3a1562ccadcba903a9ae5f4471298520f5352070ad6e7` |
| 恢复后的 build-profile.json5 | `b8de68abbff4f991d9c950817253fe0234f0c6dbe350cfdfbeb9f8263ac8d4c9` |

## 设备验收

设备：HUAWEI MatePad Mini，HarmonyOS 7.0.0.111。通过 hdc install -r 覆盖成功，不卸载；安装时间未变、更新时间变更，4 个原订阅及原本地配置仍在。未改分流/DNS/IPv6设置。

受控测试使用已导入的“本地:最终版”，19:48:59点击首页连接：

- 19:49:00.484：attachTunFd 成功。
- 19:49:00.862：stage startCore done: ok=true。
- 19:49:02.176：connect timing total=2513ms。
- 19:49:02.210：选路完成并连接真实节点。
- 19:49:03.038：代理出口查询 outcome=ok，814ms，route=proxy:7890。
- 19:50:10.675、19:57:52.645：后续出口查询仍成功。
- 至19:57:48仍为同一VPN进程持续资源采样；受控时段未见原启动 panic/onCreate failed，也未见该连接的重新启动/断开。
- 页面运行时间达到00:08:50，本次连接下载1.74MB、上传198.54KB。
- 应用内 HTTPS 连通性：google.com 1065ms、github.com 679ms。两者均以正常毫秒显示，非失败/不可达；源码说明红/橙为延迟档位，任何HTTP响应证明HTTPS链路可达，不代表HTTP一定200。

19:44的早期选路曾短暂为REJECT，后来已选中真实节点并出口查询成功；socket protect有瞬时无效fd拒绝记录，不将其隐藏，也不在本轮扩大修复范围。早期几次操作与用户现场操作交织，稳定性结论只采用19:48:59之后受控时段。

## 验证边界

- 上述证明原配置能在正常签名App中启动内核、完成节点选择及实际代理HTTPS请求，不是只靠首页乐观已连接。
- 内核 core.log 位于应用私有缓存，调试读取受限；尝试应用自身导出，未取得可检索的导出文件。因此本轮**没有直接取得 Tun adapter listening 的原生日志行或运行时 tun 参数接口快照**，不宣称独立确认所有系统TUN路由、IPv6或全部应用流量。
- 没有运行成功独立OHOS单元测试二进制，没有长时间/弱网/锁屏/切网/全协议测试；仅当前设备短时启动与代理连接验收。

## 证据与回滚

本地私有证据归档：`C:/Worker/TunBox-kernel-backups/vpn-startup-fix-20261114/`，含源文件修前副本、原内核、构建/主机回归日志、设备验收日志与截图；不得推送原始设备日志/截图。

已装 HAP：`entry/build/default/outputs/default/entry-default-signed.hap`。源码、测试和此说明未提交；没有发布或上传签名包。

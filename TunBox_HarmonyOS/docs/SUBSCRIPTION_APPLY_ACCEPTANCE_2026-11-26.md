# 订阅刷新、生效与原选点：真机验收清单

状态：待真机验收。下列步骤只供批准后的测试机使用；本轮不安装或发布。使用自有测试订阅、节点和 provider；记下网络、连接起始时间与测试操作，不在截图或导出中保留订阅 URL、访问密钥或代理凭据。

| 场景 | 最小步骤 | 预期与失败判据 |
| --- | --- | --- |
| 只换序 | 当前订阅内选择 A；把 B 移到前面，不改名称或参数，刷新，然后查看刷新提示。 | A 仍是原选择，不能因为行序号改变选成 B。刷新反馈区分已保存和隧道是否已应用。 |
| 唯一改名 | 只改 A 的名称；拨号、传输、鉴权和其余声明逐项不变，组内相应改名，再刷新。 | 报告显示已恢复原选点；后续按原有选点/重连流程生效。配置及内核仍使用订阅给的新名称，未更改其他订阅。 |
| 歧义与用户抢占 | 在新版给 A 做两个等价改名，或在刷新未完成时主动选 B；另测仅同名但配置变化。 | 有多个可能节点时不猜测。刷新不得覆盖更新的明确选择；名称相同不被报告成已验证的改名。 |
| 删除与 provider 空 | 删除一条确知的静态节点，再单独做只含 provider 的订阅暂时返回空目录或未加载。 | 有确切证据的静态删除提示重新选择；空或未加载的 provider 本身不证明原节点已移除。 |
| 保存成功 vs 已应用 | 在线保存新的同订阅配置，先查看报告，再按已有流程触发应用；另测离线刷新、304 与另一订阅。 | 保存不等于当前隧道已生效；只有匹配订阅、配置版本和当前会话内核确认才显示已生效。测速核或其他订阅的应答不算。 |
| 应用失败与回滚 | 用测试夹具触发现有运行时重载失败、或让候选生效后选点失败；分别执行旧配置被控制器接受、旧文件未知/回滚未应答，以及途中断开。 | 只有已确认上一份配置被重新载入且会话一致时，才显示应用失败并已回滚；其他情况显示内核生效未确认。仅把旧文件写回磁盘不等于当前隧道回滚。 |

每项记录：刷新成功、生效与选点状态的提示文案、内核实际生效的订阅/出口、用户原选点（若有），以及是否出现隐式重启或切换。预期与观测不符即记失败；没有控制器或真机证据时记未验证，不用 HAP 构建或离线 fixture 的通过代替。

## 本地构建记录（2026-11-26）

在 `TunBox_HarmonyOS` 下，使用 DevEco SDK 及其 Node/JBR：

```bash
DEVECO_SDK_HOME='C:/Program Files/Huawei/DevEco Studio/sdk' JAVA_HOME='C:/Program Files/Huawei/DevEco Studio/jbr' \
  "/c/Program Files/Huawei/DevEco Studio/tools/node/node.exe" \
  "C:/Program Files/Huawei/DevEco Studio/tools/hvigor/bin/hvigorw.js" \
  --mode module -p module=entry@default -p product=default -p buildMode=release clean assembleHap --no-daemon
"/c/Program Files/Huawei/DevEco Studio/tools/node/node.exe" scripts/verify-ui-resource-bindings.mjs
```

`CompileArkTS` 与 `PackageHap` 均成功，退出码 `0`。资源编号通过：主页 `16777393`、数据 `16777388`、设置 `16777411`、电源 `16777405`（release，未跳过）。包内 `pack.info` 确认 `com.tunbox.client`，`0.9.4 (581)`，未签名。最终产物为 `entry/build/default/outputs/default/entry-default-unsigned.hap`，SHA-256 `cb6033f549464b3ad0a4c6a74a2d88c2c42a53f1e9649dc2c15d0dd036c077cb`。当时未安装、未发布。

## 设备部署（2026-11-26，用户另行授权）

- 对 MLR-AL00 使用 设备调试签名，沿用 `scripts/push-device.ps1 -Device <已确认的 HDC 目标> -NoLaunch`（`clean assembleHap`），资源绑定 4/4、构建配置护栏 13/13 通过，签名配置已按原字节还原。
- HDC 覆盖安装成功，设备回读 `com.tunbox.client` 从 `0.9.3 (580)` 更新为 `0.9.4 (581)`；系统记录的首次安装时间未变。未卸载或清数据，未主动启动应用和 VPN，未发布。
- 上方六项真机功能验收仍待执行；安装成功不等于功能通过。

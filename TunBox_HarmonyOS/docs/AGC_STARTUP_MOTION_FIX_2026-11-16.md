# AGC 启动加载与全屏转场整改（2026-11-16）

## 官方要求与授权边界

- [启动加载完成](https://developer.huawei.com/consumer/cn/doc/doccenter-architecture/performance-delay#section58771582411)：鸿蒙应用 ≤1100ms；不是元服务的340ms口径。
- [UX 2.1.5.2.2](https://developer.huawei.com/consumer/cn/doc/doccenter-ux-design/ux-guidelines-general-0000001760708152#section132872516145)：全屏转场 <8.5英寸≥200ms，8.5至12英寸≥250ms，>12英寸≥300ms。
- 用户明确确认按官方SDK和现有模式做最小修复。未变更VPN逻辑、版本、签名配置；不装机、不提交、不推送、不发布。既有未提交修改保留。

## 修改

1. 订阅卡片不再按600/1600ms猜测初始化完成，复用SubscriptionService已有初始化Promise，完成即reload/syncCoreCatalog。复用既有nodeSetBound守卫避免卸载后异步刷新；不新增状态机。
2. ThemeService复用同一初始化任务，失败后允许后续生命周期调用重试；每次更新context，保持主题完成后再loadContent的原时序，避免首帧闪错主题。后续init不重放旧偏好。
3. 删除Entry冷启动发起的测速预热。既有按需测速、节点页准备、订阅变化处理保留；首次未连接测速可能需要准备通道，不承诺秒开。
4. 屏幕尺寸改为width/xDPI与height/yDPI分别计算物理对角线；不再使用逻辑densityDPI或densityPixels。创建与配置变化时重算，无法判断尺寸时统一300ms。
5. 保留260ms设计基线：手机与中屏实际260ms，大屏/未知300ms。180ms只用于原地状态反馈。补MainPage及SettingsPage路由进出转场，复制既有DnsQueryPage的同一实现；NodeSelectionPage已有转场，未重复修改。
6. 所有11个注册路由均纳入门禁。修复原门禁错误依赖逻辑DPI的断言，负对照必须真正修改输入源码。

## 回归与编译

测试使用Node 24的类型擦除执行生产方法，仅替换HarmonyOS边界，不把模拟结果当设备时延。

| 检查 | 结果 |
| --- | --- |
| 新启动/转场生产方法回归 | 初版修复前12通过/18失败；修复后30/30，含真实卸载/配置变化/迟到settings回包 |
| 既有启动反馈 | 15/15，接入原启动性能门禁并一起运行 |
| AGC结构门禁 | 38/38，8个有效负对照全部检出 |
| 测速预热结构/启动运行时 | 21/21、20/20 |
| 进程恢复运行时 | 23/23 |
| 目录刷新与日志运行时 | 15/15 |
| 主题调色盘 | 四组浅色角色/AA对比度通过，深色独立 |
| release资源编号绑定 | 主页/数据/设置/电源4/4，不是SKIP |
| 构建配置护栏 | 13/13，signingConfigs保持空 |

真实清理编译命令（DevEco Node/SDK/JBR）：


```text
hvigorw.bat --mode module -p module=entry@default -p product=default -p buildMode=release -p debugLine=false -p requiredDeviceType=tablet clean assembleHap --no-daemon
```

清理编译退出码0；紧接执行资源绑定和构建配置门禁也退出0。编译仍有现有废弃API及兼容性警告，不等于零警告。未签名构建产物仅用于编译验证，未覆盖本机dist中的旧发布包，未安装或上传。

## 尚需设备验收

本轮没有真实设备启动时延或动效录制数据，不能宣称≤1100ms或AGC已通过。需在审核同类设备上用AppAnalyzer/DevEco Testing测全新安装空订阅、有订阅冷启动、前台重入和已连接VPN接管；检验首屏实际内容就绪而非仅空壳或提前reportDrawn。大屏、折叠/显示配置变化须实测进入与返回转场。本轮未改reportDrawn以掩盖真实耗时。

此次修复消除了确定的固定补刷等待、重复主题读取及Entry启动预热争抢；订阅数量相关的原文读取/解析成本仍存在，不声称所有配置均已满足1100ms。

## 后续授权装机与重打包

用户在上述修复完成后明确要求推送设备并重新打包。本阶段沿用0.9.0/577，先clean assembleHap生成device-debug包，通过资源门禁后使用hdc install -r覆盖安装（未卸载/未清数据），设备版本和EntryAbility启动均确认成功。读取实际首页截图确认订阅数据仍显示，未自动连接VPN。

随后clean assembleApp重建release，资源门禁共8项、构建配置13项通过，签署HAP及APP内外层并验签；包内身份、debug/release分离及APP内嵌HAP一致性验证通过。dist同名发布包已更新，新哈希见本机dist/SHA256SUMS.txt。未签名APP仅作构建中间产物，不作交付。

本阶段没有做冷启动1100ms或实际动画持续时间测量，不把装机截图当性能通过证据。未提交、推送或上传，签名材料配置已恢复。

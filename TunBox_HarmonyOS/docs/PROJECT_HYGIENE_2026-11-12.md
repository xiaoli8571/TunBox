# HarmonyOS 主目录保守清理审计（2026-11-12）

## 范围与原则

用户要求检查 `TunBox_HarmonyOS` 主目录的遗漏、临时文件、敏感信息，以及非常明确的死代码/废弃/重复内容；必要构建产物保留，存疑不删。基线为本地 `main@b057f4a`。不改运行逻辑、UI、网络策略、内核源码，不访问设备、不重新装机、不自动提交或推送；Windows 子仓保持原状。

盘点使用Git跟踪/未跟踪/忽略清单及文件元数据，覆盖 **483个跟踪文件、865个忽略文件、0个普通未跟踪文件**，合计1,348项约360.99MB。目录外有本机清理清单及校验记录；不把原始日志或秘密复制进本报告。

## 已清理：12个文件，6,334,414 bytes（约6.04MiB）

采用带SHA256前置检查的同盘移动，移出主目录而非不可逆销毁。备份位于本机 `C:/Worker/TunBox-kernel-backups/20261112-harmony-hygiene/archived-files/`；逐项摘要见其上级 `archived-manifest.json`。该归档包含私密缓存，不能发布。

| 类别 | 数量 | 依据与处理 |
|---|---:|---|
| `tools/true-chain-harness/_restore_ets.cjs` | 1 | 文件首行明确一次性修复；从生成的测试副本反向写生产源码，当前路径重复拼接；无构建/测试/文档调用者。完整移出并归档，没有改写其行为。 |
| `.hvigor/outputs/build-logs/build.log.1`、`.2` | 2 | 旧轮转构建日志，可独立归档；保留当前build.log。 |
| `.hvigor/report/report-20261112*.json`早期报告 | 8 | 移出11:56至12:28的历史性能报告；保留13:08未签名构建和13:34设备签名构建报告。 |
| `.hvigor/cache/task-cache.json` | 1 | 实际包含本机签名配置两项口令值的缓存副本，非源码/构建产物。移出私密归档；下次Hvigor可重建任务缓存，未触碰正式签名配置。 |

另新增项目级[忽略规则](../.gitignore)，精确排除本机设备签名配置，避免只依赖本工作区的 `.git/info/exclude`。没有扩大成全局忽略，也没有改签名材料。

## 敏感材料审计

- **733个文本文件**进行模式扫描，覆盖源码、脚本、文档、配置以及可读的UTF-8/UTF-16本地记录；不把扫描命中的内容写入报告。
- 跟踪内容中的命中已逐项核验为假凭据/示例：`.example/.test` URL、`user:pass`、`fakeuser:fakepass`及`token=abc`的脱敏测试。未发现本轮扫描范围内高置信的真实私钥、GitHub token或签名口令。
- 从本机签名配置在内存中读取2个实际口令值，对非依赖超大产物之外的1,331个文件做精确字节匹配，唯一外溢副本为上述task-cache；移出后再查1,330个现存文件，无额外匹配。未输出口令。扫描器不负责证明未知编码/加密/所有第三方依赖绝无秘密。
- **主目录不是完全无敏感信息的可公开压缩包**：必要本机签名配置、设备签名HAP仍保留且被Git忽略；[历史诊断证据](./evidence/2026-11-11-coldstart-race/ANALYSIS_AND_HANDOVER.md)自述未完全脱敏、并被[故障交接记录](./HANDOVER_2026-11-11_COLDSTART_RACE_FIX.md)引用，按存疑不删保留，不能外发。未进一步删除用户证据。
- 后续再次签名构建可能重生含签名配置值的Hvigor缓存；发布应使用受控源码清单/未签名产物，不能直接压缩整个本机工程目录。

## 必须保留的产物与重复内容

- [Go内核](../entry/libs/arm64-v8a/libgojni.so)、[头文件](../entry/libs/arm64-v8a/libgojni.h)、[校验值](../entry/libs/arm64-v8a/libgojni.sha256)保留。内核SHA256仍为 `9f8e484e4c61a1a737954da08c81d83c8248dcd3c8329a29509341e5c97872c6`。
- 当前签名/未签名HAP均保留，签名HAP SHA256仍为 `e2be9006c8cf07ad9365c51812ecca4eaa1de206c9c60495030c77872526ab2f`。未重新构建覆盖已验收包。
- 编译中间产物、ResourceTable/ArkTS缓存、依赖和锁文件、IDE配置保留；资源编号门禁需要现有产物，不把缓存目录整体清空。
- AppScope与entry内4组逐字相同资源是不同资源作用域的app_icon/background/foreground/layered_image，不按普通重复文件删。
- [测试生成器](../tools/true-chain-harness/prepare.mjs)对应的35个generated文件全部保留：34个输出+stubs副本恰好匹配，未发现多余生成件。部分CLI直接import，不自动prepare；prepare逐项写入且中途可能失败，因此本轮不清空它们。
- true-parser-harness的修复前快照及before/after证据有README明确用途，历史研究摘要/附录也不是逐字重复，均保留。

## 存疑项目：未删除、未顺手修复

| 项目 | 观察 | 为什么暂留 |
|---|---|---|
| [AppTheme.ets](../entry/src/main/ets/theme/AppTheme.ets) | 静态检查未找到当前调用，主题实际走UiTokens/TunBoxTokens | 历史SPEC/移植记录仍列其职责；本轮不改主题也不为删除它重建。 |
| [SurfaceCard.ets](../entry/src/main/ets/widgets/SurfaceCard.ets) | 无外部构造/import或入口注册 | 旧组件接口仍有历史说明，先列候选。 |
| [VpnErrorCode.ets](../entry/src/main/ets/commons/services/connection/VpnErrorCode.ets) | 目前无实际调用，注释提及的verify-error-model脚本不存在 | 可能是未接入设计保留；不能借清理重做错误模型。 |
| `ic_menu_dots/ic_minus/ic_more/ic_rules` SVG | 未找到静态引用 | 删除media会改变ResourceTable编号，必须单独clean构建并验收，不在本轮删除。 |
| [模块注册说明](../entry/src/main/module.json5)81–83行 | “快捷入口下线”注释与84–104行真实QuickToggle注册矛盾 | 真实卡片/EntryForm仍有依赖，绝不能依据旧注释删QuickToggle/VpnQuickStart。 |
| [verify_subscription_import_regressions.mjs](../tools/verify_subscription_import_regressions.mjs) | 指向已不存在的SubscriptionPage | 属需修的旧门禁，不能把红门禁直接当垃圾删除。 |
| [test-latency-engine.js](../scripts/test-latency-engine.js)与部分手工probe工具 | 有陈旧信号，但仍有负向回归/CLI用途 | 缺少完整替代与停用证明，保留。 |
| [README_HarmonyOS.md](../README_HarmonyOS.md)、[START_HERE_FOR_AGENT.md](../START_HERE_FOR_AGENT.md)及父仓AGENTS引用 | 部分旧桥接配方/说明过时，AGENTS指向的AGENT_GATE文档缺失 | 保留导航与历史记录，不擅自编造缺失文档或扩大到父仓修改。 |

静态调用调查覆盖153个生产ETS、ohosTest、页面/卡片/模块注册、CMake和测试脚本。**本轮删除运行时代码/资源数为0**，没有用“搜索不到”冒充可安全删除证明。

## 清理后检查

| 检查 | 结果 |
|---|---|
| verify-slim-kernel-contract | 6通过 |
| verify-build-profile | 13通过 |
| verify-ui-resource-bindings | 4通过，未SKIP |
| verify-legacy-purge | 13通过、0失败；输出中既有保留字段豁免不算已删除 |
| verify-network-runtime | 21通过（模拟OS） |
| verify-review-runtime | 22通过 |
| prepare.mjs语法检查 | 通过；未执行prepare写生成件 |
| verify-generator-fingerprint | **1通过、1失败（既有基线）** |
| git diff --check、必要文件哈希、Windows子仓状态 | 通过 |

指纹失败：实际 `82b2097b78ee43af`，登记 `8685bc31ed1c18f2`。生成器、登记JSON、检查脚本与本轮开始HEAD无差异；直接读取HEAD对象也得到同样不一致，证明不是清理引入。未改业务代码、未刷新期望值让门禁变绿。

本次不运行会重新打包/生成文件的全量verify-all，不做真机网络验证。除本报告、项目级忽略规则及一次性恢复脚本删除外，跟踪源码无改动；没有提交、推送或改版本号。

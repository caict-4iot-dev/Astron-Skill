# 技术架构与能力边界

Astron Skill 是宿主智能体按需调用的本地工具，不启动服务。[SKILL.md](../SKILL.md) 负责选择任务和参考资料。`scripts/astron.mjs` 检查 Node 版本并加载从 `src/cli.ts` 构建的 ESM 入口。命令接收结构化输入，输出 JSON。以 `--help` 为用户可调用范围，不能从内部类推断已开放命令。

## 模块与数据流

| 任务 | 源码（src/） | 关键边界 |
| --- | --- | --- |
| 知识 | knowledge.ts | 本地 Markdown 词面检索。标题和术语参与排名，返回片段、行号和来源；未标注小节只有文件级候选来源。见[覆盖表](../references/coverage.md)。 |
| 节点与身份 | config.ts | 选择用户提供的部署和身份。`credentialRef` 是标签，不是密钥保管服务。配置检查不证明端点身份。BOP 由 URL 选网，交易 `chain_id` 默认为 0，旧配置的网络核对不是交易参数。 |
| 离线工具 | offline.ts、abi.ts、transactions.ts、contracts.ts | 金额使用精确整数，星火令最小单位为 10⁻⁸。ABI 支持有限标量和一维静态元素数组，不支持 tuple、多维数组或 SM2 ABI 地址。JS 语法检查不执行源码，编译成功不等于目标 VM 可运行。 |
| 本机密钥 | keystore.ts、keystore-files.ts | ED25519、SM2 密钥操作和加密文件分离。文件检查不等于口令验证。改密使用排他锁、临时文件同步及替换，中断遗留锁不自动恢复。Windows 权限辅助脚本为 `scripts/state-acl.ps1`。 |
| 开放平台 | bop.ts、bop-transactions.ts、subscriptions.ts | 查询、估费、受控提交和状态查询分离。估费是 JSON 投影，不是完整交易模拟。四类 WSS 订阅有时限，不自动重连，推送不能替代回执。 |
| 可信存证 | evidence.ts | 计算哈希、准备计划、提交、按记录查询、匹配及 PDF 下载。字节匹配不证明内容真实或权属。 |
| 数字身份 | credential.ts、did.ts | `did inspect` 仅检查结构与展示一致性；`did signature` 用指定公钥验证原始 `header.payload` 字节，显式绑定 ED25519 或 SM2。签名匹配仍为 `incomplete` / `indeterminate`。远程适配未开放为 CLI。 |

## 写入与恢复

读取凭据需要独立授权，输入可能对模型可见。准备阶段不签名、不发送；执行前逐笔核对目标、身份、内容、金额、费用和后果。配置快照防止操作途中切换目标，不证明目标可信。详见[执行说明](../references/execution.md)和[安全说明](../SECURITY.md)。

发送前在固定状态目录建立排他记录。BOP 同一源 BID 有未决交易时禁止再次提交，按原配置、源 BID 和原哈希核对。存证按 `operationId` 防止同记录重放，不跨编号按文件哈希去重。可先离线读取本机回执，有 `requestNo` 再核对平台状态。没有查询依据时保留不明结论，包括超时或 401，不重发。

成功读取本机记录、拿到哈希或收到受理编号都不等于最终成功。文件同步和目录权限不能保证断电持久性，也不能隔离管理员或同用户恶意进程。

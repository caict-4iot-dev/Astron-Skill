# 资料覆盖表

整理日期：2026-12-15。按公开手册章节或任务归纳，页码为 PDF 物理页。编号见[来源索引](sources.json)。这里标注可查到哪些内容，不把“手册有说明”当作“命令已开放”或“实网已验证”。

## 开放平台目录清点

按两份中文侧栏各自的链接顺序编号，不计分组标题。开发手册 53 项，用户手册 9 项，共 62 项。这是目录与 Wiki 的主题对照，不是逐页全文验收。

| 目录序号 | 主题 | 已有内容和缺口 |
| --- | --- | --- |
| 开发 1–7 | 介绍、接入准备、三种入门方式 | 已整理项目接入、离线流程、Remix ERC721 操作和 SDK 部署调用示例入口；插件和 SDK 未实测 |
| 开发 8 | 账号许可 | 有查询边界，专项暂缓 |
| 开发 9–21 | hello 与基础 API | 已有路由和主要查询示例，含 S17 账户基础信息及按键查询元数据的请求和响应节选 |
| 开发 22–27 | 增强 API | 已区分交易标识和查询范围，增强写入暂缓 |
| 开发 28–32 | 订阅服务及四类消息 | 已有订阅入口与限制，实网专项暂缓 |
| 开发 33–36 | 参数说明、全局及两类交易状态码 | 已整理提交结构和常见错误；未逐字段覆盖，增强状态码暂缓 |
| 开发 37–43 | 工具、服务端 SDK、安装与进阶 | 已有工具选择、初始化、S18 Java 余额查询和操作对象说明；Java 示例未编译验证 |
| 开发 44–50 | 开发指南、合约介绍、事件、JS API、模板 | 已有两种合约示例、常用 Chain/Utils、事件及 OpenZeppelin 模块支持表；非完整 API 或模板源码 |
| 开发 51 | 常见问题 | 已整理插件浏览器、编译器和初始化参数 |
| 开发 52–53 | 备案指南、联系我们 | 不作为国际部署的操作规则或固定联系方式 |
| 用户 1–2 | 产品介绍、使用手册概览 | 已有平台定位与接入说明，未逐页复核 |
| 用户 3–9 | 登录、项目、资源、数据、交易、个人中心、支持 | 已有控制台操作说明；未逐图核验具体部署界面 |

## 资料与出处

| 来源与章节 | Wiki 入口 | 已整理与保留缺口 |
| --- | --- | --- |
| S16 智能合约教程 | [合约开发](contracts.md) | JS 存储、调用者与日志，Solidity 迁移和索引事件；本机检查不代替 VM 验证 |
| S15 提交交易与基础交易状态码 | [开发接入](bop-developer.md) | 单笔提交结构、回执与链上执行结果对照、常见错误；不提供任意 blob 提交入口 |
| S14 基础 API | [开发接入](bop-developer.md) | 交易类型、缓存池选择、队列计数、丢弃查询与费用评估；不替代上链核对 |
| S13 基础 API | [开发接入](bop-developer.md) | 历史账户、区块出块人和验证者、按高度分页查交易；示例为只读参数，不保证节点保留历史状态 |
| S12 安装 Node.js SDK、查询合约调用数据、插件常见问题 | [开发接入](bop-developer.md) | SDK 环境与初始化、只读子结果判读、Remix 浏览器与编译器版本、非 JSI 初始化；未实测插件 |
| S01 产品与操作约定 | [平台选择](knowledge.md)、[输入模板](onboarding.md)、[执行](execution.md)、[联调](integration.md) | 一节点三平台、五类身份、非秘密配置、授权、状态；无默认部署 |
| S02 控制台：[登录](https://bop-docs.bitfactory.cn/#/user-manual/cn/md/user-manual/functional-operation-instructions/login.md)、[项目与成员](https://bop-docs.bitfactory.cn/#/user-manual/cn/md/user-manual/functional-operation-instructions/projectManage.md)、[账户资源](https://bop-docs.bitfactory.cn/#/user-manual/cn/md/user-manual/functional-operation-instructions/resourceApplication.md)、[个人中心](https://bop-docs.bitfactory.cn/#/user-manual/cn/md/user-manual/functional-operation-instructions/personalCenter.md) | [控制台](bop-guide.md) | 操作路径、邀请、申诉和限制；审批、发放与时限按实际节点确认 |
| S02 控制台：[数据统计](https://bop-docs.bitfactory.cn/#/user-manual/cn/md/user-manual/functional-operation-instructions/dataStatistics.md)、[交易查询](https://bop-docs.bitfactory.cn/#/user-manual/cn/md/user-manual/functional-operation-instructions/transactionQuery.md)、[服务支持](https://bop-docs.bitfactory.cn/#/user-manual/cn/md/user-manual/functional-operation-instructions/serviceSupport.md) | [控制台](bop-guide.md)、[开发与排错](bop-developer.md) | 请求统计、交易筛选、异常与最终状态的区别 |
| S02 开发手册：[接入准备](https://bop-docs.bitfactory.cn/#/cn/preparation/getApiAndXht.md)、快速入门、账号许可、基础和增强 API、订阅、交易结构、结果码 | [开发与排错](bop-developer.md)、[路由和限制](bop.md)、[交易](offline.md) | 选路、参数、常见错误与状态核对；不逐项复制请求响应，许可申请和增强写入未开放 |
| S02 工具、SDK、课程与常见问题 | [开发工具](bop-developer.md)、[合约](contracts.md)、[离线](offline.md) | Remix、Java/Node、浏览器、Solidity、JS、事件、模板；一个体验网已验证 JS 和 EVM 示例部署、写后回查及 Counter 单事件解码 |
| S03 第 1–5、11–13、15–17、18–21 页 | [存证网页](evidence-guide.md) | 登录、原始文件与哈希核验、PDF 存证、证书、资源；不纳入其他两类业务 |
| S04 第 1–2、3–5、5–10、10–12、12–13 页 | [存证 API](evidence-api.md)、[存证命令](evidence.md) | 鉴权、提交、查询、列表、下载、余额、3001 至 3021；记录状态类型、命名和文件名限制差异 |
| S05 数字身份用户手册 4.1、4.2.1 至 4.2.4、4.3 | [发行平台](identity-guide.md) | 登录、入驻、模板、审核签发、拒绝、吊销和治理关系；不提供管理员代办 |
| S05 插件钱包 4.1 至 4.4 | [星火通](wallet.md) | 安装、创建、备份、恢复、基础认证；不推定自定义模板的申请字段 |
| S05 客户端插件 SDK、发证和校验 Java SDK | [接入方法](identity-sdk.md)、[凭证流程](did.md) | 签名、出示、授权、模板和凭证查询、待签与提交、核验码；未确认的归属、状态与防重放契约仍保留 |
| S06、S08、S09 加密、ABI、协议包 | [离线](offline.md)、[交易](bop.md)、[凭证](did.md) | 本机工具支持的子集，不等于全部钱包、ABI 或协议兼容 |
| S07 编译器 | [合约开发](contracts.md) | 本地编译与预发布版本限制，不是部署验证 |
| S10 公开 TypeScript SDK 1.0.0 | [数字身份](did.md)、[待核实事项](integration.md) | 隔离实验与本机检查；许可、依赖版本及远程业务契约仍待确认 |

不是逐字全文库：未复制截图、完整响应样本、所有教程示例、SDK 源码、内部资料或未授权材料。国内链、备案流程、账户权限修改和非可信存证业务不在产品范围。除合成问题外，六个脱敏用户问题覆盖 Wiki、节点输入、chain_id、nonce、余额和 Token；检查前五条证据中的来源与关键事实，不替代人工答案评测。

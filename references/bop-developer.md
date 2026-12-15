# 开放平台开发接入与错误码

S02 [接入准备](https://bop-docs.bitfactory.cn/#/cn/preparation/instructions.md)、[SDK](https://bop-docs.bitfactory.cn/#/cn/sdk/sdk.md)、API、结果码及开发教程。以下按任务归纳，完整的 Skill 路由范围和参数见[接口表](bop.md)。

## 选接入方式
S02

先在[控制台](bop-guide.md)确认国际项目、网络、权限、资源和鉴权设置。用对应环境的 OpenAPI 基址查询账户或区块，无需手填编号。`hello.network_id`、钱包选网参数与交易 `chain_id` 含义不同。旧配置显式指定的网络编号与 `hello` 不一致时停止。

| 方式 | 准备和检查 | 写入前的分界 |
| --- | --- | --- |
| Remix 配合星火插件 | 核对 IDE、插件来源、目标编译器版本和网络；先编译再选择合约和构造参数 | 钱包授权不是本 Skill 的签名途径；核对实际发送者、费用和交易结果 |
| 本机离线工具加基础 API | 生成或导入账户，查激活、签名权重、余额、nonce 和高度，构建并检查完整交易 | `testTransaction` 只是费用评估；确认后签名、`submitTransaction` 一次、查原哈希 |
| SDK | 明确服务地址、项目、版本，先读链信息、账户和交易历史 | 基础路径与增强路径的主体、费用和回执不同，不能因为 SDK 有方法就推定 Skill 可执行 |

## Java SDK 安装与余额查询
S18

Java SDK 的 Maven 坐标为 `cn.bitfactory:bop-java-sdk:1.0.1-beta`（S18 手册版本）。在独立 Java 项目中核对实际依赖版本。使用已初始化的 `BOPSDK` 实例 `sdk`，将目标 BID 填入 `BOPAccountGetBalanceRequest` 后，按手册调用 `sdk.getBOPAccountService().GetAccountBalance(request)`。注意方法首字母大写。此片段未编译验证，Skill 本身不依赖 Java。

## SDK 进阶：操作对象和 nonce
S18

SDK 进阶示例中，`BaseOperation` 是操作基类。激活、元数据、合约创建、合约调用和星火令转账分别对应 `AccountActivateOperation`、`AccountSetMetadataOperation`、`ContractCreateOperation`、`ContractInvokeOperation` 和 `GasSendOperation`。SDK 列出的权限修改操作不受 Skill 支持，混合交易也不例外。

SDK 随机 nonce 和递增 nonce 有什么区别？按 S18，SDK 默认递增，适合要求顺序执行的交易；随机模式要求在规定区块高度范围内不重复。Skill 的受控流程按账户状态准备递增 nonce，不用随机值绕开未决交易。

## Node.js SDK 安装与初始化
S12

在独立接入项目中用 `npm i @caict/bop-typescript-sdk -S` 安装。S12 安装页推荐 Node.js 18.20.4，先核对所选 SDK 版本的 `engines`。Astron Skill 自身使用 Node.js 22，不要为运行 Skill 降级或给它加装 SDK。用用户确认的项目配置执行 `const provider = new ProviderByBop(new BopInterface(config))`，调用 `await provider.chain.getChainInfo()` 核对链信息，不要用发送交易测试连接。

## 查询账户基础信息
S17

查询账户基础信息用 `getAccountBase`，只接受必填的 `address` 和可选的 `domainid`。S17 示例只列出 `bop read` 的路由和参数，使用时替换账户 BID。指定历史高度请改用 `getAccount`。

`{"route":"getAccountBase","params":{"address":"账户BID"}}`

响应节选：`{"error_code":0,"result":{"address":"账户BID","balance":100000000,"nonce":7}}`。核对地址后，余额为 1 星火令。`metadatas_hash` 是摘要，不能从中直接读取键值；交易准备仍以 `getAccount` 为准。

## 按键查询账户元数据
S17

按键查询账户元数据用 `getAccountMetaData`，传 `address` 和可选的 `key`、`domainid`。例如查询 `label` 时，读取 `result.label.value`，不是 `result.value`。

`{"route":"getAccountMetaData","params":{"address":"账户BID","key":"label"}}`

响应节选：`{"error_code":0,"result":{"label":{"key":"label","value":"demo","version":1}}}`。核对键名和返回的删除标记 `delete_flag`。手册字段表将 `version` 标为字符串，示例为数字，按实际响应保留精度。缺少 `result` 时报告未返回结果，不能断言键已删除或版本为零。

## 如何查询历史账户状态
S13

查询历史账户状态时，用 `getAccount` 的 `height` 指定区块高度，查看当时的余额或元数据。以下三例依据 S13，仅展示 `bop read` 的 `route` 和 `params`，凭据按[接入说明](bop.md)另行提供。示例高度为 12345，账户 BID 换成目标地址。

`{"route":"getAccount","params":{"address":"账户BID","height":"12345"}}`

可选 `key` 用于指定元数据键。先核对业务码和 `result.address`，`result.balance` 单位为 10^-8 星火令。历史余额和 nonce 不能用于判断当前余额是否足够或准备下一笔交易。

## 如何查询区块出块人和验证者
S13

用 `getLedger` 的 `seq` 指定区块高度。按 S13，查询出块人传 `with_leader=true`，查询验证者列表传 `with_validator=true`，两项默认均为 false。

`{"route":"getLedger","params":{"seq":"12345","with_leader":true,"with_validator":true}}`

查询成功后核对 `result.header.seq` 与请求高度一致，再看 `result.leader` 和 `result.validators`。没有返回列表不等于没有验证者。

## 如何按区块高度分页查询交易
S13

按区块高度分页查询交易时，用 `getTransactionHistory` 的 `ledger_seq` 指定高度。按 S13，`start` 是从 0 开始的记录偏移量，`limit` 默认 10 条。每页 10 条时第二页如下，不要传 `page=2`。

`{"route":"getTransactionHistory","params":{"ledger_seq":"12345","start":"10","limit":"10"}}`

`result.total_count` 是总条数，`result.transactions` 是本页记录。查某一笔时改用原交易 `hash`，核对匹配记录自身的 `error_code` 和 `ledger_seq`；一页里没找到不代表交易失败。

## 按 BID 查询交易列表
S14

按 BID 查询交易列表用 `query`，`page` 从 1 开始，`page_size` 是每页条数。指定 `bid` 或 `tx_id` 时必须传 `tx_type`，0 表示基础交易，1 表示增强交易。以下 S14 查询示例仅展示 `bop read` 的路由和参数，替换示例 BID 或哈希后使用。

`{"route":"query","params":{"bid":"账户BID","tx_type":0,"page":1,"page_size":10}}`

## 交易缓存池怎么查
S14

查询交易缓存池用 `getTransactionCache`，`pool_type` 必填：0 查平台缓存，1 查底层链缓存，两者都通过开放平台查询。`address` 筛选源地址，`limit` 默认 100，范围 1 到 1000。按原哈希核对 `result.transactions`；找到只表示查询时仍在池中。

`{"route":"getTransactionCache","params":{"pool_type":0,"hash":"原交易哈希"}}`

## 查询交易池总条数
S14

查询交易池总条数用 `getTxCacheSize`，不带参数。`queue_size` 为 0 不能证明某笔交易已上链或被丢弃。

`{"route":"getTxCacheSize","params":{}}`

## 如何查询丢弃交易
S14

查询丢弃交易用 `discarded`，按原哈希查 `result.transaction_bases`，默认第 1 页、每页 10 条。缺少 `result` 不等于没有丢弃记录。缓存和丢弃列表都没查到时，保留原记录，用 `getTransactionHistory` 核对；本机提交用 `bop local-status`，不要重发。

`{"route":"discarded","params":{"hash":"原交易哈希","page":1,"page_size":10}}`

## 交易费用评估与实际扣费
S14

交易费用评估用 `bop prepare`，不是 `bop read`。`testTransaction` 返回的 `result.txs` 中，`actual_fee` 是本次评估的费用，`gas` 是评估消耗量，不是链上实际扣费凭证。Skill 只评估受检交易的 JSON 投影。估费超过 `fee_limit` 时停止，不能自动提高手续费上限；改变上限须重新准备并确认。

## callContract 查询结果怎么看
S12

`callContract` 查询不会上链。按 S12 基础 API，提供 `contract_address` 和 `input`，Skill 固定 `opt_type=2`。先检查外层 `error_code` 是否为 0，再逐项检查 `result.query_rets` 的 `error` 和 `result`。外层成功不代表每项成功；缺少子结果时不能断言返回值为零。手册中的 `data` 格式由合约决定，JS 示例还可能返回 `value`，解码前核对[合约示例](contracts.md)。`trace` 是请求 ID，不是交易哈希。

## Remix 星火插件常见问题
S12

Remix 支持哪些浏览器？S12 插件常见问题列出 Firefox、Chrome 和 Brave；Safari 和 Edge 未经该手册验证，不能据此判定不支持。

Remix 支持哪些 Solidity 版本？插件手册列出 0.4.26 和 0.8.21。Skill 的 `bop contract-compile` 固定使用 0.8.21 预发布编译器，不能据此承诺支持正式版 `^0.8.21`，也不会自动切到 0.4.26。

Remix 部署 JS 合约没有初始化参数怎么填？手册的非 JSI 部署界面要求传 JSON 字符串，无参数时填 `{}`。插件输入框的引号约定不适用于 HTTP 请求体或 CLI 的标准 JSON。

## 合约、事件和工具
S02

Solidity 合约需核对 Astron 的 24 字节地址、专用编译器、ABI、构造参数和事件 Topic。复用 OpenZeppelin 模板时核对星火适配版本、依赖、初始化权限和适用许可，不能仅因源码能编译就判断链上可部署。JavaScript 合约区分初始化、写调用、查询和链内置 API，不能把浏览器或 Node.js 全局对象当作 VM 能力。见[合约开发](contracts.md)。

只读调用使用 `callContract` 的 `opt_type=2`；部署与改变合约状态是写入。用对应网络的浏览器人工核对交易哈希、区块高度和执行结果；浏览器页面不是 API。WSS 可按需订阅区块头、BID 交易、合约 TLOG、丢弃交易。订阅断开可能丢事件，不能靠推送代替链上历史。

## 查哪种标识
S02

| 已知标识 | 先查 | 不要混用 |
| --- | --- | --- |
| 账户 BID | `getAccount`、基础信息或元数据 | 余额、签名权重和[下一笔 nonce](bop.md) 分别核对 |
| 许可申请 requestNo | 许可状态或详情 | 不是存证请求号；不支持自动申请、取消或账户权限修改 |
| 基础交易 hash | `getTransactionHistory`，必要时查交易池或丢弃记录 | 历史暂未查到不能认定失败，保留提交记录 |
| 增强交易 tx_id | `queryByTxId`，按返回进度继续核对原交易 | `query/contractAddress` 要求 hash，不是 tx_id |

## 开放平台错误码：项目与网关
S02

先确定接口类别和返回字段，再查[全局错误码](https://bop-docs.bitfactory.cn/#/cn/apis/result-code/resultCode0.md)、[基础交易状态码](https://bop-docs.bitfactory.cn/#/cn/apis/result-code/resultCode1.md)或[增强交易状态码](https://bop-docs.bitfactory.cn/#/cn/apis/result-code/resultCode2.md)。不要和 HTTP 状态混为一谈。遇到写入超时或 401，查原记录，不自动重新登录并提交。

| 代码 | 核对事项 |
| --- | --- |
| 1013、1015 | 分别为请求的 API 不存在、已停用。核对接口路径、版本和服务状态，不是项目被删除或停用 |
| 1102 | 核对合约白名单及目标地址 |
| 1110 | 交易列表传 bid 或 tx_id 时还需 tx_type |
| 1200、1201 | 分别检查每秒、每日请求限制 |
| 1202 | 资源不足，查询账户的 API 额度，不是星火令余额 |
| 1203、1204 | 分别检查项目删除、停用状态 |
| 1205、1206 | 分别为项目、账户被列入黑名单，查看通知并联系平台核查 |
| 1207、1208 | 分别为请求头缺少 API Secret、API Secret 与项目不匹配。检查所属项目和 `api-secret` 请求头，不回显密钥 |
| 1209 | 项目未开启增强交易；不能自动改走基础写入 |
| 1210 | 项目类型与 API 类型不匹配，核对所选项目及接口 |
| 1211 | 项目没有主网权限，到项目详情查主网申请和审批状态，不切换网络代发 |

## submitTransaction 提交交易的签名字段
S15

`submitTransaction` 的请求体包含 `items`。每项的 `transaction_blob` 是序列化交易，`signatures` 是签名数组，每条包含签名公钥 `public_key` 和签名数据 `sign_data`。不要把估费的 `transaction_json` 当作提交数据，也不要把私钥放进请求体。字段依据 S15，以下状态按 Skill 的单笔流程解释。

Skill 不接收任意 blob 直接代签。使用 `bop prepare` 核对目标、来源、操作、金额和费用上限，逐笔确认后才用 `bop execute`。发送前保存本机记录，只提交一次。详见[执行流程](execution.md)。

## success_count 为 1 是否上链成功
S15

`success_count=1` 不等于上链成功。例如提交回执 `{"success_count":1,"results":[{"error_code":0,"hash":"原交易哈希"}]}`：只有单条结果、哈希匹配本机计算值且没有冲突标志时才记为 `pending`，表示已受理，仍需核对执行结果。

## 提交超时能重发吗
S15

提交超时、401、哈希不符或回执缺失时，按 `indeterminate` 处理。保留本机记录，用原配置、源 BID 和原哈希执行 `bop local-status`，不要重新签名或重发。收到陌生哈希也不能用它替换原哈希。

## 交易已受理为什么执行失败
S15

交易已受理后仍可能执行失败。例如历史查询外层 `error_code=0`，但原哈希唯一匹配的交易是 `{"ledger_seq":12345,"error_code":151}`（仅列关键字段），表示合约执行失败。查询成功只说明查到了记录。`bop local-status` 在核对记录并保存结论后返回 `failed`，交易自身的执行码为 0 才能返回 `ok`。

历史查询码 4、未匹配到原哈希、区块高度为 0 或交易执行码无法识别时，结果仍为 `indeterminate`。多条同哈希记录冲突时停止核对，不挑一条当结论。

## 基础交易错误码
S15

| 代码 | 核对事项 |
| --- | --- |
| 3、4、5 | 分别涉及重复、不存在、超时；先查原哈希及交易池，超时后仍有可能执行 |
| 93 | 签名权重不足，不修改权限绕过限制 |
| 97、98 | 交易缺少操作或超过手册规定的 100 个操作；该上限不代表 Skill 支持任意批量交易 |
| 101、102、106 | 源和目标账户相同、待创建账户已存在、创建账户的初始资产低于要求；核对双方 BID 和目标账户状态 |
| 146 | 交易数据过大，检查操作和附加数据大小；调整内容需要重新确认 |
| 160 | 交易缓存队列插入失败；保留原记录核对，不能据此自动重发 |
| 99、183 | nonce 不符或与缓存交易冲突，先排查同源未决交易 |
| 100、103、111 | 分别为余额不足、账户不存在、费用不足，不通称零余额 |
| 144 | 元数据版本冲突，重新查询当前版本 |
| 151、152、153 | 分别排查合约执行失败、语法和递归深度 |
| 154、155、156 | 分别排查合约产生交易过多、执行超时和目标不是合约 |
| 161 | 手册中的账户转移许可错误。若实际返回，核对目标部署和原交易结果，不忽略错误或自动重发 |
| 184 | 交易限制高度已过，核实最终状态；新交易需要重新准备和授权 |

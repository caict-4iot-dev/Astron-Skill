# 开放平台接入

控制台操作见[项目和资源](bop-guide.md)，开发方式和结果码见[开发排错](bop-developer.md)。受控基础交易已接通逐笔聊天确认执行，见[执行说明](execution.md)。增强写入仍未实现。

更新：2026-12-14。依据 S02 核对路由。单个国际体验网实测链信息、账户、区块、历史交易、普通账户激活、星火令转账、[JS 合约部署和查询](contracts.md)。通过受控执行和原记录核对确认上链，不以估费代替。该项目未传 Secret，不代表其他项目也可省略。

## 连接与鉴权

实际节点、主网/体验网和服务地址由用户确认。没有默认服务地址，不采用资料示例中的北京节点或国内链端点。目标 OpenAPI 基地址可带固定前缀，不能重复拼接。

**主网和体验网都不需要用户传 `chain_id`。** 按 `bop.url` 选网，工具为两网交易使用相同的协议默认值 `0`。`hello.network_id` 是节点的网络信息，钱包的选网编号是另一套参数，都不写入交易。旧配置显式设置了 `network.expectedChainId` 时，仍用它核对 `hello.network_id`，缺失或不符即停止。

公开 API 路径内含 `{apiKey}`，开启 Secret 时在 `api-secret` 请求头传递。API Secret 与钱包私钥不同。不得在对话或日志回显含 Key 的完整 URL。用户明确允许智能体接触秘密后，可使用下列查询与准备 CLI；默认仍拒绝秘密。该授权模式不是秘密隔离终端；远程写入另须逐笔确认并使用 execute。

## 首次检查体验网

用户已确认国际体验网 OpenAPI 基址、查询 BID 和相应项目凭据用途时，可用 `bop probe --allow-agent-secrets --input -`。通过授权管道传入 `{family:"astron-international",environment:"testnet",url,address,credentials:{apiKey,apiSecret?}}`。只接受这些字段；不带 `--config`、`--node`、`--identity` 或 `--output`。有现成的已确认配置时，用下方常规命令核对目标，不用首次检查绕过网络不匹配。

固定依次 GET `hello`、`getLedger` 和 `getAccount`，各最多一次。成功时返回 `ledgerSeq`、账户金额及 `account.nextNonce`；仅在节点提供相应字段时报告 `observedNetworkId`、`hashType`、`nonce` 和布尔 `authTransfer`。`addressMatched` 表示响应是否明确回传匹配的 BID。失败时检查 `failedAt`、HTTP 状态或业务错误码，保留此前观察，不推断余额。例如 `error_code=1207` 表示项目要求 Secret，见[开发排错](bop-developer.md)。

`testnet` 只是目标声明，`networkVerified:false` 表示尚无独立网络核对依据；即使 `ok` 也不保存配置或授权交易。不能把首次返回当作可信基准。

## 首笔交易和后续 nonce

按用户确认的规则（S01），`getAccount` 成功且余额有效，没返回 `result.nonce` 表示该账户尚未发过交易，首笔交易填 `nonce="1"`（`nextNonce="1"`）。已返回时按精确整数加一，例如 `7` 的下一笔是 `"8"`。账户不存在、查询失败、余额无法确定或 nonce 为 `null`、空串、负数时不能套用首笔规则。

链上已关闭 `auth_transfer` 开关。该字段缺失或为 `false` 都不拦截交易，探测结果中的 `authTransfer` 仅供观察。仍须检查签名权重、余额和费用，实际接口返回的业务错误不能忽略。

## 常规查询与准备

均要求 `--config FILE --allow-agent-secrets --input FILE`，也可用 `--input -`。下列字段适用于单部署；[多节点配置](onboarding.md)另选 `--node ID --identity ID` 并在输入顶层加 `credentialRef`。不要在命令参数中拼接秘密，产品不自动创建或保存明文凭据文件。

- `bop read`：`{credentials:{apiKey,apiSecret?},route,params?}`，route 来自 bop routes；params 使用公开 wire 字段。
- `bop account`：`{credentials:{apiKey,apiSecret?},address,domainId?}`，复用精确整数余额检查，明确零余额才提示本人申请。响应若返回 address，必须匹配请求；指定 domainId 且响应返回 domainid 时也必须匹配，否则查询失败，不提示零余额。未返回这些可选身份字段不代表已完成响应身份核验。
- `bop contract-call`：`{credentials:{apiKey,apiSecret?},params}`，固定 opt_type=2，只读调用，不提交交易。
- `bop prepare`：`{credentials:{apiKey,apiSecret?},publicKey,transaction}`，transaction 参照[离线交易](offline.md#未签名交易)。用源账户 `bop account` 的 `data.nextNonce` 填 `transaction.nonce`，工具自动补 `chainId:"0"`，显式非零值拒绝。返回 needs_confirmation、目标、公钥、完整计划、未签名 blob、hash 和费用投影；不签名、不提交、不自动保存计划，也不接受任意 blob。
- `bop local-status`：`{credentials:{apiKey,apiSecret?},sourceAddress,hash}`，仅核对固定状态目录中已有交易记录；完整部署目标匹配后查链上历史。保留 ok/failed/indeterminate 等结论，不将未知结果包装成成功，不签名或重发；已确认最终结果会更新本机记录，需可写的受权限检查目录。

常规只读查询默认直达指定网关的业务接口，不额外请求 `hello`。旧配置指定核对值时先查 `hello`；直接查询 `hello` 只请求一次。交易准备、执行和记录核对仍检查 `hello.hash_type`。没有默认节点或直连兜底。

CLI 过滤请求凭据原文，并遮蔽 `query` 和 `discarded` 返回的 `result.transaction_bases[].api_key`。原始网络异常不输出，失败不自动重试。平台可恶意改写或编码秘密，本地过滤不构成对不可信平台的完整防泄漏保证。

## Solidity 部署地址与合约事件日志

用 `bop contract-receipt` 查询 Solidity 部署地址：传入部署交易的 `hash`，返回合约 BID 和 EVM 地址。查询合约事件日志时传入调用交易哈希、合约 BID 和事件定义。输入和支持范围见[合约回执](contracts.md#solidity-调用和事件日志)。只读，不替代本地交易状态核对。

## 如何判断查询结果

`bop read` 保留平台响应结构。外层 `status:ok` 只表示获得响应，先检查 `data.success` 和 `data.error_code`。以下是一个体验网的观察，不是所有部署的固定格式：

- `getAccountMetaData`、`discarded` 曾返回 `success=true`、`error_code=0` 但省略 `result`。应报告未返回结果，不能补成空列表或数量为零。
- `getTransactionHistory`、`getTransactionCache` 返回 `error_code=4` 表示本次未查到，不证明交易失败或允许重发。`getTxCacheSize` 曾直接返回顶层 `data.queue_size`，没有 `result` 包装；队列大小为零也不是单笔交易结论。
- 先以 `query` 的 `page=1,page_size=1` 取一条 `transaction_bases`，再按其 `hash` 查询 `getTransactionHistory`。核对 `transactions` 中唯一匹配记录的 `ledger_seq`、交易自身的 `error_code` 和 `getLedger` 的 `header.seq`。查询成功不等于交易执行成功。按高度查同一区块时，首条可能是另一笔；核对本机提交必须用原记录的 `bop local-status`。

## 按接口分类

下列子路径均接在明确的基地址后；没有通用任意路径执行入口。

| 类别 | 方法与路径 | 要点 |
| --- | --- | --- |
| 链 | GET `/base/{apiKey}/hello` | `network_id` 仅供观察或核对旧配置，`hash_type` 用于检查交易哈希算法 |
| 账户 | GET `getAccount`、`getAccountBase`、`getAccountMetaData` | `/base/{apiKey}/` 前缀；address 必填，部分支持 domainid、key |
| 区块 | GET `/base/{apiKey}/getLedger` | seq、domainid、with_validator、with_leader |
| 链上交易 | GET `/base/{apiKey}/getTransactionHistory` | hash、ledger_seq、start、limit、domainid |
| 交易列表 | GET `/base/{apiKey}/query` | page/page_size 必填；有 bid/tx_id 时 tx_type 必填 |
| 交易池 | GET `/base/{apiKey}/getTransactionCache`、`getTxCacheSize` | pool_type 为 0 或 1；前者还可传 domainid、limit、hash、address |
| 丢弃交易 | GET `/base/{apiKey}/query/discard` | hash、page、page_size |
| 许可查询 | POST `/permit/{apiKey}/data/query/status`、`data/query/detail` | JSON body 为 requestNo，不是 address；不开放申请/取消许可 |
| 合约只读 | POST `/base/{apiKey}/callContract` | contract_address、input；强制 opt_type=2，不会提交上链 |
| 费用评估 | POST `/base/{apiKey}/testTransaction` | 通过 bop prepare 使用受检完整计划；只评估文档 JSON 投影，不是完整 blob 或 VM 模拟 |
| 基础提交 | POST `/base/{apiKey}/submitTransaction` | 已签交易 blob、公钥和签名；必须先解码审查，不接受未知 blob |
| 增强部署 | POST `/enhance/{apiKey}/account/create/contract`、`account/asyn/create/contract` | 同步/异步；需验证增强服务身份和项目开关 |
| 增强调用 | POST `/enhance/{apiKey}/tx/invoke/contract`、`tx/asyn/invoke/contract` | 写入，不是只读查询；当前未开放 |
| 增强结果 | GET `/enhance/{apiKey}/tx/queryByTxId` | 参数 tx_id；返回受理/处理状态不等于最终成功 |
| 合约地址 | GET `/enhance/{apiKey}/tx/query/contractAddress` | 参数 hash，不是 tx_id |
| 订阅 | 已确认的 WSS 完整地址 | 区块头、指定 BID 交易、TLOG、丢弃交易；不从 hello 端口自行推断 |

`bop routes` 返回只读 HTTP 适配层清单，不是所有能力的完成清单。基础交易准备、逐笔确认后的 Keystore 签名提交、固定记录状态核对及四类有界订阅已开放 CLI。增强写入未实现。账户权限修改明确不支持，不能通过批量操作或通用签名开放。

## 基础交易实现边界

准备、签名前和签名后均复查源账户、主密钥权重、余额、nonce 和高度。若 `nextNonce` 与计划不符，停止并重新准备、确认，不替换已确认的 nonce。支持的交易类型见 [离线交易](offline.md)。仅支持单一源账户主密钥、主域 0 和经验证的 SHA-256 哈希配置；不支持自定义签名人、操作阈值或元数据删除的费用投影。余额必须覆盖所有转出及完整费用上限，不能只看估算费用。

签名回调和测试确认不代表人类授权；内部确认只接受布尔 true，不将字符串或对象视为同意。execute CLI 另要求 confirmed:true 和受检计划摘要，宿主负责如实展示并传达本笔聊天确认，真实宿主授权行为尚未验收。记录仅保存网络、源地址、交易哈希、时间和状态，不保存合约输入、业务正文、密钥或原始 HTTP。

executeLocal/statusLocal 使用用户状态目录下的 astron-skill/bop，检查目录及记录权限。同一源 BID 存在未决记录时，切换网关也不能再次提交。只能通过原部署名称和原 URL 核对记录；旧记录中非零的网络编号由程序从记录取出，与 `hello.network_id` 比对。Windows ACL 已本机测试，Linux/macOS 待实机验证。旧 execute/status 任意路径接口保留，不提供跨任意目录防重放保证，也未开放 CLI。记录使用文件同步及原子替换，不宣称已验证断电恢复。

网关 URL 绑定在本机确认摘要和记录中，不在签名 blob 内，不能依赖签名本身区分主网和体验网。费用评估采用文档中的操作编号与 snake_case 字段。评估通过不证明合约可运行、业务安全或部署成功。HTTP 受理只返回 pending；异常/缺失回执保持 indeterminate，不自动重发。最终状态需要匹配哈希的链上历史和有效区块记录。

execute CLI 通过 executeKeystoreLocal 将固定目录 Keystore 接入上述流程：入口先固定受检计划与公开身份，确认通过后才读取对应加密文件，按相同计划解密验身并签名；取消不读取 Keystore。口令错误或所选文件缺失在发送前停止，不创建提交记录；不会返回签名或私钥，也不接受任意 Keystore 路径。回调仍不是人类授权证明；释放局部口令引用不保证运行时内存擦除。

## 订阅实现边界

内部支持区块头（1）、指定 BID 交易（2）、合约 TLOG（3）和丢弃交易（4）。2/3/4 各接受 1～100 个有效 BID，同类请求不得重复。只连接用户配置的完整 WSS 地址，不猜端口或嵌入秘密；目标环境的 WS 鉴权方式尚未联调。

CLI `bop watch --config FILE --input FILE` 输入 `{requests,durationMs,maxEvents}`，不接受凭据或 --allow-agent-secrets。例如 `{"requests":[{"type":1}],"durationMs":10000,"maxEvents":10}`。持续时间必填，范围 1～60000 毫秒（包含建连时间）；事件上限必填，范围 1～100。请求沿用上述类型结构。仅使用显式 subscriptionUrl，不访问 HTTP hello。仅类型 1 检查区块头 `chain_id` 是否为协议值 `0`，不能据此判断主网或体验网。需要鉴权的部署不在此入口已验证范围内，不将秘密嵌入 URL 绕过。

结束时一次返回 JSON，保留大整数。单帧最多 1 MiB，累计事件 JSON 最多 1 MiB；超过累计上限的当前事件不返回。达到 duration/max-events/byte-limit 时停止并关闭连接，外层 ok 仅表示本机采集结束，包含 stopReason，complete 和 finalStateVerified 始终为 false。断线、协议或连接异常返回 indeterminate 并保留此前已接收事件，不自动重连、补齐遗漏或写入交易记录。该上限不保证 WebSocket 库接收帧之前的内存使用，也不构成网络端点可信性证明。

连接超时 15 秒，每 5 秒发送心跳，10 秒未收到 pong 则停止。取消、错误、异常帧或断线会清理连接，不自动重连。整数无损解析；事件不是完整无遗漏的账本，也不是已提交交易的最终核对结果。

## 余额示例

`getAccount` 成功返回 `error_code=0` 后，读取 `result.balance`。例如原始字符串 `"100000001"` 表示 `"1.00000001"` 星火令。余额应作为整数/十进制字符串保存。仅当返回的 `result.address` 匹配所查 BID 时，缺失的 `balance` 按零处理。失败、账户不存在、显式 `null`、空串或负数都不是零余额。有效零余额提示用户到自己配置的开放平台申请星火令。

写入前检查余额足以覆盖转出金额与费用，以及账户状态、签名权重、nonce 和目标网络。Gas 转移、账户激活、元数据和合约写入是不同交易意图，不能只用“允许提交交易”一次性授权全部内容。

## 状态解释

基础 API 与增强 API 使用各自的业务状态，不能混用数值含义。交易哈希仅是查询标识。超时后保留记录，查询链上历史、增强结果或丢弃池，不能自动重新构建并签名。只读查询不要求钱包私钥，不因余额零而停止。

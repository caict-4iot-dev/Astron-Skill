# 首次接入、切换节点与身份

S01，本 Skill 的输入约定，不是平台接口。先问用户要做什么。只问知识、计算哈希、离线编译、检查凭证时，不收集节点或登录信息。已有配置先列出可选项，只补本次任务缺的字段。下列中文模板给人填写，CLI 读取的是[非秘密 JSON 示例](profiles.example.json)的结构，不直接解析自由文本。

## 如何切换节点和身份

切换节点和身份时，每次用 `--node 节点代号 --identity 身份代号` 明确选择，先用 `config list` 找到对应项，再用 `config check` 核对。没有默认节点，不记住上次选择，不自动回退主网、体验网或其他账户。仅订阅 `bop watch` 时只选节点。

## 怎么连接节点

连接节点时先确认网络、平台和身份。节点地址由用户在使用时提供，或来自用户已确认的本机配置。例如“用测试网的 app-a 查本账户余额”：已有唯一匹配配置就核对目标与 BID，不再询问全部地址。若只提供城市名，先确认这是国际 Astron 部署、哪个网络、需要哪个平台；没有已确认的地址就补问。不能根据城市、网页域名、旧会话或文档示例猜接口，也不接国内链。

```powershell
node scripts/astron.mjs config list --config references/profiles.example.json
node scripts/astron.mjs config check --config references/profiles.example.json --node demo-test --identity app-a
node scripts/astron.mjs config check --config references/profiles.example.json --node demo-main --identity proof-b
```

示例仅供离线检查，`.invalid` 地址不能用于联调。`list` 只列代号、环境和角色；`check` 可单查节点或再选一个身份。`networkConnected:false` 表示没联网，`remoteCliEnabled` 只说明有无该角色的远程命令，不证明已认证、获批、有额度或端点可信。

## 第一次：只填需要的平台

```text
任务：
国际 Astron 节点名称 / 本地代号：
环境：主网 mainnet 或体验网 testnet
平台：开放平台 / 可信存证 / 数字身份
该环境已确认的服务地址（按下表）：
身份代号 / 角色（按下方模板）：
是否允许把上述非秘密信息保存在指定的本机位置：
```

同一城市不同网络分别建 `nodes[]` 项，`id` 全局唯一，`environment` 标记环境。`config.network.family` 固定为 `astron-international`，`name` 写已确认的部署名称。按所选节点的服务 URL 访问，不需要填写 `network_id` 或 `chain_id`。保留 HTTPS 基址固定路径，不加用户名、密钥、查询串、片段或具体业务路由。名称和环境标签不能证明远端身份。

| 选择的平台 | 要填入该节点 `config` 的非秘密信息 |
| --- | --- |
| 开放平台 `bop` | `url` 是该网络 OpenAPI 基址，不是开发者网站。可选 `applicationUrl` 为控制台；需要订阅时另填完整 `subscriptionUrl`（WSS），不推断端口 |
| 可信存证 `evidence` | `url` 是核验接口基址，不是用户端或管理端。`contract` 需确认版本、头名、摘要规则和文件名限制，见下文 |
| 数字身份 `did` | 按部署确认 `platformUrl`、`credentialUrl`，`routeMode` 选 `standard` 或 `issuer-portal`。没有独立吊销地址时可省略 `revocationUrl`，不推断共用地址或吊销状态。仅有治理或发证网页不能推断服务地址。未确认时只做本地检查 |

存证现有兼容配置为 `version: demo-20260908`、`tokenHeader: accessToken`、`hash: sha256`。已确认的部署填 `confirmed:true` 和确认的 `fileNameMax`（40 或 80）。未确认时只有用户明确同意试测才能按示例使用 `confirmed:false`、`trial:true` 和 40；环境是测试网不等于同意试测，试测也可能消耗资源。

## 第二步：按角色填身份和本次任务

身份放在该节点的 `identities[]`，每个对象用 `id` 和 `role`。同一节点内身份代号唯一，跨节点可以同名。代号和凭据标签使用 1 至 40 个字母、汉字、数字、下划线或短横线，区分大小写。`bid` 为账户标识；有 Astron 编码 `publicKey` 时可推导 BID，两者都填必须一致。角色是本机选择，不授予任何平台权限。

### 开放平台开发者 developer

首次仅检查国际体验网时，确认 OpenAPI 基址、BID 和项目凭据用途即可。按[首次检查体验网](bop.md#首次检查体验网)调用 `bop probe`。这是一次性观察，不自动生成或更新节点表。常规查询和交易准备同样不要求用户提供编号。

```text
身份代号：          项目凭据标签 credentialRef：
目的：查余额 / 查区块或交易 / 合约只读 / 准备基础交易
查询对象：BID、区块高度、交易哈希或合约地址及参数（按任务选填）
本账户 BID 或公钥：
写入另填：签名公钥、操作内容、目标、金额、完整费用上限及交易参数
```

查余额用 `bop account`，省略目标 `address` 时采用所选身份 BID，明确指定可查其他账户。只读不需要钱包私钥，也不用填写 `chain_id`，按用户提供的 `bop.url` 选网。`bop prepare` 要求在身份中配置公钥，自动带入公钥和交易源地址；`local-status` 绑定源 BID。执行必须有对应的本机加密 Keystore。金额、nonce、高度和域等见[离线交易](offline.md)，不要把查询目标当签名账户。

### 可信存证用户 evidence

```text
身份代号：          存证凭据标签 credentialRef：
目的：查余量 / 提交存证 / 查进度 / 比对文件 / 下载证书
提交：上报 BID 或其公钥、原文件路径、拟公开的文件名
查询或核验：已有请求号、操作号、文件哈希或原文件路径（按任务选填）
下载：请求号、语言 cn 或 en、新输出路径
```

查余量无需 BID。`evidence prepare` 需要身份中有 BID 或公钥，可只传本次的 `file` 和可选 `fileName`，不需要登录；执行才需要存证 API 凭据。无需钱包私钥。明确区分文件哈希、交易哈希、`operationId` 和 `requestNo`，详见[可信存证](evidence.md)。

### 数字身份：三个角色

```text
发证方 issuer：身份代号、机构 BID 或公钥、目标模板或申请编号、拟办理事项
持证方 holder：身份代号、持证 BID 或公钥、目标发证方、模板及版本、拟申请事项
验证方 verifier：身份代号、核验目的、必要披露范围；本机检查另给凭证路径
```

只有代号、角色和可选公开 BID 或公钥进入身份配置。申请材料、凭证文件、审批状态和业务编号不存入节点表。数字身份角色仅可配置检查；不开放远程登录、申请、签发或吊销。发证方是否获批需平台证明；新生成的持证身份不自动获得凭证。

本机 `did inspect` 只传 `file`，`did signature` 还需待核实的**发证方公钥**，不是持证方或验证方公钥。二者都不带节点选择参数，不证明凭证当前有效，见[凭证边界](did.md)。

## 第三步：核对后再调用

1. 先复述节点、环境、平台、角色、身份及操作目标。不默认保存用户配置；需复用时，经同意把非秘密配置保存在发布目录之外。原有[单部署配置](../config.example.json)仍可用，不加选择参数和 `credentialRef`。多节点文件中只保留实际使用的平台和身份。
2. `developer` 和 `evidence` 每个身份各设一个全表唯一的 `credentialRef`，例如 `demo-test-proof`。它是公开标签，**不是密钥、文件路径或秘密读取器**。不要放入真实 API Key、Secret、私钥、口令或 Token。标签匹配不能证明实际凭据归属。
3. 多节点的凭据命令在原输入顶层增加 `credentialRef`，与 `credentials` 同级。例如查存证余量的输入形状是 `{route:"balance",credentialRef:"demo-test-proof",credentials:{apiKey,apiSecret}}`。BOP 的 `apiSecret` 按项目设置提供。实际值只走用户明确授权的现有输入渠道和 `--allow-agent-secrets`，不传入命令行、不新建明文中转文件、不回显。不得扫描其他文件寻找凭据。
4. 缺字段时按 `needs_input` 或提示路径补问，不猜地址或自动替换密钥。写入另按[逐笔确认](execution.md)执行；更换节点、身份或计划要重新核对。原提交结果不明时保留原记录，只查状态，不能切换配置重发。

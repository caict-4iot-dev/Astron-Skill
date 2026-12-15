# 钱包插件、发证和校验 SDK 的分工

S05 客户端插件 SDK 使用手册、发证方及凭证校验 Java SDK 使用手册。以下方法是公开接入说明，不是可调用的 Skill 命令或可据此拼接的 HTTP 路由。TypeScript SDK 的隔离适配和本地检查另见 [DID](did.md)。

## 客户端插件：登录和出示

浏览器页面通过 `window.astron` 调用 `signAuth`，输入十六进制 `randomCode`，用户在钱包确认后取得 `publicKey`、`signData`、`bid` 和挑战值。手册中 code 0 为成功，1 为取消；用户取消不表示凭证无效。登录签名不能替代业务签发授权。

`getVP` 的 `ctid` 是模板 ID，`vpList` 是按模板挑选的披露字段键，`address` 是本次出示的钱包地址。验证方应只请求必要字段，持证人核对接收方及出示范围再授权。保留完整 VP，包括请求 JWS、凭证及 proof；不能只截取解析后的字段验真。不要假定 `ctid` 与 `templateBid` 跨版本相同。

手册展示选择性披露，但 `parseType`、`format` 口径有差异，未足以确认独立 challenge、audience 和防重放规则。不能据此宣称是零知识证明、标准 SD-JWT 或当前提交者已获业务授权。

## 交易和消息并非登录

`sendTransaction` 涉及 from、to、nonce、amount、gasFee、data、chainId，钱包确认后可签名并广播；返回哈希仍待核对。这里的 `chainId` 用于钱包选网，不能照搬到 BOP 交易的 `chain_id`。`signMessage` 对消息签名，需核实原始字节、字符编码和算法。二者都不能用来绕过交易检查或签署未知内容。Skill 不开放通用签名。

## Java SDK：授权与查询

部署方需要说明 `authServerUrl`、`serverUrl` 和 `blockChainUrl` 对应的授权、凭证及链服务，不能把门户网址当成全部服务或自行直连底层链。`bidAuthRandom` 用 BID 取得 `randomStr`，经授权签名后通过 `bidAuthToken` 交回 randomStr、signBlob、publicKey，读取 accessToken 和按秒计的 expiresIn。SDK 的 tokenMap 不是 HTTP 头规范，不能照搬存证鉴权。

`templateList` 按发证方、审核状态和分页查询模板，手册模板审核状态 0 待审、1 通过、2 拒绝。`credentialList` 查凭证申请。`templateBid` 标识模板，`applyNo` 标识申请，`credentialBid` 标识具体凭证；不能共用模板审核枚举解释申请、生效、吊销状态。

## Java SDK：审核签发与吊销

`issueAuditBlob` 关联 applyNo、status、reason、alg，返回 payload、payloadId 和 bcTxBlob。审核链路有业务内容与交易两处签名；`issueAuditSubmit` 对应 signPayload、payloadId、signBcTxBlob、publicKey。缺少申请归属、发证机构关联、编码规则或待签内容解码时必须停止，不能仅凭服务返回数据签名。

`credentialRevocationBlob` 以 credentialBid、remark 构建，返回 txHash、blobId、blob；`credentialRevocationSubmit` 对应 blobId、signBlob、publicKey。构建出的 txHash 不是成功回执。签发和吊销都要分别核对链上结果与业务状态；未确认的状态和拒绝字段不能猜测。

## Java SDK：验证方看什么

`verify(String vp)` 用于核验钱包出示的 VP，成功范围限于实际核验、披露的内容。`jwsParse` 只解析，不证明有效。核验可能需要公钥授权和吊销服务，不能承诺全离线。

| 手册代码 | 如何处理 |
| --- | --- |
| 0 | 核对实际返回、验证对象和范围，不扩大为其他授权 |
| 100115、100116 | 分别检查验证方是否匹配、凭证是否过期 |
| 100118、100119 | 分别为发证方签名、哈希核验失败，不能泛称身份造假 |
| 100120、100121、500 | 公钥查询失败、吊销查询网络异常、系统异常：暂时无法核验 |
| 110011、110012 | 服务地址或授权地址缺失，先核对部署 |
| 100011、100013 | 未知字段或组装异常，核对 VP 结构及 SDK 版本 |

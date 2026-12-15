# 分布式数字身份服务平台

更新：2026-10-23。依据 S05、S06、S10。以下是公开产品与 SDK 用法层的流程说明，不包含 SDK 内部实现、源码或部署中的固定合约值。离线结构检查和对所给公钥的原始字节验签已开放 CLI；只读适配已做本地验证，尚未开放 DID 远程 CLI。

## 角色

| 角色 | 流程 | 成功边界 |
| --- | --- | --- |
| 持证方 | 选模板、读取字段、申请前检查、确认提交、查询、下载凭证 | applyNo 只说明申请已受理，不是已签发 |
| 发证方 | 创建模板、等待审核；查询申请、核对内容、签发或拒绝；必要时吊销 | templateBid 不代表模板获批，签发提交不等于最终生效，拒绝不等于吊销 |
| 验证方 | 检查格式、签名、发证方信任、有效期与吊销 | 任一远程检查缺失/失败时为无法完成核验，不应直接说造假或已吊销 |

发证方具备私钥是签名条件，不代表服务端已经授予其发证角色或所有模板权限。用户可以明确允许智能体读取任务所需秘密，但这不等于写入授权；DID 远程秘密入口仍未开放，不另写脚本绕过。

## 接入需要什么

目标国际部署的平台/钱包服务地址、凭证服务或门户网关地址、普通/门户路由形态、吊销服务和协议版本。核验依赖的 DDO/TDS/IAM 合约须对应同一国际网络，不硬编码样例值。不要求用户提供国内链或普通直连链入口。

公开钱包客户端插件 SDK、发证/校验 SDK 与 TypeScript SDK 是不同接入面。浏览器钱包授权不等于 Node 本机已具备同样插件能力。接口、签名字节、VC 格式和服务端角色以对应公开手册及匹配部署核实。

## 如何验证凭证是否有效

验证凭证是否有效，需要核实签名、发证方密钥授权与信任、有效期和吊销状态。`did signature` 只对所给公钥验签，不能给出完整有效结论。若要确认当前出示者是持证人，还要验证本次会话的持有证明。

凭证 compact JWS、带 proof.jwt 的展示文件和钱包 VP 不是可以任意互换的格式。解码 JSON/JWS 只做解析，不验证签名或信任。验证一张 VC 不等于验证当前提交者持有对应私钥，也不等于已完成 challenge/audience 防重放。

选择性披露不应未经协议核实就称为标准 SD-JWT 或零知识证明。核验所需服务不可达时，返回“无法完成核验”，不能将其等价为“签名无效”或“已吊销”。不得回退到已排除的跨境凭证远程核验。

## 可用的离线凭证检查
S01

命令：`node scripts/astron.mjs did inspect --input input.json`，输入仅为 `{"file":"用户授权读取的凭证路径"}`，不把凭证正文放入聊天或公共知识。支持不超过 1 MiB 的 UTF-8 compact JWS、含 `proof.jwt` 的展示封装；不接钱包 VP，不访问凭证中出现的 URL，不联网或写文件。

检查三段规范 base64url、无歧义 JSON 和已知 VC 必填结构。展示封装按已有字段比对 `@context`、id、type、issuer.id、issuanceDate、credentialSubject、validBefore、templateId、revocationId、parseType；对象键顺序忽略，数组顺序、值和大整数不得变化。外层缺失的可选字段不推断为相同，其他字段只计未检查数量。返回固定字段名与数量，不回显字段值或自定义字段名。

`status: ok` 表示上述检查完成，不代表凭证有效；`verification: not_performed` 始终保留。未校验签名、算法支持、选择性披露、发证方信任、有效期、持有人或吊销，未知算法和时间字符串也不能据此获得有效结论。展示不一致返回 `VC_ENVELOPE_MISMATCH`，只说明展示与尚未验签的 payload 不同；格式错误返回 `VC_FORMAT`，不输出原始内容。结构检查不能代替完整核验。

## 对所给公钥的离线验签
S01

命令：`node scripts/astron.mjs did signature --input input.json`，输入为 `{"file":"用户授权读取的凭证路径","publicKey":"Astron 编码公钥"}`。只接受这两个字段，不需要私钥或口令。沿用上述文件大小、UTF-8、结构和展示一致性检查，不联网、取远程密钥或写文件，不回显凭证值、公钥、路径或自定义字段名。

仅支持显式 `alg: ED25519` 或 `alg: SM2`，必须与所给公钥的算法一致。头部只允许 alg 和可选非空字符串 typ、kid；kid 仅作元数据，不据此选钥或访问 URL。签名覆盖原始 `header.payload` UTF-8 字节，不能解码 JSON 后重新序列化或舍入数字；第三段按原始签名字节解码，不采用忽略 alg 或 base64url 包裹十六进制文本的兼容回退。

payload 须声明 `VerifiableCredential`。选择性披露、带 parseType 的其他配置、subject 字段的 hash 对象、未知头扩展、VP 和分离 payload 均不在本命令支持范围；不将该局部检查当作选择性披露或钱包持有证明。

| 输出 | 含义 |
| --- | --- |
| status: ok；checks.signatureAgainstProvidedKey: passed | 原始字节的签名与所给公钥匹配，不证明该密钥获发证方授权 |
| VC_SIGNATURE_MISMATCH；signatureAgainstProvidedKey: failed | 签名不匹配所给密钥与字节，不单凭此断言凭证伪造或已吊销 |
| VC_SIGNATURE_ALGORITHM | 声明算法与公钥不一致，未执行验签回退 |
| VC_SIGNATURE_UNSUPPORTED | 格式配置或算法超出当前验签范围，未执行该项检查 |
| VC_SIGNATURE_KEY | 未提供受支持的 Astron 编码公钥，不回显依赖错误 |

通过结构检查后的验签结果始终为 `verification: incomplete`、`conclusion: indeterminate`。issuerKeyBinding、issuerTrust、validity、revocation、holderPossession、disclosure 均为 `not_performed`，没有整体 `verified` 标记。结构/展示检查先失败时保留原有 VC_FORMAT 或 VC_ENVELOPE_MISMATCH，不声称已验签。即使 issuer BID 恰好由所给公钥导出，也未确认 DDO 授权关系。完整核验仍须通过国际部署的密钥授权、信任、时效及吊销等检查。

## 已验证的只读适配

内部 `DidReads` 接受固定查询，不接受通用 post、用户传入会话、路由或写入方法。当前查询名及参数如下；这些不是已经开放的 CLI 子命令。

| 查询 | 必填参数 | 可选参数 |
| --- | --- | --- |
| holder-template | templateId | lang |
| holder-recommended | pageStart、pageSize | 无 |
| holder-credentials | pageStart、pageSize | issuerBid、status（字符串数组） |
| holder-pending | pageStart、pageSize | 无 |
| holder-application-status | applyNo | 无 |
| holder-download | credentialId | 无，不允许覆盖 userBid |
| issuer-applications | pageStart、pageSize | status（1/2/3 数组）、applyNo、userBid |
| issuer-application-detail | applyNo 或 credentialBid 至少一个 | lang |
| issuer-templates | pageStart、pageSize | auditStatus（0/1/2）、templateName |
| issuer-industries | 无 | 无 |
| issuer-categories | 无 | 无 |

分页参数是正安全整数；编号字段不是业务成功证明。每次查询创建独立客户端和会话，仅允许签署本次服务端返回的完整十六进制登录挑战，并验证签名与 BID/公钥/算法一致。普通模式执行挑战、登录、查询；发证方门户模式先进行钱包登录，再用钱包 Token 换门户 Token。门户配置不改变持证方查询的登录方式。

目标、顺序、HTTP 方法和认证头受限；关闭 SDK 自动重认证/请求重放，401 不自动再发。SDK 会话 Token 必须与本次认证响应一致；普通模式核对钱包 Token，门户模式核对门户 Token。查询结果的键和值过滤本次已知钱包/门户 Token 原文，不保证识别编码或改写后的秘密。查询成功或失败后停用内部 signer/fetcher并释放本模块的会话引用，不承诺外部 SDK 对象内存清零，不返回会话或原始异常。下载得到的凭证属于用户业务数据，不收入知识库；下载成功不表示已验签、确认信任/有效期/持有人或吊销状态。

11 类查询和五条门户查询路由已用公开 SDK 1.0.0、合成 ED25519/SM2 身份和 mock HTTP 验证；没有连接真实平台。SDK 通过公开工厂注入，尚未加入本项目依赖：其许可未核清，传递 BOP 依赖仍有精确 Node 18.20.4 的 engines 声明。公开工厂不能直接赋值给最小适配接口；隔离适配已通过公开 parseBidId、parseApplyNo、parseCredentialId 转换品牌类型，并通过严格编译及集成测试，没有用强制类型转换掩盖。隔离验证不等于正式依赖接入或上游已承诺兼容，也不证明角色权限或所有响应字段语义。离线结构检查和验签不依赖该 SDK；原始字节与严格算法规则已另做公开 API 交叉测试，不包含 SDK 的宽松回退。

## 执行前关口

需要完成发布 SDK 的许可与 Node 兼容核实、已授权身份输入接入、写入的人类确认、平台待签内容解码和操作关联验证。平台给出 blob 不等于允许盲签；必须识别与确认的模板/申请/凭证一致，且不含账户权限修改。无法理解的待签交易停止，不以“发证功能需要”绕过。

当前 `did status` 区分“内部只读适配已实现”和“远程 CLI 尚未开放”，并报告这些缺口。知识问答与公开接入指导可用；申请、模板创建、审核签发、拒绝、吊销和完整核验执行尚未实现，不把文档流程写成已完成能力。

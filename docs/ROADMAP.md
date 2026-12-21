# v1.0.0 验证记录与后续工作

## 数字身份专项（v1.0.0 已完成主网实测）

每步先列范围和验收条件，再记录实测结果、阻塞和下一项。内部测试、CLI 开放和真实部署分别验收。

- [x] D01 本机基线：Node 22.23.2 下 did 与 credential 两个测试文件 68/68；did status 确认远程关闭。隔离实验目录缺失，37 项仅为历史证据。
- [x] D02 接入条件：已改为内置零外部 DID SDK 依赖的原生适配器（`src/did-vc.ts`），规避外部 SDK 许可与 Node 18.20.4 传递依赖冲突；由用户按配置提供钱包、凭证、吊销基址及门户模式。
- [x] D03 真实环境只读验收：已在用户指定的国际主网 `issuer-portal` 部署完成普通持证方登录、发证方门户登录与只读查询验收。
- [x] D04 写入共用流程：已通过 `did prepare` / `did execute` / `did local-status` 开放，待签内容与身份/目标逐项绑定，逐笔确认、发送前排他落盘、结果不明只查不重发。
- [x] D05 模板创建与持证方申请：已在目标国际主网完成 `issuer-create-template`、模板审核回查、`holder-apply`（`attributes` JSON 格式）及按原申请号查状态。
- [x] D06 审核签发、下载与拒绝：已在目标国际主网完成 `issuer-issue`、`holder-download`（按 `credentialId` 一次性下载）及 `issuer-reject` 后回查终态。
- [x] D07 完整核验与吊销：已在目标国际主网完成 `did verify`（联动 BOP DDO/TDS/IAM 与实时吊销端点）、`did verify-disclosure`（覆盖 `isSel: 0` 返回 `sel-disclose-ED25519` 场景）、`did verify-presentation`（含防重放）及 `issuer-revoke` 后复验拦截。

### D02 - D07 核对记录

- D07 内部验证方模块与 BOP 链上读取适配器已实现并完成单测（`src/did-verify.ts`、`tests/did-verify.test.mjs` 9/9，不开放远程 CLI，不引入运行时 SDK 依赖）：实现 `verifyDidCredential`（compact JWS 与 `proof.jwt` 信封一致性、基于 DDO 校验发证方公钥授权与严格 ED25519/SM2 验签无宽松回退、基于 IAM `admins` 或 TDS `issuer_<bid>` 核验发证方信任、`issuanceDate`/`validBefore` 时效校验、显式 HTTPS `revocationUrl` fail-closed 吊销查询；选择性披露凭证拒绝走普通校验并要求独立协议）、`verifyHolderPresentation`（独立 `AstronHolderPresentation` 持有证明协议，校验持证方签名绑定、`challenge`/`domain`、时效与 `consumeNonce` 防重放）、`verifySelectiveDisclosureCredential`（独立选择性披露核验，支持 `sel-disclose-ED25519` 内置 SHA-256 与 `sel-disclose-SM2` 注入 `sm3Hash`，校验承诺哈希与 hash-only canonical JSON 严格验签），以及基于现有 `Bop` 的 `createBopIssuerDocumentReader`（`callContract` `queryBid`，识别 `10706` 未命中，其余错误/畸形响应 fail-closed）与 `createBopChainMetadataReader`（`getAccountMetaData` 适配 map/`metadatas`/数组及 `null` 未命中）。主项目全量回归 736/736、`check:dist`、`check:package` 均通过。

- D05 / D06 / D07 隔离全流程编排与自测（项目外 `tmp/astron-did-probe/did-workflow-live.mjs`，组合公开 SDK 1.0.0、项目 `DidReads` / `DidWrites` / `did-verify` / `Bop` 与临时 Keystore）：`--self-test` 已跑通完整闭环（D05：行业/分类查询 -> `issuer-create-template` -> `issuer-templates` 查审 -> `holder-template` -> `holder-apply` -> `holder-application-status` 按原 `applyNo` 查状态；D06：`issuer-applications` -> `issuer-application-detail` -> `issuer-issue` -> `holder-application-status` -> `holder-download`，另测 `issuer-reject` 返回 `indeterminate` / `submitted_unverified` 后回查终态 `status: 3`；D07：吊销前 `verifyDidCredential` 通过 -> `issuer-revoke` 返回 `indeterminate` / `submitted_unverified` -> 吊销后复验拒绝 `VC_REVOKED`，并验证持有证明防重放、选择性披露篡改拦截及 BOP 链上 SM2 验签闭环）。脚本按公钥前缀自动识别 ED25519/SM2，并提供真实部署交互模式（`--live-read`、`--live-write`、`--live-verify`、`--read-record`，均要求显式传入端点、TTY 隐藏口令/凭据输入与写前逐笔 `confirmSubmit` 确认，不设默认节点）。真实部署环境实测仍待在目标节点依次跑通后方可勾选 D03 / D05 / D06 / D07。

- D04 内部写入共用流程已实现并完成单测（`src/did-writes.ts`、`src/keystore.ts` `signKeystoreDidPayload`、`src/keystore-files.ts` `localRecordDirectory('did')`、`tests/did-writes.test.mjs` 20/20，不开放远程 CLI，不引入运行时 SDK 依赖）：覆盖 `holder-apply`、`issuer-create-template`、`issuer-issue`、`issuer-reject`、`issuer-revoke` 5 类动作的 `standard` 与 `issuer-portal` 路径；将登录挑战签名与业务载荷/blob 签名隔离，不复用交易签名；逐笔校验 blob/JWS（含 OMP 十六进制编码 payload）与身份/业务对象绑定后触发 `confirmSubmit` 并在发送前排他落盘（`wx` + 重复 `operationId` 拒绝）；禁用自动重试，发送后异常保留 `indeterminate` 记录，`void` 返回（拒绝/吊销）标为 `submitted_unverified` / `indeterminate` 并要求回查；Token 与远端错误信息均脱敏。真实环境联调待 D05/D06 推进。

- D03 真实部署发证方门户验证（项目外 SDK 1.0.0 + 项目 DidReads + `issuer-live.mjs`，非发布 CLI）：使用已导入发证方 Keystore 在 `routeMode: issuer-portal` 下完成四步登录（`auth/random` -> `auth` -> `/api/omp/sp/user/login` -> 业务接口，均 HTTP 200 / `errorCode: 0`）。实测 `issuer-industries`（20 条）、`issuer-categories`（2 条）、`issuer-templates`（`page` + 空 `list`）、`issuer-applications`（`page` + 空 `dataList`，0 条）均通过。因当前环境暂无模板与申请记录，`issuer-application-detail`、`holder-template` 自动跳过；该两项连同 `holder-application-status`、`holder-download` 待 D05/D06 生成真实记录后闭环核验。

- D03 真实部署部分验证（项目外 SDK 1.0.0 + 项目 DidReads，非发布 CLI）：新建临时 ED25519 持证方完成普通登录。推荐模板、持有凭证、待办申请分别返回空的 recommendList、dataList、applyList 和分页对象。仅覆盖空列表，不证明非空数据关联。待验：模板详情、申请状态、下载、发证方门户登录及全部五项发证方查询。

- 内部下载暂限主体等于登录 BID 的 compact JWS，核对凭证 ID、issueBid 和可选 vc 与载荷的一致性，不代表验签或信任。申请详情只拒绝显式返回的 issuerBid、applyNo、credentialBid 与本次身份或已给编号的冲突，不能证明发证权限。上述限制待部署验证。

- 持证方申请状态：核对原始列表唯一记录及申请号，并与 SDK 归一化的状态、凭证编号及类型比对。若返回 userBid 且与登录身份冲突则拒绝；不据此推断归属，保留 ownership: not_verified。发证方关联和真实部署响应仍待验。

- D03 内部适配已完成：11 类查询发送前对照审核参数快照与 SDK 固定字段检查完整请求体，包括下载用户、待办申请人、发证方和分页；普通登录和门户登录均验证单次挑战、Token 交换、请求顺序、错误脱敏和无自动重试。申请状态、申请详情和下载另有响应关联检查。请求一致或结构匹配不证明真实部署中的申请归属、发证方授权、凭证信任、时效或吊销状态。

- 对照 BID SDK 的 holder、issuer sample 及 vc-platform、vc-crypto：普通登录和发证方门户登录均将 randomStr 原样传给十六进制签名接口。两条 mock 流程用 Node crypto 独立验证 ED25519 请求签名：解码后的字节通过，十六进制文本的 UTF-8 字节不通过。无需重复转码；未验证真实登录。

- 内部只读查询在发送 BID 前审核身份、查询参数和请求地址。审核回调不等于可信终端；挑战仅验证十六进制格式，未确认与交易签名的用途隔离，不接入交易密钥。

- 发证方申请详情已覆盖匹配响应和显式冲突响应：匹配只返回数据并保留“未验证关联、不得据此授权签发或拒绝”的警告；冲突直接失败。该内部边界不等于真实部署中的发证方关联或授权证明。

- npm 复核：DID SDK 1.0.0 自身要求 Node >=20，注册元数据未声明许可；其 BOP 依赖 1.2.0 要求精确 Node 18.20.4。尚未正式接入。
- 单一部署实测：以本机测试持证方公开 BID 请求钱包登录挑战，HTTP 200，errorCode 与 0 匹配，data.randomStr 符合非空整字节十六进制格式。未签名，未登录，不证明已注册或有权限。门户根路径返回 HTML，不能据此确定凭证和吊销 API。
- 测试部署已确认无独立吊销地址，共用凭证服务基址待核实。内部只读配置允许省略或显式共用；公开 SDK 在省略时的行为仍需隔离验证，不允许访问默认节点。
- 已增加独立的本机 DID 挑战签名函数及 Keystore signer 工厂，并在 mock 中跑通普通持证方推荐查询和发证方门户模板查询：仅接受完整十六进制挑战，绑定选定公钥并签后验签；不复用交易签名，不开放 CLI。下一验收点：隔离部署验证持证方推荐模板。不得复用此前挑战或以交易签名代替登录签名。吊销接口另行验证，不阻塞普通只读查询。

## 发布基线

以下为 2026-12-21 的 v1.0.0 验证范围，不是兼容性承诺。按[联调清单](../references/integration.md)核实目标环境，不复用历史授权。Linux/macOS 实机验证、WSS 实网、异常边界专项与 SM2 实网延后至后续版本。

| 范围 | 已有证据 | 尚需验证或实现 |
| --- | --- | --- |
| 安装与安全 | Windows 安装和 ACL 已验证；源码基线 740 项测试通过 | Linux、macOS 权限与安装（延后）；宿主确认和秘密隔离；目标钱包互操作。Keystore 沿用旧 AES-CTR 格式，不能保证元数据完整认证、断电恢复或旧密文安全擦除。 |
| 知识与配置 | 历史问题和合成问题有检索回归；多身份配置有 mock | 独立用户答案评估、多部署联调。检索命中不等于回答正确。 |
| 开放平台 | 一个国际体验网验证过账户激活、转账、原哈希核对、JS 部署写入回查和 Solidity Counter 部署、读写及事件解码；国际主网验证 DDO/TDS/IAM 只读联动 | WSS 仅 mock（延后）；增强写入未开放；其他部署需独立验证。禁止修改账户权限不属于待开发功能。 |
| 存证 | 一个用户指定平台完成合成文件哈希提交、查询、匹配、下载 | 不同类型和大小文件、异常响应与重复提交专项验证（延后）；未独立验证链或证书签名。 |
| 数字身份 | 内置零外部 SDK 原生适配器；已在目标国际主网 `issuer-portal` 部署跑通登录、只读、模板创建、申请、签发、一次性下载、拒绝、吊销、完整核验与选择性披露核验 | `standard` 路由实网、SM2 实网、多部署差异与异常边界（延后）。 |

编译器为预发布版本，不满足正式 `^0.8.21` 要求；`tmp` 覆盖固定为 0.2.7，仅验证过当前 Standard JSON 用法。ABI 包已弃用，发布准备时依赖审计有 4 项低危。评估替代方案时保留协议兼容性测试，详见[依赖说明](../THIRD-PARTY.md)。

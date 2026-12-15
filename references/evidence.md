# 可信存证

更新：2026-10-30。依据 S03、S04；仅可信存证。接口适配须使用已确认 profile 或下述显式试运行模式，不扩展为凭证核验或资产确权。已接通逐笔聊天确认执行，操作前读 [执行说明](execution.md)；已完成一次授权真实平台流程验证，不代表全部部署兼容。

## 业务流程

本地读取文件原始字节计算 SHA-256 → 展示哈希、文件名、上报 BID、目标平台 → 用户确认 → 提交 fileRecord → 保存 requestNo → 查询 stateByRequestNo → 成功后可下载 PDF。提交只传哈希和元数据，不上传原文件正文；文件名和 BID 也属于提交数据。

哈希算完后文件可能改变，计划绑定的是那次读取的字节。文件变化时重新算哈希并重新确认，不能沿用旧摘要声称新文件已经存证。

共用 hashFile 从同一文件句柄读取原始字节，比较读取前后的文件身份、大小、修改时间及实际读取字节数；检测到变化则拒绝返回摘要，成功或失败均关闭句柄。这不是文件系统快照，不能保证识别保留元数据的对抗性修改或读取后替换路径。

execute CLI 通过 executeFileLocal 接受计划和所选本机文件，在确认回调前后分别重新计算 SHA-256；不匹配或文件不可读则在创建提交记录前停止。内部取消不做第二次读取，源路径不加入计划、提交或记录。该入口复用 executeLocal 的权限检查、会话绑定和防重放，不证明人类授权。它不能阻止最后一次读取后其他进程再次修改文件；底层 executeLocal/execute 仍只提交计划摘要，不声称核对当前文件。

## 公开 API
S04

| 方法 | 路径 | 参数 |
| --- | --- | --- |
| POST | `/astron/bid/auth` | apiKey、apiSecret；返回 accessToken；仅在用户明确允许智能体接触秘密后启用凭据 CLI |
| POST | `/astron/api/fileRecord` | fileHash、fileName、address；返回 requestNo |
| POST | `/astron/api/stateByRequestNo` | requestNo |
| POST | `/astron/api/infoByRequestNo` | requestNo |
| POST | `/astron/api/list` | currentPage 1..35536、pageSize 1..100、source 0网页/1API |
| POST | `/astron/api/fileRecordByHash` | fileHash |
| POST | `/astron/api/download/pdf` | requestNo、lang cn/en，默认 en |
| GET | `/astron/api/getBalance` | 平台存证资源余额，不是星火令 |

JSON 响应的 errorCode=0 表示该请求成功，不能替代最终上链状态。存证提交返回 requestNo 后仍是 pending。状态 profile 采用数字 data.state：0 待上链、1 成功、2 失败、3 待处理。若返回不同结构，应停止报告契约差异，不自行切换 status 字段猜测。

## 契约待核实

首次受控联调可显式使用 confirmed=false、trial=true，fileNameMax 固定选择保守的 40；这不是部署兼容性确认。trial 字段进入计划摘要并与当前配置严格绑定，变更后必须重新确认。该模式仍只单次提交、发送前排他落盘，未知状态或响应差异不能自动重提；最终成功判定和证书前置检查不放宽。未显式选择 trial 的未确认 profile 仍拒绝。

单平台和混合配置都可省略 `network.expectedChainId`。平台提交不携带链标识，计划仍绑定国际部署名称、HTTPS 端点和已确认或显式试运行的 profile。若旧配置显式提供链标识，计划和状态记录仍严格核对，不能从原配置删除该字段后继续使用旧记录。省略它不代表验证了底层链。

API PDF 的文件名上限存在 80/40 冲突，状态字段存在 state 数字/status 字符串冲突，列表存在 recordInfos/recordInfo 冲突，余额存在 data.balance/标量冲突。配置中的 demo-20260908 profile 采用 accessToken 请求头、SHA-256 和数字 state，正式使用须明确 confirmed=true 并选择已确认的 fileNameMax；未确认仅限上述显式试运行。该名称不代表所有部署都已验证。详见 [字段与错误码](evidence-api.md) 和 [网页资源与核验](evidence-guide.md)。

## 当前工具与停止条件

CLI `evidence hash` 支持本地算哈希；`evidence prepare` 输入 file/address/可选 fileName，要求 `--config`，可用 `--output` 写入新的非秘密计划文件。只准备，不调用平台。

CLI `operation local-status` 输入 `{operationId}`，从固定用户状态目录读取并校验本机存证记录，不接受任意目录，不需要凭据，也不请求网络。命令返回的外层 ok 只表示读取成功，记录中的 pending/indeterminate 不是最终存证成功。原有 `operation status {file}` 仍用于显式文件检查。

内部 `Evidence.statusLocal(operationId)` 复用权限检查并核对记录的 endpoint/chainId 与当前配置，存在 requestNo 时只调用状态查询；没有 requestNo 时保持 indeterminate，提示按哈希调查，不猜请求号，不提交或重试。查询不覆盖原始提交回执，不把本地记录当平台证明。现可通过 evidence read 的 local-status route 调用。

适配层及 CLI 已实现提交、状态、详情、列表、余额、按哈希查找、文件比对和 PDF 下载，并以 mock 验证。真实平台已验证一次合成文件提交、待处理到 state=1、文件匹配与中文 PDF 下载；平台报告成功及哈希匹配不等于内容真实、权属证明或独立链和证书签名验证。提交须按执行说明取得逐笔确认，不得临时编写带秘密脚本绕过。查询和下载支持下列显式智能体凭据模式，不是秘密隔离终端，也不保证其他部署兼容。

## 查询与下载 CLI

`evidence read --config FILE --allow-agent-secrets --input FILE`（也可 --input -），输入 `{credentials:{apiKey,apiSecret},route,params?}`。[多节点配置](onboarding.md)另选 `--node ID --identity ID` 并在输入顶层加 `credentialRef`。仅用户明确允许智能体接触秘密后使用，不为此新建临时明文秘密文件，不在命令行拼接秘密。

| route | params |
| --- | --- |
| status / info | `{requestNo}` |
| local-status | `{operationId}`，核对固定本机记录部署后查询 |
| lookup | `{fileHash}`，小写 SHA-256 |
| balance | 省略或 `{}`，返回平台存证资源，不解释成星火令 |
| list | `{currentPage,pageSize,source?}`，沿用公开范围限制 |
| verify | `{file,requestNo?}`，本地哈希匹配不等于最终存证成功 |
| certificate | `{requestNo,output,lang?}`，默认 en，不覆盖已有文件 |

每次独立登录，查询或执行后无论成功失败均释放实例的 Token 引用；登录失败清除旧会话，不自动重登或重放。被清除或被更新登录取代的认证请求，即使稍后返回也不能恢复旧会话。内部提交只接受确认回调返回布尔 true，且确认及写记录期间会话发生变化则不发送；相同 Token 文本不表示同一次会话。确认回调仍不证明人类授权，execute CLI 依赖宿主传达逐笔聊天确认并核对计划摘要。JSON 返回过滤凭据和 Token 原文，原始异常不回显；不保证编码后的秘密过滤、运行时内存安全擦除或对下载 PDF 正文进行秘密扫描。下载文件是平台返回的非可信内容，文件头检查不证明其真实性、安全性或法律效力。status/local-status 保留 pending、failed、indeterminate，不统一报告成功。其余外层 ok 只表示操作完成，需阅读 data 中的匹配结果与限制。

提交前先排他创建操作记录并同步文件，回执用同目录临时文件同步后替换，避免直接覆盖截断原记录。CLI 复用 executeLocal，固定使用用户状态目录 astron-skill/evidence 下的 operationId.json，提交前与回执临时文件写入前检查权限；Windows ACL 已本机测试，Linux/macOS 待实机验证。重复执行同一 operationId 只发送一次，不保证不同 operationId 的哈希去重。旧 execute 任意路径接口仍保留，不提供跨任意路径防重放保证，未作为 CLI 开放。文件同步或替换失败不会自动重发；回执保存失败时返回已知 requestNo，原记录保持 indeterminate。已做故障注入验证，不宣称所有文件系统断电均不丢数据。

适配器保存校验后的国际部署配置快照，外部修改原配置不能在确认后切换目标。任何超时、错误或无效响应都不自动重发，保留记录后查询。重复哈希错误 3014 不代表这次提交成功；可查询旧记录。按哈希返回通常没有 requestNo，不能据此构造证书请求号。

证书下载前要求平台状态成功，同时检查 PDF Content-Type 与 `%PDF-` 文件头；JSON 错误不能保存成 PDF。已有输出文件不覆盖。写入、同步或关闭失败返回 CERTIFICATE_FILE，并尽力清理身份仍匹配的本次文件；清理失败或路径已被替换时不保证没有残留，需检查输出或另选新路径，仅恢复下载，不重新存证。不保证断电持久性或阻止同用户进程的路径替换竞争。匹配结果只说明字节哈希一致，不证明内容、权属或跨境合规。

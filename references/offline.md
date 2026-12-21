# Astron 离线工具

### 本机导入已有私钥文件

用户本人在独立终端运行 `node dist/cli.js keystore import-file --input request.json`。请求 JSON 只包含 file（已有私钥文件的绝对路径）和 publicKey（通过可信渠道核对的预期公钥）。不要把私钥或口令写入请求，不要通过聊天或录屏终端操作。源文件仅含单个编码私钥，最多 256 字节，不允许链接；Windows 检查 ACL，Linux/macOS 要求本人所有且权限为 0600。

核对屏幕上的 BID，输入两次新口令（12 至 256 个字符，隐藏输入）。不匹配时拒绝导入，不覆盖已有 Keystore，不删除源文件。成功仅代表本机保存，不代表远程登录或授权。该交互入口仍待各平台实机验证。

更新：2026-10-23。依据 S02 的开发工具和公开包 S06、S08、S09。

命令：`node scripts/astron.mjs offline <子命令> --input <文件>`。输入不包含秘密。

| 子命令 | JSON 输入 | 返回 |
| --- | --- | --- |
| hash | `{"file":"/path/to/file"}` | 原始字节 SHA-256、小写十六进制、字节数 |
| amount | `{"amount":"1.00000001"}` | `units: "100000001"` |
| amount | `{"units":"100000001"}` | `amount: "1.00000001"` |
| encoding | `{"value":"Astron","from":"utf8","to":"hex"}` | 编码转换，支持 utf8/hex/base64 |
| public-key | `{"publicKey":"用户提供的编码公钥"}` | BID、原始公钥；不接收私钥 |
| address | `{"address":"用户提供的BID"}` | 库格式检查，不证明链上存在或有权限 |
| verify | `{"messageHex":"待验消息的十六进制","signature":"十六进制签名","publicKey":"编码公钥"}` | 公钥验签结果，不证明业务授权或链上确认 |
| abi-encode | `{"types":["uint256","string"],"values":["9007199254740993","Astron"]}` | 规范类型及 0x 前缀 ABI 参数数据，不自动附加函数 selector |
| abi-decode | `{"types":["uint256"],"data":"0x后接完整编码"}` | 整数返回字符串；地址返回 24 字节 hex，不推断 DID 身份 |
| abi-ids | `{"name":"transfer","types":["address","uint256"]}` | 规范签名、4 字节 selector、32 字节事件 Topic |
| tx-build | 见下方显式交易计划 | 未签名 blob、完整计划、字节数；networkChecked=false |
| tx-inspect | `{"blob":"无0x的交易hex","expected":{完整交易计划}}` | 逐项检查与原字节回编码一致后返回计划；不签名、不提交 |

金额禁止科学计数法、负数及超过八位小数，禁止先用 JavaScript Number 处理大整数再转字符串。

文件哈希以原始字节为准，不自动变更换行、编码、Unicode 形式、JSON 字段顺序或压缩方式。相同显示内容不保证字节相同。业务 JSON 自定义规范化必须另行明确，不能称为通用标准。

Keystore 已开放下列本机 CLI。秘密命令仅在用户明确允许智能体读取秘密时使用 `--allow-agent-secrets`；不需要单独秘密输入终端，但此模式不提供秘密隔离。输入沿用 `--input`，不得将秘密写在命令行字面量、环境变量、日志或新建的临时明文文件。加密库使用 ED25519/SM2 的公开 API，不自行实现密码算法。

| 命令 | JSON 字段 | 边界 |
| --- | --- | --- |
| keystore create | algorithm（ED25519 或 SM2）、password | 显式秘密授权；生成并保存到固定目录，仅返回公开身份和文件路径 |
| keystore import | privateKey、password | 显式秘密授权；仅支持 Astron 编码私钥，不是任意 Keystore 文件导入；不覆盖已有文件 |
| keystore inspect | publicKey | 不需要秘密授权；检查固定目录加密文件，仅返回公开身份和检查标志 |
| keystore rekey | publicKey、oldPassword、newPassword | 显式秘密授权；解锁核对身份后原位更换加密文件 |

不接收自选保存目录，不回传私钥、口令或加密结构。create/import 返回 activated=false、balanceChecked=false、identityVerified=false；inspect 也不解密验身。rekey 成功的 identityVerified=true 仅证明本机解密身份匹配，不证明链上权限。助记词、秘密导出及通用签名 CLI 未开放；BOP 受控签名提交见 [逐笔确认与执行](execution.md)。

## 内部身份与 Keystore

内部模块已实现 ED25519/SM2 身份创建、编码私钥导入为加密 Keystore、改密、加密文件保存/恢复和受检交易签名；仅以合成密钥测试。上述 CLI 复用既有实现但不输出加密结构；`activated=false`、`balanceChecked=false` 不代表链上状态已查询。没有秘密导出、助记词恢复或通用消息盲签入口；不能用临时脚本绕过未开放的签名和提交保护。

仅支持公开包的 legacy Keystore 字段：address（可省略）、aesctr_iv、cypher_text、scrypt_params、version。IV 为 16 字节、salt 为 32 字节，scrypt 仅 N=16384/32768/65536、r=8、p=1；默认使用上游 N=16384。version 只是该 legacy 格式的标签，不据此把 version=3 误当 Ethereum V3。带 crypto/Crypto 的 V3、未知字段及未支持的参数拒绝。

解锁必须显式提供预期公钥，并核对派生 BID、文件 address（如有）和解密后的公钥。插件钱包省略 address 时，使用预期公钥推导的地址交由 SDK 核对，不从不可信文件推断身份。签名先按完整计划检查交易字节，再核对源账户与所选主密钥；权限修改、未支持 blob 或内容不一致不能签名。

legacy 格式使用 AES-CTR，没有保护全部密文及元数据的认证 MAC。错误口令和已测试的 IV/salt/密文变化会被身份检查拒绝，但这不构成完整篡改检测保证；version 等标签变化也不能当作已经认证。JavaScript 字符串引用释放不是内存清零。目标钱包互操作和写入确认尚未验证。

### 加密文件保存与恢复

内部 `KeystoreFiles` 的 save/load 仅处理上述受限加密格式，不接收口令或明文私钥；rekey 在内存中接收旧/新口令并调用已有解锁改密逻辑，不接收明文私钥。按调用时选定的编码公钥计算文件名，实例创建时固定目录；读取/保存必须显式提供预期公钥。save/load 返回 `identityVerified=false`：这一步仅检查格式及公开身份字段，真正解密验身仍须解锁；rekey 成功才返回 `identityVerified=true`，不证明链上身份或权限。插件格式缺少 address 时由预期公钥补入，不把补入当作身份证明。

| 系统 | Keystore 所在目录 |
| --- | --- |
| Windows | `%LOCALAPPDATA%/astron-skill/keystores`；无该变量时用用户主目录下的 `AppData/Local` |
| Linux | `$XDG_STATE_HOME/astron-skill/keystores`；无该变量时用 `~/.local/state` |
| macOS | `~/Library/Application Support/astron-skill/keystores` |

目录基路径必须是绝对路径。不覆盖已有文件，包括并发保存。内部文件改密使用排他锁，解锁并核对所选公钥后写入新的受权限检查加密临时文件，同步/关闭后再替换原文件；替换前复查原文件身份及时间/大小。错误口令、并发修改、写入/同步/关闭/替换失败不安装新密文，错误不回显秘密。遗留锁须人工检查，不自动删除恢复；改密不会安全擦除旧密文，不承诺抵御所有同用户路径替换竞争或断电。读取限制为 4096 字节、严格 UTF-8/JSON，拒绝重复键、未知字段、地址不符、符号链接和多硬链接文件。Linux/macOS 检查本用户所有权及目录 0700/文件 0600；Windows 使用系统 PowerShell 检查实际 ACL，不能使用时拒绝，不退回 POSIX mode。已有不安全目录拒绝使用，不擅自改权限。Windows 已有专项测试，Linux/macOS 分支仍待对应系统验证。

文件同步后才返回保存成功；失败时尝试清理本次创建的文件，不删除或覆盖原文件。未验证所有文件系统的突然断电行为，也不承诺抵御同用户恶意进程、管理员或所有并发路径替换攻击。BOP 与存证 execute CLI 复用固定目录权限检查，旧任意路径内部适配未移除但不开放 CLI。Keystore CLI 不提供单独交易签名，签名仅通过逐笔确认后的 BOP 受控执行；真实宿主授权行为尚未验收。

## ABI 范围

固定使用 Astron 的 `@bifproject/ethereumjs-abi@1.0.0`，不是通用 Ethereum 20 字节地址编码。当前支持标量 address、bool、string、bytes、bytes1..32、int/uint8..256；int/uint 自动规范化为 256 位。整数只能用十进制字符串，bytes 用 0x 前缀 hex，解码后重新编码逐字节比较，拒绝错误填充、偏移或多余尾部。

address 当前仅支持有效 ED25519 `did:bid:ef...` 或 24 字节 `0x6566...`。支持静态元素的一维数组，如 `uint256[]`、`bool[2]`、`bytes32[]`，每个最多 1024 项，固定长度必须完全匹配。拒绝 SM2 地址、20 字节地址、string/动态 bytes 数组、多维数组、tuple、fixed。总数据限制 1 MiB、类型最多 128 个。上游包已弃用，依赖风险见 README。

- `offline abi-encode` 示例：`{"types":["uint[]","bool[2]"],"values":[["1","2"],[true,false]]}`。
- `offline abi-call {name,types,values}` 返回规范化签名和带 0x 的选择器加参数，不联网、不提交。
- `offline abi-event {name,types,indexed,topics,data}` 解码非匿名 Solidity 事件。按声明顺序提供每个参数的 indexed 布尔值，topics 包含签名和至多三个索引字，data 只含非索引参数。索引数组、string、bytes 只返回 `indexedHash`，无法从哈希还原原文。见[合约示例](contracts.md)。

## 未签名交易

使用公开协议包 `@caict/bif-protocol@1.0.2` 和 `google-protobuf@3.21.4`。在独立 reader/writer 实例中以十进制字符串读写 int64，不修改第三方源码或全局原型。以下为主域交易输入示例；BID 必须替换为有效地址：

```json
{
  "sourceAddress": "用户的有效BID",
  "nonce": "1",
  "feeLimitUnits": "1000000",
  "gasPriceUnits": "100",
  "ceilLedgerSeq": "999",
  "domainId": "0",
  "operations": [
    {"kind":"transfer","destAddress":"收款方的有效BID","amountUnits":"100000001"},
    {"kind":"contract-call","destAddress":"合约的有效BID","amountUnits":"0","input":"{\"method\":\"set\",\"params\":{\"value\":1}}"}
  ]
}
```

`offline tx-build` 和 `bop prepare` 自动补 `chainId:"0"`。主网和体验网按网关 URL 区分，不能用 `hello.network_id` 或钱包网络编号替代交易 `chain_id`。离线工具保留显式构建其他编号的能力，受控 BOP 交易只接受 `chainId:"0"` 和主域 `domainId:"0"`。`tx-inspect` 的 `expected` 使用核对过的完整 `transaction` 输出，包含自动补齐的字段。

所有整数必须是规范十进制字符串；int64 字段为 0..9223372036854775807，域 ID 为 0..2147483647。nonce、费用上限、Gas 价格、绝对有效高度必须大于零，domainId 必填。`ceilLedgerSeq` 是绝对上限，不是偏移量。本工具不会推导 nonce、查询高度、评估费用、验证星火令或证明该网络属于国际链；提交前这些条件仍需从用户指定 BOP 复核。

允许 1..100 个已支持操作混合排列，顺序也属于待检查计划。完整交易上限 1 MiB，是本工具的限制，不表示目标节点额度。PAY_COIN 区分无 input 的 transfer 和非空 input 的 contract-call。转出金额为 0 仍可能调用合约；目标是否为合约及其内部效果不能由交易类型证明。input 按原字符串保留，不解析后改写，也不证明合约逻辑安全。

还可在 operations 中使用下列操作，所有字段都必须显式提供：

```json
[
  {"kind":"account-activate","destAddress":"待激活的有效BID","initBalanceUnits":"0"},
  {"kind":"contract-deploy","contractType":"javascript","payload":"function init(input) {}\nfunction main(input) {}","initBalanceUnits":"0","initInput":""},
  {"kind":"set-metadata","key":"description","value":"Astron","version":"0","deleteFlag":false}
]
```

account-activate 使用 CREATE_ACCOUNT 激活普通账户，目标 BID 和 initBalanceUnits 必须显式提供。固定新账户主密钥权重 1、交易阈值 1，无附加签名人或操作阈值；不接收自定义权限、合约、初始化输入、公钥、raw 地址或嵌入元数据。支持公开库校验通过的 ED25519/SM2 BID，不证明目标网络已支持该地址或账户尚未激活。initBalanceUnits 为 0..9223372036854775807 的最小单位金额；正值表示由交易源账户向新账户转入指定金额，不是手续费，也不是星火令申请或自动补款。创建本地密钥、构建激活交易、链上激活确认是三件事；后续还须复核源账户余额、签名权重和目标账户状态，目标账户有效零余额时仍提示用户本人到开放平台申请星火令。

部署使用 CREATE_ACCOUNT 的合约创建结构，不是账户激活。contractType 仅 javascript（0）或 evm（1），payload 为对应源码或字节码原字符串，不编译、执行、改写或拼接构造参数。initBalanceUnits 是转入新合约的最小单位金额，不是费用；initInput 可为空。固定新合约主密钥权重 0、交易阈值 1，无签名人、操作阈值或指定目的地址，不提供权限配置入口。具体 EVM 初始化方式及目标 VM 兼容性仍需联调。

set-metadata 是交易源账户的 SET_METADATA 操作，不是交易或操作信封的备注。key 为 1..1024 UTF-8 字节，value 为 0..256000 UTF-8 字节；这里采用保守的字节上限，不声称目标版本按同一方式计数。公开离线手册正文与错误码对空 value 的限制不一致：工具保留显式空串用于清空/删除的离线表达，不证明平台会接受。version 为非负 int64 字符串，deleteFlag 为布尔值，二者均不自动推断；版本冲突规则、删除条件和当前版本需提交前核对，不把 0 擅自解释成“新增成功”或“强制覆盖”。元数据可能公开，不放秘密或敏感原文。

文本必须能无损表示为 UTF-8，不修剪、不变更换行或 Unicode 形式；未配对代理字符拒绝。

`tx-inspect` 必须提供完整 expected 计划，逐项比对源、目的、类型、金额、input、激活目标/初始金额、部署类型/代码/初始余额/初始化输入、元数据 key/value/version/删除标志、nonce、链/域、费用、高度及操作顺序；expected 本身不是用户确认凭据。普通账户激活与合约部署分别检查固定权限，不允许互相冒充。任何权限修改、未支持操作、混入其他 payload、操作级别源覆盖、raw 地址、交易/操作备注、表达式或随机 nonce 均拒绝。对整个交易及嵌套消息回编码比较，未知/重复字段、非规范整数、额外字节、字段重排即使可能被其他 protobuf 实现接受也会拒绝。这是有限格式的保守检查，不是任意交易格式的完整支持。BOP 受控签名提交 CLI 见 [开放平台](bop.md)；DID 业务待签 blob 的关联审查与提交仍未实现。

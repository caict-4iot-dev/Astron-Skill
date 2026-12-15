# Astron 合约开发

## Remix 插件如何部署 ERC721
S19

用 Remix 部署 ERC721：在插件管理搜索“星火”并启用，创建或导入已审核项目，核对用户提供的网络、项目和星火令余额。选择星火 Solidity 编译器，版本匹配源码 pragma；旧教程的 0.4.26 不是所有项目的默认版本。选择部署插件和编译出的目标合约，connected 只表示连接，不是部署成功。按示例构造函数填写名称和符号，核对费用并确认后用 transact 提交一次，按交易哈希查最终回执和合约地址。

ERC721 如何铸造和转移？先用 call 读双方 `balanceOf`，有权限的账户用 `mint(to,tokenId)` 铸造未使用的编号。确认上链后按实际 ABI 和持有人授权调用 `transferFrom`，再查双方余额和该编号的归属。每次写入单独确认；结果不明先查原交易。

## SDK 如何部署合约
S19

SDK 部署合约：按手册 BasicApiSdkTest 示例，先用 `testGetAccountBalance` 检查费用和初始化金额，核对代码、参数、目标和签名身份后用 `ContractCreate` 提交一次。用 `GetTransactionInfo` 查最终结果，未查到再核对缓存 `testGetChainCacheTransaction` 和丢弃记录 `testGetDiscardTransaction`，不要自动重发。成功后用部署交易哈希查 `GetContractAddress`。

## SDK 如何调用合约
S19

SDK 调用合约：先用 `CheckContractAddress` 检查地址、`GetContractInfo` 核对合约，再按 ABI 选择只读 `ContractQuery` 或写入 `ContractInvoke`。批量写入示例 `BatchContractInvoke` 需要逐项检查内容和费用，确认后提交并回查。这些名称是手册示例入口，不是 Skill 命令或跨版本 SDK 方法签名。

## OpenZeppelin 合约模板支持范围
S19

Astron 定制的 OpenZeppelin 模板不能直接等同于上游版本。手册列出 access、proxy、interface、vendor 支持，utils 和 token（含 ERC721、ERC1155）仅部分支持，finance、metatx（ERC2771）、governance 不支持。选模板时逐项检查依赖、编译器和目标 VM。合约内部角色控制不代表允许修改链账户权限。

## JS 合约内置 API
S16

`Chain.del(key)` 删除合约存储键，成功返回 true，失败抛异常。`Chain.getAccountMetadata(account_address,metadata_key)` 读取账户元数据，返回字符串或 false，不能把 false 当作空字符串。

`Chain.getBlockHash(offset_seq)` 按相对最后区块的偏移查询区块哈希，整数范围 0 到 1023，不是绝对高度，失败返回 false。

`Chain.getBalance(address)` 返回数字字符串。`Utils.toBaseUnit(value)` 只接受字符串，最多 8 位小数，成功返回乘以 10^8 的字符串，失败返回 false。调用 `Chain.payCoin(address,amount[,input][,metadata])` 转出星火令前检查转换结果、权限和金额，不能把转换失败当零。

`Chain.delegateCall` 和 `Chain.delegateQuery` 有什么区别？A 委托 B 时使用 A 的数据。`Chain.delegateCall(contractAddress,input)` 执行 B 的 main，可写 A 的状态，失败抛异常，不能让外部输入任意指定受托代码。`Chain.delegateQuery(contractAddress,input)` 执行 B 的 query，只读 A 的状态，检查 error:true 后再取 result。

`Chain.contractCreate(balance,type,code,input)` 在合约内创建合约，balance 是转入金额字符串，type 为 0 表示 JavaScript，code 是源码字符串，input 传给 init。成功返回合约地址字符串，失败抛异常。

## Utils.sha256 参数与编码
S16

`Utils.sha256(data[,dataType])` 的第二个参数默认按十六进制（0）解码，1 表示普通字符串，2 表示 Base64。`Utils.sha256('61626364')`、`Utils.sha256('abcd',1)` 和 `Utils.sha256('YWJjZA==',2)` 输入字节相同；省略类型的 `abcd` 则是两个字节。

## JS 合约输入检查
S16

`Utils.stoI64Check(strNumber)` 用布尔值表示 64 位整数字符串是否合法，结合 `Utils.assert(condition[,message])` 拒绝非法输入。`Utils.log(info)` 用于调试，不记录秘密。`Utils.toAddress(public_key)` 从公钥转换地址，`Utils.addressCheck(address)` 检查地址格式，不能证明地址归属。

更新：2026-12-14。依据 S02、S07、S08、S09 及单个国际体验网实测。本页示例为本项目新写，不复制 SDK 或 Demo 源码。

## 开发流程

先确认业务数据、读写方法、身份和访问控制、重复处理、事件、费用与隐私边界，再编写源代码、测试和调用示例。编写代码不等于授权部署。转入部署或写入时必须另外确认网络、执行身份、合约代码摘要、输入、费用及预期影响。

支持 JavaScript 与 Solidity 资料指导。Astron Solidity 地址为 24 字节，标准 Ethereum 地址为 20 字节，不能因 EVM 兼容就直接选标准 Ethereum 编译器、ABI 或 JSON-RPC。合约依赖与目标 VM 版本需分别核实。

## 最小可编译 Solidity 示例
S07

这是不涉及身份权限的教学计数器，不应当作生产授权模型。

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Counter {
    uint256 private value;
    event Changed(uint256 value);

    function set(uint256 next) external {
        value = next;
        emit Changed(next);
    }

    function get() external view returns (uint256) {
        return value;
    }
}
```

`bop contract-compile` 使用本地固定版本 `@bifproject/solc-bif@0.8.21-5`，输入 Solidity Standard JSON。所有依赖必须以内联 `sources.*.content` 提供，不拉取远程编译器，不读取任意 import 文件。示例输入结构：

```json
{
  "language": "Solidity",
  "sources": {"Counter.sol": {"content": "pragma solidity ^0.8.20; contract Counter { uint256 public value; }"}},
  "settings": {"outputSelection": {"*": {"*": ["abi", "evm.bytecode.object"]}}}
}
```

该包实际返回 `0.8.21-ci.2024.3.4+commit.1344e23c.mod.Emscripten.clang`，属于预发布编译器，带有不要用于生产的上游警告；它不能编译要求正式 `^0.8.21` 的源码。上述教学示例使用 `^0.8.20`，工具不会自动改写用户的 pragma。生产编译器与目标 VM 兼容性待确认。

`compiled=true` 仅表示这次编译没有 error，不保证安全、可部署、ABI 与目标链匹配或业务逻辑正确。部署、Gas、事件和输入编码需要目标国际节点测试。编译器的历史 tmp 依赖被固定替换为 0.2.7，Standard JSON 编译是当前测试路径，不声明所有上游命令兼容。

## JavaScript 合约存储与调用者
S16

`Chain.store` 写入当前合约的元数据，`Chain.load` 按键读取。下方示例初始化时保存 owner，写入时用 `Chain.msg.sender` 核对当前调用者。按 S16，`Chain.msg.initiator` 表示消息发起者，`Chain.msg.sender` 表示触发者，跨合约调用时不要假设两者相同。

## Chain.tlog 日志参数限制
S16

`Chain.tlog` 的主题必须是非空字符串，长度最多 128；主题后最多 5 个参数，可用字符串、数值或布尔值，每个长度为 1 到 1024。例：在下方 `main` 的写入后加 `Chain.tlog("ValueChanged", input);`，只记录可公开的值。它是 JS 交易日志，不使用 Solidity 事件 ABI。

## JS 跨合约只读查询 Chain.contractQuery
S16

跨合约只读查询用 `Chain.contractQuery(contractAddress, input)`。按 S16，成功从 `result` 取值，失败返回 `{"error":true}`。不要用 `if (!reply.result)` 判断失败，合法结果也可能是 `false` 或 0。以下是合约内的辅助函数，不是宿主 Node.js API。

```js
function readPeer(contractAddress, input) {
    const reply = Chain.contractQuery(contractAddress, input);
    Utils.assert(reply.error !== true && reply.result !== undefined, "query failed");
    return reply.result;
}
```

## Chain.contractCall 返回 true 是否代表调用成功
S16

`Chain.contractCall` 返回 `true` 不能证明合约执行成功：目标为普通账户时也可能返回 `true`。先核对目标是否为预期合约及转出数量。跨合约写调用 `Chain.contractCall(contractAddress, asset, amount, input)` 会触发目标合约的 `main`，成功时返回该入口的执行结果，失败抛异常。手册中 `asset` 只接受 `true`，表示星火令。

## JS 合约 64 位整数运算
S16

JS 合约比较大整数用 `Utils.int64Compare(left, right)`，左值小于、等于、大于右值时分别返回 -1、0、1。例：`Utils.int64Compare("9007199254740993", "9007199254740992") > 0`。大整数从输入起就保留十进制字符串，先转成 `Number` 再转回字符串无法恢复精度。

`Utils.int64Add`、`Utils.int64Sub`、`Utils.int64Mul`、`Utils.int64Div`、`Utils.int64Mod` 分别用于加、减、乘、除、取模。先统一金额单位，除法和取模先检查除数不为零。64 位整数不是任意精度整数。

## JavaScript 检查与测试

JavaScript 合约报错 152（Contract syntax analysis failed）时，检查脚本首行 `"use strict";` 和入口函数。一次体验网部署中，Node 语法通过但节点拒绝，仅补上严格模式后估费通过。不能推断所有 152 都由同一原因引起。

```js
"use strict";
function init(input) {
    Chain.store("owner", Chain.msg.sender);
    Chain.store("value", "initial");
}
function main(input) {
    Utils.assert(Chain.msg.sender === Chain.load("owner"), "owner only");
    Utils.assert(input === "astron-test", "test value only");
    Chain.store("value", input);
}
function query(input) {
    return Chain.load("value");
}
```

## 从部署到回查

1. 部署：用 `contract-deploy`，`contractType: "javascript"`，`payload` 为完整源代码，`initBalanceUnits: "0"`，`initInput: ""`。先检查语法，再 `bop prepare`。估费超限须提出新计划，不沿用转账费用、不自动加价。
2. 确认后 `bop execute` 一次。`pending` 时用 `bop local-status` 查原哈希。只在交易自身成功且区块高度有效后采用回执地址；模拟返回的地址不是部署证明。新单笔 JS 部署记录在回执格式匹配时返回 `contractAddress`，实际手续费见 `actualFeeUnits`。旧记录可用 `bop read` 的 `getTransactionHistory` 按原哈希查对应交易，核对 `error_desc` 内唯一操作的 `operation_index=0`、`vm_type=0` 和 `contract_address`。地址不明时停止，不重新部署。
3. 只读查询：`bop contract-call` 的 `params` 为 `{"contract_address":"合约BID","input":"{}"}`，工具固定 `opt_type=2`。体验网该示例返回 `error_code=0` 和 `result.query_rets[0].result.value="initial"`。检查子结果；不要将缺字段当空字符串。
4. 写入：部署者另备 `{"kind":"contract-call","destAddress":"合约BID","amountUnits":"0","input":"astron-test"}`。这里是原始文本而非带引号的 JSON 字符串。重新查付款方 nextNonce、估费并逐笔确认。上链成功后再做第 3 步，值应为 `astron-test`。只读命令本身不会改变状态。

## Ethereum Solidity 合约迁移
S16

从 Ethereum 迁移 Solidity 合约到 Astron 时，`address` 由 20 字节变为 24 字节。检查编译器、ABI 工具和地址转换代码，不能截取最后 20 字节或给旧地址补零。S16 手册还列出不支持 `EXTCODEHASH`，依赖该指令的库需核对目标 VM，编译通过不能证明可以执行。

## Solidity 事件 indexed 参数怎么解码
S16

解码 Solidity 非匿名事件时，`topics[0]` 是事件签名哈希，`indexed` 参数按声明顺序占用后续 topics，非索引参数从 `datas` 中的 ABI 数据解码。例如 `event Updated(uint256 indexed id, uint256 value);` 的 `id` 在 `topics[1]`，`value` 在数据区，`offline abi-event` 的 `indexed` 填 `[true,false]`。当前 `bop contract-receipt` 只接受单 Topic，不能直接读取此例。

`indexed string`、`bytes` 或数组的 Topic 只保存哈希，本机解码返回 `indexedHash`，不能还原原文。匿名事件没有签名 Topic，`offline abi-event` 不支持，不能把首个索引值当作签名。

## Solidity 调用和事件日志

`bop contract-receipt --config FILE --allow-agent-secrets` 只读查询，按授权输入 `{credentials,params}`。查询 EVM 部署地址时，params 为 `{"hash":"部署交易哈希"}`，返回 `contractAddress`（BID）和 `evmAddress`（24 字节十六进制）。查询 Counter 事件时，params 为 `{"hash":"调用交易哈希","contractAddress":"合约 BID","event":{"name":"Changed","types":["uint256"],"indexed":[false]}}`，返回父子哈希、高度、来源、签名和解码值。仅支持域 0、单操作、单子交易、单 Topic 和一个数据字。哈希用小写十六进制，不带 0x。格式不符须查原记录，不代表交易失败，不能重新提交。此查询不更新本机提交记录，仍需用 `bop local-status` 核对本机交易。

国际体验网 Counter 实测：`callContract` 的 `get()` 输入为 `6d4ce63c`，核对外层业务码及 `result.query_rets[0].result.code` 后解码该项 `data`。`set(42)` 同样使用去掉 `0x` 的调用数据。此约定不自动推广到其他网关。

对上方 Counter 请求 `abi`、`evm.bytecode.object` 和 `evm.methodIdentifiers`。构建 `evm` 部署时使用创建字节码，不是运行时字节码；本例没有构造参数。`offline abi-call` 输入 `{"name":"set","types":["uint256"],"values":["42"]}`，校验前四字节与编译器 `set(uint256)` 一致。`get()` 的 types 和 values 都是空数组。对返回的 ABI 字节用 `offline abi-decode` 和 `["uint256"]`，期望 `["42"]`。链上 input 是否保留 0x 前缀须核对目标部署，不自动试发不同版本。

查询日志先 `bop read`，`route` 为 `getTransactionHistory`，`params` 为 `{"hash":"原交易哈希","domainid":"0"}`。本例原交易的 `contract_tx_hashes` 列出子交易哈希，逐个用同一路由查询。核对父子哈希各自匹配、区块高度相同且有效、执行码均为 0，子交易 `transaction.source_address` 为目标合约 BID。检查 `transaction.operations` 中 `type=8` 的 `log`。

本例 `Changed(uint256)` 没有 indexed 参数，`log.topic` 须与 `log.topics[0]` 及 `offline abi-ids` 算出的事件签名哈希一致。给无前缀的 topics 和本例唯一的 `log.datas[0]` 补 `0x`，用 `offline abi-event` 解码，indexed 为 `[false]`，实测值为 `42`。缺少日志不能推定没有触发事件，也不能把模拟日志、JS TLOG 或 `error_desc` 当作 Solidity 事件。当前没有确认该网关独立日志查询接口。

`bop contract-check` 输入 `{"source":"..."}`，只解析语法，绝不在本机执行不可信合约。Node 语法通过不表示 Astron 合约运行时通过；Chain/Utils 等内置对象以目标 VM 手册为准。应为每个读写方法设计正常/非法参数、未授权用户、重复调用、边界值和事件断言。

当前没有本机 Astron VM。已支持转账、调用和部署的有限离线交易构建检查，输入详见 [离线交易](offline.md)。`contract-deploy` 显式区分 javascript 与 evm，保留 payload、initInput、initBalanceUnits，固定新合约主密钥权重 0、交易阈值 1，不接受自定义权限或 SYSTEM 合约。不会执行部署代码、自动拼接构造参数、选择合约地址或证明字节码可运行；EVM payload 和初始化方式必须与目标 VM 核对。

已实现基础交易的费用评估、受检签名、一次提交和状态核对 CLI。用户明确允许智能体读取凭据后，可通过 bop prepare 调用 testTransaction 评估受检交易；部署或调用须另取本笔聊天确认，再按 [执行说明](execution.md) 调用 bop execute。宿主须如实传达确认，摘要不证明人类授权。费用评估只是文档 JSON 投影，不是完整 blob 或目标 VM 测试。应明确列出待验证的 VM/ABI 条件，不拿宿主执行 JavaScript 来模拟链安全性。

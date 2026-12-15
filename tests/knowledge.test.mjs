import test from 'node:test';
import assert from 'node:assert/strict';
import { basename, join } from 'node:path';
import { mkdtemp, readFile, readdir, writeFile, rm } from 'node:fs/promises';
import { search, sources } from '../dist/knowledge.js';
import { main } from '../dist/cli.js';
import { tmpdir } from 'node:os';

// De-identified questions from the integration conversation. Evaluate evidence, not generated prose.
for (const [question, page, terms] of [
  ['知识库部分是用的 Wiki 还是 RAG？', 'knowledge.md', ['Markdown', '词面检索']],
  ['要连甲地节点或者乙地节点，用户要给你什么？', 'onboarding.md', ['网络', '身份']],
  ['chain_id 体验网和主网为什么要让用户传？', 'bop.md', ['bop.url', '不需要用户传']],
  ['没返回 nonce，下一笔交易填 1 即可吗？', 'bop.md', ['nextNonce="1"', '成功']],
  ['getAccount 不返回 balance 字段按 0 处理吗？', 'bop.md', ['匹配', '按零']],
  ['token 是放在 header 里的，accessToken 放错了吗？', 'evidence-api.md', ['accessToken:', '不放在 JSON']]
]) test(`field question top-5 evidence: ${question}`, async () => {
  const hits = (await search(question)).slice(0, 5);
  assert.ok(hits.some((hit) => basename(hit.file) === page && hit.sourceIds.length && terms.every((term) => hit.snippet.includes(term))));
});

// Composite questions may need evidence from several passages.
for (const [question, terms] of [
  ['BOP 查余额需要私钥吗，chain_id 谁填', ['只读不需要钱包私钥', 'bop.url', '不用填写']],
  ['存证哈希匹配就能下载证书吗', ['平台状态成功', '%PDF-', '不证明内容']],
  ['did signature 验签通过就能证明凭证有效吗', ['发证方密钥授权', '有效期', '吊销状态']],
  ['交易提交超时能重发吗', ['indeterminate', 'bop local-status', '不要重新签名或重发']],
  ['SDK 部署合约后怎么查合约地址', ['GetTransactionInfo', 'GetContractAddress', 'CheckContractAddress']]
]) test(`composite top-5 evidence: ${question}`, async () => {
  const hits = (await search(question)).slice(0, 5);
  for (const term of terms) assert.ok(hits.some((hit) => hit.sourceIds.length && hit.snippet.includes(term)), term);
});

// Synthetic retrieval cases, not a real-user answer-quality evaluation.
const cases = [
  ['Astron有哪些平台？', 'knowledge.md', '一节点三平台'],
  ['星火令余额为零怎么办？', 'knowledge.md', '本人'],
  ['如何使用getTransactionHistory查询交易？', 'bop.md', 'getTransactionHistory'],
  ['如何下载存证证书？', 'evidence.md', '证书下载前要求平台状态成功'],
  ['文件哈希匹配能证明内容真实吗？', 'knowledge.md', '内容真实'],
  ['凭证吊销和拒绝有什么区别？', 'did.md', '拒绝不等于吊销'],
  ['Solidity合约地址有什么不同？', 'contracts.md', '24 字节'],
  ['Keystore如何改密？', 'offline.md', 'rekey']
];

// The first result must contain an actionable passage, not just a matching heading.
for (const [query, file, source, phrase] of [
  ['什么是Astron', 'knowledge.md', 'S01', '一节点三平台'],
  ['Remix 部署 ERC721', 'contracts.md', 'S19', 'transact'],
  ['OpenZeppelin 支持哪些模板', 'contracts.md', 'S19', '仅部分支持'],
  ['SDK 如何调用合约', 'contracts.md', 'S19', 'ContractInvoke'],
  ['Chain.delegateCall 和 Chain.delegateQuery 区别', 'contracts.md', 'S16', '只读 A'],
  ['Utils.sha256 参数', 'contracts.md', 'S16', 'Base64'],
  ['Chain.getBlockHash', 'contracts.md', 'S16', '1023'],
  ['Utils.toBaseUnit', 'contracts.md', 'S16', '最多 8 位'],
  ['Chain.contractCreate', 'contracts.md', 'S16', '地址字符串'],
  ['怎么连接指定节点？', 'onboarding.md', 'S01', '网络'],
  ['chain_id体验网和主网需要用户传吗', 'bop.md', 'S02', '不需要用户传 `chain_id`'],
  ['getAccount 没返回 nonce，首笔交易怎么填？', 'bop.md', 'S01', 'nextNonce="1"'],
  ['auth_transfer 为 false 会拦截交易吗？', 'bop.md', 'S01', '都不拦截交易'],
  ['BOP 查余额需要私钥吗', 'onboarding.md', 'S01', '只读不需要钱包私钥'],
  ['BOP API Key 怎么申请', 'bop-guide.md', 'S02', '项目详情'],
  ['在开放平台怎么开主网权限', 'bop-guide.md', 'S02', '等待审批'],
  ['存证能上传多大的文件？', 'evidence-guide.md', 'S03', '10M'],
  ['怎么创建钱包', 'wallet.md', 'S05', '备份助记词'],
  ['如何申请凭证？', 'wallet.md', 'S05', '已上架'],
  ['如何验证凭证是否有效', 'did.md', 'S05', '吊销状态'],
  ['凭证怎么吊销？', 'identity-guide.md', 'S05', '吊销备注'],
  ['发证方怎么入驻？', 'identity-guide.md', 'S05', '立即入驻'],
  ['发证机构如何入驻', 'identity-guide.md', 'S05', '提案'],
  ['凭证模板怎么创建？', 'identity-guide.md', 'S05', '元数据'],
  ['插件钱包怎么恢复账户？', 'wallet.md', 'S05', 'Keystore'],
  ['星火通基础认证去哪申请', 'wallet.md', 'S05', '数字凭证'],
  ['存证次数用完了去哪申请？', 'evidence-guide.md', 'S03', '申请资源'],
  ['可信存证额度怎么申请', 'evidence-guide.md', 'S03', '资源管理'],
  ['存证报错3014', 'evidence-api.md', 'S04', '重复'],
  ['存证 accessToken 放在哪个请求头', 'evidence-api.md', 'S04', 'accessToken'],
  ['BOP 项目如何创建', 'bop-guide.md', 'S02', '国际项目'],
  ['项目邀请多久失效', 'bop-guide.md', 'S02', '有效期 7 天'],
  ['删除项目会释放资源吗', 'bop-guide.md', 'S02', '不会因删除项目而释放'],
  ['开放平台项目违规怎么申诉', 'bop-guide.md', 'S02', '每 24 小时'],
  ['交易列表里查不到交易怎么办', 'bop-guide.md', 'S02', '筛选条件'],
  ['请求上限设为0是什么意思', 'bop-guide.md', 'S02', '该项不限制'],
  ['哪个项目请求量最大', 'bop-guide.md', 'S11', '从高到低'],
  ['API 失败统计包含哪些情况', 'bop-guide.md', 'S11', '不是链上失败笔数'],
  ['Solidity部署地址怎么查', 'bop.md', 'S02', 'contract-receipt'],
  ['如何查询合约事件日志', 'bop.md', 'S02', '事件定义'],
  ['XHT 去哪里申请？', 'bop-guide.md', 'S02', '账户资源'],
  ['Node.js SDK 如何安装', 'bop-developer.md', 'S12', 'npm i @caict/bop-typescript-sdk'],
  ['怎么查询账户基础信息', 'bop-developer.md', 'S17', 'getAccountBase'],
  ['按键查询账户元数据', 'bop-developer.md', 'S17', 'result.label.value'],
  ['Java SDK 如何查询余额', 'bop-developer.md', 'S18', 'GetAccountBalance'],
  ['SDK 随机 nonce 和递增 nonce 有什么区别', 'bop-developer.md', 'S18', '规定区块高度'],
  ['如何查询历史账户状态', 'bop-developer.md', 'S13', 'height'],
  ['怎么查区块出块人和验证者', 'bop-developer.md', 'S13', 'with_validator'],
  ['按区块高度分页查询交易', 'bop-developer.md', 'S13', 'ledger_seq'],
  ['按 BID 查询交易列表', 'bop-developer.md', 'S14', 'tx_type'],
  ['交易缓存池怎么查', 'bop-developer.md', 'S14', 'pool_type'],
  ['查询交易池总条数', 'bop-developer.md', 'S14', 'getTxCacheSize'],
  ['如何查询丢弃交易', 'bop-developer.md', 'S14', 'discarded'],
  ['交易费用评估是实际扣费吗', 'bop-developer.md', 'S14', 'actual_fee'],
  ['callContract 查询结果怎么看', 'bop-developer.md', 'S12', 'result.query_rets'],
  ['Remix 支持哪些浏览器', 'bop-developer.md', 'S12', 'Brave'],
  ['Remix 支持哪些 Solidity 版本', 'bop-developer.md', 'S12', '0.4.26'],
  ['Remix 部署 JS 合约没有初始化参数怎么填', 'bop-developer.md', 'S12', '填 `{}`'],
  ['submitTransaction 的签名字段有哪些', 'bop-developer.md', 'S15', 'sign_data'],
  ['success_count 为 1 是否上链成功', 'bop-developer.md', 'S15', 'pending'],
  ['提交超时能重发吗', 'bop-developer.md', 'S15', 'indeterminate'],
  ['交易已受理为什么执行失败', 'bop-developer.md', 'S15', '合约执行失败'],
  ['交易错误码 160', 'bop-developer.md', 'S15', '缓存队列插入失败'],
  ['Chain.msg.sender 和 Chain.msg.initiator 有什么区别', 'contracts.md', 'S16', '触发者'],
  ['跨合约只读查询失败怎么办', 'contracts.md', 'S16', 'Chain.contractQuery'],
  ['Chain.contractCall 返回 true 是调用成功吗', 'contracts.md', 'S16', '普通账户'],
  ['JS 合约怎么比较大整数', 'contracts.md', 'S16', 'Utils.int64Compare'],
  ['Utils.int64Mod 是什么', 'contracts.md', 'S16', '取模'],
  ['Chain.tlog 日志参数限制', 'contracts.md', 'S16', '最多 5 个参数'],
  ['Solidity 从 Ethereum 迁移到 Astron', 'contracts.md', 'S16', 'EXTCODEHASH'],
  ['Solidity 事件 indexed 参数怎么解码', 'contracts.md', 'S16', 'topics[1]'],
  ['indexed string 能还原原文吗', 'contracts.md', 'S16', 'indexedHash'],
  ['开放平台错误码 1013', 'bop-developer.md', 'S02', 'API 不存在'],
  ['BOP 报错 1208', 'bop-developer.md', 'S02', 'Secret 与项目不匹配'],
  ['开放平台错误码 1211', 'bop-developer.md', 'S02', '主网'],
  ['如何切换节点和身份', 'onboarding.md', 'S01', '--identity']
]) test(`manual retrieval ranks a sourced passage first: ${query}`, async () => {
  const [hit] = await search(query);
  assert.equal(basename(hit?.file ?? ''), file);
  assert.ok(hit.snippet.includes(phrase), hit.snippet);
  assert.ok(hit.sourceIds.includes(source));
  if (['contracts.md', 'bop-developer.md', 'bop-guide.md'].includes(file)) {
    assert.deepEqual(hit.sourceIds, [source]);
  }
  assert.ok(hit.title && !hit.snippet.startsWith('#'));
});

for (const [query, file, evidence] of cases) test(`synthetic knowledge retrieval: ${query}`, async () => {
  const hits = await search(query);
  assert.ok(hits.some((hit) => basename(hit.file) === file), `Missing ${file}`);
  assert.ok(hits.some((hit) => basename(hit.file) === file && hit.snippet.includes(evidence)), `Missing evidence: ${evidence}`);
  // Returned excerpts retain exact file/line provenance, not generated answers.
  for (const hit of hits) {
    const lines = (await readFile(hit.file, 'utf8')).split(/\r?\n/u);
    assert.equal(hit.snippet, lines[hit.line - 1]);
  }
  assert.ok((await readFile(new URL(`../references/${file}`, import.meta.url), 'utf8')).includes(evidence));
});

test('knowledge rejects blank, oversized and excessive explicit terms', async () => {
  for (const query of [' ', '\n\t', 'a'.repeat(501), Array(21).fill('term').join(' ')]) await assert.rejects(search(query), { code: 'INPUT' });
});

test('knowledge ignores punctuation and repeated terms, retains Latin API names', async () => {
  assert.deepEqual(await search('星火令 星火令'), await search('星火令'));
  assert.deepEqual(await search('星火令？'), await search('星火令'));
  assert.ok((await search('getAccount')).some((hit) => hit.snippet.includes('getAccount')));
  assert.deepEqual(await search('？！'), []);
  assert.deepEqual(await search('UNMATCHED_SYNTHETIC_TERM_8391'), []);
});

test('Chinese knowledge CLI works without configuration or network', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'astron-knowledge-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const file = join(dir, 'query.json');
  await writeFile(file, JSON.stringify({ query: '星火令余额为零怎么办？' }));
  t.mock.method(globalThis, 'fetch', () => { throw new Error('Network must not be used'); });
  const result = await main(['knowledge', 'search', '--input', file]);
  assert.equal(result.status, 'ok');
  assert.ok(result.data.some((hit) => hit.snippet.includes('Skill 不能代办')));
});

// Derived from the project's stated requirements, not newly collected user questions.
const boundaryCases = [
  ['星火令 余额 缺失 零余额', ['缺失', '零']],
  ['星火令 许可 额度', ['不同']],
  ['余额 转出 完整费用上限', ['余额', '费用']],
  ['账户权限修改 混合 未知 blob', ['权限', '拒绝']],
  ['HTTP 成功 requestNo 最终成功', ['不等于最终成功']],
  ['超时 401 自动重放', ['不', '重']],
  ['凭证 签名 incomplete indeterminate', ['incomplete', 'indeterminate']],
  ['文件 哈希 内容真实', ['不能', '真实']],
  ['DID 拒绝 void', ['void', '成功']],
  ['DID 申请归属 发证方关联', ['归属', '关联']],
  ['DID 许可 Node 18.20.4', ['许可', '18.20.4']],
  ['增强写入 执行主体 费用', ['主体', '费用']],
  ['本笔 聊天确认 读取秘密', ['不等于', '授权']],
  ['证书 下载 失败 重提交', ['下载', '不重']],
  ['WSS 断线 自动重连', ['不自动重连']],
  ['Keystore 改密 旧口令', ['改密', '旧口令']],
  ['国际端点 真实 联调', ['真实', '契约']]
];

for (const [query, required] of boundaryCases) test(`requirement-derived boundary retrieval: ${query}`, async () => {
  const hits = await search(query);
  assert.ok(hits.some((hit) => required.every((term) => hit.snippet.includes(term))), `Missing boundary evidence for ${query}`);
});

for (const [query, title, id] of [
  ['did inspect', '可用的离线凭证检查', 'S01'],
  ['did signature', '对所给公钥的离线验签', 'S01'],
  ['fileRecord', '公开 API', 'S04']
]) test(`section source: ${title}`, async () => {
  const hit = (await search(query)).find((item) => item.title === title);
  assert.deepEqual(hit?.sourceIds, [id]);
});

test('an unmarked section resets the previous section source', async () => {
  const hits = await search('Contract syntax analysis failed');
  const hit = hits.find((item) => item.title === 'JavaScript 检查与测试');
  const entries = (await sources()).sources.filter((entry) => entry.files.includes('contracts.md'));
  assert.deepEqual(hit?.sourceIds, entries.map((entry) => entry.id));
});

test('every public reference is indexed and local Markdown links resolve', async () => {
  const root = new URL('../references/', import.meta.url);
  const index = await sources();
  const files = (await readdir(root)).filter((file) => file.endsWith('.md'));
  const indexed = new Set(index.sources.flatMap((source) => source.files));
  for (const file of indexed) assert.ok(files.includes(file), `Missing indexed reference ${file}`);
  for (const file of ['../SKILL.md', '../README.md', ...files]) {
    if (files.includes(file)) assert.ok(indexed.has(file), `Unindexed reference ${file}`);
    const url = new URL(file, root);
    const markdown = await readFile(url, 'utf8');
    for (const [id] of markdown.matchAll(/^S\d+$/gmu)) {
      assert.ok(index.sources.some((entry) => entry.id === id && entry.files.includes(file)), `${file}: ${id}`);
    }
    for (const [, target] of markdown.matchAll(/\]\(([^)]+)\)/gu)) {
      if (/^(?:https?:|#)/u.test(target)) continue;
      await readFile(new URL(target.split('#')[0], url));
    }
  }
});

test('help discovers controlled execute commands within each command group', async () => {
  const result = await main(['--help']);
  for (const group of ['bop', 'evidence']) {
    assert.ok(result.data.commands[group].some((command) => command.startsWith('execute ') && command.includes('confirmation:') && command.includes('--allow-agent-secrets')));
  }
  assert.ok(result.data.commands.bop.some((command) => command.startsWith('prepare ') && command.includes('--output')));
  assert.ok(!result.data.commands.did.some((command) => /execute|apply|issue|revoke/u.test(command)));
});

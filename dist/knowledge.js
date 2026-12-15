import { readFile, readdir } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { assert, text } from './core.js';
const root = new URL('../references/', import.meta.url);
export async function sources() { return JSON.parse(await readFile(new URL('sources.json', root), 'utf8')); }
// Segmenter may split product names (including 存证 and 发证方) into single characters.
const vocabulary = [
    ['交易缓存池', '交易池'], ['超时'], ['重发'], ['调用'], ['部署'],
    ['发证方', '发证机构', '发行方'], ['持证方', '持证人'], ['验证方', '核验方'], ['入驻', '入驻申请'],
    ['星火令', 'xht'], ['星火通'], ['插件钱包'], ['凭证模板'], ['基础认证'], ['吊销', '撤销凭证'],
    ['存证'], ['次数', '额度', '配额', '余量'], ['开放平台', 'bop'], ['api key', 'apikey'],
    ['请求头', 'header'], ['错误码', '报错'], ['切换节点'], ['改密', '修改密码'],
    ['余额'], ['私钥'], ['公钥'], ['主网'], ['体验网', '测试网'], ['上传'], ['多大', '大小', '上限']
];
const filler = new Set(['怎么', '怎么办', '如何', '哪里', '哪个', '什么', '可以', '请问', '哪些', '是否']);
export async function search(query) {
    const normalized = text(query, 'query').trim().toLowerCase();
    assert(normalized.split(/\s+/u).length <= 20 && query.length <= 500, 'INPUT', 'Use a query up to 500 characters and 20 terms.');
    const groups = vocabulary.filter((words) => words.some((word) => normalized.includes(word)));
    const phrases = groups.flat().filter((word) => normalized.includes(word));
    const terms = Array.from(new Intl.Segmenter('zh', { granularity: 'word' }).segment(normalized))
        .filter((part) => part.isWordLike && (!/\p{Script=Han}/u.test(part.segment) || part.segment.length > 1))
        .map((part) => part.segment).filter((term) => !filler.has(term));
    for (const term of new Set(terms))
        if (!phrases.some((phrase) => phrase.includes(term)))
            groups.push([term]);
    if (groups.length === 0)
        return [];
    const phrase = terms.join('');
    const { sources: index } = await sources();
    const hits = [];
    for (const file of (await readdir(root)).filter((name) => name.endsWith('.md') && name !== 'coverage.md').sort()) {
        const fileIds = index.filter((source) => source.files.includes(file)).map((source) => source.id);
        if (!fileIds.length)
            continue;
        let sourceIds = fileIds;
        const lines = (await readFile(new URL(file, root), 'utf8')).split(/\r?\n/u);
        let title = '';
        for (let i = 0; i < lines.length; i++) {
            const line = lines[i];
            if (line.startsWith('#')) {
                title = line.replace(/^#+\s*/u, '');
                const id = lines[i + 1]?.trim() ?? '';
                sourceIds = fileIds.includes(id) ? [id] : fileIds;
                continue;
            }
            if (!line.trim() || /^(?:更新：|(?:依据 )?S\d{2}\b)/u.test(line))
                continue;
            const lower = line.toLowerCase().replace(/\]\([^)]+\)/gu, ']');
            const heading = title.toLowerCase();
            let score = 0;
            let context = groups.length > 1 && phrase && (heading.includes(phrase) || lower.includes(phrase)) ? 0.5 : 0;
            for (const group of groups) {
                if (group.some((word) => lower.includes(word)))
                    score += /^(?:\d{3,}|[a-z]+[a-z0-9_]{6,})$/u.test(group[0]) ? 12 : 3;
                if (group.some((word) => heading.includes(word)))
                    context++;
            }
            if (score > 0)
                hits.push({ file: fileURLToPath(new URL(file, root)), title, line: i + 1, snippet: line, score: score + context, sourceIds });
        }
    }
    return hits.sort((a, b) => b.score - a.score || a.file.localeCompare(b.file) || a.line - b.line).slice(0, 12);
}

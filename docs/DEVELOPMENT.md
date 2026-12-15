# 开发、验证与发布

在源码根目录使用 Node.js 22.13 以上的 22.x 和 npm 10。首次安装需要访问 npm 仓库；`npm ci` 会重建依赖目录，验证发布物时使用新的解压目录。

```powershell
npm ci --ignore-scripts
npm run check:dist
node scripts/astron.mjs --help
node scripts/astron.mjs config list --config references/profiles.example.json
node scripts/astron.mjs config check --config references/profiles.example.json --node demo-test --identity proof-a
```

示例地址只用于离线检查。`networkConnected:false` 表示没有联网。查询示例：将 `{"query":"星火令"}` 作为非秘密输入 `query.json`，执行 `node scripts/astron.mjs knowledge search --input query.json`，检查片段、参考页和来源编号。

## 验证

```powershell
node --test tests/knowledge.test.mjs
npm test
npm run check:package
npm audit --audit-level=high
```

定向测试读取 `dist`，源码变更后先构建。全量测试自带构建，用临时文件、合成数据、HTTP/WS mock 和文件故障注入，不访问业务系统。依赖审计需要访问 npm 仓库；即使退出码为零也要检查低危项。不要自动替换协议依赖。三系统任务见 [CI 配置](../.github/workflows/test.yml)，配置存在不代表已经通过。

## 发布核对

1. 核对 `package.json`、锁文件及 CLI 帮助版本，更新[变更记录](../CHANGELOG.md)。检查第三方许可、依赖审计及公开内容，排除凭据、实际部署地址、用户文件、原始 SDK 和内部资料。
2. 仓库同时提交源码和 `dist`。CI 在测试构建前用 `check:dist` 独立编译并逐字节比较。精简 ZIP 使用已检查的打包清单，另含 `package-lock.json` 和公开 `.npmrc`，保留 `dist`，排除开发文件。两者都不带 `node_modules`。
3. `check:package` 不替代最终 ZIP 验证。分别在干净的仓库副本和解压目录按 [README](../README.md) 安装，检查版本和离线查询。
4. 维护者手动发布，Release 仅上传精简 ZIP 和对应的 SHA256SUMS.txt。

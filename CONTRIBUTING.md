# 贡献说明

在完整仓库使用 Node.js 22.13 以上的 22.x 和 npm 10。首次运行 `npm ci --ignore-scripts`、`npm run check:dist`。修改源码后运行 `npm test`（含构建）、`npm run check:dist`、`npm run check:package`。随源码提交对应的 dist，不手改生成文件。说明变更和验证结果，不提交 node_modules、本地配置或原始 SDK。

仅用合成数据、临时文件及 mock 测试，不连接真实业务系统。不得内置节点或绕过逐笔确认。安全问题请参阅 SECURITY.md。

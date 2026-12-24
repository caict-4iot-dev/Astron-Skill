# Astron Skill v1.0.1

- 重写 `README.md` 为面向终端用户的使用说明，精简安装、提问示例与常用操作引导。
- 同步发布包版本号与文档中的下载包名至 `1.0.1`。

# Astron Skill v1.0.0

补齐分布式数字身份（DID）全生命周期能力，并在用户指定的国际主网 `issuer-portal` 部署完成端到端实测：

- 新增内置零外部 DID SDK 依赖的原生 DID/VC 适配器，开放 `did read`（11 类只读）、`did prepare`、`did execute`、`did local-status`（5 类受控写入：申请、创建模板、签发、拒绝、吊销），支持 `standard` 与 `issuer-portal` 双路由及本机防重放落盘。
- 开放完整凭证核验 `did verify`（联动 BOP DDO/TDS/IAM 与实时吊销端点，缺项 fail-closed）、持证方出示证明核验 `did verify-presentation`（含本机防重放 nonce）与选择性披露核验 `did verify-disclosure`。
- 同步实网联调确认的门户契约：`issuer-portal` 申请/签发 `attributes` JSON 格式、`isSel: 0` 仍可能返回 `sel-disclose-ED25519` 凭证的独立核验路径，以及 `holder-download` 按 `credentialId` 一次性下载要求。
- 扩展多节点配置对 DID `holder` / `issuer` / `verifier` 角色的隔离与身份绑定。

其余边界保持不变：节点地址由用户提供，禁止账户权限修改，增强写入未开放，Linux/macOS 实机权限与部分边缘场景尚待后续验证。

# Astron Skill v0.1.0

首个公开预览版。提供本地知识检索、分角色配置、离线密码学和 Keystore、有限合约编译与交易检查、开放平台查询与受控交易、可信存证及证书下载、DID 本地凭证检查与局部验签。

节点由用户提供。禁止修改账户权限。仅部分国际部署经过验证；WSS 仅 mock 验证。DID 远程业务、完整凭证有效性核验和增强写入未开放。Windows 已本地验证，Linux/macOS 尚待 CI。请参阅 README 的能力表及 SECURITY.md。

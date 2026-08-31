# VPS 三端配置向导

`vps-node-setup` 是一个给第一次配置 VPS 的人的分步向导。它会带你登录服务器、安装 3X-UI、创建 VLESS + Reality 节点，再分别测试桌面端、Android 和 iPhone/iPad。

你不需要一次读懂全部命令。Skill 每次只带你做一个小步骤，并告诉你下一条消息怎么回复。

## 安装后怎么开始

安装完成后，新开一个对话，对 AI 说：

```text
帮我配置这台我有权限管理的 VPS，按一步一步来。我是第一次操作，请用简单的话说明。
```

它会先确认权限，再逐项询问 VPS 地址、SSH 端口、用户名和认证方式。SSH 端口要以服务商后台显示的值为准，不能默认填写 22；节点端口会在后面单独确认，8443 只是示例。

## 需要准备什么

你需要已经购买一台 VPS，并能在服务商后台看到：

```text
VPS 地址：YOUR_VPS_IP
SSH 端口：YOUR_SSH_PORT
SSH 用户名：YOUR_SSH_USER
认证方式：密码 / SSH 密钥
本机密钥路径：只填写路径，不发送私钥内容
```

服务商后台的购买、重装系统和其他页面操作由你完成；Skill 会在需要时告诉你具体要点击什么。它不会要求你把密码、私钥、面板密码或 API Token 发到聊天中。

## 运行时会发生什么

- 每次只推进一个步骤；看不懂时可以直接说“请用更简单的话解释”。
- 安装软件、创建节点和生成本地配置前，会先说明影响并等待确认。
- 如果不能直接使用终端或 SSH，会切换为“复制一条命令 → 你执行 → 返回脱敏结果”。
- “导入配置成功”不等于“节点可用”；桌面端、Android 和 iPhone/iPad 都需要实际连接测试。

## 不要发送的内容

- VPS 密码；
- SSH 私钥内容；
- 3X-UI 面板密码或 API Token；
- UUID、Reality 私钥和完整节点链接。

如果 AI 要你把上述内容直接粘贴到聊天中，请先停下来，不要发送。

## 流程和目录

详细流程见 [references/workflow.md](references/workflow.md)。

- `agents/interface.yaml`：输入、能力和输出边界；
- `references/workflow.md`：17 步执行流程；
- `references/input-sources.md`：连接信息来源和失败后的网络排查边界；
- `references/security-and-runtime.md`：安全、权限和运行时要求；
- `references/client-validation.md`：三端验证规则；
- `assets/templates/`：三端 YAML 模板；
- `scripts/`：输入校验、SSH、3X-UI API、节点生成和配置生成工具；
- `security/`：安装来源、网络和权限策略；
- `evals/`：脱敏评测用例；
- `tests/`：离线单元测试。

## 参考文档

- [3X-UI 安装说明](https://github.com/MHSanaei/3x-ui/wiki/Installation)
- [3X-UI Reality 配置说明](https://github.com/MHSanaei/3x-ui/blob/main/docs/content/docs/en/config/reality.mdx)
- [3X-UI 入站 API 说明](https://github.com/MHSanaei/3x-ui/blob/main/docs/content/docs/en/reference/api/inbounds.mdx)
- [Mihomo TLS / Reality 说明](https://wiki.metacubex.one/en/config/proxies/tls/)

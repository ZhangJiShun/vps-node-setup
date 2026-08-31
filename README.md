# vps-node-setup

一个面向初学者的 VPS 三端配置 Skill。

它会按步骤引导你：

- 登录本人购买或明确获授权的 VPS；
- 检查 Ubuntu 和 SSH；
- 安装 3X-UI；
- 创建一个 VLESS + Reality 节点和三个设备账号；
- 生成桌面端、Android、iPhone/iPad 配置；
- 分别完成真实连接测试。

## 安装位置

Skill 的实际目录是：

```text
skills/vps-node-setup
```

安装时要选择这个目录，而不是仓库根目录。目录里面必须直接有 `SKILL.md`。

## 使用前先读

- [Skill 说明](skills/vps-node-setup/README.md)
- [17 步执行流程](skills/vps-node-setup/references/workflow.md)
- [安全和运行规则](skills/vps-node-setup/references/security-and-runtime.md)

这是一个 experimental 版本。是否能自动执行终端、SSH 和本地文件操作，取决于你使用的 AI 工具；没有这些能力时，Skill 会改成“你复制命令执行，再返回脱敏结果”的方式。

## 安全提醒

不要把 VPS 密码、SSH 私钥、3X-UI 密码、API Token、UUID、Reality 私钥、完整节点链接或订阅地址发到聊天中。生成的 YAML 文件包含敏感连接信息，也不要上传到公开仓库或公共网盘。

## 开始使用

安装完成后，新开一个对话，对 AI 说：

```text
帮我配置这台我有权限管理的 VPS，按一步一步来。我是第一次操作，请用简单的话说明。
```

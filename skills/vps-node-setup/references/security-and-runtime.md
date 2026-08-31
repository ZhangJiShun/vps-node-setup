# 安全与运行规则

## 命令边界

- 远程目标必须来自对方明确输入，不扫描网段或猜测端口。
- SSH 命令使用 `ssh -p PORT USER@HOST`；自动化阶段优先密钥或 agent。
- 固定检查命令由脚本维护，不能把聊天文本直接当作 shell 命令执行。
- 高权限操作前用简单的话说明作用、来源、版本和预计修改范围，要求一次明确确认。
- 不执行 `sshpass`，不把密码放在命令参数、环境输出或日志中。
- 不覆盖 `/etc/ssh/sshd_config`、3X-UI 数据库或未知配置文件。

## 3X-UI 安装

安装清单位于 `security/install_manifest.json`。安装脚本必须先下载、核对哈希，再用简单的话说明结果并经过对方确认。官方文档可作为版本和安装方式的事实来源：[3X-UI 安装说明](https://github.com/MHSanaei/3x-ui/wiki/Installation)。

如果当前工具无法隔离安装过程中的面板密码输出，Skill 应暂停并让对方在自己的本地终端安装，然后只收集非敏感的服务状态、面板端口和访问路径。

## 3X-UI API

面板 API 使用本地 SSH 隧道或明确允许的 HTTPS 地址。API 会话和凭据只存在于进程内；状态文件只记录面板地址的安全摘要，不保存密码或 Cookie。API 结构以官方入站接口文档为准：[3X-UI 入站 API](https://github.com/mhsanaei/3x-ui/blob/main/docs/content/docs/en/reference/api/inbounds.mdx)。

## Reality 一致性

服务端保存 Private Key，客户端只使用 Public Key。`dest`/target、SNI/serverName、密钥、Short ID 和客户端 UUID 必须来自同一个配置对象。Reality 字段关系以官方说明为准：[3X-UI Reality 配置](https://github.com/MHSanaei/3x-ui/blob/main/docs/content/docs/en/config/reality.mdx)。

## 状态与文件

- 运行状态只保存非敏感元数据和步骤结果。
- 节点参数和三端配置文件生成到对方指定目录，权限为当前用户可读；必须提醒对方不要把这些文件上传到公开位置。
- 输出只显示文件路径、版本、端口、状态和 SHA-256，不显示配置正文。
- 每次重试前先检查本次运行标识和已有入站，避免重复创建。

## 降级

没有终端能力时，展示一条命令并等待脱敏结果；没有手机控制能力时，逐端指导对方导入和测试；没有可用的 3X-UI API 时，暂停在人工操作步骤。降级必须在结果中明确标记。

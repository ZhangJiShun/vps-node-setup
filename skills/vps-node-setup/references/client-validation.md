# 三端配置与验收

## 公共参数

三端配置必须分别使用对应客户端的 UUID，但共享同一个服务端入站。UUID 是客户端的识别码，不能发到聊天中：

```text
server       = VPS 地址
port         = 实际节点端口
tls          = true
network      = tcp
flow         = xtls-rprx-vision
servername   = 服务端 Reality SNI
public-key   = 服务端 Reality Public Key
short-id     = 同一入站的 Short ID
```

Private Key 不得出现在任何客户端文件；客户端只能使用与服务端配对的 Public Key。

## 模板规则

`assets/templates/desktop.yaml`、`android.yaml` 和 `ios.yaml` 是只读模板。运行时只替换：

```text
YOUR_VPS_IP
YOUR_UUID
YOUR_SNI
YOUR_REALITY_PUBLIC_KEY
YOUR_SHORT_ID
```

节点端口也要从模板中的示例值替换为实际 `YOUR_NODE_PORT`，不能误改 DNS、TUN、代理组和规则。

`MATCH,Proxy` 的含义是：前面规则都没有命中的流量交给 Proxy，不代表所有海外网站都能识别，也不代表所有国内网站都会自动直连。

## 桌面端

1. 导入桌面端 YAML。
2. 选择 Rule/规则模式。
3. 选择对应 Desktop 节点。
4. 按需开启 TUN 并授予权限。TUN 可以理解为“让更多应用的流量经过客户端”，不是节点本身。
5. 实际测试教程指定的国内和境外网站。

## Android

1. 使用支持当前 YAML 字段的 Mihomo/Clash 客户端。
2. 导入 Android YAML。
3. 授予系统 VPN 权限。
4. 选择 Android 节点并启动。
5. 实际测试教程指定的国内和境外网站。

## iPhone/iPad

1. 在 Shadowrocket 中导入 iOS YAML。
2. 选择 iPhone-iPad 节点。
3. 开启 VPN 并允许系统添加 VPN 配置。
4. 确认填写的是 Public Key，不是 Private Key。
5. 实际测试教程指定的国内和境外网站。

## 完成判断

导入成功只说明文件能被客户端读取；TCP 端口成功只说明网络层可达。必须看到客户端实际连接并完成网站访问测试，才能记录该端为 `verified`。

Mihomo 的 TLS/Reality 字段和不同客户端的兼容性，以 [Mihomo TLS/Reality 文档](https://wiki.metacubex.one/en/config/proxies/tls/) 和具体客户端版本为准；遇到字段能导入但无法连接的情况，参考 [Mihomo 兼容性问题记录](https://github.com/MetaCubeX/mihomo/issues/3132)，不要仅凭“导入成功”判断节点可用。

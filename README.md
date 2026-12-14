# Proxy Manager

独立实现的服务端订阅管理器，使用 PostgreSQL 存放订阅、节点缓存、配置、规则集和分享链接。

## 在 Mac 上测试

在仓库目录启动 Docker Desktop，再运行以下命令。使用同一份 `.env` 和数据卷即可跨容器重启保留数据。

```bash
umask 077
test -f .env || printf 'POSTGRES_PASSWORD=%s\nADMIN_PASSWORD=%s\nSESSION_KEY=%s\n' \
  "$(openssl rand -hex 24)" "$(openssl rand -hex 24)" "$(openssl rand -hex 32)" > .env
docker compose up -d --pull always --wait
```

访问 [本地管理页面](http://localhost:8080)，使用 `admin` 和 `sed -n 's/^ADMIN_PASSWORD=//p' .env` 打印的密码登录。需要修改端口时，在 `.env` 中添加 `TEST_PORT=8081`。镜像包含 AMD64 和 ARM64，Docker 会自动选择对应架构。

从源码构建时，改用 `docker compose -f compose.yaml -f compose.build.yaml up -d --build --wait`。Compose 默认只监听回环地址。客户端和服务位于不同设备时，通过可访问的 HTTPS 域名打开 WebUI，再复制订阅链接。HTTPS 反向代理部署在同一主机时，将 `COOKIE_SECURE=true` 写入 `.env` 即可使登录 Cookie 仅通过 HTTPS 发送。

## 管理订阅和配置

1. 在「上游订阅」填入 HTTP(S) 订阅地址或直接粘贴节点。URL 支持自定义 User-Agent 和自动刷新。失败的刷新会保留最近一次成功结果。可按名称保留、排除节点，并添加前缀与后缀。
2. 在「配置文件」勾选上游并创建策略组。每个组可以选择自己的上游子集，使用节点原始名称做不区分大小写的筛选。样式如 `*香港*` 或 `*到期*`，每行一个。选择组类型、规则的匹配顺序和兜底策略后即可预览。
3. 添加通用、Surge 专属或 Mihomo 专属规则。通用规则有类型下拉菜单。专属规则填写客户端语法的匹配部分，例如 `DST-PORT,443`，目标策略通过下拉菜单选择。Mihomo 和 Surge 各自只接收通用与适用的专属规则。
4. 在「规则集」可以从 URL 导入 Mihomo 或 Surge 规则，也可以让服务器自动识别格式。配置引用规则集时会按路由顺序将规则展开。规则集也能独立分享，分别导出 Surge 规则文本和 Mihomo classical provider YAML。
5. 在「预览与链接」检查输出、下载文件，或为同一份配置生成 Surge 和 Mihomo 两种 URL。持有 URL 即可读取输出。轮换或撤销会使已有链接失效。

支持常见的 Mihomo/Clash YAML 节点列表、Surge 节点列表、常见 URI 及 Base64 URI 列表。Mihomo YAML 节点可直接进入 Mihomo 输出，Surge 节点可以直接进入 Surge 输出。Surge 跨格式转换支持 Shadowsocks（含 simple-obfs）、VMess、Trojan、HTTP(S)、SOCKS5、Hysteria 2、VLESS、TUIC、AnyTLS、Snell 和密码认证的 SSH。部分传输选项需要较新的客户端，预览会提示无法转换的节点数量。Surge 与 Mihomo 的专属匹配语法由对应客户端解释。

## 从 URL 导入规则集

1. 在「规则集 → 添加规则集」选择「从 URL 导入」，输入公开的 HTTP(S) 文件地址。`ai_rules.yaml` 一类包含 `DOMAIN-SUFFIX,example.org` 的规则文件选择 Classical。仅列出域名的文件选择 Domain，网段文件选择 IP-CIDR。支持带 `payload` 的 YAML 和每行一条规则的文本。
2. 保存时下载第一份快照。默认每 60 分钟刷新，也可以设为 0 后手动刷新。后续下载或解析失败时，列表显示错误，配置继续使用最后一次成功的快照。
3. 在「配置文件 → 路由规则」添加「引用规则集」，选择这个规则集和目标策略组。规则直接写入 Mihomo 和 Surge 的主配置，客户端更新原有配置订阅时即可获取新规则。
4. 「输出预览」显示后端跳过的 Surge 规则类型以及规则覆盖关系。较早的规则优先。可检测相同匹配条件、域名后缀和 IP 网段的覆盖或部分重叠。复杂表达式和客户端自行获取的规则不会参与这项比较。

Surge 自动转换常用域名匹配、CIDR、部分 GEOIP / IP-ASN 和端口规则。像 `GEOSITE`、域名正则、逻辑表达式这样暂未转换的规则仍可用于 Mihomo，并在 Surge 预览列出。二进制 MRS 请在上游选择对应的 YAML 或文本版本。

## 测试与发布

功能变更先合并到 `testing`。GitHub Actions 在 AMD64 与 ARM64 runner 上验证镜像及 PostgreSQL，通过后发布 `ghcr.io/jerryscript1401/proxy-manager:testing`。在测试环境验证后，将 `testing` 合并到 `main`。`main` 通过同一套检查后发布 `ghcr.io/jerryscript1401/proxy-manager:latest`。

使用仓库的 Compose 测试 `:testing` 时，可以单独启动一个项目和数据卷，在同一台机器上与稳定版并行运行。

```bash
PROXY_MANAGER_IMAGE=ghcr.io/jerryscript1401/proxy-manager:testing TEST_PORT=8081 \
  docker compose -p proxy-manager-testing up -d --pull always --wait
```

稳定版 Compose 默认使用 `:latest`。在原目录执行 `docker compose up -d --pull always --wait` 更新。

## 客户端专属配置

- 界面语言可在登录页或侧栏切换为简体中文、繁体中文或 English。浏览器会记住选择。
- 上游订阅的 User-Agent 可以使用默认值、Clash、Clash Verge Rev、FlClash 或自定义值。首次拉取失败会留在编辑页，数据库不会创建订阅。替换已有订阅的地址或内容失败时，当前数据保持可用。早期版本已存入的无效订阅可以在列表打开并删除。
- 在策略组的「外部策略」填写 GitHub Raw 地址。Clash / Mihomo 使用带 `proxies` 的 YAML 和 `proxy-providers`，Surge 使用策略列表或含 `[Proxy]` 的配置和 `policy-path`。客户端自行下载，界面的本地节点名称筛选用于上游订阅中的节点。
- 配置编辑器的「原始配置」提供独立的 Surge INI 与 Clash / Mihomo YAML 编辑区，可以填写客户端支持的 Tailscale、DNS、模块、iOS 等设置。Surge 同名节合并，`[General]` 的同名选项以原始配置为准。Mihomo 的映射按键合并，`proxies`、`proxy-groups` 和 `rules` 列表追加。原始路由排在图形化规则之后，原始配置提供的 `FINAL` 或 `MATCH` 放在末尾并覆盖图形化兜底策略。保存后可预览完整文件。


## Surge 的 ECH 节点

Surge 导出会保留启用的 ECH，将内联的 `ech-opts.config` 转换成 `ech-config`。上游只提供 `ech-opts.enable` 时，服务端会用系统 DNS 查询域名的 HTTPS 记录，优先使用 `query-server-name`，然后是节点的 SNI 或主机名。DNS 缺少 ECH 配置或查询失败时，预览会显示原因。更新 Surge 订阅可以获得轮换后的 DNS ECH 配置。客户端需要 Surge Mac 6.13 或 Surge iOS 6.1 及以上。

## Surge Mac 与本机 Mihomo

新版 Surge 可以直接使用 VLESS（包括常见的 REALITY / Vision、WebSocket、HTTPUpgrade、gRPC 和 XHTTP 配置），VLESS 需要 Surge Mac 6.12 或 iOS 6.0 及以上。TUIC v4/v5、AnyTLS 和 Hysteria 2 也有原生策略。Hysteria 1 等没有 Surge 原生映射的节点仍可保留在 Mihomo 中。URI 解析新增的字段可通过手动刷新原订阅补进已有缓存。

在 Surge Mac 上，可以用 `external` 把特定流量交给同一台 Mac 上的 Mihomo。先在 Mac 安装 Mihomo，并准备用于桥接的本地 YAML 文件。使用独立配置目录，避免与同时运行的其他 Mihomo 客户端抢占端口或状态文件。

例如将以下内容保存为 `/Users/you/.config/mihomo-surge/config.yaml`，把 URL 换成 Proxy Manager **上游订阅**的 Mihomo 分享链接。

```yaml
socks-port: 10808
allow-lan: false
mode: rule
proxy-providers:
  BridgeNodes:
    type: http
    url: "https://pm.example.org/s/your-token/mihomo.yaml"
    path: ./bridge-nodes.yaml
    interval: 3600
proxy-groups:
  - name: Bridge
    type: select
    use: [BridgeNodes]
rules:
  - "MATCH,Bridge"
```

在 Surge 的原始配置中贴入下面这段，并替换为二进制和配置文件的绝对路径。可以用 `command -v mihomo` 查询实际程序路径。

```ini
[Proxy]
Mihomo = external, exec="/opt/homebrew/bin/mihomo", args="-d", args="/Users/you/.config/mihomo-surge", args="-f", args="/Users/you/.config/mihomo-surge/config.yaml", local-port=10808, udp-relay=true

[Rule]
DOMAIN-SUFFIX,example.com,Mihomo
```

规则命中 `Mihomo` 时，Surge 启动该进程，将流量转发到 `127.0.0.1:10808` 的 SOCKS5 入口。若 Mihomo 已由你手动启动，可用 `Mihomo = socks5, 127.0.0.1, 10808, udp-relay=true` 替代启动策略。每个 `external` 策略对应一个本地端口。若希望 Surge 仍能分别选择每个桥接节点，可以让一个常驻 Mihomo 进程为每个节点配置独立的 SOCKS listener，然后在 Surge 中添加多个 SOCKS5 策略。

`external` 仅限 Surge Mac，Surge iOS 会将它视为 `REJECT`。请把这段添加到单独给 Mac 使用的配置。Proxy Manager 的 Docker 容器负责生成配置和提供订阅，Mihomo 进程由 Mac 本机运行。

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
4. 「规则集」支持逐条编辑或按客户端批量粘贴。配置可以引用规则集，生成时会按原顺序将规则展开。规则集也能独立分享，分别导出 Surge 规则文本和 Mihomo classical provider YAML。
5. 在「预览与链接」检查输出、下载文件，或为同一份配置生成 Surge 和 Mihomo 两种 URL。持有 URL 即可读取输出。轮换或撤销会使已有链接失效。

支持常见的 Mihomo/Clash YAML 节点列表、Surge 节点列表、常见 URI 及 Base64 URI 列表。Mihomo YAML 节点可直接进入 Mihomo 输出，Surge 节点可以直接进入 Surge 输出。跨格式转换覆盖常见的 Shadowsocks、VMess、Trojan、HTTP(S)、SOCKS5 和部分 Hysteria2 参数。VLESS、TUIC 等 URI 可导出到 Mihomo。预览会提示被略过的节点数量，适合在导入前核对。Surge 与 Mihomo 的专属匹配语法由对应客户端解释。

GitHub Actions 在 AMD64 与 ARM64 runner 上分别验证镜像及 PostgreSQL。独立开发分支推送 `:standalone`，`main` 推送 `:latest`，`v*` 标签生成对应版本镜像。

## 客户端专属配置

- 界面语言可在登录页或侧栏切换为简体中文、繁体中文或 English。浏览器会记住选择。
- 上游订阅的 User-Agent 可以使用默认值、Clash、Clash Verge Rev、FlClash 或自定义值。首次拉取失败会留在编辑页，数据库不会创建订阅。替换已有订阅的地址或内容失败时，当前数据保持可用。早期版本已存入的无效订阅可以在列表打开并删除。
- 在策略组的「外部策略」填写 GitHub Raw 地址。Clash / Mihomo 使用带 `proxies` 的 YAML 和 `proxy-providers`，Surge 使用策略列表或含 `[Proxy]` 的配置和 `policy-path`。客户端自行下载，界面的本地节点名称筛选用于上游订阅中的节点。
- 配置编辑器的「原始配置」提供独立的 Surge INI 与 Clash / Mihomo YAML 编辑区，可以填写客户端支持的 Tailscale、DNS、模块、iOS 等设置。Surge 同名节合并，`[General]` 的同名选项以原始配置为准。Mihomo 的映射按键合并，`proxies`、`proxy-groups` 和 `rules` 列表追加。原始路由排在图形化规则之后，原始配置提供的 `FINAL` 或 `MATCH` 放在末尾并覆盖图形化兜底策略。保存后可预览完整文件。

合并后的主线镜像使用 `:latest` 标签。为现有本地测试环境更新版本，在 Compose 所在目录执行 `docker compose up -d --pull always --wait`。

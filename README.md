# Proxy Manager

## 镜像

| 标签 | 镜像地址 |
| --- | --- |
| 稳定版 | `ghcr.io/jerryscript1401/proxy-manager:latest` |
| 测试版 | `ghcr.io/jerryscript1401/proxy-manager:testing` |

支持 `linux/amd64` 和 `linux/arm64`。应用默认监听容器内的 `8080` 端口，管理员用户名为 `admin`。

正式版从 `v1.0` 开始，随后按 `v1.n` 递增。测试版使用 `v1.n.k-testing`，小改动递增 `k`。将测试版晋升到 `main` 时，正式版使用下一个 `v1.n`，下一轮测试从对应的 `v1.n.0-testing` 开始。版本写在 `proxy_manager/VERSION`，构建通过后同时标记 Git 提交和 GHCR 镜像，页面会显示当前版本。`latest` 和 `testing` 分别指向两个分支最近发布的镜像。

测试版和正式版镜像发布前，都需要在 amd64 和 arm64 上通过构建、PostgreSQL 集成测试、重启检查和 Chromium 排错下载测试。CI 会逐项记录跳过的测试及理由，缺少理由会阻断发布。正式版发布会核验已经通过测试并发布的 testing 标签，晋升提交只改版本号。两种架构的必需测试全部通过且零跳过时，可直接晋升到 `main`。正式版发布会拒绝有跳过或预期失败的测试结果。

## 配置排序与路由调试

- 将第一跳的选择方式设为「中继跳板」，再在落地组的「经由中继跳板」选择它。落地组直接加入的节点会经第一跳连接，Surge 写入 `underlying-proxy`，Mihomo 写入 `dialer-proxy`。可把跳板组加入落地组的子策略组，作为仅走第一跳的选项。

- 策略组通过上游订阅、子策略组及内建策略选择成员；分流规则集在「路由规则」中引用并指定策略组。旧版策略组的外部代理引用不再提供新增入口，已有引用默认保留，可在编辑策略组时按客户端勾选移除，保存后生效。移除前请确认策略组有其他成员（空组会回退到 DIRECT）。
- 策略组可选「智能」。Surge 输出原生 `smart`，Clash / Mihomo 输出 `url-test`。智能组使用具体节点，其他策略组可以引用它。若 Surge 导出时没有匹配节点或旧版外部节点源，该组使用直连，预览会提示。
- 在「配置文件」编辑页添加按优先级排列的正则。节点归入第一条命中的正则，未命中项排在最后。重名处理可以保留首项并移除重复项，或为重复节点加编号，支持自定义去重字段、编号位置、数字符号与分隔符。
- 在「规则集」选择「尽量合并本地规则」，填写 Mihomo 和 Surge 各自的原始 URL。服务端能处理时内联对应格式的规则，否则保留该客户端的 URL 引用。Mihomo 的 MRS 会继续使用 URL。
- 在「预览与链接」选择客户端后可以下载调试配置。文件保留策略组、成员关系和路由顺序。节点以编号表示，连接参数和提供者地址会省略或隐藏。用客户端连接记录可以进一步确认运行时命中的规则和出口。

## 备份与恢复

在 **配置文件 → 备份与恢复** 下载源实例的 JSON 备份，再到支持恢复的目标实例选择文件并点击 **恢复备份**。备份包含配置、上游订阅、规则集和缓存，恢复时保留已有项目。相同项目会跳过，发现冲突则整份备份都不会写入。恢复后可在目标实例重新生成分享链接。备份可能包含订阅令牌和节点凭据，请妥善保存。

## 数据库

应用依赖 PostgreSQL。仓库的 Docker Compose 配置会启动 `postgres:17-alpine`，并使用命名卷保存数据库。使用已有 PostgreSQL 时，通过 `DATABASE_URL` 指定连接地址，数据库用户需有权限创建和更新应用所用的表。

## 应用环境变量

| 变量 | 默认值 | 用途 |
| --- | --- | --- |
| `DATABASE_URL` | 必填 | PostgreSQL 连接地址，例如 `postgresql://USER:PASSWORD@HOST:5432/DBNAME`。 |
| `ADMIN_PASSWORD` | 必填 | `admin` 的登录密码，至少 12 个字符。 |
| `SESSION_KEY` | 必填 | 用于签名登录会话的随机字符串，至少 32 个字符。 |
| `COOKIE_SECURE` | `true` | 为 `true` 时，登录 Cookie 仅通过 HTTPS 发送。使用仓库的 Compose 时默认值为 `false`。 |
| `PORT` | `8080` | 应用在容器内监听的端口。 |

## Docker Compose

使用仓库提供的 [compose.yaml](compose.yaml) 时，在同目录的 `.env` 中设置 `POSTGRES_PASSWORD`、`ADMIN_PASSWORD` 和 `SESSION_KEY`，然后运行 `docker compose up -d`。Compose 会生成应用的 `DATABASE_URL`。默认访问地址为 `http://127.0.0.1:8080`。通过 HTTPS 反向代理访问时，在 `.env` 中设置 `COOKIE_SECURE=true`。

| `.env` 变量 | 默认值 | 用途 |
| --- | --- | --- |
| `POSTGRES_PASSWORD` | 必填 | 内置 PostgreSQL 的密码，建议使用随机十六进制字符串。 |
| `PROXY_MANAGER_IMAGE` | `ghcr.io/jerryscript1401/proxy-manager:latest` | Compose 启动的应用镜像。 |
| `LISTEN_ADDRESS` | `127.0.0.1` | 宿主机监听地址。 |
| `TEST_PORT` | `8080` | 宿主机端口。 |

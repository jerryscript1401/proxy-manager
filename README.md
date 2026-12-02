# Proxy Manager

在服务器上用一个 WebUI 管理上游代理订阅。浏览器负责编辑，Node.js 负责拉取、处理和转换，PostgreSQL 保存订阅、组合、缓存、分享记录和设置。每个实例服务一位受信任的管理员。

## 启动

在项目目录内生成首次部署所需的两组密码，已有 `.env` 的部署可直接使用现有配置。

```sh
(umask 077; set -C; {
  echo "POSTGRES_PASSWORD=$(openssl rand -hex 32)"
  echo "ADMIN_PASSWORD=$(openssl rand -hex 24)"
} > .env)
docker compose up -d --build
```

打开 `http://localhost:8080`，用户名为 `admin`，密码为 `.env` 中的 `ADMIN_PASSWORD`。远程访问可通过 SSH 端口转发，也可把 HTTPS 反向代理接到服务器的 `127.0.0.1:8080`。使用域名时，在 `.env` 中将 `PUBLIC_ORIGIN` 设置为浏览器实际访问的地址，例如 `https://subs.example.com`，再运行 `docker compose up -d`。代理需要保留请求的 Authorization 头，访问日志应省略订阅 URL、查询串及凭据。

1. 打开「订阅」，新建单条订阅。填入名称和上游 URL，也可以粘贴本地节点。按需设置上游 UA、超时及处理操作。
2. 用预览查看处理前后的节点，保存。上游内容在预览、刷新、下载或计划任务触发时拉取，符合缓存条件的响应也会写入 PostgreSQL。
3. 新建组合订阅，按顺序选择订阅源，可再对整个集合设置过滤、重命名、去重和排序。
4. 根据客户端复制输出链接。管理下载使用管理员认证；希望客户端只凭链接定时更新时，开启下面的资源分享，无需给客户端提供管理密码。

## Sub-Store 功能清单

本版锁定并从源码构建 [Sub-Store 2.44.37](https://github.com/sub-store-org/Sub-Store/tree/7a7fcb38eb5f936e88c19fbb05a72d05e76491ab) 和 [WebUI 2.34.6](https://github.com/sub-store-org/Sub-Store-Front-End/tree/fdea554e75813a3b7884b5916b2f8c4d933d04d8)。补丁负责持久化、登录、分享入口以及 WebUI 的同源后端地址。下表区分随引擎提供的能力和本仓库的验证范围。

| 功能 | 可用于什么 | 本版范围 |
| --- | --- | --- |
| 上游订阅 | 多 URL、本地内容、自定义 UA、超时、代理、流量及到期信息、刷新和缓存 | 已验证远程 URL 拉取、预览、缓存及重启读取 |
| 组合订阅 | 按顺序合并多个订阅，在订阅级和组合级分别处理节点 | 已验证组合输出 |
| 节点处理 | 正则与地区/协议筛选、去重、排序、重命名、旗帜、属性修改、域名解析及自定义 JS | 使用上游处理器 |
| 客户端转换 | Mihomo、Surge、Loon、Quantumult X、Stash、Egern、Shadowrocket、sing-box、Surfboard、V2Ray URI、JSON 等。客户端支持的节点协议各异 | 已验证示例 SS 节点导出 Mihomo、Surge |
| 配置与文件 | 托管本地或远程文件、用模板和订阅生成完整的客户端配置、脚本与覆写 | 使用上游文件编辑器和生成器 |
| 分享 | 单条订阅、组合、文件的资源令牌，支持到期、限次和撤销 | 公开入口默认关闭；已测资源绑定、限次、撤销和重启 |
| 同步与备份 | 发布到 GitHub Gist 或 GitLab Snippet，按计划更新产物；导入导出备份 | 使用上游适配器，外部服务需另配凭据 |
| 管理与扩展 | 日志、归档恢复、推送、MMDB 地理查询、借助 HTTP-META 的节点测试 | 使用上游管理界面；推送、数据库文件和 HTTP-META 按需另配 |

完整的输入与输出协议矩阵、客户端限制、脚本接口和部署相关差异见[官方文档](https://sub-store-org.github.io/doc/guide/getting-started)和[格式索引](https://sub-store-org.github.io/doc/reference/formats)。

## 图形化订阅文件

进入「文件 → 图形化订阅文件编辑器」。每个策略组选择一个上游订阅或组合，按节点名称设置包含、排除关键词（逗号分隔，忽略大小写，排除优先），可分别预览 Surge 和 Mihomo 的匹配节点。空组会阻止对应配置导出。

规则按列表顺序匹配。选择通用、Surge 专属或 Mihomo 专属，可直接填写域名、网段等匹配内容，或引用客户端拉取的外部规则集 URL。选择目标策略和兜底策略。在服务器设置 PUBLIC_SHARES=true，勾选文件的订阅链接并保存，同一份文件即可复制两种完整配置链接，本地规则集也有独立链接。保存修改后原链接继续有效，关闭发布并保存会撤销所有关联链接。Surge 使用可嵌入的单行节点，依赖独立 WireGuard 接口段的节点不参与匹配。

Actions 手动构建可选 arm64（默认）、amd64 或 both。PR 页的 Artifacts 可直接下载 proxy-manager-linux-arm64-oci；正式 GHCR 标签按服务器架构自动选择镜像。

## 分享

在 `.env` 设置 `PUBLIC_SHARES=true` 并重建应用容器（`docker compose up -d`）。从 WebUI 为具体的订阅、组合或文件创建分享，保留自动生成的随机令牌，可配置有效期或访问次数。客户端使用界面复制的地址，例如 `/share/sub/<名称>?token=<随机令牌>`。分享只允许 GET 下载和目标格式选择。删除令牌使链接失效；已经下载的节点仍保存在接收方设备中。

当前实现沿用上游可再次复制链接的模型，令牌随配置保存在数据库中，数据库备份应视为凭据。后续若采用纯路径 `/s/<token>`，可以为每台设备生成独立的 32 字节随机令牌，数据库只保存摘要、资源、有效期和撤销状态，签发时显示一次。UUIDv4 也可以作为随机凭据；链接一旦被转发，持有者就能使用，路径的写法不改变这一点。

## 运行参数与数据

| 变量 | 行为 |
| --- | --- |
| `DATABASE_URL` | PostgreSQL 连接串。也支持通过 `PGPASSWORD` 独立传入数据库密码。启动时创建表。 |
| `ADMIN_PASSWORD` | HTTP Basic 管理密码，最少 16 个字符。公网入口使用 HTTPS。 |
| `PUBLIC_ORIGIN` | WebUI 的浏览器源，默认为 `http://localhost:8080`。 |
| `PUBLIC_SHARES` | 设为 `true` 后开放已有令牌对应的资源下载。 |
| `SUB_STORE_PRODUCE_CRON` | 按上游语法定时预处理订阅，如 `0 */2 * * *,sub,work` 表示每两小时处理名为 work 的单条订阅。上游时间表达式依容器时区执行。 |

数据库表 `proxy_manager_state` 按命名空间和键保存 JSON。JSON 保留配置中的键顺序。引擎完成一次持久化调用时，变更的键会一起提交。数据库连接持有排他 advisory lock，同一数据库同时运行一个应用实例；数据库连接中断后进程退出，Compose 重启时重新加载已提交数据。数据库角色需要在专用数据库中创建和读写表的权限。可用 `pg_dump` 备份整个数据库，升级前保留备份。

服务端自定义 JS 以应用账户权限执行，能够访问其文件和网络，只向受信任的管理员开放编辑权限。WebUI 的语言、主题、后端列表等浏览器偏好由浏览器保存。

## OCI 镜像与验证

GitHub Actions 在 PR 上构建镜像，用 PostgreSQL 17 对最终镜像运行集成测试，并分别在原生 ARM64、AMD64 runner 上测试、上传对应 OCI 归档。合入 main 后发布 `ghcr.io/jerryscript1401/proxy-manager:latest` 与提交标签；推送 `v*` 标签时发布对应版本。发布镜像包含 linux/amd64 和 linux/arm64。

本地已有 Docker 和专用测试数据库时，可在 Linux 上按工作流同样的方式运行测试。以数据库监听宿主机 5432 为例：

```sh
docker build -t proxy-manager:test .
docker run --rm --network host -e DATABASE_URL \
  -v "$PWD/test:/app/test:ro" proxy-manager:test node --test test/integration.test.cjs
```

测试创建独立 schema，运行本地 HTTP 上游，验证拉取、预览、组合转换、数据库单写者、重启、分享限次和撤销。测试结束后删除该 schema。

## 来源

服务端及本项目修改采用 AGPL-3.0，WebUI 保留上游 GPL-3.0 许可。源码版本记录在 Dockerfile，改动保存在 `patches/`；运行时的 `/source` 链接指向此仓库。镜像内的 `/app/licenses` 保留上游许可文本。

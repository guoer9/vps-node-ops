# VPS 节点运维工具

这是一个用于搭建、发布和维护单节点 VPS 服务的 Python 项目，包含部署脚本、版本发布控制器、账号与订阅服务、systemd 单元文件及自动化测试。

## 项目内容

- `ops/` 提供初始化、发布打包、SSH 运维、证书同步、健康探测、备份和恢复工具。
- `panel/` 包含账号管理、订阅发布、流量统计、服务配置和 systemd 单元文件。
- `tests/` 覆盖打包、发布晋升与回撤、初始化、账号生命周期、订阅、探测和恢复流程。

项目实现了通过 Cloudflare Tunnel 接入的 WSS、使用 REALITY 的 VLESS XHTTP 与 Vision，以及 Hysteria 2。具体节点、凭据、订阅令牌和服务器访问信息由本机配置或环境变量提供。

## 本地示例配置

仓库中的 `ops/node-target.json` 使用文档保留地址和示例值。SSH 主机指纹标记为未经核验，连接程序会拒绝使用该配置。连接真实服务器前，应替换示例节点地址和访问参数，并核验服务器主机指纹。

不要将真实节点配置、`.env` 文件、SSH 密钥、账号数据库或生成的订阅文件提交到仓库。

## 安装与测试

需要 Python 3.9 或更新版本，以及 `uv`。

```sh
uv sync --extra test --locked
uv run --locked pytest -q
```

首次部署前，请先阅读 `ops/bootstrap.py`、`ops/package.py` 和 `ops/node.py`，了解初始化、发布打包和节点控制流程。

## 本地构建发布包

在克隆后的仓库根目录运行以下命令。打包器从当前 Git 提交读取部署源码，输出压缩包、SHA-256 校验值和文件清单。

```sh
uv run --locked python ops/package.py demo
```

生成的文件位于 `output/releases/demo.tar.gz`。压缩包中的节点配置只包含运行所需的地址字段。示例地址用于验证打包流程，部署时需准备实际节点配置和服务凭据。

## 版本管理

项目使用语义化版本标签。版本变更记录见 [CHANGELOG.md](CHANGELOG.md)。发布时同步更新包版本、依赖锁文件和变更说明，并为发布提交创建附注标签。

# EasyDown

管理员上传文件，生成带有效期和密码保护的临时下载链接，用于文件分发。

## 特点

- **极简部署** — 单个 Go 编译产物，无外部依赖，下载即运行
- **临时链接** — 生成带有效期的下载链接，过期后需重新获取
- **密码保护** — 可为每个文件单独设置下载密码
- **文件别名** — 用自定义名称隐藏真实文件名，保护隐私
- **链接复用** — 文件内容更新后重新上传，下载链接保持不变
- **管理后台** — Web 界面管理文件，支持别名/密码/有效期在线编辑
- **SSO 集成** — 支持 GoAuth 统一认证登录（可选）
- **Cloudflare 友好** — 全页面渲染，无 302 跳转，可在 Cloudflare 代理下正常工作
- **轻量资源** — ~20MB 内存占用，适合低配 VPS 或嵌入式设备

## 适用场景

- **个人文件分享** — 替代 WeTransfer、奶牛快传等临时文件分享服务
- **软件分发** — 发布安装包或更新包，链接附带时效性和密码保护
- **内部工具** — 团队内快速分享构建产物、日志或调试文件
- **静态站点配套** — 固定下载链接嵌入前端页面，更新文件时无需修改页面代码
- **自托管隐私** — 文件不上传第三方，数据完全自主掌控

## 快速开始

```bash
# 下载编译好的二进制
wget https://github.com/52op/easydown/releases/latest/download/easydown-linux-amd64.zip
unzip easydown-linux-amd64.zip

# 运行（会自动生成 config.json）
./easydown

# 打开浏览器访问 http://localhost:8085/admin/
# 默认账号密码： admin / admin123
```

## 配置

编辑 `config.json`：

| 字段 | 说明 | 默认值 |
|------|------|--------|
| `port` | 监听端口 | `8085` |
| `admin_user` | 管理员用户名 | `admin` |
| `admin_password` | 管理员密码 | `admin123` |
| `default_ttl` | 下载链接默认有效期（秒） | `3600` |
| `upload_dir` | 文件存储目录 | `uploads` |
| `data_file` | 文件记录数据文件 | `data.json` |
| `download_base_url` | 下载链接地址前缀（可选） | `""` |
| `auth_mode` | 认证模式：`local` 或 `sso` | `local` |

## License

MIT

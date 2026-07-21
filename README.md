# EasyDown

轻量级文件下载服务器。上传文件 → 生成有时效的下载链接，支持密码保护。

## 场景

把下载链接放在静态 HTML 页面（个人博客、公司官网）中，用户点击后：

- **无密码** → 自动生成短期 Token → 直接下载（用户无感知）
- **有密码** → 输入密码 → 生成短期 Token → 下载

Token 过期后用户刷新原页面即可重新获取，原入口链接永久有效。

## 快速开始

下载对应平台的二进制文件并运行：

```bash
# Windows
easydown-windows-amd64.exe

# Linux
chmod +x easydown-linux-amd64
./easydown-linux-amd64
```

首次运行自动创建 `config.json`。

## 使用

### 管理后台

访问 `http://localhost:8080/admin/`，默认登录凭据：

| 用户名 | 密码 |
|--------|------|
| letvar | it0731.cn |

登录后可上传文件、管理文件、修改密码和系统设置。

### 嵌入静态 HTML

```html
<!-- 普通下载 -->
<a href="http://your-server:8080/d/{fileId}">下载文件</a>

<!-- 密码保护下载 -->
<a href="http://your-server:8080/d/{fileId}">下载文件（需密码）</a>
```

### 浏览器直接访问

```
http://your-server:8080/d/{fileId}
```

## 配置

`config.json` 在首次运行时自动生成：

```json
{
  "admin_user": "letvar",
  "admin_password_hash": "$2a$10$...",
  "port": 8080,
  "upload_dir": "uploads",
  "data_file": "data.json",
  "token_secret": "随机十六进制字符串",
  "default_ttl": 300
}
```

| 字段 | 说明 | 修改后生效方式 |
|------|------|---------------|
| `admin_user` | 管理员用户名 | 即时生效 |
| `admin_password_hash` | bcrypt 哈希后的密码 | 即时生效 |
| `port` | 监听端口 | 需重启 |
| `upload_dir` | 上传文件存储目录 | 需重启 |
| `default_ttl` | 下载链接默认有效期（秒） | 即时生效 |

> 用户名和密码也可以在管理后台修改，修改后自动写入配置文件。

## 原理

```
用户点击 /d/{fileId}
  ├─ 有密码 → 显示密码输入页 → POST 提交密码
  └─ 无密码 → 自动签发 Token
       ↓
  302 跳转到 /d/{fileId}/dl/{token}
       ├─ Token 有效（默认 300 秒）→ 下载文件
       └─ Token 过期 → 显示"链接已过期，返回重新获取"
```

- Token 使用 **HMAC-SHA256** 签名，内嵌过期时间，服务端无需存储
- 密码使用 **bcrypt** 哈希存储

## 从源码构建

```bash
git clone https://github.com/yourname/easydown.git
cd easydown

# Windows
go build -ldflags="-s -w" -o easydown.exe .

# Linux / macOS
GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o easydown .
```

## License

MIT

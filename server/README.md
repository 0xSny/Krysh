# Krysh Sync Server (Go 1.24+, M4)

纯标准库、零 CGO、零外部依赖的轻量级零知识密文同步服务端，单二进制即可部署于个人 1C1G VPS。

## 核心安全特性

- **零知识**：客户端先用 Argon2id 派生 Master Key，再经 BLAKE2b 域分离派生 `auth_hash_hex` 上传，服务端永不接触主密码原文、MK 或 VDK；服务端对 `auth_hash_hex` 再加随机盐执行 PBKDF2-HMAC-SHA256 存储。
- **CAS 乐观锁**：`POST /v1/sync/push` 严格校验 `base_version == server.version && version > server.version`，冲突记录附带服务端当前密文返回客户端处理，绝不静默覆盖。
- **SSE 实时推送**：`GET /v1/sync/events?vault_id=...` 实时通知其他在线设备拉取最新增量密文。
- **修改主密码**：`POST /v1/auth/change-password` 以旧认证哈希鉴权，原子替换凭据与 Vault Header，并吊销该账号此前签发的全部令牌。

## 数据目录

`KRYSH_DATA_DIR`（默认 `./data`）下每个用户、每个 Vault 各存一个 JSON 文件（`users/<sha256>.json`、`vaults/<sha256>.json`），写入仅重写受影响的 Vault 并逐 Vault 加锁，不同 Vault 的同步互不阻塞。每次写入均为临时文件 + fsync + 原子 rename。

旧版本的单文件 `krysh_state.json` 会在首次启动时自动迁移，原文件保留为 `krysh_state.json.migrated`，确认无误后可自行删除。备份时直接复制整个数据目录即可。

## 本地测试与交叉编译 Linux 二进制

```powershell
cd server
go test -v ./...
$env:GOOS='linux'; $env:GOARCH='amd64'; $env:CGO_ENABLED='0'
go build -trimpath -ldflags="-s -w" -o krysh-server-linux-amd64 ./cmd/krysh-server
```

## VPS 部署建议

1. 将编译出的 `krysh-server-linux-amd64` 上传至 `/usr/local/bin/krysh-server`，配合 [krysh-server.service](../server/deploy/krysh-server.service) 作为 systemd 服务运行（注册完自己的账号后建议设 `KRYSH_ALLOW_REGISTER=false`）。
2. 使用 [Caddyfile.example](../server/deploy/Caddyfile.example) 反代并提供自动 HTTPS（`flush_interval -1` 保证 SSE 事件零缓冲实时送达）。

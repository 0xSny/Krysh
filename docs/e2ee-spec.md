# Krysh 零知识端到端加密（E2EE）与同步规范

本文档定义 Krysh 的密钥派生、信封加密、本地存储隔离、防篡改认证数据（AAD）以及增量同步契约。

---

## 1. 核心安全目标

1. **零知识云端**：自建 Go 服务端永远无法获取用户主密码原文、Master Key（MK）、Vault Data Key（VDK）或任何明文私钥/主机凭据。
2. **改密/恢复不重加密全库**：采用双层信封加密，修改主密码或使用恢复密钥仅需重新包裹 VDK。
3. **跨端密文防替换**：每条密文通过 AEAD AAD 强绑定自身 `vault_id`、`entity_type`、`entity_id` 与 `schema_version`，防止服务端或中间人将 A 记录密文挪用到 B 记录。
4. **并发与删除不复活**：所有同步实体采用 UUIDv7 主键与 Tombstone 软删除机制；私钥等高价值凭据冲突时绝不静默覆盖。

---

## 2. 密钥层次与存储分离架构

为了解决“修改主密码或使用恢复码解锁时，如果数据库密钥直接依赖主密码就会出现鸡生蛋问题”，Vault 存储严格拆分为两份文件：

### 2.1 `vault.header.json`（明文头部元数据 + 密钥信封）
包含创建时随机生成的盐值与两份独立的 VDK 包裹密文：

```json
{
  "header_version": 1,
  "vault_id": "0193f1a2-...",
  "key_version": 1,
  "salt_b64": "...",
  "kdf": {
    "algorithm": "argon2id13",
    "opslimit": 2,
    "memlimit": 67108864
  },
  "wrapped_vdk_mk": {
    "nonce_b64": "...",
    "ciphertext_b64": "..."
  },
  "wrapped_vdk_recovery": {
    "nonce_b64": "...",
    "ciphertext_b64": "..."
  }
}
```

- **Master Key (MK)**：32 字节，由 `master_password` + `salt` 经 **Argon2id**（生产默认 `OPSLIMIT_INTERACTIVE` / `MEMLIMIT_INTERACTIVE`）派生。
- **Vault Data Key (VDK)**：32 字节真随机密钥，仅在内存中持有，退出时通过 `sodium_memzero` 安全擦除。
- **Recovery Key**：32 字节真随机密钥，以无歧义 Crockford/RFC4648 Base32 分组字符串展示给用户离线备份；用其可直接解包 `wrapped_vdk_recovery` 获取同一个 VDK。
- **包裹 AAD**：
  - `wrapped_vdk_mk`：`krysh:vdk-wrap:mk:v1:<vault_id>:<key_version>`
  - `wrapped_vdk_recovery`：`krysh:vdk-wrap:recovery:v1:<vault_id>:<key_version>`

### 2.2 `vault.db`（SQLCipher 整库静态加密）
- SQLCipher 加密密钥并非 VDK 原文，而是通过 **BLAKE2b-256 keyed hash** (`crypto_generichash`) 进行域分离派生：
  `sqlcipher_key = BLAKE2b-256(key = VDK, message = "krysh:sqlcipher:v1:" + vault_id)`
- 打开数据库后以 `PRAGMA key = "x'<64hex>'"` 解锁整库，并开启 `PRAGMA journal_mode = WAL;` 与 `PRAGMA foreign_keys = ON;`。
- 本地操作系统安全存储（Windows DPAPI/Hello 或 iOS Keychain/FaceID）可缓存 MK（或经用户授权的解锁凭据），实现免每次手输主密码。

---

## 3. 实体级 AEAD 加密规范

除整库 SQLCipher 静态加密外，每条业务实体在写入 `sync_entities` 表或通过网络/离线包同步时，还具备独立的实体级密文载荷：

- **算法**：`XChaCha20-Poly1305-IETF`（24 字节随机 Nonce + 16 字节认证标签）。
- **明文载荷**：对应实体的规范 JSON（含 `schema_version` 与业务字段）。
- **关联认证数据（AAD）**：
  ```text
  krysh:entity:v2:<vault_id>:<entity_type>:<entity_id>:<schema_version>:<version>:<updated_at_ms>:<deleted_at_ms|null>:<key_version>
  ```
- `soft_delete` 与冲突 rebase 均须使用更新后的元数据构造新 AAD 并以全新随机 Nonce 重加密密文；若同步传输或导入离线包时，记录的 `id`、`entity_type`、`schema_version`、`vault_id`、`version`、`updated_at_ms`、`deleted_at_ms` 或 `key_version` 被任何篡改，AEAD 解密必将失败并拒绝入库。

---

## 4. 同步元模型与 Tombstone 规范

每条记录在 `sync_entities` 中携带以下元数据：
- `id`：RFC 9562 **UUIDv7**（含 48 位毫秒时间戳与单调序列，全局无冲突）。
- `entity_type`：`host` | `group` | `ssh_key` | `identity` | `known_host` | `snippet` | `script` | `port_forward`。
- `schema_version`：正整数（当前为 `1`），用于跨版本兼容拦截。
- `version`：单调递增整数，每次本地修改或软删除加 1。
- `base_version`：上次成功同步时的服务端版本号。
- `updated_at_ms`：UTC 毫秒时间戳。
- `deleted_at_ms`：可选 UTC 毫秒时间戳；非空表示 Tombstone（软删除），同步后仍保留墓碑记录，禁止物理删除。
- `sync_state`：`clean` | `dirty` | `conflict`。

---

## 5. 离线加密包（`.kryshvault`）与云端扩展口子

### 5.1 离线包格式（M0~M3）
```json
{
  "bundle_version": 1,
  "exported_at_ms": 1733730000000,
  "vault_header": { "...": "..." },
  "records": [
    {
      "id": "...",
      "vault_id": "...",
      "entity_type": "host",
      "schema_version": 1,
      "version": 3,
      "updated_at_ms": 1733729999000,
      "deleted_at_ms": null,
      "key_version": 1,
      "nonce_b64": "...",
      "ciphertext_b64": "..."
    }
  ]
}
```

### 5.2 冲突处理规则
- 本地 `clean` 且远端 `version > local.version`：直接应用远端记录（包含 Tombstone）。
- 本地 `dirty` 且远端 `version > local.base_version`：触发冲突：
  - 对 **`ssh_key`**（及后续含凭据类实体）：**绝不静默覆盖**，自动以新 UUIDv7 生成一份副本（标签附加 `(conflict copy)`），保留双方私钥内容并计入 `conflicts`。
  - 对普通记录：标记冲突统计，供上层展示或按策略合并。

### 5.3 M4 Go 服务端接口契约（`ISyncTransport`）
- `POST /v1/auth/prelogin`：仅返回派生认证密钥所需的最小参数（`vault_id`、`salt_b64`、`kdf`），绝不返回 `wrapped_vdk_mk` 等密钥信封密文，且对不存在用户返回确定性伪造参数以防账号枚举（伪造 `vault_id` 的 UUIDv7 时间戳不会晚于当前时间，并会随时间推移落入近期区间，避免近期注册的真实账号仅凭时间戳即可被识别）。客户端必须拒绝低于 `argon2id13` interactive 档位（`opslimit ≥ 2`、`memlimit ≥ 64 MiB`）的 prelogin KDF 参数，防止恶意服务端降级 KDF 后离线爆破回传的认证哈希。
- `POST /v1/auth/change-password`：以旧 `auth_hash_hex` 鉴权（不接受仅凭令牌），原子替换登录凭据与按新主密码重新包装的 Vault Header，并提升账号的鉴权纪元（auth epoch），此前签发的所有令牌立即失效，返回调用设备的新令牌。VDK 不变，密文记录无需重新加密。
- `GET /v1/vault/header`：鉴权后获取完整的 `vault.header.json`（含 `wrapped_vdk_mk` 与 `wrapped_vdk_recovery`）。
- `PUT /v1/vault/header`：上传 Header；内容等价时为空操作；若 `salt_b64` 与服务端现有 Header 不同（即主密码已在其他设备修改）返回 `409`，防止仍持旧密码的设备把 Header 回滚。该设备需输入新主密码，校验其解出的 VDK 与本地一致后采用云端 Header。
- `POST /v1/sync/pull`：携带 `cursor`（可选 `limit`，默认 500、上限 1000，单页约 4 MiB）分页拉取增量密文；响应含 `next_cursor` 与 `has_more`，客户端在 `has_more` 为真时从 `next_cursor` 继续拉取。
- `POST /v1/sync/push`：批量提交 `dirty` 密文记录，服务端基于 `base_version` 执行乐观锁校验，冲突返回 `409`。
- `GET /v1/sync/events`：SSE 事件流，通知在线设备立即执行增量 `pull`。

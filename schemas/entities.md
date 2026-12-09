# Krysh 实体数据契约规范

所有实体均以 UTF-8 JSON 序列化并经 XChaCha20-Poly1305 加密存储。每个实体必须包含整数字段 `schema_version`（当前全为 `1`）。若核心库遇到高于自身已知上限的 `schema_version`，必须拒绝解析并返回 `UnsupportedSchemaVersion`。

## 1. 实体清单

| `entity_type` | Schema 文件 | 说明 |
| :--- | :--- | :--- |
| `host` | [host.schema.json](../schemas/host.schema.json) | SSH 主机连接配置（支持分组与跳板机引用） |
| `group` | [group.schema.json](../schemas/group.schema.json) | 树形主机分组及默认继承配置 |
| `ssh_key` | [ssh_key.schema.json](../schemas/ssh_key.schema.json) | SSH 私钥、公钥与口令保护凭据 |
| `known_host` | [known_host.schema.json](../schemas/known_host.schema.json) | 服务器主机公钥指纹（防 MITM 变更拦截） |
| `vault_bundle` | [vault_bundle.schema.json](../schemas/vault_bundle.schema.json) | 离线 `.kryshvault` E2EE 同步交换包 |

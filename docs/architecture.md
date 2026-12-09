# Krysh 架构设计文档（修订版）

> 本文档固化 Krysh 项目的核心架构约束、跨平台边界、渲染策略与分阶段演进路线。所有后续开发必须严格遵循本文档决策，严禁引入任何 WebView / Electron / JS 运行时套壳。

---

## 1. 总体分层：共享 C++23 核心 + 纯原生 UI 壳

```text
+-----------------------------------+      +-----------------------------------+
|     Windows 原生端 (Qt 6 Quick)    |      |     iOS 17.0+ 原生端 (SwiftUI)     |
|  - QML + Mica/Acrylic 浅色液态玻璃  |      |  - SwiftUI 业务界面 + FaceID 解锁  |
|  - ITerminalRenderer 抽象接口      |      |  - UIKit/Metal 终端画布与扩展键盘条 |
|  - Qt 原生文本引擎 + 脏行重绘缓存    |      |  - 保留屏显 + 切回前台静默重连      |
|  - Windows DPAPI / Hello 保护 MK   |      |  - iOS Keychain 保护 MK           |
+-----------------+-----------------+      +-----------------+-----------------+
                  | 直接链接 C++23 或 C ABI                   | 纯 C ABI (extern "C")
                  +-------------------+----------------------+
                                      v
+------------------------------------------------------------------------------+
|                   krysh-core (纯 C++23 跨平台核心库，零 UI 依赖)                |
|  +--------------+  +--------------+  +---------------+  +-----------------+  |
|  |  SSH / SFTP  |  |  VT 终端内核  |  | E2EE 密码学引擎 |  | 存储与同步引擎   |  |
|  |  libssh2 +   |  |  libvterm +  |  | Argon2id +    |  | SQLCipher +     |  |
|  |  OpenSSL 3   |  | Scrollback   |  | XChaCha20-    |  | UUIDv7/Tombstone|  |
|  |  JumpHost    |  | Dirty Tracking| | Poly1305      |  | ISyncTransport  |  |
|  +--------------+  +--------------+  +---------------+  +--------+--------+  |
+------------------------------------------------------------------|-----------+
                                                                   | ISyncTransport
                                                                   | (M0~M3 离线包 / M4 HTTP+SSE)
                                                                   v
                                           +-----------------------------------+
                                           |    自建 VPS 云端 (Go 1.24+, M4)    |
                                           |  - 零知识密文同步 (REST + SSE)     |
                                           |  - 二期扩展：TCP 中继会话漫游       |
                                           +-----------------------------------+
```

---

## 2. 关键技术决策（已拍板）

### 2.1 Windows 原生 UI 与视觉风格
- **框架**：Qt 6.8+ **Qt Quick (QML)**，结合 Windows 原生 **Mica / Acrylic** 窗口半透明毛玻璃效果。
- **视觉基调**：默认采用**明亮、通透的浅色/半透明液态玻璃风格**（非传统黑灰暗色卡片），同时终端配色支持浅色通透与经典终端主题自由切换。
- **终端渲染策略**：
  - M1 阶段**禁止手撸 DirectWrite / FreeType GPU 字形图集**。
  - 终端画布基于 **Qt 原生文本引擎 + 脏行局部重绘缓存** 实现，优先确保 **100% 完美的中文混排、Emoji、Nerd Fonts 图标、HiDPI 缩放以及 Windows 中文 IME 光标跟随**。
  - 渲染层必须通过 `ITerminalRenderer` 抽象接口解耦，仅在后期实测出现帧率/吞吐瓶颈时再切换为 QRhi 渲染后端。

### 2.2 跨平台核心与纯 C ABI 边界
- **C++23 兼容子集**：`krysh-core` 采用 Windows MSVC 与 Apple Clang (iOS 17.0+) 均稳定支持的 C++23 特性子集（如 `std::expected`, `std::span`, `std::string_view`, `std::filesystem`），避免使用 Apple Clang 滞后的特性（如 `<print>`, `std::jthread` 等）。
- **强制纯 C ABI 边界**：
  - `krysh-core` 对外通过 `core/include/krysh/c_api.h`（纯 C99 `extern "C"` 接口与不透明句柄）暴露能力。
  - iOS Swift 端仅通过 `KryshCore.xcframework` 调用纯 C ABI，**严禁使用 Swift C++ Interop 暴露 C++23 模板或标准库类型**。
  - 所有 C++ 异常必须在 `c_api.cpp` 边界内捕获并转换为 `krysh_status_t` 与 UTF-8 错误消息。

### 2.3 轻量级序列化替代 Protobuf
- 放弃在 C++ 核心层引入 `libprotobuf`，避免后期 iOS `XCFramework` 交叉编译与依赖链膨胀踩坑。
- 统一采用 **`nlohmann/json` 规范 JSON + 强整数 `schema_version`** 作为内部实体序列化与离线包/同步载荷格式。
- 核心库解析任意实体或同步包时严格校检 `schema_version`：不支持的未来高版本直接返回 `UnsupportedSchemaVersion` 错误，防止旧客户端静默丢字段。

### 2.4 iOS 后台保活与二期会话漫游策略
- **最低系统版本**：**iOS 17.0+**。
- **M3 保活策略**：优先实现**保留当前终端屏显内容 + 切回前台静默重连**，不做 Mosh UDP 协议通道。
- **远期扩展**：二期由 Go 同步服务端提供加密 **TCP 中继**以扩展会话漫游能力。

### 2.5 依赖与协议合规
- SSH/SFTP：`libssh2`（BSD-3 许可，双端静态链接无 LGPL 合规风险）+ `OpenSSL 3`。
- VT 终端状态机：`libvterm`（MIT）+ C++23 Scrollback 与脏行跟踪层。
- 密码学：`libsodium`（Argon2id + XChaCha20-Poly1305 + BLAKE2b + `sodium_memzero`）。
- 本地加密存储：`SQLCipher`（整库静态加密 + WAL 模式）。

---

## 3. 分阶段里程碑（修订版）

- **M0（底座建设，当前阶段）**：
  - Monorepo 与 CMake + vcpkg (C++23) 构建体系
  - 修订版架构文档、E2EE 安全规范与 JSON Schema 契约
  - `krysh-core` 核心模块：密码学引擎、UUIDv7、强版本化实体模型、SQLCipher 仓储（Tombstone + 脏追踪）、`ISyncTransport` 与离线 `.kryshvault` 导入导出、纯 C ABI (`c_api.h`) 与全套 Catch2 / C 冒烟测试。
- **M1（Windows MVP）**：
  - 聚焦打通：E2EE 密钥与主机加密库 + `libssh2` 核心连接（密码 / 私钥 / Known Hosts）+ Qt 6 Quick 浅色液态玻璃 UI + 单窗/多标签、中文/IME 完美的终端画布。
  - *注：Windows 本地 ConPTY 终端已后移至 M2。*
- **M2（Windows 进阶）**：
  - Windows 本地 ConPTY 终端（PowerShell / CMD / WSL2）、嵌套分屏与广播输入、多级跳板机（Host Chaining）、双栏 SFTP、Snippets、端口转发、离线 `.kryshvault` 导入导出。
- **M3（iOS 17.0+ 原生端）**：
  - 编译 `KryshCore.xcframework`（纯 C ABI），搭建 SwiftUI + UIKit/Metal 原生终端、自定义扩展键盘条、FaceID 解锁与离线包双端互通验证。
- **M4（Go 同步服务端）**：
  - 实现轻量级 Go 1.24+ 单二进制零知识密文同步服务端，双端接入 `HttpSyncTransport` 与 SSE 实时推送，并规划二期 TCP 中继会话漫游。

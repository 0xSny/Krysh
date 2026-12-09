# Krysh

纯原生跨平台 SSH 客户端（Windows + iOS），零知识端到端加密（E2EE）密钥与主机库，预留自建 Go 同步云端接口。严格禁止任何 WebView / Electron 套壳。

## 目录结构

- `core/` — `krysh-core` 纯 C++23 跨平台核心库（E2EE 密码学、SQLCipher 存储、同步引擎、纯 C ABI）
- `schemas/` — 强版本化 JSON 数据契约（`schema_version`）
- `clients/windows/` — Windows 原生客户端（M1：Qt 6 Quick / QML + Mica/Acrylic 浅色液态玻璃风格）
- `clients/ios/` — iOS 17.0+ 原生客户端（M3：SwiftUI + UIKit/Metal，经由纯 C ABI 链接 `KryshCore.xcframework`）
- `server/` — Go 1.24+ 自建同步服务端占位（M4）
- `docs/` — 架构设计、E2EE 安全规范与同步协议文档

## 本地 Windows 构建（M0 核心库与测试）

1. 打开 **x64 Native Tools Command Prompt for VS 2022**（或在 PowerShell 中先加载 `vcvars64.bat`），确保 `VCPKG_ROOT` 指向 vcpkg 安装目录（例如 Visual Studio 自带的 `VC\vcpkg`）。
2. 配置、编译并运行全部测试：

```powershell
cmake --preset windows-msvc-debug
cmake --build --preset windows-msvc-debug
ctest --preset windows-msvc-debug --output-on-failure
```

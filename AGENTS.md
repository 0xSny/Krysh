---
description: Krysh 项目核心架构约束、Windows 本地构建与进程占用处理规范
---

# Krysh 项目开发规范

## 1. 架构与安全底线
- **纯原生技术栈**：`core/`（C++23 跨平台核心）、`clients/windows/`（Qt 6 Quick / QML）、`clients/ios/`（SwiftUI + UIKit，仅通过 `core/include/krysh/c_api.h` 纯 C ABI 调用核心）、`server/`（Go 1.24+ 零知识同步服务端）。严禁引入 WebView / Electron / JS 运行时套壳。
- **E2EE 与存储约束**：所有同步实体采用 `XChaCha20-Poly1305` 实体级加密 + `krysh:entity:v2` AAD 绑定，删除操作必须使用 Tombstone 软删除，禁止物理删除同步记录。

## 2. 进程占用与清理规则（重要）
- 在本项目中执行编译、链接（如遇到 `LNK1168`）或清理本地测试数据时，若发现 `krysh_windows.exe` 正在运行并占用文件，**直接强制结束该进程后继续工作**，不要停下来询问：
  ```powershell
  Stop-Process -Name krysh_windows -Force -ErrorAction SilentlyContinue
  ```
- Windows 客户端本地开发数据默认位于 `%APPDATA%\Krysh\Krysh\vault` 与 `%APPDATA%\Krysh\Krysh\dpapi.bin`。

## 3. 本地构建与测试流程
- **Windows 编译环境**：不要在会话中调用 `vcvars64.bat` 或 `Enter-VsDevShell`；直接在 PowerShell 中动态设置 MSVC、Ninja、CMake 与 Windows SDK 的 `PATH`、`INCLUDE`、`LIB`。
- **Core 与 Windows 客户端验证**（构建目录 `build/windows-msvc-app-debug`）：
  - 构建目标：`krysh_core`、`krysh_core_tests`、`krysh_c_abi_smoke`、`krysh_windows`
  - 运行测试：`ctest --test-dir build/windows-msvc-app-debug --output-on-failure`
- **Go 服务端验证**：在 `server/` 目录执行 `go vet ./...` 与 `go test -count=1 ./...`。

## 4. iOS 验证边界
- 本地开发环境为 Windows，iOS 端（`clients/ios/scripts/build_xcframework.sh` 与 `xcodebuild`）仅在推送至 GitHub 后由 `.github/workflows/ci.yml` 中的 `ios-build` 任务编译验证。
- 修改 `core/include/krysh/c_api.h` 时必须同步检查 `clients/ios/Sources/Bridge/KryshCoreBridge.swift`，且不得在未运行 macOS CI 时声称 iOS 构建已通过。

### iOS 交付方式：全能签软件源
- 用户用自己的证书在**全能签**中签名安装，iOS 的交付物是一个**可直接填入全能签「软件源」的固定链接**，不要让用户手动下载 IPA 或 CI Artifact：
  ```
  https://raw.githubusercontent.com/0xSny/Krysh/ios-source/source.json
  ```
- 只构建真机（arm64）版，不做模拟器版；IPA 保持未签名。
- 链接由 CI 的 `ios-publish` 任务在 `ios-build` 成功后自动更新（IPA 在 Release `ios-latest`，`source.json` 在自动生成的 `ios-source` 分支），链接和软件源地址不得变更，也不要手动修改该分支。
- 完成 iOS 改动后，须确认该链接已更新到新版本且 IPA 可下载，再告诉用户可以安装。
- 仓库是公开的：签名证书、描述文件（`.p12` / `.mobileprovision`）及其密码严禁提交到仓库或 CI，也不要向用户索要。

## 5. Windows UI 约定
- 保持浅色液态玻璃（Mica / Acrylic）视觉风格与最左侧竖向导航栏布局。
- 备份导入导出、云同步、主题字号、锁定 Vault 等次级配置统一放在 `clients/windows/qml/SettingsDialog.qml`，保持主侧栏简洁。

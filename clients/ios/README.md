# Krysh iOS Client (iOS 17.0+)

- **技术栈**：SwiftUI + UIKit (`UIKeyInput` + CoreText) + `LocalAuthentication` (Face ID / Touch ID)，最低支持 **iOS 17.0+**。
- **核心边界**：通过纯 C ABI（[c_api.h](../../core/include/krysh/c_api.h)）链接静态 `KryshCore.xcframework`，严禁使用 Swift C++ Interop 暴露 C++23 模板。
- **后台保活策略**：应用切后台后保留当前终端屏显内容，切回前台时自动静默重连已断开会话（不做 Mosh UDP）。

## 在 macOS 上构建与运行

```bash
# 1. 安装依赖（需 Xcode 16+、cmake、ninja、xcodegen、autoconf、autoconf-archive、automake、libtool 及 vcpkg）
./clients/ios/scripts/build_xcframework.sh

# 2. 生成 Xcode 工程并打开
cd clients/ios
xcodegen generate
open Krysh.xcodeproj
```

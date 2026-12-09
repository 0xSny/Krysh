# Krysh Windows Client (Qt 6 Quick)

- **技术栈**：C++23 + Qt 6.8+ (Qt Quick / QML)，结合 Windows 原生 Mica / Acrylic 半透明毛玻璃效果。
- **视觉基调**：默认明亮、通透的浅色/半透明液态玻璃风格，终端支持浅色通透与经典主题切换。
- **M1 范围**：
  - 主机与密钥库管理界面（对接 `krysh-core` E2EE SQLCipher 仓储）
  - SSH 核心连接（密码 / 私钥 / Known Hosts SHA256 指纹与变更拦截）
  - 基于 Qt 原生文本引擎 + 脏行局部重绘缓存的终端画布（优先保证中文混排、Emoji、Nerd Fonts、HiDPI 及 Windows 中文 IME 光标跟随），通过 `ITerminalRenderer` 抽象口子为后续 QRhi 字形图集留好扩展空间
  - 单窗 / 多标签页终端工作台
- **M2 规划**：Windows 本地 ConPTY 终端（PowerShell / CMD / WSL2）、分屏、多级跳板机、SFTP 双栏、Snippets、端口转发与离线 `.kryshvault` 导入导出。

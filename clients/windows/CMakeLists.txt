find_package(Qt6 6.8 REQUIRED COMPONENTS Core Gui Network Qml Quick QuickControls2 QuickDialogs2 QuickLayouts)

qt_standard_project_setup(REQUIRES 6.8)

# Everything except main.cpp lives in a static library so benchmarks can link the real
# terminal renderer without the QML app.
qt_add_library(krysh_windows_app STATIC
  src/platform/windows_backdrop.hpp
  src/platform/windows_backdrop.cpp
  src/platform/dpapi_helper.hpp
  src/platform/dpapi_helper.cpp
  src/platform/conpty_session.hpp
  src/platform/conpty_session.cpp
  src/controller/vault_controller.hpp
  src/controller/vault_controller.cpp
  src/controller/vault_ssh_import.cpp
  src/controller/sftp_controller.hpp
  src/controller/sftp_controller.cpp
  src/controller/port_forward_controller.hpp
  src/controller/port_forward_controller.cpp
  src/controller/cloud_sync_controller.hpp
  src/controller/cloud_sync_controller.cpp
  src/controller/remote_ops_controller.hpp
  src/controller/remote_ops_controller.cpp
  src/controller/keybinding_manager.hpp
  src/controller/keybinding_manager.cpp
  src/terminal/terminal_theme.hpp
  src/terminal/terminal_tab.hpp
  src/terminal/terminal_tab.cpp
  src/terminal/terminal_canvas_item.hpp
  src/terminal/terminal_canvas_item.cpp
  src/terminal/session_manager.hpp
  src/terminal/session_manager.cpp
)

target_compile_definitions(krysh_windows_app PUBLIC _WIN32_WINNT=0x0A00)
target_include_directories(krysh_windows_app PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(krysh_windows_app
  PUBLIC
    krysh::core
    Qt6::Core
    Qt6::Gui
    Qt6::Network
    Qt6::Qml
    Qt6::Quick
    dwmapi
    crypt32
    user32
)

qt_add_executable(krysh_windows WIN32
  src/main.cpp
  krysh.rc
)

set_source_files_properties(qml/Theme.qml PROPERTIES QT_QML_SINGLETON_TYPE TRUE)

qt_add_qml_module(krysh_windows
  URI Krysh
  VERSION 1.0
  QML_FILES
    qml/Theme.qml
    qml/GlassCard.qml
    qml/GlassButton.qml
    qml/GlassTextField.qml
    qml/GlassComboBox.qml
    qml/VaultUnlockView.qml
    qml/HostEditorDialog.qml
    qml/KeyEditorDialog.qml
    qml/KeyDeployDialog.qml
    qml/SnippetEditorDialog.qml
    qml/ScriptEditorDialog.qml
    qml/ScriptRunDialog.qml
    qml/PortForwardEditorDialog.qml
    qml/CloudSyncDialog.qml
    qml/ChangePasswordDialog.qml
    qml/SettingsDialog.qml
    qml/ShortcutRecorder.qml
    qml/QuickConnectDialog.qml
    qml/HostKeyVerifyDialog.qml
    qml/GlassDialog.qml
    qml/ConfirmDialog.qml
    qml/SftpPanel.qml
    qml/SftpFilePane.qml
    qml/GlassMenu.qml
    qml/GlassMenuItem.qml
    qml/GlassMenuSeparator.qml
    qml/PortForwardPanel.qml
    qml/Main.qml
  RESOURCES
    assets/krysh_logo.png
    assets/krysh_app_icon.png
    assets/liquid_glass_bg.png
    assets/empty_terminal_art.png
    assets/sftp_empty_art.png
)

target_link_libraries(krysh_windows
  PRIVATE
    krysh_windows_app
    Qt6::QuickControls2
    Qt6::QuickDialogs2
    Qt6::QuickLayouts
)

option(KRYSH_BUILD_BENCHMARKS "Build Windows client performance benchmarks" ON)
if(KRYSH_BUILD_BENCHMARKS)
  qt_add_executable(krysh_terminal_bench bench/terminal_render_bench.cpp)
  target_link_libraries(krysh_terminal_bench PRIVATE krysh_windows_app)
  target_compile_definitions(krysh_terminal_bench PRIVATE _CRT_SECURE_NO_WARNINGS)
  qt_add_executable(krysh_ui_ops_bench bench/ui_ops_bench.cpp)
  target_link_libraries(krysh_ui_ops_bench PRIVATE krysh_windows_app)
endif()

if(MSVC)
  foreach(t krysh_windows_app krysh_windows)
    target_compile_options(${t} PRIVATE /utf-8 /W4 /permissive- /Zc:__cplusplus)
  endforeach()
  if(TARGET krysh_terminal_bench)
    target_compile_options(krysh_terminal_bench PRIVATE /utf-8 /W4 /permissive- /Zc:__cplusplus)
  endif()
endif()

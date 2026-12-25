#include "controller/cloud_sync_controller.hpp"
#include "controller/keybinding_manager.hpp"
#include "controller/port_forward_controller.hpp"
#include "controller/remote_ops_controller.hpp"
#include "controller/sftp_controller.hpp"
#include "controller/vault_controller.hpp"
#include "krysh/c_api.h"
#include "platform/windows_backdrop.hpp"
#include "terminal/session_manager.hpp"
#include "terminal/terminal_canvas_item.hpp"

#include <QDateTime>
#include <QFile>
#include <QGuiApplication>
#include <QIcon>
#include <QMutex>
#include <QMutexLocker>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQmlError>
#include <QQuickStyle>
#include <QTextStream>
#include <QtGlobal>

namespace {

QtMessageHandler g_prevHandler = nullptr;
QMutex g_logMutex;

void kryshMessageHandler(QtMsgType type, const QMessageLogContext& ctx, const QString& msg) {
    if (type == QtWarningMsg || type == QtCriticalMsg || type == QtFatalMsg) {
        const QByteArray logPath = qgetenv("KRYSH_LOG_FILE");
        if (!logPath.isEmpty()) {
            QMutexLocker lock(&g_logMutex);
            QFile f(QString::fromLocal8Bit(logPath));
            if (f.open(QIODevice::Append | QIODevice::Text)) {
                QTextStream out(&f);
                const char* level = (type == QtWarningMsg) ? "WARN"
                                    : (type == QtCriticalMsg ? "CRIT" : "FATAL");
                out << QDateTime::currentDateTimeUtc().toString(Qt::ISODate)
                    << " [" << level << "] " << msg << "\n";
            }
        }
    }
    if (g_prevHandler) {
        g_prevHandler(type, ctx, msg);
    }
}

}  // namespace

int main(int argc, char* argv[]) {
    g_prevHandler = qInstallMessageHandler(kryshMessageHandler);
    if (krysh_init() != KRYSH_OK) {
        return 1;
    }

    QGuiApplication app(argc, argv);
    app.setOrganizationName(QStringLiteral("Krysh"));
    app.setApplicationName(QStringLiteral("Krysh"));
    app.setApplicationVersion(QStringLiteral("0.1.0"));
    app.setWindowIcon(QIcon(QStringLiteral(":/qt/qml/Krysh/assets/krysh_app_icon.png")));
    // Build the system font-fallback tables off the GUI thread while the app starts, so the
    // first Chinese character a terminal prints does not stall rendering.
    krysh::win::TerminalCanvasItem::prewarmFontFallback();

    QQuickStyle::setStyle(QStringLiteral("Basic"));

    qmlRegisterType<krysh::win::TerminalCanvasItem>("Krysh", 1, 0, "TerminalCanvasItem");

    krysh::win::WindowsBackdrop backdrop;
    krysh::win::KeybindingManager keybindings;
    krysh::win::VaultController vaultController;
    krysh::win::SessionManager sessionManager(&vaultController);
    krysh::win::SftpController sftpController(&vaultController);
    krysh::win::PortForwardController portForwardController(&vaultController);
    krysh::win::CloudSyncController cloudSyncController(&vaultController);
    krysh::win::RemoteOpsController remoteOpsController(&vaultController);

    QQmlApplicationEngine engine;
    engine.rootContext()->setContextProperty(QStringLiteral("windowsBackdrop"), &backdrop);
    engine.rootContext()->setContextProperty(QStringLiteral("keybindings"), &keybindings);
    engine.rootContext()->setContextProperty(QStringLiteral("vaultController"), &vaultController);
    engine.rootContext()->setContextProperty(QStringLiteral("sessionManager"), &sessionManager);
    engine.rootContext()->setContextProperty(QStringLiteral("sftpController"), &sftpController);
    engine.rootContext()->setContextProperty(QStringLiteral("portForwardController"), &portForwardController);
    engine.rootContext()->setContextProperty(QStringLiteral("cloudSyncController"), &cloudSyncController);
    engine.rootContext()->setContextProperty(QStringLiteral("remoteOpsController"), &remoteOpsController);

    QObject::connect(
        &engine, &QQmlApplicationEngine::warnings, &app,
        [](const QList<QQmlError>& warnings) {
            for (const auto& w : warnings) {
                qWarning().noquote() << w.toString();
            }
        });
    QObject::connect(
        &engine, &QQmlApplicationEngine::objectCreationFailed, &app,
        []() { QCoreApplication::exit(-1); }, Qt::QueuedConnection);

    engine.loadFromModule(QStringLiteral("Krysh"), QStringLiteral("Main"));
    if (engine.rootObjects().isEmpty()) {
        return -1;
    }

    return app.exec();
}

#include "platform/dpapi_helper.hpp"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QSaveFile>
#include <sodium.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <wincrypt.h>
#endif

namespace krysh::win {

bool DpapiHelper::saveSecret(const QString& filePath, const QString& secretUtf8) {
#ifdef _WIN32
    QByteArray utf8 = secretUtf8.toUtf8();
    if (utf8.isEmpty()) {
        return false;
    }

    DATA_BLOB input{};
    input.pbData = reinterpret_cast<BYTE*>(utf8.data());
    input.cbData = static_cast<DWORD>(utf8.size());

    DATA_BLOB output{};
    const BOOL ok = CryptProtectData(&input, L"KryshVaultCredential", nullptr, nullptr, nullptr,
                                     CRYPTPROTECT_UI_FORBIDDEN, &output);
    sodium_memzero(utf8.data(), static_cast<std::size_t>(utf8.size()));
    if (!ok) {
        return false;
    }

    QFileInfo info(filePath);
    QDir().mkpath(info.absolutePath());

    QSaveFile file(filePath);
    if (!file.open(QIODevice::WriteOnly)) {
        LocalFree(output.pbData);
        return false;
    }
    file.write(reinterpret_cast<const char*>(output.pbData),
               static_cast<qint64>(output.cbData));
    LocalFree(output.pbData);
    return file.commit();
#else
    Q_UNUSED(filePath);
    Q_UNUSED(secretUtf8);
    return false;
#endif
}

std::optional<QString> DpapiHelper::loadSecret(const QString& filePath) {
#ifdef _WIN32
    QFile file(filePath);
    if (!file.open(QIODevice::ReadOnly)) {
        return std::nullopt;
    }
    QByteArray cipher = file.readAll();
    if (cipher.isEmpty()) {
        return std::nullopt;
    }

    DATA_BLOB input{};
    input.pbData = reinterpret_cast<BYTE*>(cipher.data());
    input.cbData = static_cast<DWORD>(cipher.size());

    DATA_BLOB output{};
    const BOOL ok =
        CryptUnprotectData(&input, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN,
                           &output);
    if (!ok) {
        return std::nullopt;
    }

    QString result =
        QString::fromUtf8(reinterpret_cast<const char*>(output.pbData),
                          static_cast<qsizetype>(output.cbData));
    sodium_memzero(output.pbData, output.cbData);
    LocalFree(output.pbData);
    return result;
#else
    Q_UNUSED(filePath);
    return std::nullopt;
#endif
}

void DpapiHelper::clearSecret(const QString& filePath) {
    QFile::remove(filePath);
}

bool DpapiHelper::hasSecret(const QString& filePath) {
    return QFileInfo::exists(filePath);
}

}  // namespace krysh::win

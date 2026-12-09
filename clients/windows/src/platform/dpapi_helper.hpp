#pragma once

#include <QString>
#include <optional>

namespace krysh::win {

class DpapiHelper final {
public:
    static bool saveSecret(const QString& filePath, const QString& secretUtf8);
    static std::optional<QString> loadSecret(const QString& filePath);
    static void clearSecret(const QString& filePath);
    static bool hasSecret(const QString& filePath);
};

}  // namespace krysh::win

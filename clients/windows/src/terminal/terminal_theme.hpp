#pragma once

#include "krysh/terminal/terminal_types.hpp"

#include <QColor>
#include <QString>
#include <array>

namespace krysh::win {

struct TerminalTheme {
    QString id;
    QString displayName;
    bool isLight = true;
    QColor background;
    QColor foreground;
    QColor cursor;
    QColor selection;
    std::array<QColor, 16> ansiPalette;

    [[nodiscard]] static TerminalTheme byId(const QString& id) {
        if (id == QStringLiteral("frost_pearl")) {
            return {
                QStringLiteral("frost_pearl"),
                QStringLiteral("Frost Pearl"),
                true,
                QColor(250, 252, 255, 224),
                QColor(24, 32, 46),
                QColor(2, 132, 199),
                QColor(14, 165, 233, 56),
                {
                    QColor(30, 41, 59),   QColor(220, 38, 38),  QColor(22, 163, 74),  QColor(202, 138, 4),
                    QColor(37, 99, 235),  QColor(147, 51, 234), QColor(8, 145, 178),  QColor(100, 116, 139),
                    QColor(71, 85, 105),  QColor(239, 68, 68),  QColor(34, 197, 94),  QColor(234, 179, 8),
                    QColor(59, 130, 246), QColor(168, 85, 247), QColor(6, 182, 212),  QColor(15, 23, 42),
                },
            };
        }
        if (id == QStringLiteral("tokyo_night")) {
            return {
                QStringLiteral("tokyo_night"),
                QStringLiteral("Tokyo Night"),
                false,
                QColor(26, 27, 38, 232),
                QColor(192, 202, 245),
                QColor(122, 162, 247),
                QColor(122, 162, 247, 75),
                {
                    QColor(21, 22, 30),   QColor(247, 118, 142), QColor(158, 206, 106), QColor(224, 175, 104),
                    QColor(122, 162, 247),QColor(187, 154, 247), QColor(125, 207, 255), QColor(169, 177, 214),
                    QColor(65, 72, 104),  QColor(247, 118, 142), QColor(158, 206, 106), QColor(224, 175, 104),
                    QColor(122, 162, 247),QColor(187, 154, 247), QColor(125, 207, 255), QColor(192, 202, 245),
                },
            };
        }
        if (id == QStringLiteral("dracula_glass")) {
            return {
                QStringLiteral("dracula_glass"),
                QStringLiteral("Dracula Glass"),
                false,
                QColor(40, 42, 54, 226),
                QColor(248, 248, 242),
                QColor(139, 233, 253),
                QColor(68, 71, 90, 160),
                {
                    QColor(33, 34, 44),   QColor(255, 85, 85),  QColor(80, 250, 123), QColor(241, 250, 140),
                    QColor(189, 147, 249),QColor(255, 121, 198),QColor(139, 233, 253),QColor(248, 248, 242),
                    QColor(98, 114, 164), QColor(255, 110, 110),QColor(105, 255, 148),QColor(255, 255, 165),
                    QColor(214, 172, 255),QColor(255, 146, 223),QColor(164, 255, 255),QColor(255, 255, 255),
                },
            };
        }

        // Default: Liquid Glass Light (calm, understated paper-white slate)
        return {
            QStringLiteral("liquid_glass_light"),
            QStringLiteral("素雅浅灰"),
            true,
            QColor(249, 250, 252, 222),
            QColor(28, 34, 43),
            QColor(47, 74, 102),
            QColor(47, 74, 102, 46),
            {
                QColor(30, 41, 59),   QColor(178, 58, 72),  QColor(46, 125, 99),  QColor(168, 116, 36),
                QColor(47, 74, 102),  QColor(115, 78, 150), QColor(42, 118, 124), QColor(100, 116, 139),
                QColor(71, 85, 105),  QColor(196, 72, 86),  QColor(56, 146, 116), QColor(186, 132, 46),
                QColor(64, 98, 134),  QColor(134, 96, 170), QColor(52, 138, 144), QColor(15, 23, 42),
            },
        };
    }

    [[nodiscard]] QColor resolveColor(const terminal::TerminalColor& c, bool isFg) const {
        switch (c.kind) {
            case terminal::TerminalColor::Kind::DefaultFg:
                return isFg ? foreground : background;
            case terminal::TerminalColor::Kind::DefaultBg:
                return isFg ? foreground : QColor(0, 0, 0, 0);
            case terminal::TerminalColor::Kind::Indexed:
                return ansiPalette[c.index % 16];
            case terminal::TerminalColor::Kind::Rgb:
                return QColor(c.r, c.g, c.b);
        }
        return isFg ? foreground : background;
    }
};

}  // namespace krysh::win

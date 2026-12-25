#!/usr/bin/env python3
"""Generates the sideloading source (source.json) for an unsigned Krysh IPA.

Usage: make_source.py <ipa> <out_dir> <release_notes>

Writes <out_dir>/source.json and <out_dir>/Krysh-<version>.ipa. The JSON carries both the
fields read by 全能签 / 轻松签 (type, lock, isLanZouCloud) and the AltStore-style ones.
"""
import json
import os
import plistlib
import shutil
import sys
import zipfile
from datetime import datetime, timezone

RELEASE_TAG = "ios-latest"
SOURCE_BRANCH = "ios-source"


def main() -> None:
    ipa, out_dir, notes = sys.argv[1:4]
    repo = os.environ["GITHUB_REPOSITORY"]
    raw = f"https://raw.githubusercontent.com/{repo}"
    icon = f"{raw}/master/clients/ios/Resources/Assets.xcassets/AppIcon.appiconset/icon_1024.png"

    with zipfile.ZipFile(ipa) as z:
        info = plistlib.loads(z.read("Payload/Krysh.app/Info.plist"))
    version = info["CFBundleShortVersionString"]
    ipa_name = f"Krysh-{version}.ipa"

    source = {
        "name": "Krysh",
        "message": "Krysh iOS 自动构建。IPA 未签名，请用自己的证书签名后安装。",
        "identifier": "dev.krysh.source",
        "sourceURL": f"{raw}/{SOURCE_BRANCH}/source.json",
        "sourceicon": icon,
        "payURL": "",
        "unlockURL": "",
        "apps": [
            {
                "name": "Krysh",
                "type": "1",
                "bundleIdentifier": info["CFBundleIdentifier"],
                "developerName": "Krysh",
                "version": version,
                "build": int(info["CFBundleVersion"]),
                "minimumOSVersion": info["MinimumOSVersion"],
                "versionDate": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "versionDescription": notes,
                "localizedDescription": "端到端加密的原生 SSH 客户端",
                "lock": "0",
                "downloadURL": f"https://github.com/{repo}/releases/download/{RELEASE_TAG}/{ipa_name}",
                "isLanZouCloud": "0",
                "iconURL": icon,
                "tintColor": "2F4A66",
                "size": str(os.path.getsize(ipa)),
            }
        ],
    }

    shutil.copyfile(ipa, os.path.join(out_dir, ipa_name))
    with open(os.path.join(out_dir, "source.json"), "w", encoding="utf-8") as f:
        json.dump(source, f, ensure_ascii=False, indent=2)
        f.write("\n")


if __name__ == "__main__":
    main()

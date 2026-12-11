#!/usr/bin/env bash
# Builds the device app without code signing and packages it as an .ipa, to be re-signed
# afterwards with the user's own certificate. Run build_xcframework.sh first.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
IOS_DIR="${ROOT_DIR}/clients/ios"
DERIVED_DIR="${ROOT_DIR}/build/ios-derived"
IPA_DIR="${ROOT_DIR}/build/ios-ipa"
IPA="${IPA_DIR}/Krysh-unsigned.ipa"

cd "${IOS_DIR}"
xcodegen generate
xcodebuild -project Krysh.xcodeproj -scheme Krysh -configuration Release \
  -destination 'generic/platform=iOS' \
  -derivedDataPath "${DERIVED_DIR}" \
  CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO CODE_SIGN_IDENTITY="" \
  build

APP="${DERIVED_DIR}/Build/Products/Release-iphoneos/Krysh.app"
if [[ ! -f "${APP}/Krysh" ]]; then
  echo "ERROR: app binary not found at ${APP}/Krysh" >&2
  exit 1
fi
if ! lipo "${APP}/Krysh" -verify_arch arm64; then
  echo "ERROR: unexpected architectures: $(lipo -archs "${APP}/Krysh")" >&2
  exit 1
fi

# CI passes its run number so that every build shows up as an update in the sideloading source.
PLIST="${APP}/Info.plist"
BUILD_NUMBER="${BUILD_NUMBER:-1}"
BASE_VERSION="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "${PLIST}")"
/usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString ${BASE_VERSION}.${BUILD_NUMBER}" "${PLIST}"
/usr/libexec/PlistBuddy -c "Set :CFBundleVersion ${BUILD_NUMBER}" "${PLIST}"

rm -rf "${IPA_DIR}"
mkdir -p "${IPA_DIR}/Payload"
cp -R "${APP}" "${IPA_DIR}/Payload/"
(cd "${IPA_DIR}" && zip -qry "${IPA}" Payload)
rm -rf "${IPA_DIR}/Payload"

plutil -p "${PLIST}"
ls -lh "${IPA}"

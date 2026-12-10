#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
IOS_DIR="${ROOT_DIR}/clients/ios"
OUT_DIR="${IOS_DIR}/Frameworks"
BUILD_ROOT="${ROOT_DIR}/build/ios-xcframework"
VCPKG_ROOT="${VCPKG_ROOT:-${HOME}/vcpkg}"

if [[ ! -f "${VCPKG_ROOT}/scripts/buildsystems/vcpkg.cmake" ]]; then
  echo "ERROR: VCPKG_ROOT not found at ${VCPKG_ROOT}" >&2
  exit 1
fi

build_slice() {
  local name="$1"
  local triplet="$2"
  local sysroot="$3"
  local archs="$4"

  local bdir="${BUILD_ROOT}/${name}"
  cmake -S "${ROOT_DIR}" -B "${bdir}" \
    -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_SYSTEM_NAME=iOS \
    -DCMAKE_OSX_SYSROOT="${sysroot}" \
    -DCMAKE_OSX_ARCHITECTURES="${archs}" \
    -DCMAKE_OSX_DEPLOYMENT_TARGET=17.0 \
    -DVCPKG_TARGET_TRIPLET="${triplet}" \
    -DCMAKE_TOOLCHAIN_FILE="${VCPKG_ROOT}/scripts/buildsystems/vcpkg.cmake" \
    -DVCPKG_OVERLAY_PORTS="${IOS_DIR}/vcpkg-ports" \
    -DKRYSH_BUILD_TESTS=OFF \
    -DKRYSH_BUILD_WINDOWS_CLIENT=OFF

  cmake --build "${bdir}" --target krysh_core

  local merged="${bdir}/libKryshCoreMerged.a"
  local vterm_lib="${bdir}/core/liblibvterm.a"
  if [[ ! -f "${vterm_lib}" ]]; then
    echo "ERROR: liblibvterm.a not found at ${vterm_lib}" >&2
    exit 1
  fi
  local libs=("${bdir}/core/libkrysh_core.a" "${vterm_lib}")
  local dep_dir="${bdir}/vcpkg_installed/${triplet}/lib"
  for name in libsodium.a libsqlcipher.a libssh2.a libcrypto.a libssl.a; do
    if [[ -f "${dep_dir}/${name}" ]]; then
      libs+=("${dep_dir}/${name}")
    fi
  done

  libtool -static -o "${merged}" "${libs[@]}"
}

rm -rf "${BUILD_ROOT}" "${OUT_DIR}/KryshCore.xcframework"
mkdir -p "${OUT_DIR}"

build_slice "device" "arm64-ios" "iphoneos" "arm64"
build_slice "simulator" "arm64-ios-simulator" "iphonesimulator" "arm64"

HEADERS_DIR="${BUILD_ROOT}/headers"
mkdir -p "${HEADERS_DIR}/krysh"
cp "${ROOT_DIR}/core/include/krysh/c_api.h" "${HEADERS_DIR}/krysh/c_api.h"
cat > "${HEADERS_DIR}/module.modulemap" <<'EOF'
module KryshCore {
    header "krysh/c_api.h"
    export *
}
EOF

xcodebuild -create-xcframework \
  -library "${BUILD_ROOT}/device/libKryshCoreMerged.a" -headers "${HEADERS_DIR}" \
  -library "${BUILD_ROOT}/simulator/libKryshCoreMerged.a" -headers "${HEADERS_DIR}" \
  -output "${OUT_DIR}/KryshCore.xcframework"

echo "Generated ${OUT_DIR}/KryshCore.xcframework"

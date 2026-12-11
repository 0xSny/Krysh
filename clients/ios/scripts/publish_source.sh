#!/usr/bin/env bash
# Publishes an unsigned IPA for sideloading: the IPA goes to the rolling `ios-latest` release and
# source.json to the generated `ios-source` branch, so the source link never changes.
# Runs in CI only; needs GH_TOKEN and GITHUB_REPOSITORY. Usage: publish_source.sh <ipa>
set -euo pipefail

IPA="$1"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
TAG="ios-latest"
BRANCH="ios-source"
WORK="$(mktemp -d)"
mkdir -p "${WORK}/out" "${WORK}/repo"

python3 "${ROOT_DIR}/clients/ios/scripts/make_source.py" "${IPA}" "${WORK}/out" \
  "$(git -C "${ROOT_DIR}" log -1 --format=%s)"
build="$(jq -r '.apps[0].build' "${WORK}/out/source.json")"

# A slow older run must not replace a newer build.
if git -C "${ROOT_DIR}" fetch -q --depth=1 origin "${BRANCH}" 2>/dev/null; then
  published="$(git -C "${ROOT_DIR}" show FETCH_HEAD:source.json | jq -r '.apps[0].build')"
  if (( published > build )); then
    echo "Build ${published} is already published; skipping older build ${build}."
    exit 0
  fi
fi

# Upload the IPA first so the source never points at a missing file.
if ! gh release view "${TAG}" >/dev/null 2>&1; then
  gh release create "${TAG}" --prerelease --title "Krysh iOS 自动构建" \
    --notes "CI 自动发布的未签名 IPA，需要用自己的证书签名后安装。"
fi
gh release upload "${TAG}" "${WORK}"/out/*.ipa --clobber

git -C "${WORK}/repo" init -q -b "${BRANCH}"
cp "${WORK}/out/source.json" "${WORK}/repo/"
git -C "${WORK}/repo" add source.json
git -C "${WORK}/repo" \
  -c user.name='github-actions[bot]' \
  -c user.email='41898282+github-actions[bot]@users.noreply.github.com' \
  commit -q -m "iOS 软件源：构建 ${build}"
git -C "${ROOT_DIR}" fetch -q "${WORK}/repo" "${BRANCH}"
git -C "${ROOT_DIR}" push -f origin "FETCH_HEAD:refs/heads/${BRANCH}"

cat "${WORK}/out/source.json"

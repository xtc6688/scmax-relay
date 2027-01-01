#!/usr/bin/env bash
# 构建 ScmaxRelay 的 fnOS FPK 包（Linux / macOS）。
# 需要 Go >= 1.23；fnpack 缺失时自动下载官方版本。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

GO_MIN_MAJOR=1
GO_MIN_MINOR=23
FNPACK_VERSION="${FNPACK_VERSION:-1.3.4}"

log() { printf '\033[1;34m[build]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[build] 错误: %s\033[0m\n' "$*" >&2; exit 1; }

command -v go >/dev/null 2>&1 || die "未找到 go，请先安装 Go >= ${GO_MIN_MAJOR}.${GO_MIN_MINOR}"
GO_VER="$(go version | sed -n 's/.*go\([0-9]*\)\.\([0-9]*\).*/\1 \2/p')"
read -r MAJ MIN <<<"${GO_VER}"
[ "${MAJ}" -gt "${GO_MIN_MAJOR}" ] || { [ "${MAJ}" -eq "${GO_MIN_MAJOR}" ] && [ "${MIN}" -ge "${GO_MIN_MINOR}" ]; } \
  || die "Go 版本过低: $(go version)，需要 >= ${GO_MIN_MAJOR}.${GO_MIN_MINOR}"

VERSION="$(sed -n 's/^version[[:space:]]*=[[:space:]]*//p' manifest | head -n1 | tr -d '[:space:]')"
[ -n "${VERSION}" ] || die "无法从 manifest 读取 version"

# fnpack
FNPACK="${FNPACK:-}"
if [ -z "${FNPACK}" ]; then
  for c in fnpack "${HOME}/.local/bin/fnpack"; do
    command -v "$c" >/dev/null 2>&1 && { FNPACK="$c"; break; }
  done
fi
if [ -z "${FNPACK}" ]; then
  OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
  ARCH="$(uname -m)"
  case "${ARCH}" in
    x86_64|amd64) ARCH="amd64" ;;
    arm64|aarch64) ARCH="arm64" ;;
  esac
  case "${OS}" in
    linux) FN_URL="https://static2.fnnas.com/fnpack/fnpack-${FNPACK_VERSION}-linux-${ARCH}" ;;
    darwin) FN_URL="https://static2.fnnas.com/fnpack/fnpack-${FNPACK_VERSION}-darwin-${ARCH}" ;;
    *) die "无法自动下载 fnpack，请手动安装并设置 FNPACK=/path/to/fnpack" ;;
  esac
  mkdir -p "${ROOT}/_tools"
  log "下载 fnpack ${FNPACK_VERSION} (${OS}/${ARCH})"
  curl -fsSL "${FN_URL}" -o "${ROOT}/_tools/fnpack"
  chmod +x "${ROOT}/_tools/fnpack"
  FNPACK="${ROOT}/_tools/fnpack"
fi

# 1. 交叉编译
log "编译 Linux amd64 / arm64"
mkdir -p cmd/bin
# -tags fpk：FPK 构建不含 Docker 管理令牌旁路，管理入口只有飞牛统一网关
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -tags fpk -trimpath -ldflags '-s -w' -o cmd/bin/relay-linux-amd64 .
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -tags fpk -trimpath -ldflags '-s -w' -o cmd/bin/relay-linux-arm64 .

# 2. 打包（all / x86 / arm 三个变体）
OUT_DIR="${ROOT}/dist"
mkdir -p "${OUT_DIR}"
BUILD_TMP="$(mktemp -d)"
trap 'rm -rf "${BUILD_TMP}"' EXIT

build_variant() {
  local variant="$1" plat="$2"
  local stage="${BUILD_TMP}/${variant}"
  mkdir -p "${stage}/src" "${stage}/out"
  # 只用版本库里的文件做暂存，避免把 .git / dist / _tools 打进包里
  if git -C "${ROOT}" rev-parse --git-dir >/dev/null 2>&1; then
    git -C "${ROOT}" archive HEAD | tar -x -C "${stage}/src"
  else
    cp -R "${ROOT}/." "${stage}/src"
    rm -rf "${stage}/src/dist" "${stage}/src/_tools" "${stage}/src/.git"
  fi
  # cmd/bin 下的二进制是构建产物（已被 .gitignore 忽略），单独补进暂存区
  mkdir -p "${stage}/src/cmd/bin"
  cp "${ROOT}"/cmd/bin/relay-linux-* "${stage}/src/cmd/bin/"
  sed -i.tmp "s/^platform[[:space:]]*=[[:space:]]*.*/platform     = ${plat}/" "${stage}/src/manifest"
  rm -f "${stage}/src/manifest.tmp"
  case "${variant}" in
    x86) rm -f "${stage}/src/cmd/bin/relay-linux-arm64" ;;
    arm) rm -f "${stage}/src/cmd/bin/relay-linux-amd64" ;;
  esac
  ( cd "${stage}/out" && "${FNPACK}" build --nosign --directory "${stage}/src" >/dev/null )
  python3 scripts/fix-modes.py "${stage}/out/ScmaxRelay.fpk" "${OUT_DIR}/ScmaxRelay-${VERSION}-${variant}.fpk"
}

build_variant all all
build_variant x86 x86
build_variant arm arm

log "完成："
ls -lh "${OUT_DIR}"/ScmaxRelay-"${VERSION}"-*.fpk

#!/usr/bin/env bash
# 安全属性自检：验证「管理功能只经认证管理员访问」与「推送凭证按安装独立生成并强制校验」。
# 用法：scripts/verify-security.sh [path/to/relay-binary]
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PASS=0
FAIL=0

ok()   { printf '  \033[32mPASS\033[0m %s\n' "$1"; PASS=$((PASS + 1)); }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$1"; FAIL=$((FAIL + 1)); }
info() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }

detect_arch() {
    case "$(uname -m 2>/dev/null)" in
        x86_64|amd64) echo amd64 ;;
        aarch64|arm64) echo arm64 ;;
        *) echo "" ;;
    esac
}

BIN="${1:-}"
if [ -z "${BIN}" ]; then
    ARCH="$(detect_arch)"
    for c in "${ROOT}/cmd/bin/relay-linux-${ARCH}" "${ROOT}/dist/relay-linux-${ARCH}" "${ROOT}/scmax-relay"; do
        [ -n "${ARCH}" ] && [ -f "${c}" ] && { BIN="${c}"; break; }
    done
fi
[ -n "${BIN}" ] && [ -f "${BIN}" ] || { echo "找不到可执行文件，请显式传入路径"; exit 2; }
chmod +x "${BIN}" 2>/dev/null || true

command -v curl >/dev/null 2>&1 || { echo "需要 curl"; exit 2; }

TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"; [ -n "${PID:-}" ] && kill "${PID}" 2>/dev/null' EXIT

PORT=18787
SOCK="${TMP}/app.sock"
CFG="${TMP}/config.json"
PREFIX="/app/ScmaxRelay"

read_token() {
    python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['token'])" "$1" 2>/dev/null \
      || sed -n 's/.*"token": "\([^"]*\)".*/\1/p' "$1"
}

info "1) 推送凭证按安装独立生成"
for i in 1 2; do
    SCMAX_CONFIG="${TMP}/c${i}.json" "${BIN}" init > "${TMP}/init${i}.out" 2>&1
done
T1="$(read_token "${TMP}/c1.json")"
T2="$(read_token "${TMP}/c2.json")"
[ -n "${T1}" ] && [ -n "${T2}" ] && [ "${T1}" != "${T2}" ] && ok "两次独立安装的令牌不同（${T1:0:8}… / ${T2:0:8}…）" || bad "令牌在两次安装间重复或缺失"
case "${T1}" in
    *[!0-9a-f]*) bad "令牌不是 hex：${T1}" ;;
    *) [ "${#T1}" -ge 16 ] && ok "令牌长度 ${#T1}（>=16）且为小写 hex" || bad "令牌过短：${#T1}" ;;
esac

info "2) 令牌不写入日志"
if grep -qF "${T1}" "${TMP}/init1.out" 2>/dev/null; then
    bad "init 输出中包含令牌明文"
else
    ok "init 输出不含令牌明文"
fi
if grep -qi "已生成" "${TMP}/init1.out" 2>/dev/null; then
    ok "init 明确提示「已生成」"
else
    bad "init 未提示令牌已生成"
fi

info "3) 启动日志不含令牌"
printf '{"key":"scx-test","uid":"","url":"http://127.0.0.1:1/v1/send","token":"","tags":["t"],"port":%s,"title_prefix":"","test_title":"t"}\n' "${PORT}" > "${CFG}"
SCMAX_CONFIG="${CFG}" SCMAX_UI_SOCKET="${SOCK}" SCMAX_GATEWAY_PREFIX="${PREFIX}" "${BIN}" >"${TMP}/run.log" 2>&1 &
PID=$!
for _ in $(seq 1 30); do [ -S "${SOCK}" ] && break; sleep 0.2; done
sleep 0.5
GEN="$(read_token "${CFG}")"
if [ -n "${GEN}" ] && grep -qF "${GEN}" "${TMP}/run.log" 2>/dev/null; then
    bad "服务启动日志中出现令牌明文"
else
    ok "服务启动日志不含令牌明文"
fi

code_tcp() { curl -s -o /dev/null -w '%{http_code}' "$@" 2>/dev/null; }
code_sock() {
    curl -s -o /dev/null -w '%{http_code}' --unix-socket "${SOCK}" \
        -H 'X-Trim-Userid: 1000' "$@" 2>/dev/null
}

info "4) 管理接口在 TCP 直连下必须拒绝"
c="$(code_tcp "http://127.0.0.1:${PORT}/api/config")"
[ "${c}" = "403" ] && ok "GET /api/config 直连 -> 403" || bad "GET /api/config 直连 -> ${c}（期望 403）"
c="$(code_tcp -H 'X-Trim-Userid: 1000' -H 'X-Trim-Isadmin: true' -H 'X-Trim-Username: admin' "http://127.0.0.1:${PORT}/api/config")"
[ "${c}" = "403" ] && ok "伪造 X-Trim-* 头仍 -> 403（TCP 不解析网关注入头）" || bad "伪造网关头 -> ${c}（期望 403）"
c="$(code_tcp -X POST -H 'Content-Type: application/json' -H 'X-Trim-Isadmin: true' -d '{}' "http://127.0.0.1:${PORT}/api/token")"
[ "${c}" = "403" ] && ok "POST /api/token 伪造头 -> 403" || bad "POST /api/token 伪造头 -> ${c}（期望 403）"

info "5) 网关通道 + 管理员身份才放行"
c="$(code_sock -H 'X-Trim-Isadmin: true' -H 'X-Trim-Username: admin' "http://localhost${PREFIX}/api/config")"
[ "${c}" = "200" ] && ok "网关通道 + IsAdmin=true -> 200" || bad "网关通道 + admin -> ${c}（期望 200）"
c="$(code_sock -H 'X-Trim-Isadmin: false' -H 'X-Trim-Username: bob' "http://localhost${PREFIX}/api/config")"
[ "${c}" = "403" ] && ok "网关通道 + 非管理员 -> 403" || bad "网关通道 + 非管理员 -> ${c}（期望 403）"
c="$(code_sock "http://localhost${PREFIX}/api/config")"
[ "${c}" = "403" ] && ok "网关通道但无身份头 -> 403" || bad "网关通道无身份头 -> ${c}（期望 403）"

info "6) 推送令牌强制校验"
c="$(code_tcp -X POST -H 'Content-Type: application/json' -d '{"title":"x","body":"y"}' "http://127.0.0.1:${PORT}/push/wrongtoken1234567890")"
[ "${c}" = "403" ] && ok "错误令牌 -> 403" || bad "错误令牌 -> ${c}（期望 403）"
c="$(code_tcp -X POST -H 'Content-Type: application/json' -d '{"title":"x","body":"y"}' "http://127.0.0.1:${PORT}/push/")"
[ "${c}" = "403" ] && ok "空令牌 -> 403" || bad "空令牌 -> ${c}（期望 403）"
c="$(code_tcp -X POST -H 'Content-Type: application/json' -d '{"title":"x","body":"y"}' "http://127.0.0.1:${PORT}/push")"
[ "${c}" = "403" ] && ok "缺少路径段 -> 403" || bad "缺少路径段 -> ${c}（期望 403）"

info "7) 网关 Socket 权限不得对其它用户开放"
if [ -S "${SOCK}" ]; then
    MODE="$(stat -c '%a' "${SOCK}" 2>/dev/null || stat -f '%Lp' "${SOCK}" 2>/dev/null || echo unknown)"
    case "${MODE}" in
        6??) 
            case "${MODE: -1}" in
                0|1|4|5) ok "socket 权限 ${MODE}（other 位受限）" ;;
                *) bad "socket 权限 ${MODE} 对其它用户开放（应为 0660）" ;;
            esac ;;
        *) [ "${MODE}" = "unknown" ] && info "无法获取权限位，请手工检查 ls -l ${SOCK}" || ok "socket 权限 ${MODE}" ;;
    esac
else
    bad "socket 未创建"
fi

info "8) FPK 构建不得含 Docker 令牌旁路"
if command -v strings >/dev/null 2>&1; then
    if strings "${BIN}" 2>/dev/null | grep -q 'SCMAX_ADMIN_TOKEN'; then
        bad "二进制中出现 SCMAX_ADMIN_TOKEN（FPK 构建应使用 -tags fpk）"
    else
        ok "二进制中不含 SCMAX_ADMIN_TOKEN（-tags fpk 生效）"
    fi
else
    if grep -aq 'SCMAX_ADMIN_TOKEN' "${BIN}" 2>/dev/null; then
        bad "二进制中出现 SCMAX_ADMIN_TOKEN（FPK 构建应使用 -tags fpk）"
    else
        ok "二进制中不含 SCMAX_ADMIN_TOKEN（-tags fpk 生效）"
    fi
fi

printf '\n结果：%d 通过，%d 失败\n' "${PASS}" "${FAIL}"
[ "${FAIL}" -eq 0 ] || exit 1

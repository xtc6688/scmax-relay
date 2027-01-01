#!/bin/sh
# 首次启动生成独立凭据（推送令牌 / 会话密钥 / 管理员口令哈希），之后幂等。
set -e

export SCMAX_CONFIG="${SCMAX_CONFIG:-/data/config.json}"

if [ ! -f "${SCMAX_CONFIG}" ]; then
    scmax-relay init
fi

exec scmax-relay serve

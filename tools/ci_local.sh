#!/usr/bin/env bash
# ============================================================================
# ci_local.sh —— 在本地把 CI 的每一步原样跑一遍（M2 版）
#
# 用法：bash tools/ci_local.sh [gcc|clang]
# 环境变量：BUILD=build-ci（默认，不覆盖你平时的 build/）
# ============================================================================
set -u
cd "$(dirname "$0")/.." || exit 1

CC_NAME=${1:-gcc}
BUILD=${BUILD:-build-ci}

pass=0
fail=0
ok()  { echo "[PASS] $1"; pass=$((pass + 1)); }
bad() { echo "[FAIL] $1"; fail=$((fail + 1)); }
step() { printf '\n=== %s ===\n' "$1"; }

LOG=$(mktemp -d)
trap 'rm -rf "$LOG"' EXIT

step "1/82 编译器"
if [ "$CC_NAME" = clang ]; then
    export CC=clang CXX=clang++
    WERROR=0
else
    export CC=gcc CXX=g++
    WERROR=1
fi
echo "      CC=$CC  CXX=$CXX"
if ! command -v "$CXX" > /dev/null 2>&1; then
    echo "[SKIP] 这台机器上没有 $CXX。跳过这条腿。"
    exit 0
fi
$CXX --version | head -1 | sed 's/^/      /'

step "2/82 配置（干净目录，等价于 CI 全新克隆）"
rm -rf "$BUILD"
EXTRA=""
[ "$WERROR" -eq 1 ] && EXTRA="-DDOIP_WERROR=ON"
# -O2 是故意的：有些警告只在优化后才出现（glibc 的 warn_unused_result 就是一例，
# Debug 的 -O0 下它不报，Release 一编就红）。CI 不模拟这一层，等于把 bug 留给用户。
echo "      cmake -S . -B $BUILD -DCMAKE_BUILD_TYPE=Debug -DCMAKE_CXX_FLAGS=-O2 $EXTRA"
if cmake -S . -B "$BUILD" -DCMAKE_BUILD_TYPE=Debug -DCMAKE_CXX_FLAGS=-O2 $EXTRA > "$LOG/cfg.log" 2>&1; then
    ok "cmake 配置成功"
else
    bad "cmake 配置失败"
    tail -n 15 "$LOG/cfg.log" | sed 's/^/      /'
fi

step "3/82 构建 -Wall -Wextra -Wpedantic $([ "$WERROR" -eq 1 ] && echo '+ -Werror')"
if cmake --build "$BUILD" -j"$(nproc)" > "$LOG/build.log" 2>&1; then
    ok "构建成功"
else
    bad "构建失败"
    grep -m 10 -E "error:|Error " "$LOG/build.log" | sed 's/^/      /'
fi
W=$(grep -c "warning:" "$LOG/build.log" 2>/dev/null) || W=0
[ "$W" -eq 0 ] && ok "零编译警告" || echo "[WARN] 有 $W 条编译警告"

step "4/82 自测（ctest）"
if (cd "$BUILD" && ctest --output-on-failure > "$LOG/ctest.log" 2>&1); then
    ok "ctest 全绿"
else
    bad "ctest 有失败"
    tail -n 30 "$LOG/ctest.log" | sed 's/^/      /'
fi
echo "      用例明细："
grep -E "^ *[0-9]+/[0-9]+ Test" "$LOG/ctest.log" | sed 's/^/      /' || true

step "5/82 工具冒烟：十六进制 → 人话"
OUT=$("$BUILD/doip-dump" "02 FD 80 01 00 00 00 07 0E 00 00 01 22 F1 90" 2>&1)
echo "$OUT" | grep -q "0x8001"               && ok "doip-dump 认出 0x8001"          || bad "doip-dump 没认出 0x8001"
echo "$OUT" | grep -q "ReadDataByIdentifier" && ok "doip-dump 认出 0x22 读 DID 服务" || bad "doip-dump 没认出 0x22"
echo "$OUT" | grep -q "0x0E00"               && ok "doip-dump 认出源地址 0x0E00"     || bad "doip-dump 没认出源地址"

step "6/82 端到端：实体 + 客户端走真 UDP（loopback，端口 13455）"
"$BUILD/doip-discover" --serve --port 13455 --seconds 3 > "$LOG/serve.log" 2>&1 &
SRV=$!
sleep 0.4
if "$BUILD/doip-discover" --host 127.0.0.1 --port 13455 --wait-ms 800 > "$LOG/client.log" 2>&1; then
    ok "客户端收到了实体的应答"
else
    bad "客户端没收到应答"
    cat "$LOG/client.log" | sed 's/^/      /'
fi
wait $SRV || true
grep -q "VIN=LSVAA20A8F2100001" "$LOG/client.log" && ok "应答里的 VIN 正确" || bad "应答里的 VIN 不对"
grep -q "回了 1 个应答" "$LOG/serve.log"          && ok "实体侧日志确认回了 1 个" || bad "实体侧没记录到应答"
echo "      --- 客户端看到 ---"
head -4 "$LOG/client.log" | sed 's/^/      /'

step "7/82 端到端：实体 + 客户端走真 TCP（loopback，端口 13456）"
# 心跳周期调到 5000ms：这条用例要的是"能激活、心跳能一问一答"，
# 不让服务器主动发心跳来抢戏（那条逻辑由 routing-selftest 用 150ms 单独测）。
"$BUILD/doip-serve" --port 13456 --seconds 4 --idle-ms 5000 > "$LOG/tcpserve.log" 2>&1 &
TCP=$!
sleep 0.4
if "$BUILD/doip-client" --host 127.0.0.1 --port 13456 --sa 0E00 --alive --diag "22 F1 86" > "$LOG/tcpclient.log" 2>&1; then
    ok "客户端走完 连接→激活→心跳→诊断"
else
    bad "客户端 TCP 流程失败"
    cat "$LOG/tcpclient.log" | sed 's/^/      /'
fi
wait $TCP || true
grep -q "code=0x10"      "$LOG/tcpclient.log" && ok "0x0006 应答码 0x10（激活成功）" || bad "应答码不是 0x10"
grep -q "0x0008 心跳应答" "$LOG/tcpclient.log" && ok "0x0007 问到了 0x0008"           || bad "心跳没应答"
grep -q "0x8002 ACK"     "$LOG/tcpclient.log" && ok "诊断收到 0x8002 回执"            || bad "没有 0x8002 回执"
grep -q "UDS=62 F1 86 01" "$LOG/tcpclient.log" && ok "诊断响应 62 F1 86 01"           || bad "诊断响应不对"
grep -q "成功激活 1 次"    "$LOG/tcpserve.log"  && ok "实体侧确认激活 1 次"             || bad "实体侧没记录到激活"
echo "      --- 客户端看到 ---"
head -8 "$LOG/tcpclient.log" | sed 's/^/      /'

step "8/82 端到端：真 CAN（vcan0 + 项目一的 ECU）"
# 这一步需要真总线 + 项目一的 uds-demo。CI 的 GitHub runner 上没有，
# 所以只在装了 CAN 的机器上跑；缺东西就 SKIP，不算红。
if [ -d /sys/class/net/vcan0 ] && [ -x "$HOME/uds-ecu/build/uds-demo" ]; then
    pkill -x uds-demo 2>/dev/null || true
    sleep 0.2
    "$HOME/uds-ecu/build/uds-demo" --ecu --iface vcan0 --wait-s 8 > "$LOG/ecu.log" 2>&1 &
    ECU=$!
    sleep 0.4
    "$BUILD/doip-gateway" --iface vcan0 --port 13458 --seconds 6 > "$LOG/gw.log" 2>&1 &
    GW=$!
    sleep 0.4

    if "$BUILD/doip-client" --port 13458 --sa 0E00 --diag "22 F1 90" > "$LOG/can1.log" 2>&1; then
        ok "以太网 22 F1 90 穿到 CAN 并拿到响应"
    else
        bad "22 F1 90 穿过网关失败"
        cat "$LOG/can1.log" | sed 's/^/      /'
    fi
    grep -q "UDS=62 F1 90 4C 53 56" "$LOG/can1.log" && ok "响应是 20 字节 VIN（ECU 侧多帧）" || bad "VIN 响应不对"

    if "$BUILD/doip-client" --port 13458 --sa 0E00 --diag "3E 00" > "$LOG/can2.log" 2>&1; then
        ok "3E 00 短请求也能通"
    else
        bad "3E 00 失败"
        cat "$LOG/can2.log" | sed 's/^/      /'
    fi
    grep -q "UDS=7E 00" "$LOG/can2.log" && ok "3E 00 → 7E 00" || bad "3E 00 响应不对"

    wait $GW || true
    kill $ECU 2>/dev/null || true
    grep -q "转发 2 条，失败 0 条" "$LOG/gw.log" && ok "网关转发 2 条、0 失败" || bad "网关转发统计不对"
else
    echo "[SKIP] 没有 vcan0 或没有 ~/uds-ecu/build/uds-demo，跳过真 CAN 这一步"
fi

step "9/82 第三方客户端对打（python doipclient，5 条验收硬指标）"
# 为什么单独拎一步：前面所有测试都是"自己写的东西测自己写的东西"，
# 这一步换成别人按标准写的客户端，能过才说明符合标准。
# doipclient 是 pip 包，GitHub runner 上没装 → SKIP，不算红。
if python3 -c 'import doipclient' >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m5_e2e.sh" 13459 > "$LOG/m5.log" 2>&1; then
        ok "第三方客户端：5 条硬指标全绿"
    else
        bad "第三方客户端对打失败"
        tail -n 25 "$LOG/m5.log" | sed 's/^/      /'
    fi
    grep -E "^(发现|接入|转发|ISO-TP)" "$LOG/m5.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 没装第三方客户端（pip3 install --user doipclient）"
fi

step "10/82 多 ECU 路由（vcan0 + 两台 ECU + 路由表）"
# 这一步要两台 ECU：项目一的 uds-demo（7E0/7E8）+ 本仓库的 stub-ecu（7A0/7A8）。
# 缺任何一样就 SKIP。
if [ -d /sys/class/net/vcan0 ] && [ -x "$HOME/uds-ecu/build/uds-demo" ] && [ -x "$BUILD/stub-ecu" ] \
   && python3 -c 'import doipclient' >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m6_e2e.sh" 13462 > "$LOG/m6.log" 2>&1; then
        ok "多 ECU 路由：TA 打到两台不同 ECU，未知地址回 0x03"
    else
        bad "多 ECU 路由失败"
        tail -n 25 "$LOG/m6.log" | sed 's/^/      /'
    fi
    grep -E "^(通过|转发|  TA=)" "$LOG/m6.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / uds-demo / stub-ecu / doipclient，跳过路由验收"
fi

step "11/82 扩展帧（29 位 ID，一条总线上标准帧 + 扩展帧并存）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$HOME/uds-ecu/build/uds-demo" ] && [ -x "$BUILD/stub-ecu" ] \
   && command -v candump >/dev/null 2>&1 && python3 -c 'import doipclient' >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m7_e2e.sh" 13463 > "$LOG/m7.log" 2>&1; then
        ok "扩展帧：同一张路由表里 11 位 / 29 位都能走"
    else
        bad "扩展帧端到端失败"
        tail -n 25 "$LOG/m7.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m7.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / uds-demo / stub-ecu / candump / doipclient，跳过扩展帧验收"
fi

step "12/82 功能寻址（一条广播 → 多台 ECU 应答，SA 各不相同）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] \
   && command -v candump >/dev/null 2>&1 && python3 -c 'import doipclient' >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m8_e2e.sh" 13464 > "$LOG/m8.log" 2>&1; then
        ok "功能寻址：0xE400 → 7DF，两台 ECU 各答一句且分得清是谁"
    else
        bad "功能寻址端到端失败"
        tail -n 25 "$LOG/m8.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m8.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / candump / doipclient，跳过功能寻址验收"
fi

step "13/82 CAN FD（同一套 ISO-TP，经典帧 8 字节 vs FD 帧 64 字节）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] \
   && command -v candump >/dev/null 2>&1 && python3 -c 'import doipclient' >/dev/null 2>&1 \
   && [ "$(cat /sys/class/net/vcan0/mtu 2>/dev/null || echo 0)" -ge 72 ]; then
    if bash "$(dirname "$0")/m9_e2e.sh" 13465 > "$LOG/m9.log" 2>&1; then
        ok "CAN FD：200 字节 FD 4 帧 / 经典 29 帧，内容逐字节相同"
    else
        bad "CAN FD 端到端失败"
        tail -n 25 "$LOG/m9.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m9.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / MTU<72 / stub-ecu / candump / doipclient，跳过 CAN FD 验收"
fi

step "14/82 多 tester 独立通道（一条通道一条队列 + 一条线程）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] \
   && command -v candump >/dev/null 2>&1 && python3 -c 'import doipclient' >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m10_e2e.sh" 13466 > "$LOG/m10.log" 2>&1; then
        ok "多 tester：慢 ECU 只慢自己那条通道，同一通道两个 tester 排队不交叉"
    else
        bad "多 tester 端到端失败"
        tail -n 25 "$LOG/m10.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m10.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / candump / doipclient，跳过多 tester 验收"
fi

step "15/82 多响应配对（一条广播，三台 ECU 各答一句，按 SA 归档）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-client" ] \
   && command -v candump >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m11_e2e.sh" 13467 13468 > "$LOG/m11.log" 2>&1; then
        ok "多响应配对：三条答案按 SA 归档，静默窗口收工，短窗口不串味"
    else
        bad "多响应配对端到端失败"
        tail -n 25 "$LOG/m11.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m11.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-client / candump，跳过多响应配对验收"
fi

step "16/82 流式交付（收一条转一条，同一 job 不重发）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-client" ] \
   && command -v candump >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m12_e2e.sh" 13469 13470 > "$LOG/m12.log" 2>&1; then
        ok "流式交付：首条不再等最慢那台，交卷只补差额（DUPLICATES=0）"
    else
        bad "流式交付端到端失败"
        tail -n 25 "$LOG/m12.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m12.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-client / candump，跳过流式交付验收"
fi

step "17/82 实体级 tester 地址仲裁（同址 0x03 / 名额 0x01 / 断开即释放）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m13_e2e.sh" 13471 > "$LOG/m13.log" 2>&1; then
        ok "地址仲裁：同址冲突被拒、名额满被拒、释放后地址能要回来"
    else
        bad "地址仲裁端到端失败"
        tail -n 25 "$LOG/m13.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m13.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / python3，跳过地址仲裁验收"
fi

step "18/82 实体状态与电源模式（0x4001/0x4003 只走 UDP，cur 数 socket 不数激活）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m14_e2e.sh" 13472 > "$LOG/m14.log" 2>&1; then
        ok "实体状态：0x4002 四个字段与实现一致、不合规用法沉默、电源模式跟着配置"
    else
        bad "实体状态端到端失败"
        tail -n 25 "$LOG/m14.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m14.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / python3，跳过实体状态验收"
fi

step "19/82 UDS 刷写链路（0x31 擦除 → 0x34 → 0x36 → 0x37 → 0x31 校验，BSC 跳号/重发/块长）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m15_e2e.sh" 13474 > "$LOG/m15.log" 2>&1; then
        ok "刷写链路：状态机的顺序/长度/跳号各有各的码，重发幂等，CRC 对得上"
    else
        bad "刷写链路端到端失败"
        tail -n 30 "$LOG/m15.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m15.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / python3，跳过刷写链路验收"
fi

step "20/82 会话门禁（0x10 会话 + 0x27 种子/密钥 + S3 超时 + 错 3 次锁 10 秒）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m16_e2e.sh" 13475 > "$LOG/m16.log" 2>&1; then
        ok "会话门禁：会话不对 0x7F / 没解锁 0x33 / 换会话清锁 / S3 回落 / 错 3 次锁"
    else
        bad "会话门禁端到端失败"
        tail -n 30 "$LOG/m16.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m16.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / python3，跳过会话门禁验收"
fi

step "21/82 0x11 复位（硬清镜像 / 软留镜像 / 刷写中途 0x22 / 默认会话也可复位）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m17_e2e.sh" 13477 > "$LOG/m17.log" 2>&1; then
        ok "复位：51 xx 先回后动 / 刷写中途 22 / 软复位留镜像 / 硬复位清镜像"
    else
        bad "复位端到端失败"
        tail -n 30 "$LOG/m17.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m17.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / python3，跳过复位验收"
fi
step "22/82 刷写包完整性（SHA-256 + 清单 v1/v2 + 标签；结构错 NRC / 内容错 01 / 换包被抓）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m18_e2e.sh" 13479 > "$LOG/m18.log" 2>&1; then
        ok "完整性：哈希+标签 / 换包被抓 / 结构错 13·31 / 内容错 01 / 空镜像 22"
    else
        bad "完整性端到端失败"
        tail -n 30 "$LOG/m18.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m18.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / python3，跳过完整性验收"
fi

step "23/82 刷写前置条件（0x22 读身份 / 0x2E 写指纹 / 0x31 01 0203 检查 / 电压不够 0x34 回 22）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m19_e2e.sh" 13481 13482 > "$LOG/m19.log" 2>&1; then
        ok "前置条件：读 F187/F188/F18C/F1A5/F184 / 写指纹拦三道 7F·33·13·31 / 00 与 01 / 11000 mV 回 22"
    else
        bad "前置条件端到端失败"
        tail -n 30 "$LOG/m19.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m19.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / python3，跳前置条件验收"
fi

step "24/82 包与车对不对得上（0x31 01 0204 零件号+版本 / 0x34 要凭证且一次一用 / 版本按数值比）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m20_e2e.sh" 13483 13484 > "$LOG/m20.log" 2>&1; then
        ok "兼容性：零件号 01 / 降级 01 / 同版本 00 / 1.10.0 判升级 / 凭证不检查也拒 22 / 擦除与收尾作废凭证"
    else
        bad "兼容性端到端失败"
        tail -n 30 "$LOG/m20.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m20.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / python3，跳兼容性验收"
fi

step "25/82 清单里带身份（0x31 01 0205 只收 v2 / 身份在标签下面改不了 / FF02 包真≠给这台车回 02）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m21_e2e.sh" 13485 13486 > "$LOG/m21.log" 2>&1; then
        ok "身份：v1 拒 31 / 长度 13 / 版本不配对 31 / 标签不符 31 / 身份不符 01 / 旧凭证 22 / FF02 00与02 / 无镜像也能预检"
    else
        bad "清单身份端到端失败"
        tail -n 30 "$LOG/m21.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m21.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / python3，跳清单身份验收"
fi

step "26/82 钥匙表（0x22 F1B0 读表 / 0206 装钥匙 / 0207 退役·吊销 / 退役照验·吊销拒收且终态）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m22_e2e.sh" 13487 13488 > "$LOG/m22.log" 2>&1; then
        ok "钥匙：读表 / 装 3 / 不许覆盖 01 / 退役照验 00 / 吊销拒收 31 / 终态 01 / 复位后装钥匙 7F 而读表照读"
    else
        bad "钥匙表端到端失败"
        tail -n 30 "$LOG/m22.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m22.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / python3，跳钥匙表验收"
fi

step "27/82 钥匙表落盘（重启后吊销还在 / 坏文件不猜回默认 / 半截表不许再写 / 重建要人说话）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m23_e2e.sh" 13489 13490 > "$LOG/m23.log" 2>&1; then
        ok "落盘：首启建表 / 装 3 号 / 吊销 1 号 / 重启仍是 02 / 1 号包被拒 / 坏文件表空且装钥匙 22 / --reset 后回默认"
    else
        bad "钥匙表落盘端到端失败"
        tail -n 30 "$LOG/m23.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m23.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / python3，跳钥匙表落盘验收"
fi
step "28/82 车队钥匙清单（广播只能投票 / 搬数据要逐台 / 核对靠摘要 / 部分成功要点名）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m24_e2e.sh" 13491 13492 > "$LOG/m24.log" 2>&1; then
        ok "车队：广播摘要 3 台一致 / 广播装钥匙被拒 0x04 / 020A 表决 / 逐台 0206 装 / 退役即分叉 / 一起吊销 3-1-1-1 / 坏表 2 成 1 拒并点名 0006"
    else
        bad "车队钥匙清单端到端失败"
        tail -n 30 "$LOG/m24.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m24.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / python3，跳车队钥匙清单验收"
fi

step "29/82 清单指纹与世代（0x22 F1B2 抓假一致 / 世代活过重启 / 内容回原样但历史不同 / 写新读旧）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m25_e2e.sh" 13494 13495 > "$LOG/m25.log" 2>&1; then
        ok "指纹：摘要 4/4 三台一样但指纹点出 0006 / 世代 2 活过重启 / 退役再回原样指纹复原而世代到 4 / v1 旧文件读成 0 且指纹不变"
    else
        bad "清单指纹与世代端到端失败"
        tail -n 30 "$LOG/m25.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m25.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / python3，跳清单指纹与世代验收"
fi

step "30/82 变更流水（出厂「没有变更」说得出口 / 六件事记全 / 广播与逐台分得开 / 时间不骗人）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m26_e2e.sh" 13496 13497 > "$LOG/m26.log" 2>&1; then
        ok "流水：F1B3 出厂 0 条 / 装一把记世代 1 / 广播退役通道 02 / 复活动作 03 / 重启后新账第 2 次上电而旧账仍第 1 次 / 降级 v2 流水空且横幅喊出来"
    else
        bad "变更流水端到端失败"
        tail -n 30 "$LOG/m26.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m26.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / python3，跳变更流水验收"
fi

step "31/82 路由激活凭据（不开票一点不变 / 对的进 / 没票挡 / 别人的票挡 / 拒了真拒）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m27_e2e.sh" 13498 13499 > "$LOG/m27.log" 2>&1; then
        ok "凭据：不开票时 11/7 字节激活与 UDS 全不变 / 开票后对的进 0x10、没票与借用他票与 7 字节变体全 0x04 / 被挡的连接发诊断得负应答"
    else
        bad "路由激活凭据端到端失败"
        tail -n 30 "$LOG/m27.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m27.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / python3，跳路由激活凭据验收"
fi

step "32/82 源地址位子（29 位 ID 最低字节写 0xF1/F2 / ECU 记「谁」/ 11 位只能记 00 / 关掉就分不开）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m28_e2e.sh" 13500 13501 > "$LOG/m28.log" 2>&1; then
        ok "位子：开 --stamp-sa 两台在 ECU 账上分得开（F2/F1）/ 11 位那台只记 00 / 落盘 v4 的 L 行 38 字符 / 关掉对照两台同值 F1"
    else
        bad "源地址位子端到端失败"
        tail -n 30 "$LOG/m28.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m28.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / python3，跳源地址位子验收"
fi

step "33/82 位子账与对账（租约落盘 / 对账还原 SA / 撞位子报歧义且 --strict 判红 / 缺账只说查不到）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && [ -x "$BUILD/doip-audit" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m29_e2e.sh" 13502 13503 > "$LOG/m29.log" 2>&1; then
        ok "位子账：两笔唯一还原 0x0E01/0x0E00 / 同一个位子先后两台 → 歧义 + 候选且 --strict 退出 2 / 不给账只说查不到 / 没开改写写空账并说明"
    else
        bad "位子账端到端失败"
        tail -n 30 "$LOG/m29.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m29.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / doip-audit / python3，跳位子账验收"
fi

step "34/82 诊断防火墙（读 < 写 < 刷写三档 / 越权替 ECU 回 7F <SID> 33 / 不转发 / 关掉就回到只做传输）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m30_e2e.sh" 13504 13505 > "$LOG/m30.log" 2>&1; then
        ok "诊断防火墙：读档写不了 / 写档刷不了 / 刷写档穿得过去（33 变 22）/ 对照腿没有 33 / 默认档兜底"
    else
        bad "诊断防火墙端到端失败"
        tail -n 30 "$LOG/m30.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m30.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / python3，跳诊断防火墙验收"
fi

step "35/82 DID 白名单（读什么也分档 / 公开·受限·锁死落到读·写·刷写 / 0x19 不碰 / 默认级别可配）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m31_e2e.sh" 13506 13507 > "$LOG/m31.log" 2>&1; then
        ok "DID 白名单：读档读 VIN 通、读指纹·钥匙表·没登记的 33 / 写档读指纹通、读钥匙表仍 33 / 刷写档全通 / 对照腿一条 33 都没有 / 默认公开只放宽没登记的"
    else
        bad "DID 白名单端到端失败"
        tail -n 30 "$LOG/m31.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m31.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / python3，跳 DID 白名单验收"
fi

step "36/82 响应方向也按 DID 过滤（62 <DID> 出来的数据也分档 / 请求侧故意不开时响应侧兜住 / 7F·50·71 不碰 / 独立开关可对照）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m32_e2e.sh" 13508 13509 > "$LOG/m32.log" 2>&1; then
        ok "响应方向过滤：读档收公开 DID 放行、收受限·锁死 DID 超时 / 写档收受限放行、刷写档收锁死放行 / 对照腿锁死数据原样流出 / 两条腿都开时请求侧先挡 7F 22 33"
    else
        bad "响应方向过滤端到端失败"
        tail -n 30 "$LOG/m32.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m32.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / python3，跳响应方向过滤验收"
fi

step "37/82 越权账（挡回聚合落盘 / 同一组只累加次数 / 次数是十进制 12 不是 18 / doip-deny 按人按物统计 / 坏账判红 / 空账给结论）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && [ -x "$BUILD/doip-deny" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m33_e2e.sh" 13510 13511 > "$LOG/m33.log" 2>&1; then
        ok "越权账：读档连撞 12 次合成一条 ×12（十进制）/ 三种原因分别落账 / 退账点名最常被试探 / doip-deny 按 SA·按对象·明细 / 改一位退出 1 / 空账退出 0"
    else
        bad "越权账端到端失败"
        tail -n 30 "$LOG/m33.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m33.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / doip-deny / python3，跳越权账验收"
fi

step "38/82 多份账合并（跨份累加 / 每份分布 5/3/0 / 只并计数不并秒 / 一份坏就整次不给 / 与单份开关互斥）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && [ -x "$BUILD/doip-deny" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m34_e2e.sh" 13512 13513 > "$LOG/m34.log" 2>&1; then
        ok "多份账合并：三次运行三份账 / 合计 10 次 2 组 / 每份分布 5/3/0 与 0/0/2 / 换顺序总和不变 / 一份坏退出 1 / 两个开关互斥退出 2"
    else
        bad "多份账合并端到端失败"
        tail -n 30 "$LOG/m34.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m34.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / doip-deny / python3，跳多份账合并验收"
fi

step "39/82 越权账签名（DOIPDENY 2 / SIG 32hex / 改一位重算 SUM 也验不过 / 不给 key 只标未验证 / 合并验签）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && [ -x "$BUILD/doip-deny" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m35_e2e.sh" 13514 13515 > "$LOG/m35.log" 2>&1; then
        ok "越权账签名：账头 DOIPDENY 2 / SIG 32 位 / 错 key 判坏退 1 / 改一位重算 SUM 仍判坏 / 不给 key 只标未验证 / 合并 2/3 份带签名全验 / 混进改过的份整次不给"
    else
        bad "越权账签名端到端失败"
        tail -n 30 "$LOG/m35.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m35.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / doip-deny / python3，跳越权账签名验收"
fi

step "40/82 流式越权账（一条一行 / 序号连续 / 每行 MAC / 删行留空档 / 尾部半行只最后一行 / kill -9 后账还在）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && [ -x "$BUILD/doip-deny" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m36_e2e.sh" 13516 13517 > "$LOG/m36.log" 2>&1; then
        ok "流式账：头行 DOIPSTREAM 1 / 每条 69 字符 / 序号 1–6 连续 / 每行 MAC 全过 / 删中间行·删首行·复制·改一位各自判坏 / 尾部半行只忽略最后一行 / kill -9 后已写的 4 条仍在且验得过 / 与 --ledger 互斥退 2 / 缺密钥拒开退 2"
    else
        bad "流式越权账端到端失败"
        tail -n 30 "$LOG/m36.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m36.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / doip-deny / python3，跳流式账验收"
fi

step "41/82 心跳与收尾（H 每 N 秒一行 / Z 收尾带总行数 / 无 Z 报片段 / 删 H 判坏 / 改 total 判坏 / kill -9 无 Z / 心跳关对照腿）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && [ -x "$BUILD/doip-deny" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m37_e2e.sh" 13518 13519 > "$LOG/m37.log" 2>&1; then
        ok "心跳与收尾：撞 12 次（序号撑过 10）/ S 69·H 50·Z 57 各自定长 / Z 是最后一行 / 收尾「正常」/ 删 Z 只当片段 / 删 H 判坏 / Z 后加行判坏 / 改 total 撞 MAC / 砍尾只算半行 / kill -9 有 H 无 Z / --deny-heartbeat 0 无 H 但收尾仍正常 / 越界退 2"
    else
        bad "心跳与收尾端到端失败"
        tail -n 30 "$LOG/m37.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m37.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / doip-deny / python3，跳心跳与收尾验收"
fi

step "42/82 账的信封（E 行 116 定长 / 删 Z 判「少了 1 行」/ 伪造 Z 撞行 MAC / 只改换行摘要有差 / 改信封撞信封 MAC / 换 key 判坏 / kill -9 无 Z 就不写信封 / 缺账缺密钥退 2）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && [ -x "$BUILD/doip-deny" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m38_e2e.sh" 13520 13521 > "$LOG/m38.log" 2>&1; then
        ok "账的信封：网关收尾后写一行 E / 三项逐项对上 / 删 Z 说清少了 1 行 / 伪造 Z 先撞行 MAC / 只改换行只有摘要抓得住 / 改信封撞信封 MAC / 换 key 判坏 / 截断判坏 / kill -9 两头都空 / 不给信封只说「没给」/ 缺 --deny-stream 与缺 --deny-sign-key 各自退 2"
    else
        bad "账的信封端到端失败"
        tail -n 30 "$LOG/m38.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m38.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / doip-deny / python3，跳信封验收"
fi

step "43/82 信封的多处锚（同一份写两处逐字节相同 / 两处一致 / 一处被改撞信封 MAC / 一处换成别的账 → 锚不一致 / 少一处锚 / 账被改 → 两处都不符 / kill -9 两处都没有）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && [ -x "$BUILD/doip-deny" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m39_e2e.sh" 13522 13523 > "$LOG/m39.log" 2>&1; then
        ok "多处锚：--deny-envelope 可重复给、同一份写多份 / 两处逐字节相同 / 两处都对上 / 单锚行为不变 / 一处被改撞信封 MAC 并指明路径 / 一处换成别的账 → 「多处锚不一致」（与「每一处都对不上」分得开）/ 世界少一处锚退 1 / 账被改两处都不符 / kill -9 两处都没有 / 三处锚 / 缺账缺密钥退 2 / 错 key 退 1"
    else
        bad "多处锚端到端失败"
        tail -n 30 "$LOG/m39.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m39.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / doip-deny / python3，跳多处锚验收"
fi

step "44/82 巡检（一次巡检一个结论：三层全绿退 0 / 一层坏不早退 / 资料不全与不通过文案分开 / 锚不一致判不通过 / 不给 key 两层资料不全 / 一层没给退 2 / 错 key 判不通过 / 有信封没账）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && [ -x "$BUILD/doip-deny" ] && [ -x "$BUILD/doip-checkup" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m40_e2e.sh" 13524 > "$LOG/m40.log" 2>&1; then
        ok "巡检：三层全绿退 0 且敢说「没发现问题」/ 流式账没收尾只判「资料不全」不动「不通过」/ 越权账那层照样查（不早退）/ 锚不一致判「不通过」/ 不给 key 两层「资料不全」且明说不是篡改 / 一层没给退 2 / 只给一层退 0 且另两层标「未提供」/ 错 key 判「不通过」/ --key 非 64 位退 2 / 有信封没账退 1"
    else
        bad "巡检端到端失败"
        tail -n 40 "$LOG/m40.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m40.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / doip-deny / doip-checkup / python3，跳巡检验收"
fi

step "45/82 巡检基线（对着上次看：不给不废话 / --save 写三行便条 / 同一批材料报没变化 / 改条件只报数字变化且无评语 / 一条命令滚动基线 / 基线截断或不在只提示不改退出码 / 写不出也照样出结论）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && [ -x "$BUILD/doip-checkup" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m41_e2e.sh" 13526 > "$LOG/m41.log" 2>&1; then
        ok "巡检基线：没有基线参数时与 M40 一致且不提「对比上次」/ 基线三行含 CHECKPOINT 1 与 16 位 SUM / 同一批材料两次比报「没有变化」/ 挡回次数写成「旧 → 新（少了 N）」/ 输出里没有变好变坏这类评语 / --baseline 旧 --save 新 一条命令滚动 / 基线截断或不存在只提示、退出码不受影响 / 基线写不出也说清写失败"
    else
        bad "巡检基线端到端失败"
        tail -n 40 "$LOG/m41.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m41.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / doip-checkup / python3，跳巡检基线验收"
fi

step "46/82 巡检自己跑（沉默只在没变化时出现 / 沉默也留心跳 / 只有数字变了只给摘要 / 结论变了才全说 / 便条写不出去必须出声 / --watch 能被打断且退 0 / --watch 参数越界退 2）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && [ -x "$BUILD/doip-checkup" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m42_e2e.sh" 13528 > "$LOG/m42.log" 2>&1; then
        ok "巡检自己跑：不给 --quiet 时与 M41 逐字一致 / 没变化时 stdout 一个字节都没有但基线照滚（心跳）/ 只有数字变了只给摘要不重播三层 / 结论变了才全说 / 便条写不出去哪怕没变化也全说 / --watch 启动行说清间隔并点明沉默≠没跑 / SIGTERM 后干净退出且退 0 / --watch 0、非数字、超一周都退 2"
    else
        bad "巡检自己跑端到端失败"
        tail -n 40 "$LOG/m42.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m42.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / doip-checkup / python3，跳巡检自跑验收"
fi

step "47/82 车队巡检（一份清单多台车 / 最脏的排第一 / 结论点名先看哪台 / 一层看三层 / 一台坏不拖累其他台 / 三层都没给的不算通过 / 清单坏了退 2 / 静默参数已能配合）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && [ -x "$BUILD/doip-checkup" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m43_e2e.sh" 13532 > "$LOG/m43.log" 2>&1; then
        ok "车队巡检：三台车最脏的排第一且结论点名 / 全好退 0 / 版本行错、改 T 行不改 SUM、名字重复、空清单、文件不存在都退 2 / 一台账读不出来另外两台照样判通过（不早退）/ 三层都写 - 的车标「没查成」且退 1 / 静默参数从互斥变成能配合"
    else
        bad "车队巡检端到端失败"
        tail -n 40 "$LOG/m43.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m43.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / doip-checkup / python3，跳车队巡检验收"
fi

step "48/82 车队基线（哪台车比上次脏了 / 逐台比只报变了的车 / 新车出现与车消失单独报 / 整队没变整体沉默 / 只有数字变只给摘要 / 便条坏了不改退出码 / --watch 循环沉默也留心跳）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && [ -x "$BUILD/doip-checkup" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m44_e2e.sh" 13538 > "$LOG/m44.log" 2>&1; then
        ok "车队基线：第一趟全说并把便条写出来 / 一样的第二趟整队沉默但便条的秒在滚 / 只有数字变只报摘要不重播清单 / 某台层状态变才全说 / 新车报「第一次出现」/ 车没了报「这次清单里没有了」/ 便条坏了全说但不改退出码 / --watch 2 第二趟沉默且 SIGTERM 退 0"
    else
        bad "车队基线端到端失败"
        tail -n 40 "$LOG/m44.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m44.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / doip-checkup / python3，跳车队基线验收"
fi

step "49/82 巡检历史（追加式流水不覆盖 / 每行自带校验、坏行只丢那一行 / 序号缺号报「删过行」/ 连续 N 次不通过 / 恢复与断档 / 连续通过不占行 / 写不进去强制全说）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && [ -x "$BUILD/doip-checkup" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m45_e2e.sh" 13548 > "$LOG/m45.log" 2>&1; then
        ok "巡检历史：第一次跑只有这一次 / 一样的第二趟不说 / 预置两次不通过 + 这次真的不通过 → 连续 3 次不通过 / 上次不通过这次通过 → 说得出来 / 序号缺号报删过行 / 坏行只丢那一行 / --runs 不给 --fleet 或配 --watch 退 2 / 历史写不进去强制全说但退出码不改"
    else
        bad "巡检历史端到端失败"
        tail -n 40 "$LOG/m45.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m45.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / doip-checkup / python3，跳巡检历史验收"
fi

step "50/82 稳不稳（抖动：坏成两段且有来回才算 / 一段故障修好了不算 / 只坏一次不算 / 连续坏归「连着看」/ 「不在」跳过不误判 / 窗口外的旧账不追 / 坏得多的排前面）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && [ -x "$BUILD/doip-checkup" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m46_e2e.sh" 13558 > "$LOG/m46.log" 2>&1; then
        ok "稳不稳：脏净脏净认得出「时好时坏」并说清坏几次、分几段 / 连续坏三段不打这一段（归「连着看」）/ 净脏脏净是一段故障修好了不报 / 只坏一次不报 / 「不在」跳过不把连续坏误报成抖动 / 最早两次脏出了窗口就不追 / 两台都抖时坏得多的先出来"
    else
        bad "稳不稳（抖动）端到端失败"
        tail -n 40 "$LOG/m46.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m46.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / doip-checkup / python3，跳抖动验收"
fi

step "51/82 这几天（趋势条：一格一次由旧到新 / 柱高按严重度 通过▁ 未提供▃ 资料不全▅ 不通过█ / 「不在」画成 · 但照样占一格 / 只画有问题的车、整队全绿整段不打 / 窗口固定 14 格不补空 / 排「稳不稳」之后）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && [ -x "$BUILD/doip-checkup" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m47_e2e.sh" 13560 > "$LOG/m47.log" 2>&1; then
        ok "趋势条：段标题写明方向 / 历史 4 次 + 这次 = 5 格且不通过画在最高一档 / 干净的车不画、整队全绿整段不打 / 「不在」占一格但画成 · / 坏得多的排前面 / 15 次历史也只画 14 格 / 排在「稳不稳」之后"
    else
        bad "趋势条端到端失败"
        tail -n 40 "$LOG/m47.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m47.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / doip-checkup / python3，跳趋势条验收"
fi

step "52/82 两份记录（便条 vs 历史最后一行：一致不出声 / 状态冲突说「同一趟的两个样子」/ 便条有历史没、历史有便条没 各自措辞 / 矛盾排前面 / 只有一份就说不了「对得上」整段不打 / 排在「连着看」之前 / 不改退出码）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && [ -x "$BUILD/doip-checkup" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m48_e2e.sh" 13562 > "$LOG/m48.log" 2>&1; then
        ok "两份记录：一致时不打这一段 / 便条被改过 → 报「同一趟的两个样子」并摆出两份各写什么、对得上的车不点名 / 便条有历史没、历史有便条没分开说且矛盾排前面 / 只有便条或只有历史都不打（不是「对得上」）/ 排在「连着看」之前 / 有矛盾也退 0"
    else
        bad "两份记录端到端失败"
        tail -n 40 "$LOG/m48.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m48.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / doip-checkup / python3，跳两份记录验收"
fi

step "53/82 变了才记（单趟跑几次留几条 / 循环模式第一趟记、状态没变的趟不记 / 运行日志里说清「历史没记」/ 状态翻面就记 / 不误报「两份记录不一致」/ 便条照滚当心跳）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && [ -x "$BUILD/doip-checkup" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m49_e2e.sh" 13564 > "$LOG/m49.log" 2>&1; then
        ok "变了才记：单趟模式状态一模一样也照记两条 / 循环第一趟记一条、之后不变的趟不记 / 沉默档在运行日志里说清「历史没记：跟最后一条一样」/ 账层翻面就多记一条 / 不误报「两份记录不一致」/ 便条照滚（心跳还在）/ SIGTERM 退 0"
    else
        bad "变了才记端到端失败"
        tail -n 40 "$LOG/m49.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m49.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / doip-checkup / python3，跳变了才记验收"
fi

step "54/82 多久以前（秒换成人的时间感：刚刚 / 不到一分钟 / N 分钟前 / N 小时前 / N 天前 / 时间对不上就说对不上）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && [ -x "$BUILD/doip-checkup" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m50_e2e.sh" 13566 > "$LOG/m50.log" 2>&1; then
        ok "多久以前：这台刚变就是「刚刚」/ 连续块说清起点（11 分钟前 / 不到一分钟）/ 同一份报告里时间各说各的 / 历史秒比现在还大就说「对不上」、不硬算负数分钟 / 没变化点的那台不挂时间"
    else
        bad "多久以前端到端失败"
        tail -n 40 "$LOG/m50.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m50.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / doip-checkup / python3，跳多久以前验收"
fi

step "55/82 重启点（秒断崖 = 换了一条时间轴：跨 1 次 / 跨 2 次重启都数得出来 / 跨段的时间只算段内的 / 断崖两边原样摆出来 / 没有断崖就不打这一段）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && [ -x "$BUILD/doip-checkup" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m51_e2e.sh" 13568 > "$LOG/m51.log" 2>&1; then
        ok "重启点：历史跨几次开机数得出来 / 跨段只说「重启前 N 分钟变的（那之后重启过 N 次）」/ 不把断崖两边直接相减 / 两处断崖逐个列出来 / 一段到底的历史不打这一段"
    else
        bad "重启点端到端失败"
        tail -n 40 "$LOG/m51.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m51.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / doip-checkup / python3，跳重启点验收"
fi
step "56/82 一段有多长（窗口起止挂时间：稳不稳说第一次/最近一次在多久以前 / 这几天说这段从什么时候到现在 / 跨重启只说「上一次开机里」不编分钟数 / 一格不发散)"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && [ -x "$BUILD/doip-checkup" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m52_e2e.sh" 13570 > "$LOG/m52.log" 2>&1; then
        ok "一段有多长：稳不稳说清第一次和最近一次在多久以前 / 趋势条补一句这段从什么时候到现在 / 跨重启只说上一次开机里 / 一格不发散"
    else
        bad "一段有多长端到端失败"
        tail -n 40 "$LOG/m52.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m52.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / doip-checkup / python3，跳一段有多长验收"
fi

step "57/82 墙钟（到底是几点：新文件写 DOIPRUNS 2 带墙钟 / 跨重启也能说「3 天前变的（几点）」/ 老文件 v1 不偷偷升格式、也不编「几点」/ 墙钟不可信就说对不上)"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && [ -x "$BUILD/doip-checkup" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m53_e2e.sh" 13572 > "$LOG/m53.log" 2>&1; then
        ok "墙钟：v2 行带 10 位墙钟 / 跨重启算出真实间隔并给绝对时刻 / v1 老文件照旧不升级 / 没有墙钟就一个字不提几点"
    else
        bad "墙钟端到端失败"
        tail -n 40 "$LOG/m53.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m53.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / doip-checkup / python3，跳墙钟验收"
fi

step "58/82 时钟跳过几次（墙钟走得比开机秒快/慢就是有人动了表：同段比速度 / 跨重启只抓倒退（关机多久不知道）/ 老格式明说判不了 / 没跳整段不打）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && [ -x "$BUILD/doip-checkup" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m54_e2e.sh" 13574 > "$LOG/m54.log" 2>&1; then
        ok "时钟跳过几次：倒退与突进都认得出 / 说清影响什么、开机秒不受影响 / 老格式说判不了不说没问题 / 一次没跳整段不打"
    else
        bad "时钟跳变端到端失败"
        tail -n 40 "$LOG/m54.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m54.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / doip-checkup / python3，跳时钟跳变验收"
fi

step "59/82 这个「几点」是哪个时区的几点（报告抬头标一次时区，管全篇 / 换 TZ 就换话，不是写死的 / 半小时时区说得出 5:30 / 没时刻可说就不标 / 取不到不假装 UTC）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && [ -x "$BUILD/doip-checkup" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m55_e2e.sh" > "$LOG/m55.log" 2>&1; then
        ok "时区标注：抬头标一次 / 换 TZ 换话 / +5:30 分钟不丢 / 老格式与不给 --runs 都不标 / 取不到不假装 UTC"
    else
        bad "时区标注端到端失败"
        tail -n 40 "$LOG/m55.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m55.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / doip-checkup / python3，跳时区标注验收"
fi

step "60/82 这份历史是在哪个时区记的（头行写 TZ=：不升 v3（行格式没变）/ 记在 +8、人在 UTC 打开仍说 16:27 而不是 08:27 / 两边时区不同就明说「改过时区」并说清按哪个解释 / 老文件没 TZ 就不猜）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && [ -x "$BUILD/doip-checkup" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m56_e2e.sh" > "$LOG/m56.log" 2>&1; then
        ok "历史时区：头行写 TZ / 按记录时的时区说时刻 / 改过时区明说且说清按哪个解释 / 老文件不猜"
    else
        bad "历史时区端到端失败"
        tail -n 40 "$LOG/m56.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m56.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / doip-checkup / python3，跳历史时区验收"
fi

step "61/82 老历史没记时区怎么办（--tz：带符号是小时、不带符号是秒、看不懂退 2 / 给了就以人为准并说清和头行一致不一致 / 不给就按本机且不吵 / 没有 --runs 就退 2）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && [ -x "$BUILD/doip-checkup" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m57_e2e.sh" > "$LOG/m57.log" 2>&1; then
        ok "老历史时区：--tz 说得清 / 时刻按人给的表盘 / 冲突摆在明面上 / 看不懂退 2 / 没历史退 2"
    else
        bad "老历史时区端到端失败"
        tail -n 40 "$LOG/m57.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m57.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / doip-checkup / python3，跳老历史时区验收"
fi

step "62/82 哪一跳是改时区（量正好等于时区差就在那一行标「像改时区」：不用回抬头比对 / 对不上就不指认 / 人声明的时区同样算数 / 不知道时区差就不瞎指）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && [ -x "$BUILD/doip-checkup" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m58_e2e.sh" > "$LOG/m58.log" 2>&1; then
        ok "改时区指认：指到那一行 / 只说「像」 / 量对不上不指认 / 人声明的时区也算 / 不知道就不说"
    else
        bad "改时区指认端到端失败"
        tail -n 40 "$LOG/m58.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m58.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / doip-checkup / python3，跳改时区指认验收"
fi

step "63/82 改时区到底动没动那个钟（epoch 不随时区变（三个时区同一秒）/ 换 --tz 只换表盘、不再说「改过时区」/ 往前跳一个整时区也指认并说清哪一头 / 反方向说另一句 / 只跳 5 小时不指认）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && [ -x "$BUILD/doip-checkup" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m59_e2e.sh" > "$LOG/m59.log" 2>&1; then
        ok "改时区不动 epoch：前提量出来 / 表盘随参数换 / 两个方向各说一句 / 5 小时不指认"
    else
        bad "改时区验收失败"
        tail -n 40 "$LOG/m59.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m59.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / doip-checkup / python3，跳改时区验收"
fi

step "64/82 整份历史都偏一个时区（没有跳变也看得出来：wall - uptime 恒定是硬的 / 历史那次开机比这次还晚就是不可能 / 正好整时区就说「像把表盘当成 UTC」/ 偏早与关机久分不开就不吭声）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && [ -x "$BUILD/doip-checkup" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m60_e2e.sh" > "$LOG/m60.log" 2>&1; then
        ok "整篇偏一个时区：对得上不吭声 / 偏晚看出来并归因 / 非整时区不瞎归因 / 偏早不猜"
    else
        bad "整篇偏一个时区端到端失败"
        tail -n 40 "$LOG/m60.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m60.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / doip-checkup / python3，跳整篇偏移验收"
fi

step "65/82 这份历史是哪台机器记的（头行带 M=8 位指纹 / 同一台不吭声、头行不重写 / 另一台就不判「不可能」改说实话 / 老文件没记就明说前提没验）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && [ -x "$BUILD/doip-checkup" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m61_e2e.sh" > "$LOG/m61.log" 2>&1; then
        ok "机器指纹：头行带得上 / 同机沉默 / 换机器不硬判 / 没记就说明"
    else
        bad "机器指纹端到端失败"
        tail -n 40 "$LOG/m61.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m61.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / doip-checkup / python3，跳机器指纹验收"
fi

step "66/82 每一条都记「是哪台机器记的」（升 v3：行里多一列指纹 / 头行不再写 M= / 混了两台就指到第几条 / 换了机器仍判最后那段 / 老文件照旧）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && [ -x "$BUILD/doip-checkup" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m62_e2e.sh" > "$LOG/m62.log" 2>&1; then
        ok "逐条指纹：头行 v3 / 行里带机器 / 混台指到第几条且照判 / 老文件不变"
    else
        bad "逐条机器指纹端到端失败"
        tail -n 40 "$LOG/m62.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m62.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / doip-checkup / python3，跳逐条指纹验收"
fi

step "67/82 写历史之前先拿锁（占着锁就明说「另一个人在写」且一条不写 / --runs-wait 0 真不等 / 让等就等到 / 八个同时跑没有重号）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && [ -x "$BUILD/doip-checkup" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m63_e2e.sh" > "$LOG/m63.log" 2>&1; then
        ok "先拿锁再写：占着就说 / 不等就不等 / 让等就等到 / 八个并发无重号"
    else
        bad "写历史加锁端到端失败"
        tail -n 40 "$LOG/m63.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m63.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / doip-checkup / python3，跳加锁验收"
fi

step "68/82 一趟落两份记录（便条和历史要么都写、要么都不写 / 占着历史 → 便条也不写 / 占着便条 → 历史也不长 / 八个并发仍指同一趟）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && [ -x "$BUILD/doip-checkup" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m64_e2e.sh" > "$LOG/m64.log" 2>&1; then
        ok "两份记录同进同退：一份拿不到就都不写 / 单台快照也加锁"
    else
        bad "两份记录一致性的端到端失败"
        tail -n 40 "$LOG/m64.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m64.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / doip-checkup / python3，跳两份记录验收"
fi

step "69/82 历史序号出过事（重号 / 回退 / 缺号分开说 / 重号说明连续次数不受影响 / 追加取整段最大 + 1）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && [ -x "$BUILD/doip-checkup" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m65_e2e.sh" > "$LOG/m65.log" 2>&1; then
        ok "序号三种病分开说：重号不冒充删行 / 回退不冒充重号 / 追加不再撞号"
    else
        bad "历史序号端到端失败"
        tail -n 40 "$LOG/m65.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m65.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / doip-checkup / python3，跳序号验收"
fi

step "70/82 历史会变长（超上限滚一半进 .1 / 跨文件照样数得清 / 滚完序号接着走 / 归档失败不拖累记录）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && [ -x "$BUILD/doip-checkup" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m66_e2e.sh" > "$LOG/m66.log" 2>&1; then
        ok "归档只挪不删：主文件留一半、跨文件连续、序号按整条链续、归档坏了不拖累记录"
    else
        bad "历史归档端到端失败"
        tail -n 40 "$LOG/m66.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m66.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / doip-checkup / python3，跳归档验收"
fi

step "71/82 头行的账，用归档对一遍（主 ≥ .1 / 逐级不增 / 行的时间不倒流 / 一致就一句不多说）"
if [ -x "$BUILD/doip-checkup" ] && command -v python3 >/dev/null 2>&1 && command -v openssl >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m68_e2e.sh" > "$LOG/m68.log" 2>&1; then
        ok "对账：改小要点名 / 调位要点名 / 时间倒退要点名 / 正常一句不多说 / 改回去又是绿的"
    else
        bad "头行对账端到端失败"
        tail -n 40 "$LOG/m68.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m68.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 doip-checkup / python3 / openssl，跳对账验收"
fi

step "72/82 滚出去的次数还数得回来（头行记 DROPPED= / 删最旧一级就累加 / 缺失只敢说「手上」不敢说「一共」）"
if [ -d /sys/class/net/vcan0 ] && [ -x "$BUILD/stub-ecu" ] && [ -x "$BUILD/doip-gateway" ] && [ -x "$BUILD/doip-checkup" ] && command -v python3 >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m67_e2e.sh" > "$LOG/m67.log" 2>&1; then
        ok "一共几次不再丢：删最旧一级时把条数记进头行，老文件只敢说「手上还有几次」"
    else
        bad "滚出去计数端到端失败"
        tail -n 40 "$LOG/m67.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m67.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 vcan0 / stub-ecu / doip-gateway / doip-checkup / python3，跳计数验收"
fi

step "73/82 头行也得签个名（改一个数抓得住、主和 .1 一起改也抓得住 / 没带密钥只说「没验」不喊被改 / 换错密钥判坏 / 没带密钥滚动就撤签并明说）"
if [ -x "$BUILD/doip-checkup" ] && command -v openssl >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m69_e2e.sh" > "$LOG/m69.log" 2>&1; then
        ok "头行签名：改了哪个数都能指出来，M68 那种「一起改小」也躲不过"
    else
        bad "头行签名端到端失败"
        tail -n 40 "$LOG/m69.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m69.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 doip-checkup / openssl，跳签名验收"
fi

step "74/82 账在别处也记一份（改小还重签过 → 签名沉默、锚开口 / 抹掉签名也躲不过 / 删行也躲不过 / 锚被改一位判「锚被改过」/ 锚整份没了只说「分不清」）"
if [ -x "$BUILD/doip-checkup" ] && command -v openssl >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m70_e2e.sh" > "$LOG/m70.log" 2>&1; then
        ok "外锚：锚记过的最大值是下界 —— 改账的人躲得过签名，躲不过它"
    else
        bad "外锚端到端失败"
        tail -n 40 "$LOG/m70.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m70.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 doip-checkup / openssl，跳外锚验收"
fi

step "75/82 条数保住了、内容还是能被换（改一格重算行尾 sha → 签名沉默、锚的三个数全不动，只有链指纹开口 / 整行换掉也抓 / 多一行不比指纹、不误报 / M70 的老锚说清「没记指纹」）"
if [ -x "$BUILD/doip-checkup" ] && command -v openssl >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m71_e2e.sh" > "$LOG/m71.log" 2>&1; then
        ok "链指纹：条数和序号都不动，换掉一行也躲不过"
    else
        bad "链指纹端到端失败"
        tail -n 40 "$LOG/m71.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m71.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 doip-checkup / openssl，跳链指纹验收"
fi

step "76/82 删几行再补几行（条数还变多 → M70 数量不响、M71 条数变了不比，只有「按序号认人」抓 / 只删不补仍归 M70 / M71 的老锚说清比不了 / 多一行不比指纹不误报）"
if [ -x "$BUILD/doip-checkup" ] && command -v openssl >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m72_e2e.sh" > "$LOG/m72.log" 2>&1; then
        ok "按序号认人：删几行再补几行，条数变了也躲不过"
    else
        bad "按序号认人端到端失败"
        tail -n 40 "$LOG/m72.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m72.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 doip-checkup / openssl，跳按序号认人验收"
fi
step "77/82 同一批序号上的内容被换（删中间几行再补末尾几行 → 条数变了、最后一行没动，只有「按序号窗口」抓 / 只删不补仍归 M70 / M72 的老锚说清比不了 / 没动过不误报）"
if [ -x "$BUILD/doip-checkup" ] && command -v openssl >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m73_e2e.sh" > "$LOG/m73.log" 2>&1; then
        ok "按序号窗口：中间的行被删、末尾的行被补，也躲不过"
    else
        bad "按序号窗口端到端失败"
        tail -n 40 "$LOG/m73.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m73.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 doip-checkup / openssl，跳按序号窗口验收"
fi

step "78/82 窗口之外的老行也不能白改（删窗口外一条 + 末尾补新的 → 条数变了、末尾没动、窗口没碰，只有「按序号分桶」抓 / 换老行内容同样抓 / 只删不补仍归 M70 / M73 的老锚说清比不了 / 没动过不误报）"
if [ -x "$BUILD/doip-checkup" ] && command -v openssl >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m74_e2e.sh" > "$LOG/m74.log" 2>&1; then
        ok "按序号分桶：窗口之外的老行被删被改，也躲不过"
    else
        bad "按序号分桶端到端失败"
        tail -n 40 "$LOG/m74.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m74.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 doip-checkup / openssl，跳按序号分桶验收"
fi

step "79/82 锚自己也得连成一条链（删中间一行锚 → 链断了、退 1 并点出第几行 / 两行对调同样抓 / 砍尾巴不算断、不误报 / M74 的老锚说清还看不出来 / 没动过不误报）"
if [ -x "$BUILD/doip-checkup" ] && command -v openssl >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m75_e2e.sh" > "$LOG/m75.log" 2>&1; then
        ok "锚的链：中间少一行，接不上"
    else
        bad "锚的链端到端失败"
        tail -n 40 "$LOG/m75.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m75.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 doip-checkup / openssl，跳锚链验收"
fi
step "80/82 锚对着哪份账，得说出来（锚记下「这份账是哪台机器巡的」→ 换台机器巡检只说「锚不是这份账的」、不比不冤枉账 / 账真被改小也只说这一句 / 这一趟起记上新指纹，下一趟接上沉默 / M75 的老锚说清只能照旧比）"
if [ -x "$BUILD/doip-checkup" ] && command -v openssl >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m76_e2e.sh" > "$LOG/m76.log" 2>&1; then
        ok "锚记着是哪台机器记的账"
    else
        bad "锚记机器指纹端到端失败"
        tail -n 40 "$LOG/m76.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m76.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 doip-checkup / openssl，跳「锚对着哪份账」验收"
fi

# ============================================================================
step "81/82 锚被砍了尾巴，账里记着它写到第几行（账 v4 每行记 AN= → 砍掉锚最后一行退 1 并说出两个数 / 报了之后下次追加把行数补回来、不重复喊 / 锚整份删掉只说「不是第一次」仍退 0 / 重建之后不冤枉 / v3 老账明说没记、不硬判）"
# ============================================================================
if [ -x ./build/doip-checkup ] && command -v openssl >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m77_e2e.sh" > "$LOG/m77.log" 2>&1; then
        ok "锚的尾巴被砍，账里记着它多长"
    else
        bad "锚砍尾端到端失败"
        tail -n 40 "$LOG/m77.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m77.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 doip-checkup / openssl，跳「锚砍尾」验收"
fi

# ============================================================================
step "82/82 锚没写成的那一趟，账不替它记账（写账前先探一次能不能追加 → 锚只读时 AN 不涨、不留半行、说明白 / 连着失败也不累积 / 恢复可写不判「尾巴被删」/ 目录整个没了记「不知道」不记 0 / 真砍一行照样抓）"
# ============================================================================
if [ -x ./build/doip-checkup ] && command -v openssl >/dev/null 2>&1; then
    if bash "$(dirname "$0")/m78_e2e.sh" > "$LOG/m78.log" 2>&1; then
        ok "锚没写成，账里也没替它记"
    else
        bad "锚写不进去端到端失败"
        tail -n 40 "$LOG/m78.log" | sed 's/^/      /'
    fi
    grep -E "^通过 " "$LOG/m78.log" | sed 's/^/      /' || true
else
    echo "[SKIP] 缺 doip-checkup / openssl，跳「锚写不进去」验收"
fi
echo ""
echo "--------------------------------"
echo "通过 $pass 项，失败 $fail 项"
[ "$fail" -eq 0 ] && echo "本地这条腿全绿。" && exit 0
echo "先修红的，再推 Git。"
exit 1

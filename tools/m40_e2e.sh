#!/usr/bin/env bash
# ============================================================================
# m40_e2e.sh —— M40 端到端：doip-checkup（一次巡检、一个结论）
#
# 这一层不新增判据，只把已有的三层（越权账 / 流式账 / 信封）摆好再汇总。
# 所以断言的重点不是"某一层会不会判坏"（前面几条腿已经验过），
# 而是**汇总这一层的三条规矩**：
#   1 逐层不早退：第一层坏了，后面照样核
#   2 四态分得开：「不通过」与「资料不全」都退 1，但结论不同
#   3 没给 ≠ 通过：一层都没给退 2，给了但没查成也要说清
#
# 用法：bash tools/m40_e2e.sh [port]
# ============================================================================
set -u
PORT="${1:-13524}"
GW=./build/doip-gateway
ECU=./build/stub-ecu
CK=./build/doip-checkup
PY=python3
STD="stdbuf -oL -eL"
HERE="$(cd "$(dirname "$0")" && pwd)"
TMP="$(mktemp -d)"
FAIL=0
PASS=0
KEY1=1111111111111111111111111111111111111111111111111111111111111111
KEY2=2222222222222222222222222222222222222222222222222222222222222222

ck() {
    local want="$1" got="$2" what="$3"
    if [ "$want" = "$got" ]; then
        PASS=$((PASS + 1))
        printf '[ok ] %s\n' "$what"
    else
        FAIL=$((FAIL + 1))
        printf '[FAIL] %s（期望 %s，实到 %s）\n' "$what" "$want" "$got"
    fi
}

clean_state() {
    pkill -x doip-gateway 2>/dev/null
    pkill -x stub-ecu 2>/dev/null
    sleep 0.4
}

echo "=== 环境 ==="
[ -d /sys/class/net/vcan0 ] || { echo "[FAIL] vcan0 不存在"; exit 1; }
die() { echo "[FAIL] $1"; clean_state; exit 1; }
[ -x "$GW" ] || die "没有 $GW"
[ -x "$CK" ] || die "没有 $CK（doip-checkup）"

# ---- 一趟跑出三层材料：越权账 + 流式账 + 两处信封 ----
L1="$TMP/ledger.txt"
S1="$TMP/stream.txt"
E1="$TMP/env_a.txt"
E2="$TMP/env_b.txt"
clean_state
$STD "$ECU" --iface vcan0 --rx 18DA00F1 --tx 18DAF100 --vin LSVCC0000C7654321 --hw 03 \
    --battery-mv 12100 --delay-ms 8 --seconds 16 \
    --flash --flash-block 34 --flash-max 65536 --secure > "$TMP/ecu.log" 2>&1 &
sleep 1.2
$STD "$GW" --iface vcan0 --port "$PORT" --seconds 9 \
    --route 0x0006:18DA00F1:18DAF100:网关ECU --power-mode 1 \
    --enforce-ops --grant 0E00:read --default-grant read \
    --deny-ledger "$L1" --deny-stream "$S1" --deny-heartbeat 0 --deny-sign-key "$KEY1" \
    --deny-envelope "$E1" --deny-envelope "$E2" > "$TMP/gw.log" 2>&1 &
GWP=$!
sleep 1.0
$PY "$HERE/m34_check.py" "$PORT" 0E00 6 > "$TMP/hit.log" 2>&1
wait "$GWP" 2>/dev/null
sleep 0.2
ck "1" "$([ -s "$L1" ] && echo 1 || echo 0)" "材料：越权账已落盘"
ck "1" "$([ -s "$S1" ] && echo 1 || echo 0)" "材料：流式账已落盘"
ck "1" "$([ -s "$E1" ] && [ -s "$E2" ] && echo 1 || echo 0)" "材料：两处信封都已写"

# ============================================================================
echo "=== 段一：全绿 —— 三层都对得上 ==="
# ============================================================================
"$CK" --deny-ledger "$L1" --stream "$S1" --envelope "$E1" --envelope "$E2" --key "$KEY1" \
    > "$TMP/ok.log" 2>&1
ck "0" "$?" "三层都给、都对得上 → 退 0"
ck "1" "$(grep -cF '3 层巡检' "$TMP/ok.log")" "输出说清是 3 层"
ck "3" "$(grep -c '通过' "$TMP/ok.log")" "三层都标「通过」"
ck "1" "$(grep -cF '3 层都对得上' "$TMP/ok.log")" "结论说「3 层都对得上」"
ck "1" "$(grep -cF '没发现问题' "$TMP/ok.log")" "结论敢说「没发现问题」"
ck "1" "$(grep -cF '次挡回' "$TMP/ok.log")" "越权账层带上了次数"

# ============================================================================
echo "=== 段二：一层坏，后面照样核（不早退） ==="
# ============================================================================
grep -v '^Z ' "$S1" > "$TMP/stream_noz.txt"
"$CK" --deny-ledger "$L1" --stream "$TMP/stream_noz.txt" --key "$KEY1" > "$TMP/warn.log" 2>&1
ck "1" "$?" "流式账没收尾 → 退 1"
grep -qF '资料不全' "$TMP/warn.log"; ck "0" "$?" "层里标出「资料不全」"
awk '/越权账/ && /通过/' "$TMP/warn.log" | grep -q .; ck "0" "$?" "同一份报告里越权账那层仍判「通过」（不早退）"
awk '/流式账/ && /不通过/' "$TMP/warn.log" | grep -q .; ck "1" "$?" "流式账这一层不许标「不通过」（那是留给篡改的词）"
ck "1" "$(grep -cF '没有收尾行 Z' "$TMP/warn.log")" "并说清为什么（没有 Z，只是片段）"
ck "1" "$(grep -cF '越权账' "$TMP/warn.log")" "越权账那一层照样查了（不早退）"
ck "1" "$(grep -cF '未提供' "$TMP/warn.log")" "没给的那层标「未提供」，不是「通过」"
ck "1" "$(grep -cF '不能当成「没问题」' "$TMP/warn.log")" "结论里明说不能当成没问题"
ck "1" "$(grep -cF '别当成发现篡改' "$TMP/warn.log")" "退 1 时解释清楚这次不是发现篡改"

# ============================================================================
echo "=== 段三：锚不一致 → 不通过（与「资料不全」分开） ==="
# ============================================================================
# 造一份"别的账"的信封：另跑一趟（撞 3 次）
L2="$TMP/ledger2.txt"
S2="$TMP/stream2.txt"
E3="$TMP/env_other.txt"
clean_state
$STD "$ECU" --iface vcan0 --rx 18DA00F1 --tx 18DAF100 --vin LSVCC0000C7654321 --hw 03 \
    --battery-mv 12100 --delay-ms 8 --seconds 16 \
    --flash --flash-block 34 --flash-max 65536 --secure > "$TMP/ecu2.log" 2>&1 &
sleep 1.2
$STD "$GW" --iface vcan0 --port "$PORT" --seconds 9 \
    --route 0x0006:18DA00F1:18DAF100:网关ECU --power-mode 1 \
    --enforce-ops --grant 0E00:read --default-grant read \
    --deny-ledger "$L2" --deny-stream "$S2" --deny-heartbeat 0 --deny-sign-key "$KEY1" \
    --deny-envelope "$E3" > "$TMP/gw2.log" 2>&1 &
GWP=$!
sleep 1.0
$PY "$HERE/m34_check.py" "$PORT" 0E00 3 > /dev/null 2>&1
wait "$GWP" 2>/dev/null
sleep 0.2
ck "1" "$([ -s "$E3" ] && echo 1 || echo 0)" "第二趟的信封已写"

"$CK" --stream "$S1" --envelope "$E1" --envelope "$E3" --key "$KEY1" > "$TMP/mix.log" 2>&1
ck "1" "$?" "一处对、一处是别的账的 → 退 1"
grep -qF '不通过' "$TMP/mix.log"; ck "0" "$?" "判出「不通过」"
ck "1" "$(grep -cF '锚之间不一致' "$TMP/mix.log")" "并点明是锚之间不一致"

# ============================================================================
echo "=== 段四：不给 --key → 两层都「资料不全」 ==="
# ============================================================================
"$CK" --deny-ledger "$L1" --stream "$S1" --envelope "$E1" > "$TMP/nokey.log" 2>&1
ck "1" "$?" "不给 key → 退 1（有签名没验，不能算通过）"
ck "1" "$(grep -cF '签名未验证' "$TMP/nokey.log")" "越权账层说「签名未验证」"
ck "1" "$(grep -cF 'MAC 未验证' "$TMP/nokey.log")" "流式账层说「MAC 未验证」"
ck "1" "$(grep -cF '信封（1 处）' "$TMP/nokey.log")" "信封层仍在（给了一处）"

# ============================================================================
echo "=== 段五：边界 ==="
# ============================================================================
"$CK" > "$TMP/none.log" 2>&1
ck "2" "$?" "一层都没给 → 退 2（没东西可巡 ≠ 查过没问题）"

"$CK" --deny-ledger "$L1" --key "$KEY1" > "$TMP/only.log" 2>&1
ck "0" "$?" "只给越权账 → 退 0（另外两层标未提供）"
ck "2" "$(grep -c '未提供' "$TMP/only.log")" "两层都标「未提供」"

"$CK" --deny-ledger "$L1" --key "$KEY2" > "$TMP/wrongkey.log" 2>&1
ck "1" "$?" "错 key → 越权账读不出来 → 退 1"
grep -qF '不通过' "$TMP/wrongkey.log"; ck "0" "$?" "判出「不通过」"

"$CK" --stream "$S1" --key 1234 > "$TMP/badkey.log" 2>&1
ck "2" "$?" "--key 不是 64 位十六进制 → 退 2（错的密钥比没有更糟）"

"$CK" --envelope "$E1" --key "$KEY1" > "$TMP/noenv.log" 2>&1
ck "1" "$?" "给了信封却不给 --stream → 退 1"
ck "1" "$(grep -cF '没有账无法核对' "$TMP/noenv.log")" "并说清为什么不核对不了"

clean_state
echo ""
echo "通过 $PASS 项，失败 $FAIL 项"
[ "$FAIL" -eq 0 ] || exit 1

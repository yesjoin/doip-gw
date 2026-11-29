#!/usr/bin/env bash
# ============================================================================
# m39_e2e.sh —— M39 端到端：信封的多处锚
#
#   一个锚的敌人是「连锚一起改」。两个锚的敌人就变成「必须同时改两处、还得改得一致」。
#   但多锚真正的价值不在"更难改"，而在**不一致本身就是证据**。
#
# 段一  产生：同一份信封写两处，两个文件逐字节相同
# 段二  两处都对上 → 退 0（单锚行为不变）
# 段三  一处被改 / 一处换成另一趟的 / 一处被删 → 各自退 1
# 段四  账被改（删 Z）→ 两份都不符 → Disagree（与 Partial 分得开）
# 段五  kill -9：没有信封；边界
#
# 用法：bash tools/m39_e2e.sh [port] [port2]
# ============================================================================
set -u
PORT="${1:-13522}"
PORT2="${2:-13523}"
GW=./build/doip-gateway
ECU=./build/stub-ecu
DN=./build/doip-deny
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

start_ecu() {
    $STD "$ECU" --iface vcan0 --rx 18DA00F1 --tx 18DAF100 --vin LSVCC0000C7654321 --hw 03 \
        --battery-mv 12100 --delay-ms 8 --seconds 16 \
        --flash --flash-block 34 --flash-max 65536 --secure > "$TMP/ecu.$1.log" 2>&1 &
    sleep 1.2
}

# $2 账 / $3.. 信封（可变个）
run_once() {
    local port="$1" stream="$2" sa="$3" times="$4" sign="$5" beat="$6"
    shift 6
    clean_state
    start_ecu "$port"
    local ARGS=(--iface vcan0 --port "$port" --seconds 9
        --route 0x0006:18DA00F1:18DAF100:网关ECU --power-mode 1
        --enforce-ops --grant 0E00:read --grant 0E01:write --default-grant read
        --did-guard --did-default guarded --did F1B0:secret
        --deny-stream "$stream" --deny-sign-key "$sign")
    if [ -n "$beat" ]; then ARGS+=(--deny-heartbeat "$beat"); fi
    for ep in "$@"; do ARGS+=(--deny-envelope "$ep"); done
    $STD "$GW" "${ARGS[@]}" > "$TMP/gw.$port.log" 2>&1 &
    local gwpid=$!
    sleep 1.0
    $PY "$HERE/m34_check.py" "$port" "$sa" "$times" > "$TMP/hit.log" 2>&1
    wait "$gwpid" 2>/dev/null
    sleep 0.2
    return 0
}

echo "=== 环境 ==="
[ -d /sys/class/net/vcan0 ] || { echo "[FAIL] vcan0 不存在"; exit 1; }
die() { echo "[FAIL] $1"; clean_state; exit 1; }
[ -x "$GW" ] || die "没有 $GW"
[ -x "$DN" ] || die "没有 $DN"

# ============================================================================
echo "=== 段一：同一份信封写两处 ==="
# ============================================================================
S1="$TMP/s1.txt"
E1A="$TMP/e1a.env"
E1B="$TMP/e1b.env"
rm -f "$E1A" "$E1B"
run_once "$PORT" "$S1" 0E00 6 "$KEY1" 0 "$E1A" "$E1B"
ck "1" "$([ -s "$E1A" ] && echo 1 || echo 0)" "第 1 处信封写出来了"
ck "1" "$([ -s "$E1B" ] && echo 1 || echo 0)" "第 2 处信封也写出来了"
ck "1" "$(cmp -s "$E1A" "$E1B" && echo 1 || echo 0)" "两处信封**逐字节相同**（同一份写多份，不是各写一次）"
ck "1" "$(grep -cF '同一份写 2 处' "$TMP/gw.$PORT.log")" "横幅说清「同一份写 2 处」"
ck "1" "$(grep -cF '信封：已写 2 处' "$TMP/gw.$PORT.log")" "退账说清「已写 2 处」"

# ============================================================================
echo "=== 段二：两处都对上 ==="
# ============================================================================
"$DN" --stream "$S1" --envelope "$E1A" --envelope "$E1B" --key "$KEY1" > "$TMP/two.log" 2>&1
ck "0" "$?" "两处都给 → 退 0"
ck "1" "$(grep -cF '2 处锚都与账一致' "$TMP/two.log")" "报「2 处锚都与账一致」"
"$DN" --stream "$S1" --envelope "$E1A" --key "$KEY1" > "$TMP/one.log" 2>&1
ck "0" "$?" "只给一处仍然退 0（M38 行为不变）"
ck "1" "$(grep -cF '信封：对上了' "$TMP/one.log")" "单锚仍走 M38 的措辞"

# ============================================================================
echo "=== 段三：一处被改 / 一处换成别的账 / 一处被删 ==="
# ============================================================================
# 3a 改第 2 处信封的一个字节 → 它自己 MAC 不符 → 读不出来
python3 - "$E1B" "$TMP/e1b_bad.env" <<'PYEOF' 2>/dev/null
import sys
src, dst = sys.argv[1], sys.argv[2]
s = open(src, encoding='utf-8').read().rstrip('\n')
s = s[:7] + ('9' if s[7] != '9' else '8') + s[8:]
open(dst, 'w', encoding='utf-8').write(s + '\n')
PYEOF
"$DN" --stream "$S1" --envelope "$E1A" --envelope "$TMP/e1b_bad.env" --key "$KEY1" > "$TMP/bad2.log" 2>&1
ck "1" "$?" "第 2 处被改 → 退 1"
ck "1" "$(grep -cF '信封的 MAC 不符' "$TMP/bad2.log")" "报「信封的 MAC 不符」（并指明是哪一处）"

# 3b 第 2 处换成另一趟账的信封 → 一处对、一处不对 = 最可疑的 Partial
S2="$TMP/s2.txt"
E2="$TMP/e2.env"
run_once "$PORT" "$S2" 0E00 3 "$KEY1" 0 "$E2"
ck "1" "$([ -s "$E2" ] && echo 1 || echo 0)" "第二趟的信封写出来了"
"$DN" --stream "$S1" --envelope "$E1A" --envelope "$E2" --key "$KEY1" > "$TMP/part.log" 2>&1
ck "1" "$?" "一处对、一处是别的账的 → 退 1"
ck "1" "$(grep -cF '多处锚不一致' "$TMP/part.log")" "报「多处锚不一致」"
ck "1" "$(grep -cF '锚之间自己不一致' "$TMP/part.log")" "并说清「不是账坏，是锚之间不一致」"

# 3c 第 2 处文件被删
rm -f "$TMP/e1b_gone.env"
"$DN" --stream "$S1" --envelope "$E1A" --envelope "$TMP/e1b_gone.env" --key "$KEY1" > "$TMP/gone.log" 2>&1
ck "1" "$?" "少了一处锚（文件不在）→ 退 1"
ck "1" "$(grep -cF '信封读不出来' "$TMP/gone.log")" "报「读不出来」并带上路径"

# ============================================================================
echo "=== 段四：账被改 → 两处都不符（Disagree，和 Partial 分得开） ==="
# ============================================================================
grep -v '^Z ' "$S1" > "$TMP/noz.txt"
"$DN" --stream "$TMP/noz.txt" --envelope "$E1A" --envelope "$E1B" --key "$KEY1" > "$TMP/dis.log" 2>&1
ck "1" "$?" "删 Z 后两处都不符 → 退 1"
ck "1" "$(grep -cF '每一处锚都对不上账' "$TMP/dis.log")" "报「每一处锚都对不上账」（不是「不一致」）"
ck "1" "$(grep -cF '少了 1 行' "$TMP/dis.log")" "具体原因仍说「少了 1 行」"

# ============================================================================
echo "=== 段五：kill -9 与边界 ==="
# ============================================================================
clean_state
start_ecu "$PORT2"
ARGS=(--iface vcan0 --port "$PORT2" --seconds 9
    --route 0x0006:18DA00F1:18DAF100:网关ECU --power-mode 1
    --enforce-ops --grant 0E00:read --default-grant read
    --deny-stream "$TMP/kill.txt" --deny-heartbeat 0 --deny-sign-key "$KEY1"
    --deny-envelope "$TMP/kill_a.env" --deny-envelope "$TMP/kill_b.env")
$STD "$GW" "${ARGS[@]}" > "$TMP/gw.kill.log" 2>&1 &
GWK=$!
sleep 1.0
$PY "$HERE/m34_check.py" "$PORT2" 0E00 4 > /dev/null 2>&1
kill -9 "$GWK" 2>/dev/null
wait "$GWK" 2>/dev/null
sleep 0.6
ck "0" "$([ -f "$TMP/kill_a.env" ] && echo 1 || echo 0)" "kill -9 → 第 1 处没有信封"
ck "0" "$([ -f "$TMP/kill_b.env" ] && echo 1 || echo 0)" "kill -9 → 第 2 处也没有"
clean_state

# 边界：三处锚都给（全部一致）
"$DN" --stream "$S1" --envelope "$E1A" --envelope "$E1B" --envelope "$E1A" --key "$KEY1" > "$TMP/three.log" 2>&1
ck "0" "$?" "三处锚（重复给同一个文件）→ 退 0"
ck "1" "$(grep -cF '3 处锚都与账一致' "$TMP/three.log")" "报 3 处"

"$GW" --iface vcan0 --port "$PORT" --seconds 1 --route 0x0006:18DA00F1:18DAF100 \
    --deny-sign-key "$KEY1" --deny-envelope "$TMP/x.env" > "$TMP/b1.log" 2>&1
ck "2" "$?" "只给信封不给账 → 退 2"

"$GW" --iface vcan0 --port "$PORT" --seconds 1 --route 0x0006:18DA00F1:18DAF100 \
    --deny-stream "$TMP/x.txt" --deny-envelope "$TMP/x.env" > "$TMP/b2.log" 2>&1
ck "2" "$?" "给账与信封但不给密钥 → 退 2"

"$DN" --stream "$S1" --envelope "$E1A" --envelope "$E1B" --key "$KEY2" > "$TMP/wk.log" 2>&1
ck "1" "$?" "错的 key → 退 1（两处都在验签范围内）"

clean_state
echo ""
echo "通过 $PASS 项，失败 $FAIL 项"
[ "$FAIL" -eq 0 ] || exit 1

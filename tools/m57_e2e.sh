#!/usr/bin/env bash
# ============================================================================
# m57_e2e.sh —— M57：老历史没记时区，人能不能把话说清（--tz）
#
# 五段（不碰端口）：
#   1 老 v2（没 TZ）+ --tz -5 → 明说「按你给的读」，时刻就是 -5 的表盘
#   2 同一份老 v2 不给 --tz → 不说「按你给的」，按本机这个时区
#   3 头行 TZ=28800 + --tz +0 → 冲突摆在明面上，时刻按人给的（UTC）说
#   4 --tz 8（不带符号=秒，8 秒不像时区）→ 退 2
#   5 --tz 没有 --runs → 退 2
#
# 用法：bash tools/m57_e2e.sh
# ============================================================================
set -u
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
PORT=13580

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
ckhas() {
    local file="$1" pat="$2" what="$3"
    if grep -qF "$pat" "$file"; then PASS=$((PASS + 1)); printf '[ok ] %s\n' "$what"
    else FAIL=$((FAIL + 1)); printf '[FAIL] %s（没找到「%s」）\n' "$what" "$pat"; fi
}
cknot() {
    local file="$1" pat="$2" what="$3"
    if grep -qF "$pat" "$file"; then FAIL=$((FAIL + 1)); printf '[FAIL] %s（不该有「%s」）\n' "$what" "$pat"
    else PASS=$((PASS + 1)); printf '[ok ] %s\n' "$what"; fi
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

mkfleet() {
    local out="$1"; shift
    local canon="FLEET 1"
    local r
    for r in "$@"; do canon="$canon
T $r"; done
    local sum
    sum=$(printf '%s\n' "$canon" | sha256sum | cut -c1-16)
    printf '%s\nSUM %s\n' "$canon" "$sum" > "$out"
}
v2line() {
    local seq="$1" sec="$2" wall="$3"; shift 3
    local b="R $(printf '%04d' "$((10#$seq))") $(printf '%08d' "$((10#$sec))") $wall"
    local c
    for c in "$@"; do b="$b $c"; done
    printf '%s %s\n' "$b" "$(printf '%s' "$b" | sha256sum | cut -c1-8)"
}

echo "=== 造材料（一趟真车）==="
clean_state
LA="$TMP/a_l.txt"; SA="$TMP/a_s.txt"; EA="$TMP/a_e.txt"
$STD "$ECU" --iface vcan0 --rx 18DA00F1 --tx 18DAF100 --vin LSVCC0000C7654321 --hw 03 \
    --battery-mv 12100 --delay-ms 8 --seconds 16 \
    --flash --flash-block 34 --flash-max 65536 --secure > "$TMP/ecu.log" 2>&1 &
sleep 1.2
$STD "$GW" --iface vcan0 --port "$PORT" --seconds 9 \
    --route 0x0006:18DA00F1:18DAF100:网关ECU --power-mode 1 \
    --enforce-ops --grant 0E00:read --default-grant read \
    --deny-ledger "$LA" --deny-stream "$SA" --deny-heartbeat 0 --deny-sign-key "$KEY1" \
    --deny-envelope "$EA" > "$TMP/gw.log" 2>&1 &
gwp=$!
sleep 1.0
$PY "$HERE/m34_check.py" "$PORT" 0E00 6 > "$TMP/hit.log" 2>&1
wait "$gwp" 2>/dev/null
sleep 0.2
clean_state
ck "1" "$([ -s "$LA" ] && [ -s "$SA" ] && [ -s "$EA" ] && echo 1 || echo 0)" "材料齐（账 / 流 / 信封）"

BAD="$TMP/bad_l.txt"
head -c $(( $(stat -c%s "$LA") - 20 )) "$LA" > "$BAD"
F2="$TMP/f2.txt"
mkfleet "$F2" "车A|$BAD|$SA|$EA"
NOW=$(date +%s)
UPTIME=$(cut -d. -f1 /proc/uptime)

# 老 v2：头行没有 TZ（M56 之前记的文件都是这样），带一跳好让时刻出场
OLD="$TMP/old.txt"
{
    echo "DOIPRUNS 2"
    v2line 1 $((UPTIME - 600)) $((NOW - 600)) '车A:200'
    v2line 2 $((UPTIME - 540)) $((NOW - 600 - 3600)) '车A:200'
    v2line 3 $((UPTIME - 480)) $((NOW - 480)) '车A:200'
} > "$OLD"

# ============================================================================
echo "=== 段一：老文件 + --tz -5（人在西五区，知道历史是西五区记的）==="
# ============================================================================
cp "$OLD" "$TMP/r1.txt"
TZ=UTC "$CK" --fleet "$F2" --key "$KEY1" --runs "$TMP/r1.txt" --tz -5 > "$TMP/1.out" 2>&1
ck "1" "$?" "跑得动（不通过，退 1）"
ckhas "$TMP/1.out" "这份历史没记时区" "★ 明说老文件没记时区"
ckhas "$TMP/1.out" "按你给的 UTC-5 读" "★ 明说按人给的读"
ckhas "$TMP/1.out" "下面的时刻都按这块表解释" "说清这句话管全篇"
EXP=$(TZ=America/New_York date -d "@$((NOW - 600))" '+%-m 月 %-d 日 %H:%M')
ckhas "$TMP/1.out" "$EXP" "★★ 时刻就是 -5 的表盘（$EXP），不是本机 UTC 的"

# ============================================================================
echo "=== 段二：同一份老文件，不给 --tz ==="
# ============================================================================
cp "$OLD" "$TMP/r2.txt"
TZ=UTC "$CK" --fleet "$F2" --key "$KEY1" --runs "$TMP/r2.txt" > "$TMP/2.out" 2>&1
cknot "$TMP/2.out" "按你给的" "★ 没人说话就不提「按你给的」"
cknot "$TMP/2.out" "没记时区" "★ 也不提「没记时区」（按本机就是默认，说了是噪音）"
EXPU=$(TZ=UTC date -d "@$((NOW - 600))" '+%-m 月 %-d 日 %H:%M')
ckhas "$TMP/2.out" "$EXPU" "时刻按本机 UTC 说（$EXPU）"

# ============================================================================
echo "=== 段三：头行记了 +8，人却给 +0 ==="
# ============================================================================
H8="$TMP/h8.txt"
{
    echo "DOIPRUNS 2 TZ=28800"
    v2line 1 $((UPTIME - 600)) $((NOW - 600)) '车A:200'
    v2line 2 $((UPTIME - 540)) $((NOW - 600 - 3600)) '车A:200'
    v2line 3 $((UPTIME - 480)) $((NOW - 480)) '车A:200'
} > "$H8"
cp "$H8" "$TMP/r3.txt"
TZ=UTC "$CK" --fleet "$F2" --key "$KEY1" --runs "$TMP/r3.txt" --tz +0 > "$TMP/3.out" 2>&1
ckhas "$TMP/3.out" "与历史头行记的 UTC+8 不同" "★ 冲突摆在明面上（你给的和头行记的不一样）"
ckhas "$TMP/3.out" "按你给的读" "★ 但按人给的读（人是最后拍板的）"
EXP0=$(TZ=UTC date -d "@$((NOW - 600))" '+%-m 月 %-d 日 %H:%M')
ckhas "$TMP/3.out" "$EXP0" "★★ 时刻按人给的 UTC 说（$EXP0）"

# ============================================================================
echo "=== 段四：--tz 8（不带符号是秒，8 秒不像时区）==="
# ============================================================================
cp "$OLD" "$TMP/r4.txt"
TZ=UTC "$CK" --fleet "$F2" --key "$KEY1" --runs "$TMP/r4.txt" --tz 8 > "$TMP/4.out" 2>&1
ck "2" "$?" "★ 看不懂就退 2（不猜成 8 小时）"
ckhas "$TMP/4.out" "不像时区" "并说清为什么（8 秒不像时区）"

# ============================================================================
echo "=== 段五：--tz 没有 --runs ==="
# ============================================================================
TZ=UTC "$CK" --fleet "$F2" --key "$KEY1" --tz +8 > "$TMP/5.out" 2>&1
ck "2" "$?" "★ 没有历史就没时刻可解释 → 退 2"
ckhas "$TMP/5.out" "只跟 --runs 一起用" "说清它该跟谁一起用"

echo ""
echo "--------------------------------"
printf '通过 %d 项，失败 %d 项\n' "$PASS" "$FAIL"
rm -rf "$TMP"
[ "$FAIL" -eq 0 ] || exit 1

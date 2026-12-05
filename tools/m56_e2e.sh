#!/usr/bin/env bash
# ============================================================================
# m56_e2e.sh —— M56：这份历史是在哪个时区记的
#
# 四段（不碰端口）：
#   1 新文件的头行把时区写上（DOIPRUNS 2 TZ=28800）
#   2 历史记在 +8，人在 UTC 打开 → 明说「改过时区」，且时刻仍按 +8 说
#   3 老 v2（头行没 TZ）→ 不编「改过时区」，按本机现在这个时区解释
#   4 老 v1（没墙钟）→ 这一整套都不出现
#
# 用法：bash tools/m56_e2e.sh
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
PORT=13578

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
[ -f /usr/share/zoneinfo/Asia/Shanghai ] || die "缺 tzdata（要 Asia/Shanghai）"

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
v1line() {
    local seq="$1" sec="$2"; shift 2
    local b="R $(printf '%04d' "$((10#$seq))") $(printf '%08d' "$((10#$sec))")"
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

# ============================================================================
echo "=== 段一：新文件把时区写进头行 ==="
# ============================================================================
NEW="$TMP/new.txt"
TZ=Asia/Shanghai "$CK" --fleet "$F2" --key "$KEY1" --runs "$NEW" > "$TMP/0.out" 2>&1
ck "1" "$([ -s "$NEW" ] && echo 1 || echo 0)" "新历史写出来了"
ck "1" "$(head -1 "$NEW" | grep -qE '^DOIPRUNS [234] TZ=28800( M=[0-9a-f]{8})?( SIG=[0-9a-f]{32})?$' && echo 1 || echo 0)" \
    "★ 头行带上了记的时候的时区（+8 = 28800 秒；M61 起后面还可能有 M=）"

# ============================================================================
echo "=== 段二：记在 +8，人在 UTC 打开 ==="
# ============================================================================
R2="$TMP/r2.txt"
{
    echo "DOIPRUNS 2 TZ=28800"
    v2line 1 $((UPTIME - 600)) $((NOW - 600)) '车A:200'
    v2line 2 $((UPTIME - 540)) $((NOW - 600 - 3600)) '车A:200'   # 往回 1 小时
    v2line 3 $((UPTIME - 480)) $((NOW - 480)) '车A:200'          # 回到现在，再跳一次
} > "$R2"
TZ=UTC "$CK" --fleet "$F2" --key "$KEY1" --runs "$R2" > "$TMP/1.out" 2>&1
ck "1" "$?" "跑得动（不通过，退 1）"
ckhas "$TMP/1.out" "这份历史是 UTC+8 记的" "★ 明说这份历史是哪个时区记的"
ckhas "$TMP/1.out" "这台机器现在是 UTC+0" "★ 也说明现在在哪（两边对照才看得出改过）"
ckhas "$TMP/1.out" "两边时区不同" "★ 点出「两边时区不同」这件事（M59 起不说「改过时区」）"
ckhas "$TMP/1.out" "仍按 UTC+8 解释" "★ 说清下面的时刻按哪个说（最容易被误会）"
# 关键一条：时刻必须按记录时的 +8 说，不能按现在的 UTC 说
EXP=$(TZ=Asia/Shanghai date -d "@$((NOW - 600))" '+%-m 月 %-d 日 %H:%M')
ckhas "$TMP/1.out" "$EXP" "★★ 时刻按记录时的 +8 说（$EXP），不是按现在的 UTC"
EXP2=$(TZ=Asia/Shanghai date -d "@$((NOW - 600 - 3600))" '+%-m 月 %-d 日 %H:%M')
ckhas "$TMP/1.out" "$EXP2" "★★ 跳变行的另一头也是 +8 的（$EXP2）"

# ============================================================================
echo "=== 段三：老 v2（头行没 TZ）==="
# ============================================================================
R3="$TMP/r3.txt"
{
    echo "DOIPRUNS 2"
    v2line 1 $((UPTIME - 600)) $((NOW - 600)) '车A:200'
    v2line 2 $((UPTIME - 540)) $((NOW - 540)) '车A:200'
} > "$R3"
TZ=UTC "$CK" --fleet "$F2" --key "$KEY1" --runs "$R3" > "$TMP/3.out" 2>&1
cknot "$TMP/3.out" "改过时区" "★ 历史没说自己在哪个时区，就不编「改过时区」"
ckhas "$TMP/3.out" "此刻 UTC+0" "老文件照样标本机时区（M55 的老行为不变）"

# ============================================================================
echo "=== 段四：老 v1（没墙钟）==="
# ============================================================================
R1="$TMP/r1.txt"
{
    echo "DOIPRUNS 1"
    v1line 1 $((UPTIME - 600)) '车A:200'
    v1line 2 $((UPTIME - 540)) '车A:200'
} > "$R1"
TZ=UTC "$CK" --fleet "$F2" --key "$KEY1" --runs "$R1" > "$TMP/4.out" 2>&1
cknot "$TMP/4.out" "改过时区" "没墙钟就没有时区的事"
cknot "$TMP/4.out" "仍按 UTC" "也不打「仍按……解释」"

echo ""
echo "--------------------------------"
printf '通过 %d 项，失败 %d 项\n' "$PASS" "$FAIL"
rm -rf "$TMP"
[ "$FAIL" -eq 0 ] || exit 1

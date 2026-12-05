#!/usr/bin/env bash
# ============================================================================
# m60_e2e.sh —— M60：整份历史都偏一个时区，没有跳变，看得见吗
#
# M54 抓的是「相邻两条之间跳了」；整份历史都偏同样的量时，
# 每一段的速度都是对的，一条跳变都没有 —— 上面所有检查全瞎。
#
# 这一步只用一条硬等式：同一次开机里 wall - uptime 恒定（= 那次开机的 epoch 基准）。
#   历史最后一次开机的基准 若比 这台机器这一次的 还晚 → 时间不可能这样。
#
# 四段（不碰端口，端口只用来造真车材料）：
#   1 正常（历史那次开机更早）→ 不吭声
#   2 整篇偏晚 8 小时 → 报「不可能」+「正好一个整时区，像把表盘当成了 UTC」
#   3 整篇偏晚 3 小时 10 分 → 报「不可能」但不归因整时区
#   4 整篇偏早 8 小时 → 不吭声（和「关机 8 小时」长得一样，分不开就不猜）
#
# 用法：bash tools/m60_e2e.sh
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
PORT=13586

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
# M70 顺手修的抖动：材料造在 T、巡检在 T+Δ，Δ 跨过一分钟边界就会差一分钟。
# 断言写死「10 分钟」就会偶尔红 —— 这不是被测代码的问题，是断言没有余量。
ckhasre() {
    local file="$1" pat="$2" what="$3"
    if grep -qE "$pat" "$file"; then PASS=$((PASS + 1)); printf '[ok ] %s\n' "$what"
    else FAIL=$((FAIL + 1)); printf '[FAIL] %s（没找到 /%s/）\n' "$what" "$pat"; fi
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
[ -x "$CK" ] || die "没有 $CK（doip-checkup）"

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
canon="FLEET 1
T 车A|$BAD|$SA|$EA"
printf '%s\nSUM %s\n' "$canon" "$(printf '%s\n' "$canon" | sha256sum | cut -c1-16)" > "$F2"

NOW=$(date +%s)
UPTIME=$(cut -d. -f1 /proc/uptime)

v2line() {
    local seq="$1" sec="$2" wall="$3"; shift 3
    local b="R $(printf '%04d' "$((10#$seq))") $(printf '%08d' "$((10#$sec))") $wall"
    local c
    for c in "$@"; do b="$b $c"; done
    printf '%s %s\n' "$b" "$(printf '%s' "$b" | sha256sum | cut -c1-8)"
}

# 整份历史整体平移 drop 秒（模拟「记录端一直把表盘当 UTC」），
# sec 不动 —— 所以一条跳变都不会出现，M54 抓不到。
mklog() {   # $1 = 文件  $2 = 整体平移多少秒
    local f="$1" drop="$2"
    {
        echo "DOIPRUNS 2 TZ=28800"
        v2line 1 $((UPTIME - 600)) $((NOW - 600 + drop)) '车A:200'
        v2line 2 $((UPTIME - 540)) $((NOW - 540 + drop)) '车A:200'
        v2line 3 $((UPTIME - 480)) $((NOW - 480 + drop)) '车A:200'
    } > "$f"
}

# ============================================================================
echo "=== 段一：正常（历史那次开机更早）==="
# ============================================================================
mklog "$TMP/r1.txt" -7200
TZ=UTC "$CK" --fleet "$F2" --key "$KEY1" --runs "$TMP/r1.txt" > "$TMP/1.out" 2>&1
ck "1" "$?" "跑得动（不通过，退 1）"
cknot "$TMP/1.out" "时间对不对得上" "★ 对得上就不吭声（好消息不该占地方）"

# ============================================================================
echo "=== 段二：整篇偏晚 8 小时（表盘当 UTC 的签名）==="
# ============================================================================
mklog "$TMP/r2.txt" 28800
TZ=UTC "$CK" --fleet "$F2" --key "$KEY1" --runs "$TMP/r2.txt" > "$TMP/2.out" 2>&1
[ -n "${DEBUG:-}" ] && { echo "---- 2.out ----"; cat "$TMP/2.out"; echo "---- 历史 ----"; cat "$TMP/r2.txt"; }
ckhas "$TMP/2.out" "时间对不对得上" "★ 一条跳变都没有，也看得出来"
ckhas "$TMP/2.out" "还晚 8 小时" "★ 说清晚多少（8 小时）"
ckhas "$TMP/2.out" "把本地表盘当成了 UTC" "★ 正好整时区 → 说出最可能的原因"
cknot "$TMP/2.out" "往回 8 小时" "（这一整段不是跳变，不该混进「时钟」段的跳变里）"

# ============================================================================
echo "=== 段三：整篇偏晚 3 小时 10 分 ==="
# ============================================================================
mklog "$TMP/r3.txt" 11400
TZ=UTC "$CK" --fleet "$F2" --key "$KEY1" --runs "$TMP/r3.txt" > "$TMP/3.out" 2>&1
ckhas "$TMP/3.out" "还晚 3 小时 10 分钟" "★ 不是整时区也照报「不可能」"
cknot "$TMP/3.out" "把本地表盘当成了 UTC" "★ 但不是整时区，不瞎归因"

# ============================================================================
echo "=== 段四：整篇偏早 8 小时（和关机 8 小时分不开）==="
# ============================================================================
mklog "$TMP/r4.txt" -28800
TZ=UTC "$CK" --fleet "$F2" --key "$KEY1" --runs "$TMP/r4.txt" > "$TMP/4.out" 2>&1
cknot "$TMP/4.out" "时间对不对得上" "★ 偏早与「关机久」长得一样 → 不猜、不吭声"

echo ""
echo "--------------------------------"
printf '通过 %d 项，失败 %d 项\n' "$PASS" "$FAIL"
rm -rf "$TMP"
[ "$FAIL" -eq 0 ] || exit 1

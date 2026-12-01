#!/usr/bin/env bash
# ============================================================================
# m59_e2e.sh —— M59：改时区到底动没动历史里的那个钟
#
# 起因：M58 在跳变行上写了「像改时区」。可历史里的墙钟是 epoch 秒
# （`std::time(nullptr)`），它跟时区无关 —— 改时区只换表盘，不换那个数。
# 所以这一步先把这件事**量出来**，再让报告改口径：
# 那一跳不是「改时区」的痕迹，是「表盘 / UTC 被搞混」的痕迹。
#
# 五段（不碰端口）：
#   1 前提：同一秒，三个时区的 date +%s 一模一样，只有表盘不同
#   2 报告：同一份历史换 --tz，表盘跟着换，数据一个字不动，且不再说「改过时区」
#   3 墙钟**往前**跳一个整时区 → 指认 + 说「有一端把本地表盘当成 UTC 记了」
#   4 墙钟**往回**跳一个整时区 → 说「有一端把 UTC 当成表盘记了」
#   5 只跳 5 小时 → 不指认（不是整时区，是校表或别的）
#
# 用法：bash tools/m59_e2e.sh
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
PORT=13584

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
ckne() {
    local a="$1" b="$2" what="$3"
    if [ "$a" != "$b" ]; then PASS=$((PASS + 1)); printf '[ok ] %s\n' "$what"
    else FAIL=$((FAIL + 1)); printf '[FAIL] %s（两个都是 %s，本该不同）\n' "$what" "$a"; fi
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
[ -x "$CK" ] || die "没有 $CK（doip-checkup）"

# ============================================================================
echo "=== 段一：同一秒，三个时区 ==="
# ============================================================================
# ★ 这一段是整个 M59 的前提，不是修辞：time(2) 返回的是自 1970 UTC 起的秒数，
#   跟 TZ 无关。所以「历史里的墙钟」不会因为换时区而变一个字。
T1=$(date +%s)
T2=$(TZ=UTC date +%s)
T3=$(TZ=Asia/Shanghai date +%s)
ck "$T1" "$T2" "★ 同一秒：UTC 下 date +%s 与本地一模一样（epoch 不随时区变）"
ck "$T1" "$T3" "★ 同一秒：+8 下也一模一样"
ckne "$(TZ=UTC date -d "@$T1" '+%F %H:%M')" "$(TZ=Asia/Shanghai date -d "@$T1" '+%F %H:%M')" \
     "★ 变的只有表盘（同一个 epoch 拆出来的钟点差 8 小时）"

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

# 造一份历史：中间那一条的墙钟比「按秒数走」该到的时刻多了 drop 秒
mklog() {   # $1 = 文件  $2 = 头行  $3 = 第三条相对第二条的墙钟差（秒）
    local f="$1" head="$2" drop="$3"
    {
        echo "$head"
        v2line 1 $((UPTIME - 600)) $((NOW - 600)) '车A:200'
        v2line 2 $((UPTIME - 540)) $((NOW - 540)) '车A:200'
        v2line 3 $((UPTIME - 480)) $((NOW - 480 + drop)) '车A:200'
        v2line 4 $((UPTIME - 420)) $((NOW - 420)) '车A:200'
    } > "$f"
}

# ============================================================================
echo "=== 段二：换 --tz，表盘跟着换，数据一个字不动 ==="
# ============================================================================
mklog "$TMP/e2.txt" "DOIPRUNS 2 TZ=28800" -3600
TZ=UTC "$CK" --fleet "$F2" --key "$KEY1" --runs "$TMP/e2.txt" --tz +8 > "$TMP/2a.out" 2>&1
TZ=UTC "$CK" --fleet "$F2" --key "$KEY1" --runs "$TMP/e2.txt" --tz +0 > "$TMP/2b.out" 2>&1
# 取时钟段里「跳之前」那个时刻（就是第 2 条的墙钟），换成两副表盘去找
EXP8=$(TZ=Asia/Shanghai date -d "@$((NOW - 540))" '+%-m 月 %-d 日 %H:%M')
EXP0=$(TZ=UTC date -d "@$((NOW - 540))" '+%-m 月 %-d 日 %H:%M')
ckhas "$TMP/2a.out" "$EXP8" "★ 按 +8 读，时刻是 +8 的表盘（$EXP8）"
ckhas "$TMP/2b.out" "$EXP0" "★ 按 +0 读，时刻是 UTC 的表盘（$EXP0）：同一个 epoch，两副表盘"
cknot "$TMP/2a.out" "改过时区" "★ 不说「中间改过时区」了（M59 起：改时区不动 epoch，历史里没这个证据）"
cknot "$TMP/2b.out" "改过时区" "★ 换一副表盘也不说"

# ============================================================================
echo "=== 段三：墙钟往前跳一个整时区（本地表盘被当成 UTC 记了）==="
# ============================================================================
mklog "$TMP/e3.txt" "DOIPRUNS 2 TZ=28800" 28800
TZ=UTC "$CK" --fleet "$F2" --key "$KEY1" --runs "$TMP/e3.txt" > "$TMP/3.out" 2>&1
ck "1" "$?" "跑得动（不通过，退 1）"
ckhas "$TMP/3.out" "等于一个整时区" "★ 往前 8 小时也指认（M58 只认同号，漏的正是这一半）"
ckhas "$TMP/3.out" "把本地表盘当成 UTC 记了" "★ 并说清是哪一头搞混了"

# ============================================================================
echo "=== 段四：墙钟往回跳一个整时区（UTC 被当成表盘记了）==="
# ============================================================================
mklog "$TMP/e4.txt" "DOIPRUNS 2 TZ=28800" -28800
TZ=UTC "$CK" --fleet "$F2" --key "$KEY1" --runs "$TMP/e4.txt" > "$TMP/4.out" 2>&1
ckhas "$TMP/4.out" "把 UTC 当成表盘记了" "★ 反方向说的是另一句话（方向不是白给的）"

# ============================================================================
echo "=== 段五：只跳 5 小时 ==="
# ============================================================================
mklog "$TMP/e5.txt" "DOIPRUNS 2 TZ=28800" 18000
TZ=UTC "$CK" --fleet "$F2" --key "$KEY1" --runs "$TMP/e5.txt" > "$TMP/5.out" 2>&1
cknot "$TMP/5.out" "等于一个整时区" "★ 5 小时不是整时区，不指认（校表也会跳）"
ckhas "$TMP/5.out" "往前 5 小时" "跳变本身照报"

echo ""
echo "--------------------------------"
printf '通过 %d 项，失败 %d 项\n' "$PASS" "$FAIL"
rm -rf "$TMP"
[ "$FAIL" -eq 0 ] || exit 1

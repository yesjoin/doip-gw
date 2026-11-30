#!/usr/bin/env bash
# ============================================================================
# m46_e2e.sh —— M46：时好时坏（抖动）
#
# 七段，全程只跑一趟真车，其余靠"造过去的历史"：
#   1 抖动认得出：脏 净 脏 净 + 这次净 → 「时好时坏」
#   2 连续坏不误报抖动：那归「连着看」管
#   3 一段故障修好了不叫抖动：净 脏 脏 净
#   4 只坏一次不叫抖动
#   5 窗口外的旧账不追：12 次里最早两次脏、最近全净
#   6 「不在」不是干净也不是脏：不跳过就会把连续坏误报成抖动
#   7 排序：坏得多的排前面
#
# 用法：bash tools/m46_e2e.sh [端口，默认 13558]
# ============================================================================
set -u
PORT="${1:-13558}"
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

runline() {
    local seq="$1" sec="$2"; shift 2
    local b
    b="R $(printf '%04d' "$seq") $(printf '%08d' "$sec")"
    local c
    for c in "$@"; do b="$b $c"; done
    printf '%s %s\n' "$b" "$(printf '%s' "$b" | sha256sum | cut -c1-8)"
}

mkhist() {
    local out="$1"; shift
    printf 'DOIPRUNS 1\n' > "$out"
    local l
    for l in "$@"; do printf '%s\n' "$l" >> "$out"; done
}

# ---- 一趟真车 ----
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

F3="$TMP/fleet3.txt"
mkfleet "$F3" "车A|$LA|$SA|$EA" "车B|$LA|$SA|$EA" "车C|$LA|$SA|$EA"

# 一行里三台车都写（只改车A 的状态，避免别的车落成「不在」）
row() {  # row <seq> <sec> <车A状态>
    runline "$1" "$2" "车A:$3" "车B:000" "车C:000"
}

# ============================================================================
echo "=== 段一：抖动认得出 ==="
# ============================================================================
H1="$TMP/h1.txt"
mkhist "$H1" "$(row 1 23720 222)" "$(row 2 23721 000)" "$(row 3 23722 222)" "$(row 4 23723 000)"
"$CK" --fleet "$F3" --key "$KEY1" --runs "$H1" > "$TMP/1.out" 2>&1
ck "0" "$?" "这次三台都通过 → 退 0"
ck "1" "$(grep -cF '稳不稳（只看最近 10 次）' "$TMP/1.out")" "★ 认得出「时好时坏」"
ck "1" "$(grep -cF '· 车A：时好时坏' "$TMP/1.out")" "点名车A"
ck "1" "$(grep -cF '最近 5 次里坏了 2 次' "$TMP/1.out")" "★ 说清坏了几次"
ck "1" "$(grep -cF '分成 2 段' "$TMP/1.out")" "★ 说清分成了几段"

# ============================================================================
echo "=== 段二：连续坏不误报抖动 ==="
# ============================================================================
H2="$TMP/h2.txt"
mkhist "$H2" "$(row 1 23720 222)" "$(row 2 23721 222)" "$(row 3 23722 222)"
"$CK" --fleet "$F3" --key "$KEY1" --runs "$H2" > "$TMP/2.out" 2>&1
ck "0" "$(grep -cF '稳不稳' "$TMP/2.out")" "★ 连续坏三段 → 不打「稳不稳」（不抢「连着看」的活）"
ck "1" "$(grep -cF '· 车A：这次通过（上次不通过）' "$TMP/2.out")" "同一件事由「连着看」说"

# ============================================================================
echo "=== 段三：一段故障修好了不叫抖动 ==="
# ============================================================================
H3="$TMP/h3.txt"
mkhist "$H3" "$(row 1 23720 000)" "$(row 2 23721 222)" "$(row 3 23722 222)"
"$CK" --fleet "$F3" --key "$KEY1" --runs "$H3" > "$TMP/3.out" 2>&1
ck "0" "$(grep -cF '稳不稳' "$TMP/3.out")" "★ 净 脏 脏 净 = 一段故障修好了 → 不是抖动"

# ============================================================================
echo "=== 段四：只坏一次不叫抖动 ==="
# ============================================================================
H4="$TMP/h4.txt"
mkhist "$H4" "$(row 1 23720 000)" "$(row 2 23721 222)"
"$CK" --fleet "$F3" --key "$KEY1" --runs "$H4" > "$TMP/4.out" 2>&1
ck "0" "$(grep -cF '稳不稳' "$TMP/4.out")" "只坏过一次 → 不叫抖动"
ck "1" "$(grep -cF '· 车A：这次通过（上次不通过）' "$TMP/4.out")" "但「这次通过（上次不通过）」照说"

# ============================================================================
echo "=== 段五：窗口外的旧账不追 ==="
# ============================================================================
H5="$TMP/h5.txt"
H5L=()
i=1
while [ "$i" -le 12 ]; do
    if [ "$i" -le 2 ]; then
        H5L+=("$(row "$i" $((23700 + i)) 222)")
    else
        H5L+=("$(row "$i" $((23700 + i)) 000)")
    fi
    i=$((i + 1))
done
mkhist "$H5" "${H5L[@]}"
"$CK" --fleet "$F3" --key "$KEY1" --runs "$H5" > "$TMP/5.out" 2>&1
ck "0" "$?" "十二次历史照样跑得通"
ck "0" "$(grep -cF '稳不稳' "$TMP/5.out")" "★ 最早那两次脏已经出了窗口 → 不追"

# ============================================================================
echo "=== 段六：「不在」不是干净也不是脏 ==="
# ============================================================================
H6="$TMP/h6.txt"
# 车A 只在 1、3 两次出现（都脏）；2、4 次里清单没车A
mkhist "$H6" \
    "$(runline 1 23720 '车A:222' '车B:000')" \
    "$(runline 2 23721 '车B:000')" \
    "$(runline 3 23722 '车A:222' '车B:000')" \
    "$(runline 4 23723 '车B:000')"
"$CK" --fleet "$F3" --key "$KEY1" --runs "$H6" > "$TMP/6.out" 2>&1
ck "0" "$(grep -cF '稳不稳' "$TMP/6.out")" "★ 「不在」跳过 → 其实是连续坏，不误报抖动"

# ============================================================================
echo "=== 段七：坏得多的排前面 ==="
# ============================================================================
H7="$TMP/h7.txt"
mkhist "$H7" \
    "$(runline 1 23720 '车A:222' '车B:222' '车C:000')" \
    "$(runline 2 23721 '车A:000' '车B:000' '车C:000')" \
    "$(runline 3 23722 '车A:222' '车B:222' '车C:000')" \
    "$(runline 4 23723 '车A:000' '车B:000' '车C:000')" \
    "$(runline 5 23724 '车A:000' '车B:222' '车C:000')"
"$CK" --fleet "$F3" --key "$KEY1" --runs "$H7" > "$TMP/7.out" 2>&1
ck "1" "$(grep -cF '稳不稳' "$TMP/7.out")" "两台都在抖"
ck "1" "$(awk '/稳不稳/{f=1} f&&/· 车B：时好时坏/{print; exit}' "$TMP/7.out" | grep -cF '车B')" \
    "★ 车B 坏得多，先出来"
ck "1" "$(grep -cF '· 车A：时好时坏' "$TMP/7.out")" "车A 也在（只是排后面）"

# ============================================================================
clean_state
echo "=== 结果：通过 $PASS 项，失败 $FAIL 项 ==="
if [ "${KEEP:-0}" = "1" ]; then echo "（临时目录留着：$TMP）"; else rm -rf "$TMP"; fi
[ "$FAIL" -eq 0 ] || exit 1

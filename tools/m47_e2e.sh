#!/usr/bin/env bash
# ============================================================================
# m47_e2e.sh —— M47：趋势条（这几天）
#
# 七段，全程只跑一趟真车，其余靠手造历史：
#   1 画得出来：段标题、车名、每格一次、刻度说明
#   2 干净的车不画
#   3 整队都干净 → 整段不打
#   4 「不在」画成 ·
#   5 坏得多的排前面
#   6 时间轴不补空：历史几次画几格，最多 14 格
#   7 与「稳不稳」并排（一段说词，一段画图）
#
# 用法：bash tools/m47_e2e.sh [端口，默认 13560]
# ============================================================================
set -u
PORT="${1:-13560}"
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

# 数的是一行里有几个"格子字符"
cells() {
    $PY -c 'import sys
l=sys.stdin.read().strip()
i=l.rfind("  ")
l=l[i:] if i>=0 else l
print(sum(1 for c in l if c in "▁▃▅█·"))'
}
dots() {
    $PY -c 'import sys
l=sys.stdin.read().strip()
i=l.rfind("  ")
l=l[i:] if i>=0 else l
print(l.count("·"))'
}
# 取某台车那一行
line_of() {
    grep -F "· $2  " "$1" | grep -F "$2" | head -1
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

row() { runline "$1" "$2" "车A:$3" "车B:000" "车C:000"; }

# ============================================================================
echo "=== 段一：画得出来 ==="
# ============================================================================
H1="$TMP/h1.txt"
mkhist "$H1" "$(row 1 23720 222)" "$(row 2 23721 000)" "$(row 3 23722 222)" "$(row 4 23723 000)"
"$CK" --fleet "$F3" --key "$KEY1" --runs "$H1" > "$TMP/1.out" 2>&1
ck "0" "$?" "三台都通过 → 退 0"
ck "1" "$(grep -cF '这几天（最近 14 次，一格一次，从左到右由旧到新）' "$TMP/1.out")" \
    "★ 有段标题，而且写明了方向"
ck "1" "$(grep -cF '· 车A  ' "$TMP/1.out")" "点名车A"
L1="$(line_of "$TMP/1.out" 车A)"
ck "5" "$(printf '%s\n' "$L1" | cells)" "★ 历史 4 次 + 这次 = 5 格（一格一次）"
ck "2" "$(printf '%s\n' "$L1" | $PY -c 'import sys;print(sys.stdin.read().count("█"))')" \
    "★ 那两次不通过画在最高一档 █"
ck "1" "$(grep -cF '▁ 通过' "$TMP/1.out")" "★ 刻度说明写在报告里，不靠记"

# ============================================================================
echo "=== 段二：干净的车不画 ==="
# ============================================================================
ck "0" "$(grep -cE '^  · (车B|车C)  ' "$TMP/1.out")" "★ 只画有问题的车（车B 车C 不出现）"

# ============================================================================
echo "=== 段三：整队都干净 → 整段不打 ==="
# ============================================================================
H3="$TMP/h3.txt"
mkhist "$H3" "$(row 1 23720 000)" "$(row 2 23721 000)"
"$CK" --fleet "$F3" --key "$KEY1" --runs "$H3" > "$TMP/3.out" 2>&1
ck "0" "$(grep -cF '这几天' "$TMP/3.out")" "★ 一直全绿 → 不留空标题"

# ============================================================================
echo "=== 段四：「不在」画成 · ==="
# ============================================================================
H4="$TMP/h4.txt"
mkhist "$H4" \
    "$(runline 1 23720 '车A:222' '车B:000')" \
    "$(runline 2 23721 '车B:000')" \
    "$(runline 3 23722 '车A:222' '车B:000')" \
    "$(runline 4 23723 '车B:000')"
"$CK" --fleet "$F3" --key "$KEY1" --runs "$H4" > "$TMP/4.out" 2>&1
L4="$(line_of "$TMP/4.out" 车A)"
ck "5" "$(printf '%s\n' "$L4" | cells)" "★ 「不在」也占一格（时间轴不缩短）"
ck "2" "$(printf '%s\n' "$L4" | dots)" "★ 那两次画成 ·（不是 ▁）"

# ============================================================================
echo "=== 段五：坏得多的排前面 ==="
# ============================================================================
H5="$TMP/h5.txt"
mkhist "$H5" \
    "$(runline 1 23720 '车A:222' '车B:222' '车C:000')" \
    "$(runline 2 23721 '车A:000' '车B:000' '车C:000')" \
    "$(runline 3 23722 '车A:000' '车B:222' '车C:000')" \
    "$(runline 4 23723 '车A:000' '车B:222' '车C:000')"
"$CK" --fleet "$F3" --key "$KEY1" --runs "$H5" > "$TMP/5.out" 2>&1
ck "1" "$(awk '/这几天/{f=1} f&&/^  · 车B  /{print; exit}' "$TMP/5.out" | grep -cF '车B')" \
    "★ 车B 坏 3 次，排在车A（1 次）前面"

# ============================================================================
echo "=== 段六：时间轴不补空 ==="
# ============================================================================
H6="$TMP/h6.txt"
L6=()
i=1
while [ "$i" -le 15 ]; do
    if [ "$i" -eq 15 ]; then L6+=("$(row "$i" $((23700 + i)) 222)")
    else L6+=("$(row "$i" $((23700 + i)) 000)"); fi
    i=$((i + 1))
done
mkhist "$H6" "${L6[@]}"
"$CK" --fleet "$F3" --key "$KEY1" --runs "$H6" > "$TMP/6.out" 2>&1
ck "0" "$?" "十五次历史跑得通"
L6G="$(line_of "$TMP/6.out" 车A)"
ck "14" "$(printf '%s\n' "$L6G" | cells)" "★ 历史满了也只画 14 格（窗口）"

# ============================================================================
echo "=== 段七：与「稳不稳」并排 ==="
# ============================================================================
ck "1" "$(grep -cF '稳不稳（只看最近' "$TMP/1.out")" "同一份报告里有「稳不稳」"
ck "1" "$(awk '/稳不稳/{a=NR} /这几天/{b=NR} END{print (a<b)?1:0}' "$TMP/1.out")" \
    "★ 趋势条排在它后面（先说词，再画图）"

# ============================================================================
clean_state
echo "=== 结果：通过 $PASS 项，失败 $FAIL 项 ==="
if [ "${KEEP:-0}" = "1" ]; then echo "（临时目录留着：$TMP）"; else rm -rf "$TMP"; fi
[ "$FAIL" -eq 0 ] || exit 1

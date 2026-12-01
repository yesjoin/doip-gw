#!/usr/bin/env bash
# ============================================================================
# m51_e2e.sh —— M51：历史里的重启点
#
# 四段，一趟真车造材料，之后造历史（含人工的秒断崖，模拟多次开机）：
#   1 跨 1 次重启：说「重启前 10 分钟变的」，并注「那之后重启过 1 次」
#   2 跨 2 次重启：注写 2 次，段落里两处断崖都列出来
#   3 报告顶上先说清「这份历史跨了几次重启」
#   4 没有断崖的历史：不许出现这一段（不误报）
#
# 用法：bash tools/m51_e2e.sh [端口，默认 13568]
# ============================================================================
set -u
PORT="${1:-13568}"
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
    b="R $(printf '%04d' "$((10#$seq))") $(printf '%08d' "$((10#$sec))")"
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

echo "=== 造材料（一趟真车，三台都通过）==="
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

LA2="$TMP/a_l2.txt"; cp "$LA" "$LA2"; sed -i '2s/./X/2' "$LA2"
LA3="$TMP/a_l3.txt"; cp "$LA" "$LA3"; sed -i '2s/./X/2' "$LA3"

# 车A 一直坏（变化点在过去）、车B 一直好、车C 这次才坏（把报告推到全说）
F_MIX="$TMP/f_mix.txt"
mkfleet "$F_MIX" "车A|$LA2|$SA|$EA" "车B|$LA|$SA|$EA" "车C|$LA3|$SA|$EA"

UPTIME=$(cut -d. -f1 /proc/uptime)
# 历史里的秒落在「未来」= 上一次开机跑得更久，这次刚开机 → 天然构成断崖
FAR1=$((UPTIME + 2000))
FAR2=$((UPTIME + 2600))
FAR3=$((UPTIME + 3200))

# ============================================================================
echo "=== 段一：跨 1 次重启 ==="
# ============================================================================
R1="$TMP/r1.txt"
mkhist "$R1" \
    "$(runline 1 "$FAR1" '车A:000' '车B:000' '车C:000')" \
    "$(runline 2 "$FAR2" '车A:200' '车B:000' '车C:000')" \
    "$(runline 3 "$FAR3" '车A:200' '车B:000' '车C:000')"
"$CK" --fleet "$F_MIX" --key "$KEY1" --runs "$R1" > "$TMP/1.out" 2>&1
ck "1" "$?" "跑得动（有不通过 → 退 1）"
ck "1" "$(grep -qF '跨 1 次重启' "$TMP/1.out" && echo 1 || echo 0)" \
    "★ 报告顶上说明这份历史跨了几次开机"
ck "1" "$(grep -qF '· 车A：连续 3 次不通过 —— 重启前 10 分钟变的（那之后重启过 1 次）' "$TMP/1.out" && echo 1 || echo 0)" \
    "★ 跨段的时间照段内算（2600 到段尾 3200 = 10 分钟）"
ck "0" "$(grep -qE '重启前 [0-9]+ (小时|天)' "$TMP/1.out" && echo 1 || echo 0)" \
    "★ 不把断崖两边的秒直接相减（那会算出荒谬的大数）"

# ============================================================================
echo "=== 段二：跨 2 次重启 ==="
# ============================================================================
R2="$TMP/r2.txt"
mkhist "$R2" \
    "$(runline 1 $((UPTIME + 3000)) '车A:000' '车B:000' '车C:000')" \
    "$(runline 2 $((UPTIME + 3600)) '车A:200' '车B:000' '车C:000')" \
    "$(runline 3 $((UPTIME + 500)) '车A:200' '车B:000' '车C:000')" \
    "$(runline 4 $((UPTIME + 900)) '车A:200' '车B:000' '车C:000')"
"$CK" --fleet "$F_MIX" --key "$KEY1" --runs "$R2" > "$TMP/2.out" 2>&1
ck "1" "$?" "跑得动"
ck "1" "$(grep -qF '跨 2 次重启' "$TMP/2.out" && echo 1 || echo 0)" \
    "★ 两次都数出来"
ck "1" "$(grep -qF '（那之后重启过 2 次）' "$TMP/2.out" && echo 1 || echo 0)" \
    "★ 注里说清从那次开机到今天重启过几次"
ck "2" "$(grep -cE '^  · 第 [0-9]+ 条之前断过' "$TMP/2.out")" \
    "★ 两处断崖逐个列出来（能对着历史文件核）"

# ============================================================================
echo "=== 段三：断崖两边原样摆给人看 ==="
# ============================================================================
printf -v EDGE  '%08d' $((UPTIME + 3600))
printf -v EDGE2 '%08d' $((UPTIME + 500))
ck "1" "$(grep -qF "第 3 条之前断过（$EDGE → $EDGE2）" "$TMP/2.out" && echo 1 || echo 0)" \
    "★ 断崖写成「前一条的秒 → 后一条的秒」，不解释只摆事实"
ck "1" "$(grep -qF '开机秒归零了：断崖两边不能直接相减' "$TMP/2.out" && echo 1 || echo 0)" \
    "★ 说清为什么不给「多久以前」的绝对值"

# ============================================================================
echo "=== 段四：没有断崖就不许出现这一段 ==="
# ============================================================================
R3="$TMP/r3.txt"
mkhist "$R3" \
    "$(runline 1 $((UPTIME - 300)) '车A:000' '车B:000' '车C:000')" \
    "$(runline 2 $((UPTIME - 200)) '车A:200' '车B:000' '车C:000')"
"$CK" --fleet "$F_MIX" --key "$KEY1" --runs "$R3" > "$TMP/3.out" 2>&1
ck "1" "$?" "跑得动"
ck "0" "$(grep -cF '次重启）---' "$TMP/3.out")" \
    "★ 一段到底的历史不摆「这份历史」这一段（不吵）"
ck "1" "$(grep -qE '· 车A：连续 2 次不通过 —— [23] 分钟前变的' "$TMP/3.out" && echo 1 || echo 0)" \
    "★ 同段照旧用 M50 的说法（3 分钟前）"

# ============================================================================
clean_state
echo "=== 结果：通过 $PASS 项，失败 $FAIL 项 ==="
if [ "${KEEP:-0}" = "1" ]; then echo "（临时目录留着：$TMP）"; else rm -rf "$TMP"; fi
[ "$FAIL" -eq 0 ] || exit 1

#!/usr/bin/env bash
# ============================================================================
# m50_e2e.sh —— M50：多久以前（把秒换成人的时间感）
#
# 三段，一趟真车造材料，之后靠造历史（本脚本自己写 R 行，校验照算）：
#   1 真变化：这次跟上次不一样 → 「不到一分钟」
#   2 连续块的起点在过去 → 「11 分钟前」；同一份报告里另一台车是「刚刚」
#   3 历史里的秒比现在还大 → 中间重启过，不许硬算
#
# 用法：bash tools/m50_e2e.sh [端口，默认 13566]
# ============================================================================
set -u
PORT="${1:-13566}"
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

# 造一行历史：seq, sec, 「名字:状态3」列表。校验跟 doip-checkup 一样算。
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

# 两份额外的账：改一位 → 这一层的结论翻面（流与信封仍是好的 → 200）
LA2="$TMP/a_l2.txt"; cp "$LA" "$LA2"; sed -i '2s/./X/2' "$LA2"
LA3="$TMP/a_l3.txt"; cp "$LA" "$LA3"; sed -i '2s/./X/2' "$LA3"

F_OK="$TMP/f_ok.txt"
mkfleet "$F_OK" "车A|$LA|$SA|$EA" "车B|$LA|$SA|$EA" "车C|$LA|$SA|$EA"
F_BAD="$TMP/f_bad.txt"
mkfleet "$F_BAD" "车A|$LA|$SA|$EA" "车B|$LA2|$SA|$EA" "车C|$LA|$SA|$EA"
F_MIX="$TMP/f_mix.txt"
mkfleet "$F_MIX" "车A|$LA2|$SA|$EA" "车B|$LA2|$SA|$EA" "车C|$LA3|$SA|$EA"

# 现在的「开机秒」——历史里的秒就是这个钟（不是墙钟，M50 的边界）
UPTIME=$(cut -d. -f1 /proc/uptime)

# ============================================================================
echo "=== 段一：这次刚变 → 「刚刚」 ==="
# ============================================================================
R1="$TMP/r1.txt"
mkhist "$R1" "$(runline 1 $((UPTIME - 30)) '车A:000' '车B:000' '车C:000')"
"$CK" --fleet "$F_BAD" --key "$KEY1" --runs "$R1" > "$TMP/1.out" 2>&1
ck "1" "$?" "跑得动（只有历史，没有便条；有不通过 → 退 1）"
ck "1" "$(grep -qF '· 车B：这次不通过（上次通过） —— 刚刚变的' "$TMP/1.out" && echo 1 || echo 0)" \
    "★ 变化就发生在这一趟 → 「刚刚」"
ck "0" "$(grep -qE '· 车A：.*变的' "$TMP/1.out" && echo 1 || echo 0)" \
    "★ 没变的那台不挂时间（它没有变化点）"

# ============================================================================
echo "=== 段二：三个档位并排（11 分钟 / 不到一分钟 / 刚刚）==="
# ============================================================================
R2="$TMP/r2.txt"
mkhist "$R2" \
    "$(runline 1 $((UPTIME - 900)) '车A:000' '车B:000' '车C:000')" \
    "$(runline 2 $((UPTIME - 660)) '车A:200' '车B:000' '车C:000')" \
    "$(runline 3 $((UPTIME - 600)) '车A:200' '车B:000' '车C:000')" \
    "$(runline 4 $((UPTIME - 20))  '车A:200' '车B:200' '车C:000')"
"$CK" --fleet "$F_MIX" --key "$KEY1" --runs "$R2" > "$TMP/2.out" 2>&1
ck "1" "$?" "跑得动（有不通过 → 退 1）"
ck "1" "$(grep -qF '· 车A：连续 4 次不通过 —— 11 分钟前变的' "$TMP/2.out" && echo 1 || echo 0)" \
    "★ 车A：连续 4 次 —— 11 分钟前变的（起点在历史里）"
ck "1" "$(grep -qF '· 车B：连续 2 次不通过 —— 不到一分钟变的' "$TMP/2.out" && echo 1 || echo 0)" \
    "★ 车B：连续 2 次 —— 不到一分钟变的（20 秒前）"
ck "1" "$(grep -qF '· 车C：这次不通过（上次通过） —— 刚刚变的' "$TMP/2.out" && echo 1 || echo 0)" \
    "★ 车C：这次刚变 —— 刚刚"
ck "0" "$(grep -E '([0-9]+) (分钟|小时|天)前变的' "$TMP/2.out" | grep -c '车C')" \
    "★ 同一份报告里时间各说各的（不是全局一个「刚刚」）"

# ============================================================================
echo "=== 段三：秒掉回去 = 中间重启过（M51 接管说法）==="
# ============================================================================
R3="$TMP/r3.txt"
mkhist "$R3" \
    "$(runline 1 $((UPTIME - 900)) '车A:000' '车B:000' '车C:000')" \
    "$(runline 2 $((UPTIME + 9999)) '车A:200' '车B:000' '车C:000')" \
    "$(runline 3 $((UPTIME + 9999)) '车A:200' '车B:000' '车C:000')"
"$CK" --fleet "$F_MIX" --key "$KEY1" --runs "$R3" > "$TMP/3.out" 2>&1
ck "1" "$?" "跑得动（时间对不上也不崩；有不通过 → 退 1）"
ck "1" "$(grep -qF '重启前那一趟变的' "$TMP/3.out" && echo 1 || echo 0)" \
    "★ 秒掉回去 = 断崖（M51 接管）：说「重启前」，不硬算负数分钟"
ck "0" "$(grep -qE '([0-9]+) (分钟|小时|天)前变的' "$TMP/3.out" && echo 1 || echo 0)" \
    "★ 认不出时间就不报时间（宁缺勿假）"

# ============================================================================
clean_state
echo "=== 结果：通过 $PASS 项，失败 $FAIL 项 ==="
if [ "${KEEP:-0}" = "1" ]; then echo "（临时目录留着：$TMP）"; else rm -rf "$TMP"; fi
[ "$FAIL" -eq 0 ] || exit 1

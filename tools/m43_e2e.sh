#!/usr/bin/env bash
# ============================================================================
# m43_e2e.sh —— M43 端到端：一个车队，一份清单
#
# 这一步验的不是"能不能循环"，而是**车队巡检的产出是不是"先看哪台"**：
#   1 最脏的排第一（按名字排等于没排）
#   2 结论直接点名（不点名，人还得自己找）
#   3 一台坏不拖累其他台（跟"逐层不早退"是同一个道理）
#   4 清单坏了就退 2，一句都不猜
#   5 静默参数从「互斥」变成「配合」（M44 落地后回验，不再是拒绝）
#
# 用法：bash tools/m43_e2e.sh [port]
# ============================================================================
set -u
PORT="${1:-13532}"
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

# ---- 跑一趟车：撞 $4 次，产出账 / 流 / 信封 ----
run_trip() {
    local L="$1" S="$2" E="$3" times="$4" tag="$5"
    clean_state
    $STD "$ECU" --iface vcan0 --rx 18DA00F1 --tx 18DAF100 --vin LSVCC0000C7654321 --hw 03 \
        --battery-mv 12100 --delay-ms 8 --seconds 16 \
        --flash --flash-block 34 --flash-max 65536 --secure > "$TMP/ecu_$tag.log" 2>&1 &
    sleep 1.2
    $STD "$GW" --iface vcan0 --port "$PORT" --seconds 9 \
        --route 0x0006:18DA00F1:18DAF100:网关ECU --power-mode 1 \
        --enforce-ops --grant 0E00:read --default-grant read \
        --deny-ledger "$L" --deny-stream "$S" --deny-heartbeat 0 --deny-sign-key "$KEY1" \
        --deny-envelope "$E" > "$TMP/gw_$tag.log" 2>&1 &
    local gwp=$!
    sleep 1.0
    $PY "$HERE/m34_check.py" "$PORT" 0E00 "$times" > "$TMP/hit_$tag.log" 2>&1
    wait "$gwp" 2>/dev/null
    sleep 0.2
}

# 三台车：A 全好 / B 流没收尾（资料不全）/ C 信封对不上（不通过）
LA="$TMP/a_l.txt"; SA="$TMP/a_s.txt"; EA="$TMP/a_e.txt"
LB="$TMP/b_l.txt"; SB="$TMP/b_s.txt"
LC="$TMP/c_l.txt"; SC="$TMP/c_s.txt"
run_trip "$LA" "$SA" "$EA" 6 a
run_trip "$LB" "$SB" "$TMP/b_e.txt" 6 b
run_trip "$LC" "$SC" "$TMP/c_e.txt" 3 c
# B 的流式账去掉收尾 Z → 资料不全
grep -v '^Z ' "$SB" > "$TMP/b_s_noz.txt"
ck "1" "$([ -s "$LA" ] && [ -s "$SA" ] && [ -s "$EA" ] && echo 1 || echo 0)" "车A 材料齐"
ck "1" "$([ -s "$LB" ] && [ -s "$TMP/b_s_noz.txt" ] && echo 1 || echo 0)" "车B 材料齐（流已去 Z）"
ck "1" "$([ -s "$LC" ] && [ -s "$SC" ] && echo 1 || echo 0)" "车C 材料齐"

# 生成清单：参数是若干「T 行内容」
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

F1="$TMP/fleet1.txt"
mkfleet "$F1" "车A|$LA|$SA|$EA" "车B|$LB|$TMP/b_s_noz.txt|-" "车C|$LC|$SC|$EA"

# ============================================================================
echo "=== 段一：三台车，最脏的排第一 ==="
# ============================================================================
"$CK" --fleet "$F1" --key "$KEY1" > "$TMP/f1.out" 2>&1
ck "1" "$?" "有不通过的车 → 退 1"
ck "1" "$(grep -cF '=== 车队巡检：3 台车 ===' "$TMP/f1.out")" "说清一共几台车"
ck "3" "$(grep -cE '^\[[0-9]+/3\]' "$TMP/f1.out")" "三台车各占一行"
ck "1" "$(head -2 "$TMP/f1.out" | grep -cF '车C')" "★ 第一行是车C（最脏的那台）"
ck "1" "$(tail -3 "$TMP/f1.out" | grep -cF '车A')" "★ 最后一行是车A（最干净的那台）"
ck "1" "$(grep -cF '1 台不通过' "$TMP/f1.out")" "结论说清几台不通过"
ck "1" "$(grep -cF '先看「车C」' "$TMP/f1.out")" "★ 结论直接点名先看哪台"
ck "1" "$(grep -cF '账 通过 / 流 资料不全' "$TMP/f1.out")" "车B 那行写清「流 资料不全」"
ck "0" "$(grep -cF '没发现问题' "$TMP/f1.out")" "有不通过的车时不许说「没发现问题」"

# ============================================================================
echo "=== 段二：全好的车队 → 退 0 ==="
# ============================================================================
F2="$TMP/fleet2.txt"
mkfleet "$F2" "车A|$LA|$SA|$EA"
"$CK" --fleet "$F2" --key "$KEY1" > "$TMP/f2.out" 2>&1
ck "0" "$?" "一台车全通过 → 退 0"
ck "1" "$(grep -cF '1 台车全都对得上' "$TMP/f2.out")" "结论说「全都对得上」"

# ============================================================================
echo "=== 段三：清单坏了就退 2，一句都不猜 ==="
# ============================================================================
printf 'FLEET 2\nT 车A|%s|%s|%s\nSUM 0000000000000000\n' "$LA" "$SA" "$EA" > "$TMP/bad1.txt"
"$CK" --fleet "$TMP/bad1.txt" --key "$KEY1" > /dev/null 2>&1
ck "2" "$?" "版本行不是 FLEET 1 → 退 2"

sed 's/车A/车Z/' "$F1" > "$TMP/bad2.txt"
"$CK" --fleet "$TMP/bad2.txt" --key "$KEY1" > /dev/null 2>&1
ck "2" "$?" "改了 T 行却没改 SUM → 退 2"

mkfleet "$TMP/bad3.txt" "车A|$LA|$SA|$EA" "车A|$LB|$SB|-"
"$CK" --fleet "$TMP/bad3.txt" --key "$KEY1" > "$TMP/bad3.out" 2>&1
ck "2" "$?" "车名重复 → 退 2"
ck "1" "$(grep -cF '重复' "$TMP/bad3.out")" "并说清是名字重复（不是「数据有问题」）"

mkfleet "$TMP/bad4.txt"
"$CK" --fleet "$TMP/bad4.txt" --key "$KEY1" > "$TMP/bad4.out" 2>&1
ck "2" "$?" "空清单 → 退 2（空清单不是「车队全好」）"

"$CK" --fleet "$TMP/does_not_exist.txt" --key "$KEY1" > /dev/null 2>&1
ck "2" "$?" "清单文件不存在 → 退 2"

# ============================================================================
echo "=== 段四：静默参数从「互斥」变成「配合」（M44 补上后回验） ==="
# ============================================================================
# M43 时这里断言的是"退 2 + 说清车队基线是下一步"；M44 落地后到期，改成回验
# 「装上了没」——静默参数不再是拒绝，而是真的能用。
"$CK" --fleet "$F2" --key "$KEY1" --quiet > "$TMP/x1.out" 2>&1
ck "0" "$?" "--fleet + --quiet 不再退 2（M44 已支持，全好的车队仍是 0）"
ck "1" "$(grep -cF '=== 车队巡检' "$TMP/x1.out")" "第一次跑没有便条 → 照常全说"

"$CK" --fleet "$F1" --key "$KEY1" --watch 5 > /dev/null 2>&1
ck "2" "$?" "--fleet --watch 不给 --baseline → 退 2（没基准的循环没有心跳）"

"$CK" --fleet "$F1" --deny-ledger "$LA" > /dev/null 2>&1
ck "2" "$?" "--fleet + 单台参数混用 → 退 2（路径该写在清单里）"

# ============================================================================
echo "=== 段五：一台坏不拖累其他台 ==="
# ============================================================================
F3="$TMP/fleet3.txt"
mkfleet "$F3" "甲|$LA|$SA|$EA" "乙|$TMP/no_such_ledger.txt|-|-" "丙|$LA|$SA|$EA"
"$CK" --fleet "$F3" --key "$KEY1" > "$TMP/f3.out" 2>&1
ck "1" "$?" "有一台账读不出来 → 退 1"
ck "3" "$(grep -cE '^\[[0-9]+/3\]' "$TMP/f3.out")" "★ 三台照样全部出现在结果里（不早退）"
ck "2" "$(awk '/^\[/ && $3=="通过"' "$TMP/f3.out" | wc -l | tr -d " ")" "★ 另外两台仍然算「通过」（信息没丢）"
ck "1" "$(head -2 "$TMP/f3.out" | grep -cF '乙')" "读不出来的那台排第一"

# 三层都写 - 的车：不能算"通过"
F4="$TMP/fleet4.txt"
mkfleet "$F4" "甲|$LA|$SA|$EA" "空车|-|-|-"
"$CK" --fleet "$F4" --key "$KEY1" > "$TMP/f4.out" 2>&1
ck "1" "$?" "有车一台都没查成 → 退 1（不把「没给」说成「没问题」）"
ck "1" "$(awk '/^\[/ && $3=="没查成"' "$TMP/f4.out" | wc -l | tr -d " ")" "并把那台在层级行标成「没查成」"

clean_state
echo ""
echo "通过 $PASS 项，失败 $FAIL 项"
[ "$FAIL" -eq 0 ] || exit 1

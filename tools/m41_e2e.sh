#!/usr/bin/env bash
# ============================================================================
# m41_e2e.sh —— M41 端到端：巡检基线（对着上次看）
#
# 这一段验的不是"能不能比"，而是基线的**分寸**：
#   1 基线是便条不是证据：坏了、写不出、不存在，都**不动退出码**
#   2 只报变化，不报变好变坏：输出里不许出现评语
#   3 一条命令滚动：--baseline 旧 --save 新（先比完再覆盖）
#   4 同一份材料比两次 = 没变化（不比秒，比的是三层状态与六个数字）
#
# 用法：bash tools/m41_e2e.sh [port]
# ============================================================================
set -u
PORT="${1:-13526}"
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

# ---- 跑一趟：撞 $4 次，产出越权账 + 流式账 + 一处信封 ----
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

L1="$TMP/ledger.txt"; S1="$TMP/stream.txt"; E1="$TMP/env.txt"
run_trip "$L1" "$S1" "$E1" 6 a
ck "1" "$([ -s "$L1" ] && [ -s "$S1" ] && [ -s "$E1" ] && echo 1 || echo 0)" \
   "材料：账 + 流 + 信封都已落盘"

# ============================================================================
echo "=== 段一：不给 --baseline，行为与 M40 一致 ==="
# ============================================================================
"$CK" --deny-ledger "$L1" --stream "$S1" --envelope "$E1" --key "$KEY1" > "$TMP/plain.log" 2>&1
ck "0" "$?" "没有基线参数 → 退 0（老行为没变）"
ck "0" "$(grep -cF '对比上次' "$TMP/plain.log")" "输出里不许冒出「对比上次」（没给就不提）"
ck "1" "$(grep -cF '结论' "$TMP/plain.log")" "结论段照旧在"

# ============================================================================
echo "=== 段二：--save 写下便条 ==="
# ============================================================================
B1="$TMP/base1.txt"
"$CK" --deny-ledger "$L1" --stream "$S1" --envelope "$E1" --key "$KEY1" --save "$B1" \
    > "$TMP/save.log" 2>&1
ck "0" "$?" "--save 不改变退出码（仍是 0）"
ck "3" "$(wc -l < "$B1" | tr -d ' ')" "基线正好三行"
ck "1" "$(grep -c '^CHECKPOINT 1$' "$B1")" "首行是 CHECKPOINT 1"
ck "1" "$(grep -c '^SUM [0-9a-f]\{16\}$' "$B1")" "末行是 16 位 SUM"
ck "1" "$(grep -cF '已写' "$TMP/save.log")" "输出里说清写到哪了"

# ============================================================================
echo "=== 段三：同一批材料比两次 —— 没变化 ==="
# ============================================================================
"$CK" --deny-ledger "$L1" --stream "$S1" --envelope "$E1" --key "$KEY1" --baseline "$B1" \
    > "$TMP/same.log" 2>&1
ck "0" "$?" "有基线也比得上 → 退 0 不受影响"
ck "1" "$(grep -cF '没有变化' "$TMP/same.log")" "同一批材料 → 报「没有变化」"
ck "1" "$(grep -cF '不替人判断' "$TMP/same.log")" "并说明只报变化、不替人判断"

# ============================================================================
echo "=== 段四：拿一份「上周的便条」来比 —— 只报变化，且一条命令滚动 ==="
# ============================================================================
# 为什么不"改条件再跑一趟"：这批材料里越权账是 0 条（请求全都合法），
# 跑两趟数字一模一样，比出来还是"没变化" —— 测不出差异。
# 所以直接**造一份上次的便条**（数字故意比现在大），这样每个数字都得走一遍对比。
OLD="$TMP/old.txt"
NEW="$TMP/new.txt"
body=$'CHECKPOINT 1\nC 00001234 010 0007 00000012 00000099 000041 000021 01'
printf '%s\nSUM %s\n' "$body" "$(printf '%s\n' "$body" | sha256sum | cut -c1-16)" > "$OLD"
ck "3" "$(wc -l < "$OLD" | tr -d ' ')" "造出来的旧便条也是合法三行"

"$CK" --deny-ledger "$L1" --stream "$S1" --envelope "$E1" --key "$KEY1" \
    --baseline "$OLD" --save "$NEW" > "$TMP/diff.log" 2>&1
ck "0" "$?" "数字对不上但三层都对 → 退 0（变化不改结论）"
ck "1" "$(grep -cF '挡回次数' "$TMP/diff.log")" "对比里点出了「挡回次数」这一项"
grep -qE '挡回次数 12 → 0（少了 12）' "$TMP/diff.log"
ck "0" "$?" "变化写成「旧 → 新（少了 N）」"
ck "0" "$(grep -cF '越权账 从「' "$TMP/diff.log")" \
   "状态没变的层不报（越权账两边都是通过）"
grep -qF '流式账 从「资料不全」变成「通过」' "$TMP/diff.log"
ck "0" "$?" "层状态变化用人话（资料不全 → 通过）"
cmp -s "$OLD" "$NEW"
ck "1" "$?" "同一条命令写出了新基线（先比后写，旧的那份没动）"
ck "1" "$(grep -c '^CHECKPOINT 1$' "$NEW")" "滚动后的基线仍是合法便条"

# 关键：**对比行**里不许有评语（输出末尾那句解释里出现"变好/变坏"是允许的 —— 那正是在声明不做判断）
grep -E '^  · ' "$TMP/diff.log" | grep -qE '变好|变坏|异常|正常'
ck "1" "$?" "对比行里没有「变好/变坏/异常」这类评语"

# ============================================================================
echo "=== 段五：基线坏了 / 不在 —— 只提示，不动退出码 ==="
# ============================================================================
# 半截文件（写到一半掉电）
head -2 "$OLD" > "$TMP/trunc.txt"
"$CK" --deny-ledger "$L1" --stream "$S1" --envelope "$E1" --key "$KEY1" --baseline "$TMP/trunc.txt" \
    > "$TMP/bad.log" 2>&1
ck "0" "$?" "基线被截断 → 退出码仍是 0（便条坏了不改结论）"
ck "1" "$(grep -cF '基线读不出来' "$TMP/bad.log")" "并说清是基线读不出来"
ck "1" "$(grep -cF '不影响这次巡检的结论' "$TMP/bad.log")" "并说明它不影响结论"

"$CK" --deny-ledger "$L1" --stream "$S1" --envelope "$E1" --key "$KEY1" \
    --baseline "$TMP/does_not_exist.txt" > "$TMP/missing.log" 2>&1
ck "0" "$?" "基线文件根本不在 → 也退 0"

# ============================================================================
echo "=== 段六：写不出也照样出结论 ==="
# ============================================================================
"$CK" --deny-ledger "$L1" --stream "$S1" --envelope "$E1" --key "$KEY1" \
    --save "$TMP/no_such_dir/x.txt" > "$TMP/savefail.log" 2>&1
ck "0" "$?" "基线写不出去 → 退出码仍是 0"
ck "1" "$(grep -cF '写失败' "$TMP/savefail.log")" "并说清写失败（不装作写成功了）"

clean_state
echo ""
echo "通过 $PASS 项，失败 $FAIL 项"
[ "$FAIL" -eq 0 ] || exit 1

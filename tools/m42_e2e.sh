#!/usr/bin/env bash
# ============================================================================
# m42_e2e.sh —— M42 端到端：巡检能自己跑（--quiet / --watch）
#
# 这一步验的不是"能不能循环"，而是**沉默的分寸**：
#   1 沉默只在"数字与结论都没变"时出现，其余一律出声
#   2 沉默必须留下心跳（基线在滚）—— 否则"它死了"和"它没事"长得一模一样
#   3 便条写不出去时，哪怕什么都没变也必须出声
#   4 摘要只报"哪多了哪少了"，不重播三层清单
#   5 --watch 能被打断，且退出码是 0（被叫停不是失败）
#
# 用法：bash tools/m42_e2e.sh [port]
# ============================================================================
set -u
PORT="${1:-13528}"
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

# ---- 跑一趟造材料：越权账 + 流式账 + 一处信封 ----
L1="$TMP/ledger.txt"; S1="$TMP/stream.txt"; E1="$TMP/env.txt"
clean_state
$STD "$ECU" --iface vcan0 --rx 18DA00F1 --tx 18DAF100 --vin LSVCC0000C7654321 --hw 03 \
    --battery-mv 12100 --delay-ms 8 --seconds 16 \
    --flash --flash-block 34 --flash-max 65536 --secure > "$TMP/ecu.log" 2>&1 &
sleep 1.2
$STD "$GW" --iface vcan0 --port "$PORT" --seconds 9 \
    --route 0x0006:18DA00F1:18DAF100:网关ECU --power-mode 1 \
    --enforce-ops --grant 0E00:read --default-grant read \
    --deny-ledger "$L1" --deny-stream "$S1" --deny-heartbeat 0 --deny-sign-key "$KEY1" \
    --deny-envelope "$E1" > "$TMP/gw.log" 2>&1 &
GWP=$!
sleep 1.0
$PY "$HERE/m34_check.py" "$PORT" 0E00 6 > "$TMP/hit.log" 2>&1
wait "$GWP" 2>/dev/null
sleep 0.2
ck "1" "$([ -s "$L1" ] && [ -s "$S1" ] && [ -s "$E1" ] && echo 1 || echo 0)" \
   "材料：账 + 流 + 信封都已落盘"

B="$TMP/base.txt"

# ============================================================================
echo "=== 段一：不给 --quiet，与 M41 逐字一致（老行为没变） ==="
# ============================================================================
"$CK" --deny-ledger "$L1" --stream "$S1" --envelope "$E1" --key "$KEY1" --save "$B" \
    > "$TMP/plain.out" 2> "$TMP/plain.err"
ck "0" "$?" "老用法退 0"
ck "1" "$(grep -cF '=== doip-checkup：3 层巡检 ===' "$TMP/plain.out")" "三层清单照旧"
ck "1" "$(grep -cF '结论' "$TMP/plain.out")" "结论段照旧"
ck "1" "$(grep -cF '快照：已写' "$TMP/plain.out")" "便条照旧写"
ck "0" "$(grep -c . "$TMP/plain.err")" "不沉默时 stderr 不啰嗦"

# ============================================================================
echo "=== 段二：--quiet ＋ 没变化 → 一行不打，但心跳照滚 ==="
# ============================================================================
sec1=$(awk '/^C / {print substr($2,1,8)}' "$B")
sleep 1.1
"$CK" --deny-ledger "$L1" --stream "$S1" --envelope "$E1" --key "$KEY1" \
    --baseline "$B" --save "$B" --quiet > "$TMP/q1.out" 2> "$TMP/q1.err"
ck "0" "$?" "--quiet 沉默时退出码仍是 0（沉默不是失败）"
ck "0" "$(wc -c < "$TMP/q1.out" | tr -d ' ')" "stdout 一个字节都没有（告警管道不会被喂）"
ck "1" "$(grep -cF '沉默' "$TMP/q1.err")" "stderr 说明了为什么沉默"
sec2=$(awk '/^C / {print substr($2,1,8)}' "$B")
ck "1" "$([ "$sec1" != "$sec2" ] && echo 1 || echo 0)" \
   "★ 沉默这一趟基线仍然滚了（秒变了 = 它还活着）"

# ============================================================================
echo "=== 段三：--quiet ＋ 只有数字变了 → 摘要，不重播三层 ==="
# ============================================================================
# 造一份"上次"：只把越权账次数改小，让这次显得"多了"
OLD="$TMP/old.txt"
body=$'CHECKPOINT 1\nC 00000099 000 0001 00000004 000010 000003 000004 01'
printf '%s\nSUM %s\n' "$body" "$(printf '%s\n' "$body" | sha256sum | cut -c1-16)" > "$OLD"
"$CK" --deny-ledger "$L1" --stream "$S1" --envelope "$E1" --key "$KEY1" \
    --baseline "$OLD" --quiet > "$TMP/q2.out" 2> "$TMP/q2.err"
ck "0" "$?" "只有数字变了 → 退 0（结论没变）"
ck "1" "$(grep -cF '只有数字变了' "$TMP/q2.out")" "摘要标题说清是「只有数字变了」"
ck "0" "$(grep -cF '=== doip-checkup：3 层巡检 ===' "$TMP/q2.out")" \
   "★ 摘要不重播三层清单（人只想知道哪多了哪少了）"
ck "1" "$(grep -cF '挡回次数' "$TMP/q2.out")" "摘要里有「挡回次数」这一项"
ck "1" "$(grep -cF '结论（未变）' "$TMP/q2.out")" "并且明确说结论没变"
ck "1" "$(grep -cF '摘要' "$TMP/q2.err")" "stderr 记下了这次是摘要"

# ============================================================================
echo "=== 段四：--quiet ＋ 结论变了 → 全说 ==="
# ============================================================================
# 上次三层都"通过"，这次把流式账弄成"资料不全"（去掉收尾 Z）
grep -v '^Z ' "$S1" > "$TMP/stream_noz.txt"
"$CK" --deny-ledger "$L1" --stream "$TMP/stream_noz.txt" --envelope "$E1" --key "$KEY1" \
    --baseline "$B" --quiet > "$TMP/q3.out" 2> "$TMP/q3.err"
ck "1" "$?" "结论变了 → 退 1"
ck "1" "$(grep -cF '=== doip-checkup：3 层巡检 ===' "$TMP/q3.out")" "★ 全说：三层清单回来了"
awk '/流式账/ && /资料不全/' "$TMP/q3.out" | grep -q .
ck "0" "$?" "并指出是哪一层（流式账那行）"
ck "1" "$(grep -cF '全说' "$TMP/q3.err")" "stderr 记下了这次是全说"

# ============================================================================
echo "=== 段五：便条写不出去 → 哪怕没变化也必须出声 ==="
# ============================================================================
"$CK" --deny-ledger "$L1" --stream "$S1" --envelope "$E1" --key "$KEY1" \
    --baseline "$B" --save "$TMP/no_such_dir/x.txt" --quiet > "$TMP/q4.out" 2> "$TMP/q4.err"
ck "0" "$?" "写不出去不影响退出码"
ck "1" "$(grep -cF '=== doip-checkup：3 层巡检 ===' "$TMP/q4.out")" \
   "★ 数字没变也全说（因为沉默就没有心跳了）"
ck "1" "$(grep -cF '写失败' "$TMP/q4.out")" "并且说清是写失败"
ck "1" "$(grep -cF '心跳' "$TMP/q4.err")" "stderr 的理由里点明了心跳"

# ============================================================================
echo "=== 段六：--watch 自己循环，且能被打断 ==="
# ============================================================================
W="$TMP/watch.txt"
cp "$B" "$W"
"$CK" --deny-ledger "$L1" --stream "$S1" --envelope "$E1" --key "$KEY1" \
    --baseline "$W" --watch 2 > "$TMP/w.out" 2> "$TMP/w.err" &
WP=$!
sleep 1.3
ck "1" "$(grep -cF '[watch] 每 2 秒跑一次' "$TMP/w.err")" "启动行说清多久跑一次（装没装对一眼看到）"
ck "1" "$(grep -cF '沉默不代表没跑' "$TMP/w.err")" "启动行点明沉默≠没跑"
wsec1=$(awk '/^C / {print substr($2,1,8)}' "$W")
sleep 2.6
wsec2=$(awk '/^C / {print substr($2,1,8)}' "$W")
ck "1" "$([ "$wsec1" != "$wsec2" ] && echo 1 || echo 0)" "★ 循环里基线的秒在滚（心跳在跳）"
wr=$(grep -cF '[watch] 第 ' "$TMP/w.err")
ck "1" "$([ "$wr" -ge 2 ] && echo 1 || echo 0)" "至少跑了两趟（实到 $wr 趟）"

kill -TERM "$WP" 2>/dev/null
wait "$WP" 2>/dev/null
rc=$?
ck "0" "$rc" "★ 被 SIGTERM 叫停 → 退 0（被叫停不是失败）"
ck "1" "$(grep -cF '干净退出' "$TMP/w.err")" "并且说了「干净退出」（不是被砍死）"

# ============================================================================
echo "=== 段七：边界 ==="
# ============================================================================
ck "0" "$(wc -c < "$TMP/w.out" | tr -d ' ')" "整段 watch 没变化 → stdout 始终是空的"

"$CK" --stream "$S1" --watch 0 > /dev/null 2>&1
ck "2" "$?" "--watch 0 → 退 2（0 秒不是「一直跑」）"

"$CK" --stream "$S1" --watch abc > /dev/null 2>&1
ck "2" "$?" "--watch 非数字 → 退 2"

"$CK" --stream "$S1" --watch 99999999 > /dev/null 2>&1
ck "2" "$?" "--watch 超过一周 → 退 2（防止 0 被当无穷大）"

# --watch + --baseline 但不给 --save：应自动回写同一个文件
W2="$TMP/watch2.txt"
cp "$B" "$W"
"$CK" --deny-ledger "$L1" --stream "$S1" --envelope "$E1" --key "$KEY1" \
    --baseline "$W" --watch 1 > /dev/null 2> "$TMP/w2.err" &
WP2=$!
sleep 1.4
kill -INT "$WP2" 2>/dev/null
wait "$WP2" 2>/dev/null
ck "0" "$?" "--watch ＋ --baseline 不给 --save 也能跑（自动回写）"
ck "1" "$(grep -cF "基线 $W" "$TMP/w2.err")" "启动行把自动回写的那份基线写明"
w3=$(awk '/^C / {print substr($2,1,8)}' "$W")
ck "1" "$([ "$w3" != "$sec2" ] && echo 1 || echo 0)" "同一份文件被循环写新（不是只读不写）"

clean_state
echo ""
echo "通过 $PASS 项，失败 $FAIL 项"
[ "$FAIL" -eq 0 ] || exit 1

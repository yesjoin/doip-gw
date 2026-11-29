#!/usr/bin/env bash
# ============================================================================
# m36_e2e.sh —— M36 端到端：流式越权账（一条一行，边写边落，逐行自证）
#
# 段一  网关带 --deny-stream 跑一次，撞 6 次 → 文件 1 行头 + 6 行记录；
#       不给 key 读 = 未验证；给对 key = 每行 MAC 通过
# 段二  统计：合计 6 次 / 时间区间 / 按 SA / 按对象 / 明细按发生顺序 / --top 只截明细
# 段三  改账的各种删法：删中间一行 → 序号缺格；删第一行 → 从 2 起；
#       复制一行 → 序号重复；改一位 → MAC 不符；尾部半行 → 只忽略最后一行
# 段四  进程被 kill -9：账里已经写下的行都还在，还能验过（这一步的全部意义）
# 段五  边界：--stream 与 --ledger 互斥；缺签名密钥时网关直接拒开
#
# 用法：bash tools/m36_e2e.sh [port] [port2]
# ============================================================================
set -u
PORT="${1:-13516}"
PORT2="${2:-13517}"
GW=./build/doip-gateway
ECU=./build/stub-ecu
DN=./build/doip-deny
PY=python3
STD="stdbuf -oL -eL"
HERE="$(cd "$(dirname "$0")" && pwd)"
TMP="$(mktemp -d)"
FAIL=0
PASS=0
KEY1=1111111111111111111111111111111111111111111111111111111111111111
KEY2=2222222222222222222222222222222222222222222222222222222222222222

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

start_ecu() {
    $STD "$ECU" --iface vcan0 --rx 18DA00F1 --tx 18DAF100 --vin LSVCC0000C7654321 --hw 03 \
        --battery-mv 12100 --delay-ms 8 --seconds 16 \
        --flash --flash-block 34 --flash-max 65536 --secure > "$TMP/ecu.$1.log" 2>&1 &
    sleep 1.2
}

gw_args() {
    local port="$1" ledger="$2" stream="$3" sign="$4"
    # M37 之后：正常退出会多写一行收尾 Z；心跳默认 2 秒会往账里插 H。
    # 这条腿要验的是"M36 的行与序号"，所以**关掉心跳**（件数才定得下来），
    # 并接受多出来的那 1 行 Z（它由 m37_e2e.sh 专门验）。
    ARGS=(--iface vcan0 --port "$port" --seconds 9
        --route 0x0006:18DA00F1:18DAF100:网关ECU --power-mode 1
        --enforce-ops --grant 0E00:read --grant 0E01:write --default-grant read
        --did-guard --did-default guarded --did F1B0:secret
        --deny-heartbeat 0)
    if [ -n "$ledger" ]; then ARGS+=(--deny-ledger "$ledger"); fi
    if [ -n "$stream" ]; then ARGS+=(--deny-stream "$stream"); fi
    if [ -n "$sign" ]; then ARGS+=(--deny-sign-key "$sign"); fi
}

# 跑一次：起 ECU + 网关，让指定 SA 撞 times 次，等网关正常退出。
run_once() {
    local port="$1" sa="$2" times="$3" ledger="$4" stream="$5" sign="$6"
    clean_state
    start_ecu "$port"
    gw_args "$port" "$ledger" "$stream" "$sign"
    $STD "$GW" "${ARGS[@]}" > "$TMP/gw.$port.log" 2>&1 &
    local gwpid=$!
    sleep 1.0
    $PY "$HERE/m34_check.py" "$port" "$sa" "$times" > "$TMP/hit.$sa.$port.log" 2>&1
    local rc=$?
    wait "$gwpid" 2>/dev/null
    sleep 0.2
    return $rc
}

echo "=== 环境 ==="
[ -d /sys/class/net/vcan0 ] || { echo "[FAIL] vcan0 不存在"; exit 1; }
die() { echo "[FAIL] $1"; clean_state; exit 1; }
[ -x "$GW" ] || die "没有 $GW"
[ -x "$ECU" ] || die "没有 $ECU"
[ -x "$DN" ] || die "没有 $DN"

# ============================================================================
echo "=== 段一：流式账的产生 —— 一条一行，每行 69 字符 ==="
# ============================================================================
S1="$TMP/s1.txt"
run_once "$PORT" 0E00 6 "" "$S1" "$KEY1"
ck "0" "$?" "run1：撞 6 次全中"
ck "6" "$(sed -n 's/^HIT_33=//p' "$TMP/hit.0E00.$PORT.log")" "run1 撞中 6 次"
ck "1" "$(sed -n '1p' "$S1" | grep -cF 'DOIPSTREAM 1')" "头行是 DOIPSTREAM 1"
ck "8" "$(wc -l < "$S1")" "文件 8 行（1 行头 + 6 条记录 + 1 行收尾 Z）"
ck "0" "$(awk '$1=="S" && length($0)!=69 {bad++} END {print bad+0}' "$S1")" "每条挡回行正好 69 字符"
ck "1" "$(grep -cF '流式账：写到' "$TMP/gw.$PORT.log")" "网关横幅说清流式账路径"
grep -qF '挡回 6 条' "$TMP/gw.$PORT.log"; ck "0" "$?" "退账说清挡回几次"

"$DN" --stream "$S1" --key "$KEY1" > "$TMP/s1.log" 2>&1
ck "0" "$?" "给对的 key → 退 0"
ck "1" "$(grep -cF '完整性：共 7 行（挡回 6 + 心跳 0 + 收尾 1）' "$TMP/s1.log")" "完整性：6 条挡回 + 1 行收尾"
ck "1" "$(grep -cE '签名：通过（每行 MAC 都对得上：7/7）' "$TMP/s1.log")" "每行 MAC 全通过（含收尾行）"
ck "1" "$(grep -cF '合计：6 次挡回（一条一行，不聚合、不丢弃）' "$TMP/s1.log")" "合计 6 次，明说不聚合"
ck "1" "$(grep -cF '尾部：没有未写完的行' "$TMP/s1.log")" "正常退出时没有半行"

# ============================================================================
echo "=== 段二：验签三态与统计 ==="
# ============================================================================
"$DN" --stream "$S1" > "$TMP/s1nokey.log" 2>&1
ck "0" "$?" "不给 key → 退 0（不是坏账）"
ck "1" "$(grep -cF '签名：未验证' "$TMP/s1nokey.log")" "报「未验证」而不是「通过」"

"$DN" --stream "$S1" --key "$KEY2" > "$TMP/s1bad.log" 2>&1
ck "1" "$?" "错的 key → 退 1"
ck "1" "$(grep -cF 'MAC 不符' "$TMP/s1bad.log")" "理由说「MAC 不符」"
ck "0" "$(grep -cF '合计：' "$TMP/s1bad.log")" "判坏时一个统计都不给"

ck "1" "$(grep -cF '  0x0E00：6 次' "$TMP/s1.log")" "按 SA：0x0E00 6 次"
ck "1" "$(grep -cF 'DID 0xF1B0（钥匙表）：6 次' "$TMP/s1.log")" "按对象：钥匙表 6 次"
ck "1" "$(grep -cF '明细（按发生顺序' "$TMP/s1.log")" "明细按发生顺序（不是按次数）"
ck "1" "$(grep -cF '  1. 0x0E00 想 0x22' "$TMP/s1.log")" "第 1 条带自己的序号"

"$DN" --stream "$S1" --key "$KEY1" --top 1 > "$TMP/s1top.log" 2>&1
ck "0" "$?" "--top 也能读通"
ck "1" "$(grep -cF '另有 5 条未列出' "$TMP/s1top.log")" "--top 只截明细并说明"

# ============================================================================
echo "=== 段三：改账的各种删法被逐个抓住 ==="
# ============================================================================
# 删中间一行（文件第 3 行 = 第 2 条）
sed '3d' "$S1" > "$TMP/del1.txt"
"$DN" --stream "$TMP/del1.txt" --key "$KEY1" > "$TMP/del1.log" 2>&1
ck "1" "$?" "删中间一行 → 退 1"
grep -qF '缺了行' "$TMP/del1.log"; ck "0" "$?" "报「缺了行」—— 空档是删不掉证据的"

# 删第一行（第 1 条）
sed '2d' "$S1" > "$TMP/del2.txt"
"$DN" --stream "$TMP/del2.txt" --key "$KEY1" > "$TMP/del2.log" 2>&1
ck "1" "$?" "删第一条 → 退 1（序号从 2 起就不对）"

# 复制一条（把第 2 行粘一遍）
awk 'NR==2{print; print; next} {print}' "$S1" > "$TMP/dup.txt"
"$DN" --stream "$TMP/dup.txt" --key "$KEY1" > "$TMP/dup.log" 2>&1
ck "1" "$?" "复制一行 → 退 1（序号重复）"

# 改一行一位（第 2 行的 SA 首字符）
awk 'NR==2{sub(/^S 000001 0/,"S 000001 1")} {print}' "$S1" > "$TMP/poke.txt"
"$DN" --stream "$TMP/poke.txt" --key "$KEY1" > "$TMP/poke.log" 2>&1
ck "1" "$?" "改一行一位 → 退 1"
ck "1" "$(grep -cF 'MAC 不符' "$TMP/poke.log")" "报「MAC 不符」"

# 尾部半行（砍掉最后 20 字符 = 最后一条的 MAC 尾巴）
python3 - "$S1" "$TMP/half.txt" <<'PYEOF' 2>/dev/null
import sys
src, dst = sys.argv[1], sys.argv[2]
data = open(src, 'rb').read()
open(dst, 'wb').write(data[:-20])
PYEOF
"$DN" --stream "$TMP/half.txt" --key "$KEY1" > "$TMP/half.log" 2>&1
ck "0" "$?" "尾部半行 → 退 0（不是坏账）"
ck "1" "$(grep -cF '尾部：有 1 行没写完' "$TMP/half.log")" "报出尾部有 1 行没写完"
ck "1" "$(grep -cF '完整性：共 6 行（挡回 6 + 心跳 0）' "$TMP/half.log")" "砍掉的是收尾行：6 条挡回一条不少"
ck "1" "$(grep -cF '收尾：未正常收尾' "$TMP/half.log")" "半截的 Z 不算收尾（只能当片段）"

# ============================================================================
echo "=== 段四：进程被 kill -9，已经写下的行都还在 ==="
# ============================================================================
clean_state
start_ecu "$PORT2"
gw_args "$PORT2" "" "$TMP/kill.txt" "$KEY1"
$STD "$GW" "${ARGS[@]}" > "$TMP/gw.kill.log" 2>&1 &
GWK=$!
sleep 1.0
$PY "$HERE/m34_check.py" "$PORT2" 0E00 4 > "$TMP/hit.kill.log" 2>&1
ck "4" "$(sed -n 's/^HIT_33=//p' "$TMP/hit.kill.log")" "撞中 4 次"
kill -9 "$GWK" 2>/dev/null
wait "$GWK" 2>/dev/null
sleep 0.6
ck "5" "$(wc -l < "$TMP/kill.txt")" "被 kill -9 之后文件仍有 1 行头 + 4 条"
ck "0" "$(grep -cF '行（挡回' "$TMP/gw.kill.log")" "进程没能正常收尾（没有退账摘要）"
"$DN" --stream "$TMP/kill.txt" --key "$KEY1" > "$TMP/kill.log" 2>&1
ck "0" "$?" "被 kill -9 的账仍然验得过"
ck "1" "$(grep -cF '完整性：共 4 行（挡回 4 + 心跳 0）' "$TMP/kill.log")" "4 条都在、序号连续"
ck "1" "$(grep -cF '签名：通过' "$TMP/kill.log")" "每条 MAC 都还在"
clean_state

# ============================================================================
echo "=== 段五：边界 ==="
# ============================================================================
"$DN" --stream "$S1" --ledger "$S1" > "$TMP/mix.log" 2>&1
ck "2" "$?" "--stream 与 --ledger 同给 → 退 2"
ck "1" "$(grep -cF '只能选一个' "$TMP/mix.log")" "并说明为什么不能同时给"

# 缺签名密钥时网关拒开
"$GW" --iface vcan0 --port "$PORT" --seconds 1 --route 0x0006:18DA00F1:18DAF100 \
    --deny-stream "$TMP/nokey.txt" > "$TMP/nokey.log" 2>&1
ck "2" "$?" "只给 --deny-stream 不给签名密钥 → 网关退 2"
ck "1" "$(grep -cF '必须配 --deny-sign-key' "$TMP/nokey.log")" "并说明为什么（每行不签名就没意义）"

"$DN" --stream > /dev/null 2>&1
ck "2" "$?" "--stream 后面没有文件 → 退 2"

clean_state
echo ""
echo "通过 $PASS 项，失败 $FAIL 项"
[ "$FAIL" -eq 0 ] || exit 1

#!/usr/bin/env bash
# ============================================================================
# m37_e2e.sh —— M37 端到端：心跳行 H 与收尾行 Z
#
# 段一  网关跑 9 秒、撞 12 次（**故意超过 10 条**，钉住序号是十进制）：
#       文件里 S 行 12 条、每条 69 字符；H 行若干、每条 50；Z 行 1 条且在最末、57 字符
# 段二  读账：收尾「正常」/ 每行 MAC 通过 / 心跳条数 / 合计 12 —— 账从「片段」变「完整」
# 段三  五种改法：删 Z（→ 未收尾，仍可读）/ 删中间 H（→ 缺行判坏）/
#       Z 后加行（→ 收尾之后判坏）/ 改 Z 一位（→ MAC 不符）/ 砍尾部（→ 半行 + 未收尾）
# 段四  kill -9：有 H、没有 Z → 读出来就是「截至某秒的片段」，这正是心跳与收尾的意义
# 段五  对照腿 --deny-heartbeat 0：没有 H，但收尾仍正常（证明 Z 与 H 是两条独立的证据）
# 段六  边界：心跳秒数越界 / 缺签名密钥 → 网关退 2
#
# 用法：bash tools/m37_e2e.sh [port] [port2]
# ============================================================================
set -u
PORT="${1:-13518}"
PORT2="${2:-13519}"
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

# $5 = 心跳秒数（空 = 默认 2）
gw_args() {
    local port="$1" stream="$2" sign="$3" beat="$4"
    ARGS=(--iface vcan0 --port "$port" --seconds 9
        --route 0x0006:18DA00F1:18DAF100:网关ECU --power-mode 1
        --enforce-ops --grant 0E00:read --grant 0E01:write --default-grant read
        --did-guard --did-default guarded --did F1B0:secret
        --deny-stream "$stream" --deny-sign-key "$sign")
    if [ -n "$beat" ]; then ARGS+=(--deny-heartbeat "$beat"); fi
}

run_once() {
    local port="$1" sa="$2" times="$3" stream="$4" sign="$5" beat="$6"
    clean_state
    start_ecu "$port"
    gw_args "$port" "$stream" "$sign" "$beat"
    $STD "$GW" "${ARGS[@]}" > "$TMP/gw.$port.log" 2>&1 &
    local gwpid=$!
    sleep 1.0
    $PY "$HERE/m34_check.py" "$port" "$sa" "$times" > "$TMP/hit.$sa.$port.log" 2>&1
    local rc=$?
    wait "$gwpid" 2>/dev/null
    sleep 0.2
    return $rc
}

# 统计：某类行的条数
count_tag() { grep -c "^$2 " "$1" 2>/dev/null || true; }

echo "=== 环境 ==="
[ -d /sys/class/net/vcan0 ] || { echo "[FAIL] vcan0 不存在"; exit 1; }
die() { echo "[FAIL] $1"; clean_state; exit 1; }
[ -x "$GW" ] || die "没有 $GW"
[ -x "$ECU" ] || die "没有 $ECU"
[ -x "$DN" ] || die "没有 $DN"

# ============================================================================
echo "=== 段一：心跳与收尾的产生（撞 12 次，序号必须撑过 10） ==="
# ============================================================================
S1="$TMP/full.txt"
run_once "$PORT" 0E00 12 "$S1" "$KEY1" ""
ck "0" "$?" "run1：撞 12 次全中"
ck "12" "$(sed -n 's/^HIT_33=//p' "$TMP/hit.0E00.$PORT.log")" "撞中 12 次（不是 6 —— 要撑过 10）"
ck "1" "$(sed -n '1p' "$S1" | grep -cF 'DOIPSTREAM 1')" "头行是 DOIPSTREAM 1"
ck "12" "$(count_tag "$S1" S)" "挡回行 S 正好 12 条"
ck "0" "$(awk '$1=="S" && length($0)!=69 {bad++} END {print bad+0}' "$S1")" "每条 S 行正好 69 字符"
ck "0" "$(awk '$1=="H" && length($0)!=50 {bad++} END {print bad+0}' "$S1")" "每条 H 行正好 50 字符"
ck "1" "$(count_tag "$S1" Z)" "收尾行 Z 正好 1 条"
ck "0" "$(awk '$1=="Z" && length($0)!=57 {bad++} END {print bad+0}' "$S1")" "Z 行正好 57 字符"
ck "1" "$(tail -n1 "$S1" | grep -c '^Z ')" "Z 是最后一行（收尾之后不能有记录）"
ck "1" "$(grep -cF '心跳：每 2 秒一行' "$TMP/gw.$PORT.log")" "横幅说明心跳节奏"
ck "1" "$(grep -cF '已写收尾行：这份账是完整的' "$TMP/gw.$PORT.log")" "退账说清「已收尾」"

# ============================================================================
echo "=== 段二：读账 —— 从「片段」变成「完整」 ==="
# ============================================================================
"$DN" --stream "$S1" --key "$KEY1" > "$TMP/s1.log" 2>&1
ck "0" "$?" "给对的 key → 退 0"
ck "1" "$(grep -cF '收尾：正常（最后一行是 Z' "$TMP/s1.log")" "报「收尾正常」——这份账是完整的"
ck "1" "$(grep -cE '完整性：共 [0-9]+ 行（挡回 12 [+] 心跳 [0-9]+ [+] 收尾 1）' "$TMP/s1.log")" \
   "完整性：挡回 12 + 心跳 N + 收尾 1"
ck "1" "$(grep -cF '签名：通过（每行 MAC 都对得上' "$TMP/s1.log")" "每行 MAC（含 H/Z）全通过"
ck "1" "$(grep -cE '心跳：[0-9]+ 条（每 2 秒一行' "$TMP/s1.log")" "报出心跳条数"
ck "1" "$(grep -cF '合计：12 次挡回' "$TMP/s1.log")" "合计 12 次"
ck "1" "$(grep -cE '序号 1–[0-9]+ 连续' "$TMP/s1.log")" "序号连续（12 之后接着 13/14…）"
ck "1" "$(grep -cF '  12. 0x0E00 想 0x22' "$TMP/s1.log")" "第 12 条读得回（十进制序号没过 16）"

# ============================================================================
echo "=== 段三：五种改法被逐个抓住 ==="
# ============================================================================
# 1) 删掉 Z → 仍可读，但只能当片段
grep -v '^Z ' "$S1" > "$TMP/noz.txt"
"$DN" --stream "$TMP/noz.txt" --key "$KEY1" > "$TMP/noz.log" 2>&1
ck "0" "$?" "删 Z → 退 0（不是坏账，只是片段）"
ck "1" "$(grep -cF '收尾：未正常收尾（没有 Z 行）' "$TMP/noz.log")" "报「未正常收尾」"

# 2) 删中间一条心跳 → 序号留空档
awk 'BEGIN{d=0} /^H / && !d {d=1; next} {print}' "$S1" > "$TMP/noH.txt"
"$DN" --stream "$TMP/noH.txt" --key "$KEY1" > "$TMP/noH.log" 2>&1
ck "1" "$?" "删中间一条心跳 → 退 1"
grep -qF '缺了行' "$TMP/noH.log"; ck "0" "$?" "报「缺了行」——心跳行也占序号"

# 3) Z 之后再加一行（拿掉 Z 再追加一条心跳 + 原 Z）→ 收尾不是最后一行
python3 - "$S1" "$TMP/afterz.txt" <<'PYEOF' 2>/dev/null
import sys
src, dst = sys.argv[1], sys.argv[2]
lines = open(src, encoding='utf-8').read().splitlines()
z = [l for l in lines if l.startswith('Z ')][0]
lines = [l for l in lines if not l.startswith('Z ')]
lines.append(z)
lines.append(lines[1])          # 随便追加一条（序号必然对不上，两种错都会报）
open(dst, 'w', encoding='utf-8').write('\n'.join(lines) + '\n')
PYEOF
"$DN" --stream "$TMP/afterz.txt" --key "$KEY1" > "$TMP/afterz.log" 2>&1
ck "1" "$?" "Z 后面还有行 → 退 1"
grep -qF '收尾之后' "$TMP/afterz.log"; ck "0" "$?" "报「收尾之后不该再有记录」"

# 4) 改 Z 的总行数一位 → MAC 不符
python3 - "$S1" "$TMP/pokez.txt" <<'PYEOF' 2>/dev/null
import sys
src, dst = sys.argv[1], sys.argv[2]
lines = open(src, encoding='utf-8').read().splitlines()
for k, l in enumerate(lines):
    if l.startswith('Z '):
        total = l[18:24]
        lines[k] = l[:18] + str(int(total) - 1).zfill(6) + l[24:]
open(dst, 'w', encoding='utf-8').write('\n'.join(lines) + '\n')
PYEOF
"$DN" --stream "$TMP/pokez.txt" --key "$KEY1" > "$TMP/pokez.log" 2>&1
ck "1" "$?" "改 Z 的总行数一位 → 退 1"
ck "1" "$(grep -cF 'MAC 不符' "$TMP/pokez.log")" "报「MAC 不符」（Z 行也被签名保护）"

# 5) 砍掉尾部 10 字符（Z 半截）→ 半行 + 未收尾，仍可读
python3 - "$S1" "$TMP/half.txt" <<'PYEOF' 2>/dev/null
import sys
src, dst = sys.argv[1], sys.argv[2]
data = open(src, 'rb').read()
open(dst, 'wb').write(data[:-10])
PYEOF
"$DN" --stream "$TMP/half.txt" --key "$KEY1" > "$TMP/half.log" 2>&1
ck "0" "$?" "尾部砍 10 字符 → 退 0（不是坏账）"
ck "1" "$(grep -cF '尾部：有 1 行没写完' "$TMP/half.log")" "报「尾部有 1 行没写完」"
ck "1" "$(grep -cF '收尾：未正常收尾' "$TMP/half.log")" "半截的 Z 不算收尾（只能当片段）"

# ============================================================================
echo "=== 段四：kill -9 —— 有 H、没有 Z，读出来就是片段 ==="
# ============================================================================
clean_state
start_ecu "$PORT2"
gw_args "$PORT2" "$TMP/kill.txt" "$KEY1" ""
$STD "$GW" "${ARGS[@]}" > "$TMP/gw.kill.log" 2>&1 &
GWK=$!
sleep 1.0
$PY "$HERE/m34_check.py" "$PORT2" 0E00 4 > "$TMP/hit.kill.log" 2>&1
ck "4" "$(sed -n 's/^HIT_33=//p' "$TMP/hit.kill.log")" "撞中 4 次"
sleep 2.4   # 等过至少一次心跳（2 秒），否则这一段测不出心跳
kill -9 "$GWK" 2>/dev/null
wait "$GWK" 2>/dev/null
sleep 0.6
ck "4" "$(count_tag "$TMP/kill.txt" S)" "被 kill -9 后 4 条挡回都还在"
ck "0" "$(python3 -c 'import sys;print(sum(1 for l in open(sys.argv[1]) if l.startswith("Z ")))' "$TMP/kill.txt")" \
   "没有 Z 行（进程没走到正常收尾）"
ck "1" "$(python3 -c 'import sys;print(1 if any(l.startswith("H ") for l in open(sys.argv[1])) else 0)' "$TMP/kill.txt")" \
   "至少有 1 条心跳 —— 账有「时间刻度」"
ck "0" "$(grep -cF '已写收尾行' "$TMP/gw.kill.log")" "进程没能正常收尾（没有退账摘要）"
"$DN" --stream "$TMP/kill.txt" --key "$KEY1" > "$TMP/kill.log" 2>&1
ck "0" "$?" "被 kill -9 的账仍然读得通、验得过"
ck "1" "$(grep -cF '收尾：未正常收尾（没有 Z 行）' "$TMP/kill.log")" "读出来就是「片段」，不会冒充完整"
clean_state

# ============================================================================
echo "=== 段五：对照腿 --deny-heartbeat 0 ==="
# ============================================================================
S2="$TMP/nobeat.txt"
run_once "$PORT" 0E00 3 "$S2" "$KEY1" "0"
ck "0" "$?" "关掉心跳后 run 仍成功"
ck "1" "$(grep -cF '心跳：关（不写 H 行' "$TMP/gw.$PORT.log")" "横幅说明心跳已关"
ck "0" "$(count_tag "$S2" H)" "文件里 0 条心跳"
ck "3" "$(count_tag "$S2" S)" "挡回行仍 3 条"
ck "1" "$(count_tag "$S2" Z)" "收尾行仍在（Z 与 H 是两条独立证据）"
"$DN" --stream "$S2" --key "$KEY1" --heartbeat-interval 0 > "$TMP/s2.log" 2>&1
ck "0" "$?" "关心跳的账照样验得过"
ck "1" "$(grep -cF '心跳：关（这一趟没写 H 行' "$TMP/s2.log")" "读账也说明「心跳关」"
ck "1" "$(grep -cF '收尾：正常' "$TMP/s2.log")" "收尾仍判「正常」"

# ============================================================================
echo "=== 段六：边界 ==="
# ============================================================================
"$GW" --iface vcan0 --port "$PORT" --seconds 1 --route 0x0006:18DA00F1:18DAF100 \
    --deny-stream "$TMP/x.txt" --deny-sign-key "$KEY1" --deny-heartbeat 9999 > "$TMP/b1.log" 2>&1
ck "2" "$?" "--deny-heartbeat 9999（越界）→ 网关退 2"
ck "1" "$(grep -cF '要 0..3600 的秒数' "$TMP/b1.log")" "并说明合法范围"

"$GW" --iface vcan0 --port "$PORT" --seconds 1 --route 0x0006:18DA00F1:18DAF100 \
    --deny-stream "$TMP/x.txt" --deny-sign-key "$KEY1" --deny-heartbeat abc > "$TMP/b2.log" 2>&1
ck "2" "$?" "--deny-heartbeat abc（不是数字）→ 网关退 2"

"$DN" --stream "$S1" --key "$KEY2" > "$TMP/wrongkey.log" 2>&1
ck "1" "$?" "错的 key → 退 1（H/Z 的 MAC 也算在验签范围内）"

clean_state
echo ""
echo "通过 $PASS 项，失败 $FAIL 项"
[ "$FAIL" -eq 0 ] || exit 1

#!/usr/bin/env bash
# ============================================================================
# m38_e2e.sh —— M38 端到端：账的信封（把「Z 被删」变成可判定）
#
# 段一  网关带 --deny-envelope 跑一次：账有 Z、信封 1 行 116 字符、total 与账行数一致
# 段二  正常核信封：三项（行数 / 末尾 MAC / 全文摘要）逐项对上
# 段三  七种改法：删 Z（行数少）/ 删 Z 补一条 H（行数追平、末尾换人）/
#       改行尾换行（行 MAC 全过但摘要变）/ 改信封 total（信封 MAC 不符）/
#       拿另一趟的信封来配（三项全不符）/ 换 key（信封 MAC 不符）/ 信封截断
# 段四  kill -9：账没收尾 → 网关不写信封（没有「应有的样子」可言）
# 段五  边界：信封缺 --deny-stream / 缺 --deny-sign-key 各自退 2
#
# 用法：bash tools/m38_e2e.sh [port] [port2]
# ============================================================================
set -u
PORT="${1:-13520}"
PORT2="${2:-13521}"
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

# $2 账路径 / $3 信封路径 / $4 密钥 / $5 心跳（0 = 关）
gw_args() {
    local port="$1" stream="$2" env="$3" sign="$4" beat="$5"
    ARGS=(--iface vcan0 --port "$port" --seconds 9
        --route 0x0006:18DA00F1:18DAF100:网关ECU --power-mode 1
        --enforce-ops --grant 0E00:read --grant 0E01:write --default-grant read
        --did-guard --did-default guarded --did F1B0:secret
        --deny-stream "$stream" --deny-sign-key "$sign")
    if [ -n "$env" ]; then ARGS+=(--deny-envelope "$env"); fi
    if [ -n "$beat" ]; then ARGS+=(--deny-heartbeat "$beat"); fi
}

run_once() {
    local port="$1" sa="$2" times="$3" stream="$4" env="$5" sign="$6" beat="$7"
    clean_state
    start_ecu "$port"
    gw_args "$port" "$stream" "$env" "$sign" "$beat"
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
echo "=== 段一：信封的产生（账要有 Z，信封才成立） ==="
# ============================================================================
S1="$TMP/s1.txt"
E1="$TMP/e1.txt"
run_once "$PORT" 0E00 6 "$S1" "$E1" "$KEY1" 0
ck "0" "$?" "run1：撞 6 次全中"
ck "6" "$(sed -n 's/^HIT_33=//p' "$TMP/hit.0E00.$PORT.log")" "撞中 6 次"
ck "1" "$(grep -c '^Z ' "$S1")" "账有收尾行 Z"
ck "1" "$(wc -l < "$E1")" "信封正好 1 行"
ck "116" "$(awk 'NR==1{print length($0)}' "$E1")" "信封正好 116 字符"
ck "1" "$(awk 'NR==1 && substr($0,1,2)=="E "{print 1}' "$E1")" "信封首两个字符是「E 」"
ck "1" "$(grep -cF '信封：写' "$TMP/gw.$PORT.log")" "横幅说明信封写在哪"
ck "1" "$(grep -cF '信封：已写' "$TMP/gw.$PORT.log")" "退账说清「信封已写」"
# 信封里的 total（列 3..8，十进制）应等于账的行数
ck "$(wc -l < "$S1")" "$(awk 'NR==1{print substr($0,4,6)+0}' "$E1")" "信封的 total 等于账的总行数"

# ============================================================================
echo "=== 段二：正常核信封（三项逐一对上） ==="
# ============================================================================
"$DN" --stream "$S1" --envelope "$E1" --key "$KEY1" > "$TMP/v1.log" 2>&1
ck "0" "$?" "账 + 信封 + 对 key → 退 0"
ck "1" "$(grep -cF '信封：对上了' "$TMP/v1.log")" "报「信封：对上了」"
ck "1" "$(grep -cF '收尾：正常' "$TMP/v1.log")" "收尾仍判「正常」"
ck "1" "$(grep -cE '信封记 [0-9]+ 行' "$TMP/v1.log")" "输出里带着信封记的行数"
ck "1" "$(grep -cF '签名：通过' "$TMP/v1.log")" "账的每行 MAC 仍然通过"

# ============================================================================
echo "=== 段三：七种改法被逐个抓住 ==="
# ============================================================================
# 1) 删掉账里的 Z —— 信封说 19 行，账里只有 18 行（M38 的核心收益）
grep -v '^Z ' "$S1" > "$TMP/noz.txt"
"$DN" --stream "$TMP/noz.txt" --envelope "$E1" --key "$KEY1" > "$TMP/noz.log" 2>&1
ck "1" "$?" "删 Z → 退 1（信封把它抓住了）"
ck "1" "$(grep -cF '对不上' "$TMP/noz.log")" "报「对不上」"
ck "1" "$(grep -cF '少了 1 行' "$TMP/noz.log")" "并说清少了 1 行"

# 2) 删 Z 之后再补一条（想用"行数追平"混过去）—— 伪造的行连第一道（行 MAC）都过不去
python3 - "$S1" "$TMP/swapz.txt" <<'PYEOF' 2>/dev/null
import sys
src, dst = sys.argv[1], sys.argv[2]
lines = [l for l in open(src, encoding='utf-8').read().splitlines() if l]
zline = [l for l in lines if l.startswith('Z ')]
lines = [l for l in lines if not l.startswith('Z ')]
n = len(lines)      # 正文行数（含头行）→ 补的这一条就是第 n 条
lines.append('Z %06d 00000000 %06d %s' % (n, n, '0' * 32))   # 伪造：MAC 全 0
open(dst, 'w', encoding='utf-8').write('\n'.join(lines) + '\n')
PYEOF
"$DN" --stream "$TMP/swapz.txt" --envelope "$E1" --key "$KEY1" > "$TMP/swapz.log" 2>&1
ck "1" "$?" "删 Z 后补一条伪造的 Z（行数追平）→ 退 1"
ck "1" "$(grep -cF 'MAC 不符' "$TMP/swapz.log")" "伪造的行先撞「MAC 不符」（连第一道都过不去）"

# 3) 只改行尾换行风格（\r 加在行尾）—— 行 MAC 全过、序号连续，只有「全文摘要」变
python3 - "$S1" "$TMP/crlf.txt" <<'PYEOF' 2>/dev/null
import sys
src, dst = sys.argv[1], sys.argv[2]
data = open(src, 'rb').read()
# 给第 3 行行尾补一个 \r：MAC 只覆盖行前缀，所以行 MAC 不动；摘要按字节算，一定变。
lines = data.split(b'\n')
lines[2] = lines[2] + b'\r'
open(dst, 'wb').write(b'\n'.join(lines))
PYEOF
"$DN" --stream "$TMP/crlf.txt" --envelope "$E1" --key "$KEY1" > "$TMP/crlf.log" 2>&1
ck "1" "$?" "只改行尾换行 → 退 1"
ck "1" "$(grep -cF '摘要对不上' "$TMP/crlf.log")" "报「摘要对不上」（行 MAC 全过，摘要才是那道闸）"

# 4) 改信封的 total 一位 → 信封自己的 MAC 不符
python3 - "$E1" "$TMP/badE.txt" <<'PYEOF' 2>/dev/null
import sys
src, dst = sys.argv[1], sys.argv[2]
s = open(src, encoding='utf-8').read().rstrip('\n')
s = s[:3] + '9' + s[4:]      # total 首位改成 9
open(dst, 'w', encoding='utf-8').write(s + '\n')
PYEOF
"$DN" --stream "$S1" --envelope "$TMP/badE.txt" --key "$KEY1" > "$TMP/badE.log" 2>&1
ck "1" "$?" "改信封 total → 退 1"
ck "1" "$(grep -cF '信封的 MAC 不符' "$TMP/badE.log")" "报「信封的 MAC 不符」"

# 5) 拿另一趟的信封来配这一趟的账（行数/MAC/摘要都不对）
S2="$TMP/s2.txt"
E2="$TMP/e2.txt"
run_once "$PORT" 0E00 3 "$S2" "$E2" "$KEY1" 0
ck "0" "$?" "run2（另一趟，撞 3 次）"
"$DN" --stream "$S1" --envelope "$E2" --key "$KEY1" > "$TMP/mix.log" 2>&1
ck "1" "$?" "拿另一趟的信封配这一趟的账 → 退 1"

# 6) 换 key 验信封
"$DN" --stream "$S1" --envelope "$E1" --key "$KEY2" > "$TMP/wrongkey.log" 2>&1
ck "1" "$?" "错的 key → 退 1（信封也在验签范围内）"

# 7) 信封被截断
python3 - "$E1" "$TMP/tr.txt" <<'PYEOF' 2>/dev/null
import sys
src, dst = sys.argv[1], sys.argv[2]
s = open(src, encoding='utf-8').read().rstrip('\n')
open(dst, 'w', encoding='utf-8').write(s[:-10] + '\n')
PYEOF
"$DN" --stream "$S1" --envelope "$TMP/tr.txt" --key "$KEY1" > "$TMP/tr.log" 2>&1
ck "1" "$?" "信封被截断 → 退 1"
ck "1" "$(grep -cF '长度不对' "$TMP/tr.log")" "报「长度不对」（定长不容忍）"

# ============================================================================
echo "=== 段四：kill -9 —— 账没收尾，就不该有信封 ==="
# ============================================================================
clean_state
start_ecu "$PORT2"
gw_args "$PORT2" "$TMP/kill.txt" "$TMP/kill.env" "$KEY1" 0
$STD "$GW" "${ARGS[@]}" > "$TMP/gw.kill.log" 2>&1 &
GWK=$!
sleep 1.0
$PY "$HERE/m34_check.py" "$PORT2" 0E00 4 > "$TMP/hit.kill.log" 2>&1
ck "4" "$(sed -n 's/^HIT_33=//p' "$TMP/hit.kill.log")" "撞中 4 次"
kill -9 "$GWK" 2>/dev/null
wait "$GWK" 2>/dev/null
sleep 0.6
ck "0" "$([ -f "$TMP/kill.env" ] && echo 1 || echo 0)" "没有信封文件（进程没走到收尾）"
ck "0" "$(grep -c '^Z ' "$TMP/kill.txt")" "账里也没有 Z（进程没走到收尾，自然两头都空）"
"$DN" --stream "$TMP/kill.txt" --key "$KEY1" > "$TMP/kill.log" 2>&1
ck "0" "$?" "被 kill -9 的账仍然读得通"
ck "1" "$(grep -cF '信封：没给' "$TMP/kill.log")" "不带信封读时，明说「没给」而不是假装验过"
clean_state

# ============================================================================
echo "=== 段五：边界 ==="
# ============================================================================
"$GW" --iface vcan0 --port "$PORT" --seconds 1 --route 0x0006:18DA00F1:18DAF100 \
    --deny-sign-key "$KEY1" --deny-envelope "$TMP/x.env" > "$TMP/b1.log" 2>&1
ck "2" "$?" "只给 --deny-envelope 不给 --deny-stream → 退 2"
ck "1" "$(grep -cF '必须配 --deny-stream' "$TMP/b1.log")" "并说明为什么（没有账就没有信封）"

"$GW" --iface vcan0 --port "$PORT" --seconds 1 --route 0x0006:18DA00F1:18DAF100 \
    --deny-stream "$TMP/x.txt" --deny-envelope "$TMP/x.env" > "$TMP/b2.log" 2>&1
ck "2" "$?" "给了账与信封但不给密钥 → 退 2"
grep -qF '必须配 --deny-sign-key' "$TMP/b2.log"; ck "0" "$?" "并说明为什么（不签名等于写在便利贴上）"

"$DN" --stream "$S1" --envelope "$TMP/nothere.env" --key "$KEY1" > "$TMP/b3.log" 2>&1
ck "1" "$?" "信封文件不存在 → 退 1"
ck "1" "$(grep -cF '信封读不出来' "$TMP/b3.log")" "报「信封读不出来」"

clean_state
echo ""
echo "通过 $PASS 项，失败 $FAIL 项"
[ "$FAIL" -eq 0 ] || exit 1

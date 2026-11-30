#!/usr/bin/env bash
# ============================================================================
# m44_e2e.sh —— M44：车队便条（哪台车比上次脏了）
#
# 八段，全程只跑一趟真车（其余靠"造一份上周的便条"）：
#   1 第一趟：没有便条 → 全说，并把便条写出来
#   2 一模一样的第二趟 → 整体沉默（心跳还在便条的秒里）
#   3 只有数字变 → 只报摘要（不重播逐台清单）
#   4 某台车的层状态变了 → 全说
#   5 新车出现 → 单独报「第一次出现」
#   6 车从清单里消失 → 单独报「这次清单里没有了」
#   7 便条坏了 → 全说，但不影响退出码
#   8 --watch 2：第一趟全说、第二趟沉默，SIGTERM 干净退 0
#
# 用法：bash tools/m44_e2e.sh [端口，默认 13538]
# ============================================================================
set -u
PORT="${1:-13538}"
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

# 造车队清单：参数是若干「T 行内容」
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

# 造车队便条：参数是若干「C 行内容」（"名字 秒 状态 账条 账次 流行 流挡 心跳 锚"）
mkbase() {
    local out="$1"; shift
    local canon="FLEETCHECK 1"
    local r
    for r in "$@"; do canon="$canon
C $r"; done
    local sum
    sum=$(printf '%s\n' "$canon" | sha256sum | cut -c1-16)
    printf '%s\nSUM %s\n' "$canon" "$sum" > "$out"
}

# 从一份真便条里把某台车的 C 行内容取出来（去掉 "C "）
carline() { sed -n "s/^C ${2} /${2} /p" "$1"; }

# ---- 跑一趟真车（一次就够：三台车共用这同一份材料）----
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
B="$TMP/base.txt"

# ============================================================================
echo "=== 段一：第一趟没有便条 → 全说，并把便条写出来 ==="
# ============================================================================
"$CK" --fleet "$F3" --key "$KEY1" --baseline "$TMP/no_such.txt" --save "$B" > "$TMP/1.out" 2>&1
ck "0" "$?" "三台车全通过 → 退 0"
ck "1" "$(grep -cF '=== 车队巡检：3 台车 ===' "$TMP/1.out")" "全说：逐台清单照打"
ck "1" "$(grep -cF '没有上次的车队便条' "$TMP/1.out")" "说清「没有上次的便条可比」"
ck "1" "$(grep -cF '车队便条：已写' "$TMP/1.out")" "便条确实写出去了"
ck "1" "$(head -1 "$B" | grep -cF 'FLEETCHECK 1')" "便条头一行是 FLEETCHECK 1"
ck "3" "$(grep -c '^C ' "$B")" "便条里三台车各一行"

# ============================================================================
echo "=== 段二：一模一样的第二趟 → 整体沉默 ==="
# ============================================================================
cp "$B" "$B.1st"
sleep 1.2   # 秒是秒级的：隔开一秒，"心跳"才有得比
"$CK" --fleet "$F3" --key "$KEY1" --baseline "$B" --save "$B" --quiet > "$TMP/2.out" 2> "$TMP/2.err"
ck "0" "$?" "沉默也是 0（退出码只看这次的车队）"
ck "0" "$(wc -l < "$TMP/2.out" | tr -d ' ')" "★ stdout 一行都没有（整队都没变）"
ck "1" "$(grep -cF '[quiet] 沉默' "$TMP/2.err")" "stderr 记下「沉默」这一档（日志能回答凭什么没报）"
ck "1" "$(grep -cF '每台车都没变' "$TMP/2.err")" "并说清理由：每台车都没变"
ck "1" "$([ "$(sed -n '2p' "$B.1st")" != "$(sed -n '2p' "$B")" ] && echo 1 || echo 0)" \
    "★ 便条的秒变了 = 心跳（沉默不等于没跑）"

# ============================================================================
echo "=== 段三：只有数字变 → 只报摘要，不重播逐台清单 ==="
# ============================================================================
# 造一份"上周的便条"：车A 的流式账行数比这次少 1 → 这次报「多了 1」
A_OLD=$(carline "$B" "车A" | awk '{$6 = sprintf("%06d", $6 - 1); print}')
B_OLD=$(carline "$B" "车B"); C_OLD=$(carline "$B" "车C")
mkbase "$TMP/old3.txt" "$A_OLD" "$B_OLD" "$C_OLD"
"$CK" --fleet "$F3" --key "$KEY1" --baseline "$TMP/old3.txt" --quiet > "$TMP/3.out" 2> "$TMP/3.err"
ck "0" "$?" "只有数字变 → 退 0"
ck "1" "$(grep -cF '只有数字变了' "$TMP/3.out")" "标题就说「只有数字变了」"
ck "1" "$(grep -cF '· 车A：' "$TMP/3.out")" "点名是哪台车"
ck "1" "$(grep -cF '流式账行数' "$TMP/3.out")" "说清是哪一项"
ck "1" "$(grep -cF '多了 1' "$TMP/3.out")" "并说清多了多少"
ck "0" "$(grep -cE '^\[[0-9]+/3\]' "$TMP/3.out")" "★ 摘要不重播逐台清单（人只想知道哪里变了）"
ck "0" "$(grep -cF '· 车B' "$TMP/3.out")" "没变的车不出现"

# ============================================================================
echo "=== 段四：某台车的层状态变了 → 全说 ==="
# ============================================================================
# 便条里车B 的信封层写成「不通过」，这次实际是「通过」→ 结论层面变了
B_BAD=$(carline "$B" "车B" | awk '{$3 = substr($3,1,2) "2"; print}')
A_OK=$(carline "$B" "车A"); C_OK=$(carline "$B" "车C")
mkbase "$TMP/old4.txt" "$A_OK" "$B_BAD" "$C_OK"
"$CK" --fleet "$F3" --key "$KEY1" --baseline "$TMP/old4.txt" --quiet > "$TMP/4.out" 2> "$TMP/4.err"
ck "1" "$(grep -cF '=== 车队巡检：3 台车 ===' "$TMP/4.out")" "★ 结论变了 → 全说（逐台清单回来）"
ck "1" "$(grep -cF '· 车B：' "$TMP/4.out")" "点到车B"
ck "1" "$(grep -cF '信封 从「不通过」变成「通过」' "$TMP/4.out")" "说清是哪一层、从什么变成什么"
ck "0" "$(grep -E '^  · ' "$TMP/4.out" | grep -cF '变好')" "★ 只报变化，不写「变好」"
ck "1" "$(grep -cF '[quiet] 全说' "$TMP/4.err")" "stderr 记下这一档是「全说」"

# ============================================================================
echo "=== 段五：新车出现 ==="
# ============================================================================
mkbase "$TMP/old5.txt" "$A_OK" "$B_OLD"
"$CK" --fleet "$F3" --key "$KEY1" --baseline "$TMP/old5.txt" --save "$TMP/b5.txt" --quiet \
    > "$TMP/5.out" 2> "$TMP/5.err"
ck "1" "$(grep -cF '车C：第一次出现' "$TMP/5.out")" "★ 新车单独报「第一次出现」"
ck "1" "$(grep -cF '2 台 → 3 台' "$TMP/5.out")" "并说清从几台变成几台"
ck "1" "$(grep -cF '[quiet] 全说' "$TMP/5.err")" "新车出现算结论层面的变化 → 全说"
ck "3" "$(grep -c '^C ' "$TMP/b5.txt")" "这次的车队便条里已经是三台"

# ============================================================================
echo "=== 段六：车从清单里消失 ==="
# ============================================================================
D_LINE="车D 00001000 000 0001 00000006 000010 000003 000004 01"
mkbase "$TMP/old6.txt" "$A_OK" "$B_OLD" "$C_OK" "$D_LINE"
"$CK" --fleet "$F3" --key "$KEY1" --baseline "$TMP/old6.txt" --quiet > "$TMP/6.out" 2> "$TMP/6.err"
ck "1" "$(grep -cF '车D：这次清单里没有了' "$TMP/6.out")" "★ 消失的车单独报"
ck "1" "$(grep -cF '4 台 → 3 台' "$TMP/6.out")" "并说清台数从几变到几"
ck "1" "$(grep -cF '[quiet] 全说' "$TMP/6.err")" "车消失算结论层面的变化 → 全说"

# ============================================================================
echo "=== 段七：便条坏了 → 全说，但不影响退出码 ==="
# ============================================================================
printf 'garbage\n' > "$TMP/bad.txt"
"$CK" --fleet "$F3" --key "$KEY1" --baseline "$TMP/bad.txt" --quiet > "$TMP/7.out" 2> "$TMP/7.err"
ck "0" "$?" "便条坏了但三台车都通过 → 仍然退 0（它是便条，不是证据）"
ck "1" "$(grep -cF '车队便条读不出来' "$TMP/7.out")" "说清便条读不出来"
ck "1" "$(grep -cF '不影响这次巡检的结论' "$TMP/7.out")" "并说清它不影响结论"
ck "1" "$(grep -cF '=== 车队巡检：3 台车 ===' "$TMP/7.out")" "便条坏了 → 全说"

# ============================================================================
echo "=== 段八：--watch 2 自己循环 ==="
# ============================================================================
W="$TMP/watch.txt"
rm -f "$W"
$STD "$CK" --fleet "$F3" --key "$KEY1" --baseline "$W" --watch 2 > "$TMP/8.out" 2> "$TMP/8.err" &
wp=$!
sleep 1.3
ck "1" "$(grep -cF '每 2 秒跑一次车队' "$TMP/8.err")" "启动就说清间隔与便条位置"
ck "1" "$(grep -cF '沉默不代表没跑' "$TMP/8.err")" "★ 启动行写清「沉默不代表没跑」"
sleep 3.0
ck "1" "$(grep -cF '第 1 趟：全说' "$TMP/8.err")" "第一趟（没有便条）→ 全说"
ck "1" "$(grep -cF '第 2 趟：沉默' "$TMP/8.err")" "★ 第二趟没变化 → 沉默"
kill -TERM "$wp" 2>/dev/null
wait "$wp" 2>/dev/null
ck "0" "$?" "SIGTERM 干净退 0"
ck "1" "$(grep -cF '干净退出' "$TMP/8.err")" "并留下一句干净退出"

# ============================================================================
clean_state
echo "=== 结果：通过 $PASS 项，失败 $FAIL 项 ==="
if [ "${KEEP:-0}" = "1" ]; then
    echo "（临时目录留着：$TMP）"
else
    rm -rf "$TMP"
fi
[ "$FAIL" -eq 0 ] || exit 1

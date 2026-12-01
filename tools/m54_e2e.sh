#!/usr/bin/env bash
# ============================================================================
# m54_e2e.sh —— M54：这份历史里，时钟跳过几次
#
# 四段：
#   1 同段墙钟倒退 → 「第 N 条之前时钟往回 X」，并说清影响
#   2 同段墙钟突进 → 「往前 X」
#   3 老格式（v1）→ 明说判不了，不说「没问题」
#   4 一切正常 → 整段不打（好消息不吵）
#
# 用法：bash tools/m54_e2e.sh [端口，默认 13574]
# ============================================================================
set -u
PORT="${1:-13574}"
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
ckre() {
    local pat="$1" file="$2" what="$3"
    if grep -qE "$pat" "$file"; then PASS=$((PASS + 1)); printf '[ok ] %s\n' "$what"
    else FAIL=$((FAIL + 1)); printf '[FAIL] %s（没匹配到 /%s/）\n' "$what" "$pat"; fi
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
v2line() {
    local seq="$1" sec="$2" wall="$3"; shift 3
    local b="R $(printf '%04d' "$((10#$seq))") $(printf '%08d' "$((10#$sec))") $wall"
    local c
    for c in "$@"; do b="$b $c"; done
    printf '%s %s\n' "$b" "$(printf '%s' "$b" | sha256sum | cut -c1-8)"
}
v1line() {
    local seq="$1" sec="$2"; shift 2
    local b="R $(printf '%04d' "$((10#$seq))") $(printf '%08d' "$((10#$sec))")"
    local c
    for c in "$@"; do b="$b $c"; done
    printf '%s %s\n' "$b" "$(printf '%s' "$b" | sha256sum | cut -c1-8)"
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

# 坏材料：这次也不通过 → 报告一定全说（时钟段只在这一档打）
BAD="$TMP/bad_l.txt"
head -c $(( $(stat -c%s "$LA") - 20 )) "$LA" > "$BAD"
F2="$TMP/f2.txt"
mkfleet "$F2" "车A|$BAD|$SA|$EA"
NOW=$(date +%s)
UPTIME=$(cut -d. -f1 /proc/uptime)

# ============================================================================
echo "=== 段一：墙钟往回退 ==="
# ============================================================================
R1="$TMP/r1.txt"
{
    echo "DOIPRUNS 2"
    v2line 1 $((UPTIME - 600)) $((NOW - 600)) '车A:200'
    v2line 2 $((UPTIME - 540)) $((NOW - 540)) '车A:200'
    v2line 3 $((UPTIME - 480)) $((NOW - 5400)) '车A:200'   # 倒退 1 小时多
    v2line 4 $((UPTIME - 420)) $((NOW - 420)) '车A:200'
} > "$R1"
"$CK" --fleet "$F2" --key "$KEY1" --runs "$R1" > "$TMP/1.out" 2>&1
ck "1" "$?" "跑得动（不通过，退 1）"
ckre '^--- 时钟（5 条里 5 条记了墙钟，跳过 2 次）---$' "$TMP/1.out" \
    "★ 段标题说清跳过几次（造的历史偏了，回到现在又是一跳，一共 2 处）"
ckre '第 3 条之前：.*往回 1 小时' "$TMP/1.out" \
    "★ 说清是哪一条之前、往回多少"
ck "1" "$(grep -qF '「几天前」那类话就差这么多' "$TMP/1.out" && echo 1 || echo 0)" \
    "★ 说清这件事影响什么"
ck "0" "$(grep -qF '这一跳跨在重启上' "$TMP/1.out" && echo 1 || echo 0)" \
    "同段倒退不标「跨重启」"
ckre '第 4 条之前：.*往前 1 小时多一点' "$TMP/1.out" \
    "★ 退回去之后回到现在，也是一跳（照实报）"
ck "1" "$(grep -qF '开机秒不受影响' "$TMP/1.out" && echo 1 || echo 0)" \
    "说清判重启照旧"

# ============================================================================
echo "=== 段二：墙钟往前跳 ==="
# ============================================================================
R2="$TMP/r2.txt"
{
    echo "DOIPRUNS 2"
    v2line 1 $((UPTIME - 600)) $((NOW - 600)) '车A:200'
    v2line 2 $((UPTIME - 540)) $((NOW - 540)) '车A:200'
    v2line 3 $((UPTIME - 480)) $((NOW - 540 + 7200)) '车A:200'   # 往前跳 2 小时
    v2line 4 $((UPTIME - 420)) $((NOW - 540 + 7200 + 60)) '车A:200'
} > "$R2"
"$CK" --fleet "$F2" --key "$KEY1" --runs "$R2" > "$TMP/2.out" 2>&1
ck "1" "$?" "跑得动（不通过，退 1）"
ckre '第 3 条之前：.*往前 2 小时' "$TMP/2.out" \
    "★ 往前跳也认得出（开机秒只走了 60 秒）"
ckre '第 5 条之前：.*往回' "$TMP/2.out" \
    "★ 后来回到现在，也算一跳（照实报）"

# ============================================================================
echo "=== 段三：老格式判不了 ==="
# ============================================================================
R3="$TMP/r3.txt"
{
    echo "DOIPRUNS 1"
    v1line 1 $((UPTIME - 600)) '车A:200'
    v1line 2 $((UPTIME - 540)) '车A:200'
} > "$R3"
"$CK" --fleet "$F2" --key "$KEY1" --runs "$R3" > "$TMP/3.out" 2>&1
ck "1" "$?" "跑得动（不通过，退 1）"
ck "1" "$(grep -qF '这份历史是老格式，没记墙钟' "$TMP/3.out" && echo 1 || echo 0)" \
    "★ 明说判不了"
ck "1" "$(grep -qF '判不了时钟跳没跳' "$TMP/3.out" && echo 1 || echo 0)" \
    "★ 不说「没问题」，说「判不了」"

# ============================================================================
echo "=== 段四：没跳就不打这一段 ==="
# ============================================================================
R4="$TMP/r4.txt"
{
    echo "DOIPRUNS 2"
    v2line 1 $((UPTIME - 600)) $((NOW - 600)) '车A:200'
    v2line 2 $((UPTIME - 540)) $((NOW - 540)) '车A:200'
    v2line 3 $((UPTIME - 480)) $((NOW - 480)) '车A:200'
} > "$R4"
"$CK" --fleet "$F2" --key "$KEY1" --runs "$R4" > "$TMP/4.out" 2>&1
ck "1" "$?" "跑得动（不通过，退 1）"
ck "0" "$(grep -cF -- '--- 时钟' "$TMP/4.out")" "★ 一次都没跳 → 整段不打"
ck "1" "$(grep -qF -- '--- 连着看' "$TMP/4.out" && echo 1 || echo 0)" \
    "别的段照旧在（不是整个报告没了）"

# ============================================================================
clean_state
echo "=== 结果：通过 $PASS 项，失败 $FAIL 项 ==="
if [ "${KEEP:-0}" = "1" ]; then echo "（临时目录留着：$TMP）"; else rm -rf "$TMP"; fi
[ "$FAIL" -eq 0 ] || exit 1

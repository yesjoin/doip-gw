#!/usr/bin/env bash
# ============================================================================
# m52_e2e.sh —— M52：给「一段」挂上时间（稳不稳 / 这几天）
#
# 三段，一趟真车造材料，之后造历史：
#   1 稳不稳：说清第一次坏在多久以前、最近一次在多久以前
#   2 这几天：趋势条后面补一句「这段从 X 到现在」
#   3 跨重启：时间只能说「上一次开机里」，不许算成分钟
#
# 用法：bash tools/m52_e2e.sh [端口，默认 13570]
# ============================================================================
set -u
PORT="${1:-13570}"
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

F1="$TMP/f1.txt"
mkfleet "$F1" "车A|$LA|$SA|$EA"

UPTIME=$(cut -d. -f1 /proc/uptime)

# ============================================================================
echo "=== 段一：稳不稳说清「什么时候抖的」 ==="
# ============================================================================
# 四次巡检：通过 / 不通过 / 通过 / 不通过 —— 不干净分成两段
R1="$TMP/r1.txt"
mkhist "$R1" \
    "$(runline 1 $((UPTIME - 600)) '车A:000')" \
    "$(runline 2 $((UPTIME - 540)) '车A:200')" \
    "$(runline 3 $((UPTIME - 480)) '车A:000')" \
    "$(runline 4 $((UPTIME - 420)) '车A:200')"
"$CK" --fleet "$F1" --key "$KEY1" --runs "$R1" > "$TMP/1.out" 2>&1
ck "0" "$?" "跑得动（材料好，退 0）"
ck "1" "$(grep -qF '· 车A：时好时坏' "$TMP/1.out" && echo 1 || echo 0)" "还是那句「时好时坏」"
ck "1" "$(grep -qE '（第一次在 [0-9]+ 分钟前，最近一次在 [0-9]+ 分钟前）' "$TMP/1.out" && echo 1 || echo 0)" \
    "★ 起止都挂上时间"
ck "1" "$(grep -qE '第一次在 (8|9|10) 分钟前' "$TMP/1.out" && echo 1 || echo 0)" \
    "★ 第一次坏在 10 分钟前（sec 600 秒前）"
ck "1" "$(grep -qF '最近一次在 7 分钟前' "$TMP/1.out" && echo 1 || echo 0)" \
    "★ 最近一次坏在 7 分钟前（sec 420 秒前）"

# ============================================================================
echo "=== 段二：这几天后面补一句「这段是什么时候的」 ==="
# ============================================================================
ck "1" "$(grep -qE '这段从 (8|9|10) 分钟前到现在' "$TMP/1.out" && echo 1 || echo 0)" \
    "★ 趋势条讲的是哪一段时间"
ck "1" "$(grep -qE '· 车A  [▁▃▅█·]+' "$TMP/1.out" && echo 1 || echo 0)" \
    "图还在（时间是补上去的，不替换）"

# ============================================================================
echo "=== 段三：跨重启只能说「上一次开机里」 ==="
# ============================================================================
R2="$TMP/r2.txt"
mkhist "$R2" \
    "$(runline 1 $((UPTIME + 3000)) '车A:000')" \
    "$(runline 2 $((UPTIME + 3600)) '车A:200')" \
    "$(runline 3 $((UPTIME + 4200)) '车A:000')" \
    "$(runline 4 $((UPTIME + 4800)) '车A:200')"
"$CK" --fleet "$F1" --key "$KEY1" --runs "$R2" > "$TMP/2.out" 2>&1
ck "0" "$?" "跑得动（材料好，退 0）"
ck "1" "$(grep -qF '第一次在 上一次开机里' "$TMP/2.out" && echo 1 || echo 0)" \
    "★ 整个窗口都在旧开机里 → 说「上一次开机里」"
ck "1" "$(grep -qF '上一次开机到现在（中间重启过）' "$TMP/2.out" && echo 1 || echo 0)" \
    "★ 趋势条跨重启：说「上一次开机到现在」，并说明中间重启过"
ck "0" "$(grep -qE '（第一次在 [0-9]+ (分钟|小时|天)前' "$TMP/2.out" && echo 1 || echo 0)" \
    "★ 跨重启时不许编一个分钟数"

# ============================================================================
echo "=== 段四：只有一次巡检也不发散 ==="
# ============================================================================
R3="$TMP/r3.txt"
mkhist "$R3" "$(runline 1 $((UPTIME - 30)) '车A:200')"
"$CK" --fleet "$F1" --key "$KEY1" --runs "$R3" > "$TMP/3.out" 2>&1
ck "0" "$?" "跑得动（材料好，退 0）"
ck "0" "$(grep -cF '时好时坏' "$TMP/3.out")" "一次巡检谈不上抖"
ck "0" "$(grep -qE '从 [0-9]+ 分钟前到' "$TMP/3.out" && echo 1 || echo 0)" \
    "★ 一次巡检不许凭空说「从 X 到现在」"

# ============================================================================
clean_state
echo "=== 结果：通过 $PASS 项，失败 $FAIL 项 ==="
if [ "${KEEP:-0}" = "1" ]; then echo "（临时目录留着：$TMP）"; else rm -rf "$TMP"; fi
[ "$FAIL" -eq 0 ] || exit 1

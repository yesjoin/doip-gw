#!/usr/bin/env bash
# ============================================================================
# m55_e2e.sh —— M55：这个「几点」是哪个时区的几点
#
# 五段（都不碰端口：这件事跟 socket 无关，纯命令行）：
#   1 东八区 → 抬头下说「此刻 UTC+8，比 UTC 快 8 小时」
#   2 纽约（12 月是 EST）→ UTC-5、慢 5 小时
#   3 加尔各答 → UTC+5:30，分钟不丢
#   4 老格式历史（v1，没墙钟）→ 不打这一行（没时刻可说，不添噪音）
#   5 没给 --runs → 不打这一行
#
# 用法：bash tools/m55_e2e.sh
# ============================================================================
set -u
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
PORT=13576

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
ckhas() {
    local file="$1" pat="$2" what="$3"
    if grep -qF "$pat" "$file"; then PASS=$((PASS + 1)); printf '[ok ] %s\n' "$what"
    else FAIL=$((FAIL + 1)); printf '[FAIL] %s（没找到「%s」）\n' "$what" "$pat"; fi
}
cknot() {
    local file="$1" pat="$2" what="$3"
    if grep -qF "$pat" "$file"; then FAIL=$((FAIL + 1)); printf '[FAIL] %s（不该有「%s」）\n' "$what" "$pat"
    else PASS=$((PASS + 1)); printf '[ok ] %s\n' "$what"; fi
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
[ -f /usr/share/zoneinfo/Asia/Kolkata ] || die "缺 tzdata（要 Asia/Kolkata）"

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

# 不通过的材料（抬头只在「全说」时打 —— 全说要靠一台不通过的车带出来）
BAD="$TMP/bad_l.txt"
head -c $(( $(stat -c%s "$LA") - 20 )) "$LA" > "$BAD"
F2="$TMP/f2.txt"
mkfleet "$F2" "车A|$BAD|$SA|$EA"
NOW=$(date +%s)
UPTIME=$(cut -d. -f1 /proc/uptime)

# 一份 v2 历史（有墙钟）+ 一份 v1（没有）
R2="$TMP/r2.txt"
{
    echo "DOIPRUNS 2"
    v2line 1 $((UPTIME - 600)) $((NOW - 600)) '车A:200'
    v2line 2 $((UPTIME - 540)) $((NOW - 540)) '车A:200'
} > "$R2"
R1="$TMP/r1.txt"
{
    echo "DOIPRUNS 1"
    v1line 1 $((UPTIME - 600)) '车A:200'
    v1line 2 $((UPTIME - 540)) '车A:200'
} > "$R1"

# 每段用一份新副本（checkup 会往历史里追加，别让上一段污染下一段）
run_tz() {   # $1=TZ  $2=历史源  $3=输出
    local r="$TMP/runs.$$.txt"
    cp "$2" "$r"
    TZ="$1" "$CK" --fleet "$F2" --key "$KEY1" --runs "$r" > "$3" 2>&1
}

# ============================================================================
echo "=== 段一：东八区 ==="
# ============================================================================
run_tz Asia/Shanghai "$R2" "$TMP/1.out"
ck "1" "$?" "跑得动（不通过，退 1）"
ck "1" "$(sed -n '1,4p' "$TMP/1.out" | grep -qF '=== 车队巡检' && echo 1 || echo 0)" \
    "★ 抬头是「车队巡检」"
ck "1" "$(sed -n '2p' "$TMP/1.out" | grep -qF '此刻 UTC+8' && echo 1 || echo 0)" \
    "★ 紧接抬头下一行就说「此刻 UTC+8」（范围划到行：抬头第二行）"
ckhas "$TMP/1.out" "比 UTC 快 8 小时" "顺带说清快多少"
ckhas "$TMP/1.out" "下面所有时刻都是这台机器的本地时间" "说清这行管全篇"
ck "1" "$(grep -cF '此刻 UTC+8' "$TMP/1.out")" "只标一次，不逐条重复（全篇只此一处）"

# ============================================================================
echo "=== 段二：纽约（12 月是 EST，-5）==="
# ============================================================================
run_tz America/New_York "$R2" "$TMP/2.out"
ck "1" "$(sed -n '2p' "$TMP/2.out" | grep -qF '此刻 UTC-5' && echo 1 || echo 0)" \
    "★ 同一个二进制，换了 TZ 就说 UTC-5（不是写死的）"
ckhas "$TMP/2.out" "比 UTC 慢 5 小时" "★ 方向说「慢」，不是「快」"
cknot "$TMP/2.out" "UTC+8" "换了时区就绝不出现 +8"

# ============================================================================
echo "=== 段三：加尔各答（+5:30）==="
# ============================================================================
run_tz Asia/Kolkata "$R2" "$TMP/3.out"
ck "1" "$(sed -n '2p' "$TMP/3.out" | grep -qF '此刻 UTC+5:30' && echo 1 || echo 0)" \
    "★ 半小时时区写成 UTC+5:30（只取整小时就错了）"
ckhas "$TMP/3.out" "比 UTC 快 5 小时 30 分" "★ 30 分钟不丢"

# ============================================================================
echo "=== 段四：老格式历史（没墙钟）==="
# ============================================================================
run_tz Asia/Shanghai "$R1" "$TMP/4.out"
ck "0" "$(grep -cF '下面所有时刻都是这台机器的本地时间' "$TMP/4.out")" \
    "★ 历史里没有时刻可说，就不打这一行（不添噪音）"
ckhas "$TMP/4.out" "=== 车队巡检" "报告照常出"

# ============================================================================
echo "=== 段五：没给 --runs ==="
# ============================================================================
TZ=Asia/Shanghai "$CK" --fleet "$F2" --key "$KEY1" > "$TMP/5.out" 2>&1
ck "0" "$(grep -cF '下面所有时刻都是这台机器的本地时间' "$TMP/5.out")" \
    "★ 不读历史就不标时区（没有时刻可标）"

echo ""
echo "--------------------------------"
if [ "$FAIL" -eq 0 ]; then printf '通过 %d 项，失败 %d 项\n' "$PASS" "$FAIL"; else printf '通过 %d 项，失败 %d 项\n' "$PASS" "$FAIL"; fi
rm -rf "$TMP"
[ "$FAIL" -eq 0 ] || exit 1

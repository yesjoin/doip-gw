#!/usr/bin/env bash
# ============================================================================
# m61_e2e.sh —— M61：这份历史是哪台机器记的（整份一个落款）
#
# M60 的判据（同一次开机里 wall - uptime 恒定）**只在同一台机器上成立**。
# 换一台机器，两边的开机基准本来就没有谁前谁后的约束 ——
# 而在此之前，报告里没有任何地方记过「这份历史是谁记的」。
#
# 这一步让历史头行带 8 位机器指纹（M=），并把 M60 那条判据的前提先验一遍：
#   同一台   → 照 M60 判
#   另一台   → 不判「对不对得上」，改说实话
#   没记     → 照 M60 判，但明说「这条只在同一台机器上才硬」
#
# ★ M62 之后：新建的文件是 v3（指纹落在每一行里），头行不再写 M=。
#   所以这个脚本分两截：
#     段一 / 段二 —— 新建与「同一台接着记」（此刻新文件长什么样）
#     段三 / 段四 —— 显式造一份 v2 老文件，验「整份落款」那三条路还认不认
#   v3 的「混了几台 / 哪条起换的」由 m62_e2e.sh 验。
#
# 四段（端口 13588 只用来造一份真车材料）：
#   1 新建 → 头行 DOIPRUNS 3、行里有指纹（M62 起新建就是这样）
#   2 同一台接着记 → 一个字不吭
#   3 v2 老文件、头行写着另一台（且偏晚 8 小时）→ 说「另一台」、不判
#   4 v2 老文件、没记机器（且偏晚 8 小时）→ 照 M60 判 + 说「没记是哪台」
#
# 用法：bash tools/m61_e2e.sh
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
PORT=13588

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
[ -x "$CK" ] || die "没有 $CK（doip-checkup）"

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

BAD="$TMP/bad_l.txt"
head -c $(( $(stat -c%s "$LA") - 20 )) "$LA" > "$BAD"
F2="$TMP/f2.txt"
canon="FLEET 1
T 车A|$BAD|$SA|$EA"
printf '%s\nSUM %s\n' "$canon" "$(printf '%s\n' "$canon" | sha256sum | cut -c1-16)" > "$F2"

NOW=$(date +%s)
UPTIME=$(cut -d. -f1 /proc/uptime)

v2line() {
    local seq="$1" sec="$2" wall="$3"; shift 3
    local b="R $(printf '%04d' "$((10#$seq))") $(printf '%08d' "$((10#$sec))") $wall"
    local c
    for c in "$@"; do b="$b $c"; done
    printf '%s %s\n' "$b" "$(printf '%s' "$b" | sha256sum | cut -c1-8)"
}

# 造一份 v2 老文件（头行由调用者给：带 M= 或 不带）
mkv2() {   # $1 文件  $2 头行  $3 整体平移秒
    local f="$1" head="$2" drop="$3"
    {
        echo "$head"
        v2line 1 $((UPTIME - 600)) $((NOW - 600 + drop)) '车A:200'
        v2line 2 $((UPTIME - 540)) $((NOW - 540 + drop)) '车A:200'
        v2line 3 $((UPTIME - 480)) $((NOW - 480 + drop)) '车A:200'
    } > "$f"
}

# ============================================================================
echo "=== 段一：新建 → 头行 v3，指纹落在行里（M62 起）==="
# ============================================================================
R1="$TMP/r1.txt"
rm -f "$R1"
TZ=UTC "$CK" --fleet "$F2" --key "$KEY1" --runs "$R1" > "$TMP/1.out" 2>&1
ck "1" "$?" "跑得动（不通过，退 1）"
H1="$(head -1 "$R1")"
[ -n "${DEBUG:-}" ] && { cat "$TMP/1.out"; cat "$R1"; }
ck "1" "$(printf '%s' "$H1" | grep -qE '^DOIPRUNS (3|4)( TZ=-?[0-9]+)?( SIG=[0-9a-f]{32})?$' && echo 1 || echo 0)" \
    "★ 新建是 DOIPRUNS 3（M62 起行里带指纹，头行不再写 M=）"
MYTAG="$(sed -n '2p' "$R1" | awk '{print $5}')"
ck "1" "$(printf '%s' "$MYTAG" | grep -qE '^[0-9a-f]{8}$' && echo 1 || echo 0)" \
    "本机指纹算得出来（在行里：$MYTAG）"
cknot "$TMP/1.out" "另一台机器" "自己刚建的，当然不说「另一台」"

# ============================================================================
echo "=== 段二：同一台机器接着记 → 一个字都不吭 ==="
# ============================================================================
TZ=UTC "$CK" --fleet "$F2" --key "$KEY1" --runs "$R1" > "$TMP/2.out" 2>&1
ck "2" "$(grep -c '^R ' "$R1")" "历史里现在有两条"
cknot "$TMP/2.out" "混了" "★ 同一台 → 不说「混了」"
cknot "$TMP/2.out" "另一台机器" "★ 也不说「另一台」"
cknot "$TMP/2.out" "时间对不对得上" "★ 同机、对得上 → 也不吭声"

# ============================================================================
echo "=== 段三：v2 老文件、头行写着另一台（且整体偏晚 8 小时）==="
# ============================================================================
mkv2 "$TMP/r3.txt" "DOIPRUNS 2 TZ=28800 M=deadbeef" 28800
TZ=UTC "$CK" --fleet "$F2" --key "$KEY1" --runs "$TMP/r3.txt" > "$TMP/3.out" 2>&1
[ -n "${DEBUG:-}" ] && { cat "$TMP/3.out"; cat "$TMP/r3.txt"; }
ckhas "$TMP/3.out" "这份历史是哪台机器记的" "★ 说清这份历史是谁记的（v2 头行的落款）"
ckhas "$TMP/3.out" "是另一台机器记的" "★ 指纹对不上 → 直说是另一台"
ckhas "$TMP/3.out" "本机 $MYTAG" "两边都报出来（它 deadbeef vs 本机 …）"
cknot "$TMP/3.out" "时间对不对得上" "★ 前提不成立 → 不判「对不对得上」"
cknot "$TMP/3.out" "不可能" "★ 也不说「不可能」（跨机器比先后没有意义）"

# ============================================================================
echo "=== 段四：v2 老文件没记机器（且整体偏晚 8 小时）==="
# ============================================================================
mkv2 "$TMP/r4.txt" "DOIPRUNS 2 TZ=28800" 28800
TZ=UTC "$CK" --fleet "$F2" --key "$KEY1" --runs "$TMP/r4.txt" > "$TMP/4.out" 2>&1
ckhas "$TMP/4.out" "时间对不对得上" "★ 没记机器 → 照 M60 判（这是能判的）"
ckhas "$TMP/4.out" "没记是哪台机器记的" "★ 但明说前提没验（只在同一台机器上才硬）"
cknot "$TMP/4.out" "是另一台机器记的" "不知道是哪台，就不能冤枉成「另一台」"

echo ""
echo "--------------------------------"
printf '通过 %d 项，失败 %d 项\n' "$PASS" "$FAIL"
rm -rf "$TMP"
[ "$FAIL" -eq 0 ] || exit 1

#!/usr/bin/env bash
# ============================================================================
# m62_e2e.sh —— M62：每一条都记「是哪台机器记的」（升 v3）
#
# M61 只记了「整份是谁建的」—— 中途换了机器继续追加，看不出来。
# 这是 M61 自己写下的边界。要逐条记，就得在行里多一列：行格式真变了，
# 这才是该升版本的时候（M56 加 TZ、M61 加 M= 都没动行格式，所以都没升）。
#
#   DOIPRUNS 3 TZ=28800
#   R 0001 00000123 1796000000 1a2b3c4d 车A:000 8f3a1c2e
#                                ^^^^^^^^ 这一条是哪台机器记的
#
# 五段（端口 13590 只用来造一份真车材料）：
#   1 新建 → 头行是 DOIPRUNS 3，行里多一列指纹，头行不带 M=
#   2 同一台接着记 → 不说「混了」也不说「另一台」
#   3 前三条别的机器、后三条本机（且整体偏晚 8 小时）
#     → 说「混了两台，第 4 条起换成谁」，并且**仍然**判最后那段「不可能」
#   4 v2 老文件、头行写着别的机器 → 照 M61：说「另一台」、不判
#   5 v2 老文件、没记机器 → 照 M60 判 + 说「没记是哪台」
#
# 用法：bash tools/m62_e2e.sh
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
PORT=13590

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

# v3 行：R 序号 秒 墙钟 机器 车:状态 校验
v3line() {   # $1 seq $2 sec $3 wall $4 tag [cells...]
    local seq="$1" sec="$2" wall="$3" tag="$4"; shift 4
    local b="R $(printf '%04d' "$((10#$seq))") $(printf '%08d' "$((10#$sec))") $wall $tag"
    local c
    for c in "$@"; do b="$b $c"; done
    printf '%s %s\n' "$b" "$(printf '%s' "$b" | sha256sum | cut -c1-8)"
}
# v2 行（老格式）
v2line() {
    local seq="$1" sec="$2" wall="$3"; shift 3
    local b="R $(printf '%04d' "$((10#$seq))") $(printf '%08d' "$((10#$sec))") $wall"
    local c
    for c in "$@"; do b="$b $c"; done
    printf '%s %s\n' "$b" "$(printf '%s' "$b" | sha256sum | cut -c1-8)"
}

mkv3() {   # $1 文件  $2 整体平移秒  $3 前三条的机器  $4 后三条的机器
    local f="$1" drop="$2" ta="$3" tb="$4"
    {
        echo "DOIPRUNS 3 TZ=28800"
        v3line 1 $((UPTIME - 600)) $((NOW - 600 + drop)) "$ta" '车A:200'
        v3line 2 $((UPTIME - 540)) $((NOW - 540 + drop)) "$ta" '车A:200'
        v3line 3 $((UPTIME - 480)) $((NOW - 480 + drop)) "$ta" '车A:200'
        v3line 4 $((UPTIME - 420)) $((NOW - 420 + drop)) "$tb" '车A:200'
        v3line 5 $((UPTIME - 360)) $((NOW - 360 + drop)) "$tb" '车A:200'
        v3line 6 $((UPTIME - 300)) $((NOW - 300 + drop)) "$tb" '车A:200'
    } > "$f"
}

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
echo "=== 段一：新建 → v3，行里带指纹，头行不带 M= ==="
# ============================================================================
R1="$TMP/r1.txt"
rm -f "$R1"
TZ=UTC "$CK" --fleet "$F2" --key "$KEY1" --runs "$R1" > "$TMP/1.out" 2>&1
ck "1" "$?" "跑得动（不通过，退 1）"
H1="$(head -1 "$R1")"
[ -n "${DEBUG:-}" ] && { cat "$TMP/1.out"; cat "$R1"; }
ck "1" "$(printf '%s' "$H1" | grep -qE '^DOIPRUNS (3|4)( TZ=-?[0-9]+)?( SIG=[0-9a-f]{32})?$' && echo 1 || echo 0)" \
    "★ 头行是 DOIPRUNS 3（终于升版本了 —— 行格式真变了）"
cknot "$R1" "M=" "★ 头行不再带 M=（每行都有，头行再写就有两个真相）"
ck "8" "$(sed -n '2p' "$R1" | awk '{print NF}')" \
    "★ 一行 7 段：R / 序号 / 秒 / 墙钟 / 机器 / 车A:状态 / 校验"
MYTAG="$(sed -n '2p' "$R1" | awk '{print $5}')"
ck "1" "$(printf '%s' "$MYTAG" | grep -qE '^[0-9a-f]{8}$' && echo 1 || echo 0)" "本机指纹算出来了（$MYTAG）"

# ============================================================================
echo "=== 段二：同一台接着记 → 一个字不吭 ==="
# ============================================================================
TZ=UTC "$CK" --fleet "$F2" --key "$KEY1" --runs "$R1" > "$TMP/2.out" 2>&1
ck "2" "$(grep -c '^R ' "$R1")" "历史里两条了"
ck "1" "$(sed -n '3p' "$R1" | awk '{print $5}' | grep -cF "$MYTAG")" "第二条也记的是本机"
cknot "$TMP/2.out" "混了" "★ 同一台 → 不说「混了」"
cknot "$TMP/2.out" "另一台机器" "★ 也不说「另一台」"
cknot "$TMP/2.out" "时间对不对得上" "★ 对得上 → 不吭声"

# ============================================================================
echo "=== 段三：前三条别的机器、后三条本机（整体偏晚 8 小时）==="
# ============================================================================
mkv3 "$TMP/r3.txt" 28800 "1a2b3c4d" "$MYTAG"
TZ=UTC "$CK" --fleet "$F2" --key "$KEY1" --runs "$TMP/r3.txt" > "$TMP/3.out" 2>&1
[ -n "${DEBUG:-}" ] && { cat "$TMP/3.out"; cat "$TMP/r3.txt"; }
ckhas "$TMP/3.out" "混了 2 台机器记的" "★ 说清这份历史混了两台"
ckhas "$TMP/3.out" "第 4 条起从 1a2b3c4d 换成了" "★ 指到具体第几条、从谁换成了谁"
ckhas "$TMP/3.out" "时间对不对得上" "★ 换了机器也照判最后那段（这是 v3 的全部意义）"
ckhas "$TMP/3.out" "不可能" "★ 最后那段偏晚 8 小时 → 还是「不可能」"
cknot "$TMP/3.out" "是另一台机器记的" "（不是「整份都是另一台」，是「混了」—— 两句不能混）"

# ============================================================================
echo "=== 段四：v2 老文件、头行写着别的机器 → 照 M61 不判 ==="
# ============================================================================
mkv2 "$TMP/r4.txt" "DOIPRUNS 2 TZ=28800 M=deadbeef" 28800
TZ=UTC "$CK" --fleet "$F2" --key "$KEY1" --runs "$TMP/r4.txt" > "$TMP/4.out" 2>&1
ckhas "$TMP/4.out" "是另一台机器记的" "★ 老文件（v2）走 M61 那条路"
cknot "$TMP/4.out" "时间对不对得上" "★ 整份都是另一台 → 不判"
cknot "$TMP/4.out" "混了" "（老格式没有逐条指纹，不能凭空说「混了」）"

# ============================================================================
echo "=== 段五：v2 老文件、没记机器 → 照 M60 判 + 说「没记」 ==="
# ============================================================================
mkv2 "$TMP/r5.txt" "DOIPRUNS 2 TZ=28800" 28800
TZ=UTC "$CK" --fleet "$F2" --key "$KEY1" --runs "$TMP/r5.txt" > "$TMP/5.out" 2>&1
ckhas "$TMP/5.out" "时间对不对得上" "★ 没记机器 → 照 M60 判"
ckhas "$TMP/5.out" "没记是哪台机器记的" "★ 并明说前提没验"
cknot "$TMP/5.out" "是另一台机器记的" "不知道是哪台，不冤枉成「另一台」"

echo ""
echo "--------------------------------"
printf '通过 %d 项，失败 %d 项\n' "$PASS" "$FAIL"
rm -rf "$TMP"
[ "$FAIL" -eq 0 ] || exit 1

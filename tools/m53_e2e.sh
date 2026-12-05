#!/usr/bin/env bash
# ============================================================================
# m53_e2e.sh —— M53：历史带墙钟（到底是几点）
#
# 四段：
#   1 新历史文件 → 写 v2 头，行里多一列墙钟
#   2 跨重启但历史带墙钟 → 说「3 天前变的（11 月 28 日 14:20）」，不再只能说「重启前 N 分钟」
#   3 老文件（v1）→ 照旧按 v1 追加，不偷偷升级格式，也不说几点
#   4 老文件 + 跨重启 → 退回 M51 的说法（重启前 N 分钟变的）
#
# 用法：bash tools/m53_e2e.sh [端口，默认 13572]
# ============================================================================
set -u
PORT="${1:-13572}"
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

ckre() {   # 断言输出里有匹配的行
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

# v1 行：R 序号 秒 名字:状态 ... 8hex
v1line() {
    local seq="$1" sec="$2"; shift 2
    local b="R $(printf '%04d' "$((10#$seq))") $(printf '%08d' "$((10#$sec))")"
    local c
    for c in "$@"; do b="$b $c"; done
    printf '%s %s\n' "$b" "$(printf '%s' "$b" | sha256sum | cut -c1-8)"
}

# v2 行（M53）：R 序号 秒 墙钟 名字:状态 ... 8hex
v2line() {
    local seq="$1" sec="$2" wall="$3"; shift 3
    local b="R $(printf '%04d' "$((10#$seq))") $(printf '%08d' "$((10#$sec))") $wall"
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

F1="$TMP/f1.txt"
mkfleet "$F1" "车A|$LA|$SA|$EA"
# 坏材料（账尾截掉 20 字节）—— 段二、段四需要「这次也不通过」，
# 变化点才留得住放在历史里（这次若是通过，变化点就是这次，「刚刚变的」验不出跨重启）
BAD="$TMP/bad_l.txt"
head -c $(( $(stat -c%s "$LA") - 20 )) "$LA" > "$BAD"
F2="$TMP/f2.txt"
mkfleet "$F2" "车A|$BAD|$SA|$EA"
NOW=$(date +%s)
UPTIME=$(cut -d. -f1 /proc/uptime)

# ============================================================================
echo "=== 段一：新文件写 v2（多一列墙钟）==="
# ============================================================================
R1="$TMP/r1.txt"
"$CK" --fleet "$F1" --key "$KEY1" --runs "$R1" > "$TMP/1.out" 2>&1
ck "0" "$?" "跑得动"
ck "1" "$(head -1 "$R1" | grep -qE '^DOIPRUNS [234]( TZ=-?[0-9]+)?( M=[0-9a-f]{8})?( SIG=[0-9a-f]{32})?$' && echo 1 || echo 0)" \
    "★ 新文件头行是 DOIPRUNS 2/3/4（M56 带 TZ=；M61 的 v2 还带 M=；M62 起是 v3；M77 起新建是 v4）"
ck "1" "$(tail -1 "$R1" | awk '{print NF}' | grep -qE '^[678]$' && echo 1 || echo 0)" \
    "★ 行里有 6 段（v2）/ 7 段（v3）/ 8 段（v4 再多一列 AN=）：R/序号/秒/墙钟/[机器]/[AN=]/车A:状态/校验"
ck "1" "$(awk 'NR==2 {exit !($4 > 1000000000 && $4 < 4000000000)}' "$R1" && echo 1 || echo 0)" \
    "★ 第四段是 10 位墙钟"
ck "1" "$(awk 'NR==2 {d=$4-'"$NOW"'; exit !(d>-3600 && d<3600)}' "$R1" && echo 1 || echo 0)" \
    "墙钟就是现在（±1 小时）"

# ============================================================================
echo "=== 段二：跨重启但有墙钟 → 说「几天前」还能说「几点」 ==="
# ============================================================================
R2="$TMP/r2.txt"
{
    echo "DOIPRUNS 2"
    v2line 1 $((UPTIME + 3000)) $((NOW - 266400)) '车A:000'
    v2line 2 $((UPTIME + 3600)) $((NOW - 262800)) '车A:200'
    v2line 3 $((UPTIME + 4200)) $((NOW - 259200)) '车A:200'
    v2line 4 $((UPTIME + 4800)) $((NOW - 255600)) '车A:200'
} > "$R2"
"$CK" --fleet "$F2" --key "$KEY1" --runs "$R2" > "$TMP/2.out" 2>&1
ck "1" "$?" "跑得动（这次也不通过，退 1）"
ck "1" "$(grep -qF '这份历史（5 次巡检，跨 1 次重启）' "$TMP/2.out" && echo 1 || echo 0)" \
    "断崖照旧被认出来（这次追加的那条秒更小）"
ckre '连续 4 次不通过 —— 3 天前变的' "$TMP/2.out" \
    "★ 跨重启也算出真实间隔（3 天前）"
ckre '（[0-9]+ 月 [0-9]+ 日 [0-9]{2}:[0-9]{2}，那之后重启过 1 次）' "$TMP/2.out" \
    "★ 括号里给绝对时刻 + 重启次数"
ck "0" "$(grep -qE '重启前 [0-9]+ 分钟变的' "$TMP/2.out" && echo 1 || echo 0)" \
    "★ 有墙钟就不再退回「重启前 N 分钟」"

# ============================================================================
echo "=== 段三：老文件 v1 不偷偷升级 ==="
# ============================================================================
R3="$TMP/r3.txt"
{
    echo "DOIPRUNS 1"
    v1line 1 $((UPTIME - 600)) '车A:000'
    v1line 2 $((UPTIME - 540)) '车A:200'
} > "$R3"
"$CK" --fleet "$F1" --key "$KEY1" --runs "$R3" > "$TMP/3.out" 2>&1
ck "0" "$?" "跑得动"
ck "1" "$(head -1 "$R3" | grep -qxF 'DOIPRUNS 1' && echo 1 || echo 0)" \
    "★ 头行还是 DOIPRUNS 1（格式不偷偷升）"
ck "5" "$(tail -1 "$R3" | awk '{print NF}')" \
    "★ 新追加的那行也是 v1（5 段，没有墙钟）"
ck "0" "$(grep -qE '[0-9]+ 月 [0-9]+ 日 [0-9]{2}:[0-9]{2}' "$TMP/3.out" && echo 1 || echo 0)" \
    "★ 没有墙钟就一个字都不提「几点」"

# ============================================================================
echo "=== 段四：老文件 + 跨重启 → 退回 M51 的说法 ==="
# ============================================================================
R4="$TMP/r4.txt"
{
    echo "DOIPRUNS 1"
    v1line 1 $((UPTIME + 3000)) '车A:000'
    v1line 2 $((UPTIME + 3600)) '车A:200'
    v1line 3 $((UPTIME + 4200)) '车A:200'
    v1line 4 $((UPTIME + 4800)) '车A:200'
} > "$R4"
"$CK" --fleet "$F2" --key "$KEY1" --runs "$R4" > "$TMP/4.out" 2>&1
ck "1" "$?" "跑得动（这次也不通过，退 1）"
ck "1" "$(grep -qE '重启前 [0-9]+ 分钟变的|重启前那一趟变的' "$TMP/4.out" && echo 1 || echo 0)" \
    "★ 没墙钟就老实说「重启前 N 分钟」"
ck "1" "$(grep -qF '那之后重启过 1 次' "$TMP/4.out" && echo 1 || echo 0)" \
    "重启次数照说"

# ============================================================================
clean_state
echo "=== 结果：通过 $PASS 项，失败 $FAIL 项 ==="
if [ "${KEEP:-0}" = "1" ]; then echo "（临时目录留着：$TMP）"; else rm -rf "$TMP"; fi
[ "$FAIL" -eq 0 ] || exit 1

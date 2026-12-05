#!/usr/bin/env bash
# ============================================================================
# m67_e2e.sh —— M67：滚出去的次数，还数得回来
#
# M66 学会了「满了就挪」。但最旧那一级（.3）迟早被删 —— 那一刻，
# 那些巡检次数从文件里彻底消失，「一共看过几次」就没人知道了。
#
# M67 在头行记一笔：DOIPRUNS 3 TZ=… DROPPED=<n>
#   DROPPED = 已经滚出去、不再在链上的次数，只在 .maxArch 被删时累加。
#   缺失不等于 0：没这个字段时只能说「手上还有几次」，不能说「一共」。
#
# 六段（端口 13600 只用来造一份真材料）：
#   1 头行写坏 → 说清（写坏了 / 写了两遍），不猜
#   2 滚一次（没删到 .3）→ 头行 DROPPED=0，报告仍是「历史 N 次巡检」
#   3 滚到 .3 被删 → DROPPED 累加被删那份的条数，报告「一共 N 次，其中 K 次滚出去」
#   4 老文件（有归档、头行没 DROPPED）→ 只说「手上 N 次」，不许说「一共」
#   5 --runs-keep 0 → 不写 DROPPED
#   6 头行手改 DROPPED=1000 → 一共 = 链上 + 1000（信头行，且数字对得上）
#
# 用法：bash tools/m67_e2e.sh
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
PORT=13600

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

# v3 行：R 序号4 秒8 墙钟 指纹 cells... 校验8
v3line() {   # $1 seq $2 sec $3 wall $4 tag [cells...]
    local seq="$1" sec="$2" wall="$3" tag="$4"; shift 4
    local b="R $(printf '%04d' "$((10#$seq))") $(printf '%08d' "$((10#$sec))") $wall $tag"
    local c
    for c in "$@"; do b="$b $c"; done
    printf '%s %s\n' "$b" "$(printf '%s' "$b" | sha256sum | cut -c1-8)"
}

NOW=$(date +%s)
UPTIME=$(cut -d. -f1 /proc/uptime)
TAGA=11112222

# 造一份历史：$1 文件  $2 头行  $3... 一串序号
mkhist() {
    local f="$1" head="$2"; shift 2
    local i=0
    {
        printf '%s\n' "$head"
        for s in "$@"; do
            i=$((i + 1))
            v3line "$s" $((UPTIME - 600 + i * 60)) $((NOW - 600 + i * 60)) "$TAGA" '车A:200'
        done
    } > "$f"
}

# 报告里「一共 N 次」的 N
grand_of() { grep -o '一共 [0-9]* 次' "$1" | head -1 | grep -o '[0-9]*'; }

echo "=== 环境 ==="
[ -d /sys/class/net/vcan0 ] || { echo "[FAIL] vcan0 不存在"; exit 1; }
die() { echo "[FAIL] $1"; clean_state; exit 1; }
[ -x "$CK" ] || die "没有 $CK（doip-checkup）"

echo "=== 造材料（一趟真车，当「一层」）==="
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

# ============================================================================
echo "=== 段一：头行写坏 → 说清是坏了，不猜 ==="
# ============================================================================
R1="$TMP/r1.txt"; mkhist "$R1" "DOIPRUNS 3 DROPPED=abc" 1 2
$CK --fleet "$F2" --key "$KEY1" --runs "$R1" > "$TMP/1a.out" 2>&1
ck "1" "$?" "读不了 → 退 1（不假装没这行）"
ckhas "$TMP/1a.out" "DROPPED= 写坏了" "★ 说清是 DROPPED= 写坏了"

R1b="$TMP/r1b.txt"; mkhist "$R1b" "DOIPRUNS 3 DROPPED=1 DROPPED=2" 1 2
$CK --fleet "$F2" --key "$KEY1" --runs "$R1b" > "$TMP/1b.out" 2>&1
ckhas "$TMP/1b.out" "写了两遍" "★ 写了两遍也说出来（两个真相会打架）"

# ============================================================================
echo "=== 段二：滚一次（还没删到 .3）→ 头行记 DROPPED=0，报告不多说 ==="
# ============================================================================
R2="$TMP/r2.txt"; mkhist "$R2" "DOIPRUNS 3 TZ=28800" 1 2 3 4
$CK --fleet "$F2" --key "$KEY1" --runs "$R2" --runs-keep 2 > "$TMP/2.out" 2>&1
ck "1" "$(grep -cE '^DOIPRUNS 3 TZ=28800 DROPPED=0( SIG=[0-9a-f]{32})?$' "$R2")" "★ 滚过一次，头行就记上 DROPPED=0"
ck "4" "$(grep -c '^R ' "$R2.1")" ".1 收走 4 条"
ckhas "$TMP/2.out" "历史 5 次巡检" "★ 一次都没丢 → 还是「历史 5 次巡检」，不说「一共」"
cknot "$TMP/2.out" "滚出去" "★ 没丢东西就不许提「滚出去」"

# ============================================================================
echo "=== 段三：滚到 .3 被删 → DROPPED 累加被删那份的条数 ==="
# ============================================================================
# 链上：.3(3 条 12,13,14) .2(2 条 15,16) .1(2 条 17,18) 主(4 条 21..24)，本次写第 25 条
# roll 之后：.3 = 原 .2(2)、.2 = 原 .1(2)、.1 = 4 条、主 = 1 条；原 .3 的 3 条退出 → DROPPED=3
# 一共应该是 3+2+2+4+1 = 12
R3="$TMP/r3.txt"
mkhist "$R3"      "DOIPRUNS 3 TZ=28800" 21 22 23 24
mkhist "$R3.1"    "DOIPRUNS 3 TZ=28800" 17 18
mkhist "$R3.2"    "DOIPRUNS 3 TZ=28800" 15 16
mkhist "$R3.3"    "DOIPRUNS 3 TZ=28800" 12 13 14
$CK --fleet "$F2" --key "$KEY1" --runs "$R3" --runs-keep 2 > "$TMP/3.out" 2>&1
ck "1" "$(grep -cE '^DOIPRUNS 3 TZ=28800 DROPPED=3( SIG=[0-9a-f]{32})?$' "$R3")" "★ 头行 = DROPPED=3（原 .3 那 3 条）"
ck "2" "$(grep -c '^R ' "$R3.3")" "原 .2 那 2 条进了 .3"
ck "12" "$(grand_of "$TMP/3.out")" "★ 一共 12 次 = 链上 9 + 滚出去 3"
ckhas "$TMP/3.out" "其中 3 次已经滚出去" "★ 说清滚出去几次，不是含糊一句「一共」"
ckhas "$TMP/3.out" "不在文件里" "★ 并说清它们已经不在了（不是坏了）"

# ============================================================================
echo "=== 段四：老文件（有归档、头行没 DROPPED）→ 只说「手上」，不许说「一共」 ==="
# ============================================================================
R4="$TMP/r4.txt"
mkhist "$R4"   "DOIPRUNS 3 TZ=28800" 8 9 10
mkhist "$R4.1" "DOIPRUNS 3 TZ=28800" 6 7
$CK --fleet "$F2" --key "$KEY1" --runs "$R4" --runs-keep 100 > "$TMP/4.out" 2>&1
ckhas "$TMP/4.out" "手上 6 次巡检" "★ 只说手上还有 6 次（5 条历史 + 这次）"
ckhas "$TMP/4.out" "更早滚出去多少，这份历史没记" "★ 明说不知道 —— 缺失不等于 0"
cknot "$TMP/4.out" "一共" "★ 不知道就不许说「一共」"

# ============================================================================
echo "=== 段五：--runs-keep 0 → 不归档，也不写 DROPPED ==="
# ============================================================================
R5="$TMP/r5.txt"; mkhist "$R5" "DOIPRUNS 3 TZ=28800" 1 2 3
$CK --fleet "$F2" --key "$KEY1" --runs "$R5" --runs-keep 0 > "$TMP/5.out" 2>&1
ck "0" "$(grep -c 'DROPPED' "$R5")" "★ 不归档 → 头行一个字都不多"
ck "4" "$(grep -c '^R ' "$R5")" "4 条全在主文件里"

# ============================================================================
echo "=== 段六：头行手改 DROPPED=1000 → 一共 = 链上 + 1000 ==="
# ============================================================================
R6="$TMP/r6.txt"; mkhist "$R6" "DOIPRUNS 3 TZ=28800 DROPPED=1000" 1 2
$CK --fleet "$F2" --key "$KEY1" --runs "$R6" --runs-keep 100 > "$TMP/6.out" 2>&1
ck "1003" "$(grand_of "$TMP/6.out")" "★ 2 条历史 + 这次 = 3，加 1000 = 1003"
ckhas "$TMP/6.out" "其中 1000 次已经滚出去" "★ 头行的数字被当真，也说得出来"

echo ""
echo "--------------------------------"
echo "通过 $PASS 项，失败 $FAIL 项"
[ "$FAIL" -eq 0 ] || exit 1

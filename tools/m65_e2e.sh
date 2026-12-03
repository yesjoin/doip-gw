#!/usr/bin/env bash
# ============================================================================
# m65_e2e.sh —— M65：历史序号出过事，读的时候要说得出来
#
# M63/M64 给写的那一端上了锁。但锁管不了过去（M63 之前的文件），
# 也管不了别人的盘（NFS 上 flock 报 unsupported）—— 这两种情况里，
# 重号已经躺在文件里了，只有读的时候才看得见。
#
# 而 M45 的判据 `seq[i] <= seq[i-1]` 把三件事糊成了一件「缺号（有人删过行）」：
#   seq 跳过去 → 真少了
#   seq 一样   → 同一趟被记了两遍（抢过）
#   seq 往回走 → 文件被覆盖或拼接
# 三种病三种治法。混成一句，人会去一个空的地方找被删的那一行。
#
# 六段（端口 13596 只用来造一份真车材料，段五用它跑一趟真巡检）：
#   1 整齐的历史 → 一个字不提序号
#   2 重号 → 说「重了 / 同一趟被记了两遍」，并说清「连续几次不受影响」
#   3 缺号 → 仍然说「删过行」，但不说成重号
#   4 回退 → 说「往回走」，不说成重号或缺号
#   5 重号之后还会追加 → 新行的序号取「整段最大 + 1」，不是「末尾 + 1」
#   6 三种同时 → 各说各的，不互相盖
#
# 用法：bash tools/m65_e2e.sh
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
PORT=13596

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

# 造一份历史：$1 文件  $2... 一串序号
mkhist() {
    local f="$1"; shift
    local i=0
    {
        echo "DOIPRUNS 3 TZ=28800"
        for s in "$@"; do
            i=$((i + 1))
            v3line "$s" $((UPTIME - 600 + i * 60)) $((NOW - 600 + i * 60)) "$TAGA" '车A:200'
        done
    } > "$f"
}

echo "=== 环境 ==="
[ -d /sys/class/net/vcan0 ] || { echo "[FAIL] vcan0 不存在"; exit 1; }
die() { echo "[FAIL] $1"; clean_state; exit 1; }
[ -x "$CK" ] || die "没有 $CK（doip-checkup）"

echo "=== 造材料（一趟真车，段五要用）==="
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
echo "=== 段一：整齐的历史 → 一个字不提序号 ==="
# ============================================================================
R1="$TMP/r1.txt"; mkhist "$R1" 1 2 3 4
$CK --fleet "$F2" --key "$KEY1" --runs "$R1" > "$TMP/1.out" 2>&1
ck "1" "$?" "跑得动（不通过，退 1）"
cknot "$TMP/1.out" "序号重了" "没重号 → 不提重号"
cknot "$TMP/1.out" "缺号" "没缺号 → 不提缺号"

# ============================================================================
echo "=== 段二：重号 → 说清「同一趟被记了两遍」，并说明影响范围 ==="
# ============================================================================
R2="$TMP/r2.txt"; mkhist "$R2" 1 2 3 3
$CK --fleet "$F2" --key "$KEY1" --runs "$R2" > "$TMP/2.out" 2>&1
ckhas "$TMP/2.out" "序号重了" "★ 说是「重了」，不是「缺号」"
ckhas "$TMP/2.out" "同一趟被记了两遍" "★ 说清是什么事（两个人抢过）"
ckhas "$TMP/2.out" "不受影响" "★ 说清影响范围：连续次数照数行，还能用"
cknot "$TMP/2.out" "缺号" "★ 不许说成「缺号 / 删过行」（那是另一种病）"

# ============================================================================
echo "=== 段三：缺号 → 仍然说「删过行」，但不说成重号 ==="
# ============================================================================
R3="$TMP/r3.txt"; mkhist "$R3" 1 2 4
$CK --fleet "$F2" --key "$KEY1" --runs "$R3" > "$TMP/3.out" 2>&1
ckhas "$TMP/3.out" "缺号" "★ 缺号还是缺号"
ckhas "$TMP/3.out" "删过行" "★ 仍然是「有人删过行」"
cknot "$TMP/3.out" "序号重了" "★ 不许说成重号"

# ============================================================================
echo "=== 段四：回退 → 说「往回走」，别混成上面两种 ==="
# ============================================================================
R4="$TMP/r4.txt"; mkhist "$R4" 1 2 3 2
$CK --fleet "$F2" --key "$KEY1" --runs "$R4" > "$TMP/4.out" 2>&1
ckhas "$TMP/4.out" "往回走了" "★ 说「序号往回走了」"
ckhas "$TMP/4.out" "覆盖或拼接" "★ 并且说清它意味着什么"
cknot "$TMP/4.out" "序号重了" "★ 不说成重号"
cknot "$TMP/4.out" "删过行" "★ 也不说成缺号"

# ============================================================================
echo "=== 段五：重号之后还追加 → 取「整段最大 + 1」，别接着撞号 ==="
# ============================================================================
R5="$TMP/r5.txt"
# 末尾是 3，整段最大是 5 —— 只有「取最大」才会写成 0006，「末尾 + 1」会写成 0004
mkhist "$R5" 1 2 5 3
$CK --fleet "$F2" --key "$KEY1" --runs "$R5" > "$TMP/5.out" 2>&1
ck "5" "$(grep -c '^R ' "$R5")" "追加之后五行"
ck "0006" "$(grep '^R ' "$R5" | tail -1 | awk '{print $2}')" \
    "★ 新行序号是 0006 —— 按整段最大（5）往后续，不是按末尾那条（3）+1"

# ============================================================================
echo "=== 段六：三种同时出现 → 各说各的 ==="
# ============================================================================
R6="$TMP/r6.txt"; mkhist "$R6" 1 2 2 5 4 5
$CK --fleet "$F2" --key "$KEY1" --runs "$R6" > "$TMP/6.out" 2>&1
ckhas "$TMP/6.out" "序号往回走了" "回退那句在"
ckhas "$TMP/6.out" "序号重了" "重号那句在"
ckhas "$TMP/6.out" "缺号" "缺号那句在"

echo ""
echo "--------------------------------"
echo "通过 $PASS 项，失败 $FAIL 项"
[ "$FAIL" -eq 0 ] || exit 1

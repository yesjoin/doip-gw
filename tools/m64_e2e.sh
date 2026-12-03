#!/usr/bin/env bash
# ============================================================================
# m64_e2e.sh —— M64：一趟要落两份（便条 + 历史），要么都写，要么都不写
#
# M63 只锁了历史。可是车队巡检一趟其实要落两份东西：
#   · 便条（--save）—— 下一趟拿它当「上次」，是**唯一基准**
#   · 历史（--runs）—— 一行一趟的**流水**
# M48 会拿「便条里的秒」和「历史最后一行里的秒」比，对不上就报矛盾。
# 所以只锁一份、写了一半，等于**自己造一个假矛盾**。
#
# 这一版把两把锁一起拿（顺序固定：先历史、后便条，所有进程同序 → 不会互等死）。
# 有一份拿不到，两份都不写，并且说清是哪一份没拿到。
#
# 七段（端口 13594 只用来造一份真车材料）：
#   1 --save + --runs 都顺利 → 两份都写，而且指同一趟（秒一样）
#   2 别人占着 <runs>.lock → 便条也没写、历史也没长，并明说
#   3 别人占着 <save>.lock → 历史也没长（对称的那一半）
#   4 只给 --save 还占着锁 → 不写，且不许说「两份都不记」（根本没要历史）
#   5 八个同时带 --save + --runs → 便条指向历史最后一条、8 条无重号
#   6 --lock-wait 与 --runs-wait 同义；参数校验
#   7 单台那条线：--save 被占着 → 快照没动，并说清「这趟没跟上次比」
#
# 用法：bash tools/m64_e2e.sh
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
PORT=13594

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
# 起一个占锁的后台进程：拿到锁之后写 ready 文件，再占 secs 秒。
# ★ 必须等 ready：fork 之后谁先跑是不确定的，不等就可能「占锁的那个还没拿起，
#   被测的那个已经跑完了」—— 测试自己绿了，什么都没验。
hold_bg() {   # $1 锁文件  $2 占多久（秒，可以是小数）
    local lock="$1" secs="$2" ready="$1.ready"
    rm -f "$ready"
    $PY - "$lock" "$secs" "$ready" <<'EOF' > /dev/null 2>&1 &
import fcntl, sys, time
lock, secs, ready = sys.argv[1], float(sys.argv[2]), sys.argv[3]
f = open(lock, 'a')
fcntl.flock(f, fcntl.LOCK_EX)
open(ready, 'w').close()
time.sleep(secs)
EOF
    HOLD_PID=$!
    local i=0
    while [ ! -f "$ready" ] && [ "$i" -lt 200 ]; do sleep 0.01; i=$((i + 1)); done
    [ -f "$ready" ] || { echo "[FAIL] 占锁进程没起来"; exit 1; }
}

clean_state() {
    pkill -x doip-gateway 2>/dev/null
    pkill -x stub-ecu 2>/dev/null
    sleep 0.4
}

# 便条里第一台车的秒 / 历史最后一行的秒（两边都是 8 位补零，直接字符串比）
save_sec() { awk '/^C /{print $3; exit}' "$1"; }
runs_sec() { grep '^R ' "$1" | tail -1 | awk '{print $3}'; }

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

# ============================================================================
echo "=== 段一：两份都顺利 → 两份都写，而且指同一趟 ==="
# ============================================================================
R1="$TMP/r1.txt"; S1="$TMP/s1.txt"
rm -f "$R1" "$S1" "$R1.lock" "$S1.lock"
$CK --fleet "$F2" --key "$KEY1" --runs "$R1" --save "$S1" > "$TMP/1.out" 2>&1
ck "1" "$?" "跑得动（不通过，退 1）"
ck "1" "$([ -f "$R1" ] && [ -f "$S1" ] && echo 1 || echo 0)" "★ 历史、便条都在"
ck "1" "$([ "$(runs_sec "$R1")" = "$(save_sec "$S1")" ] && echo 1 || echo 0)" \
    "★ 两份指的是同一趟（秒一样：$(runs_sec "$R1")）"
cknot "$TMP/1.out" "另一个人在写" "没人和我抢 → 一个字不提锁"

# ============================================================================
echo "=== 段二：历史那把锁被占 → 便条也不许写（核心）==="
# ============================================================================
R2="$TMP/r2.txt"; S2="$TMP/s2.txt"
rm -f "$R2" "$S2" "$R2.lock" "$S2.lock"
hold_bg "$R2.lock" 5
$CK --fleet "$F2" --key "$KEY1" --runs "$R2" --save "$S2" > "$TMP/2.out" 2>&1
rc2=$?
ck "1" "$rc2" "★ 退出码不变（结论算出来了，只是这次没记）"
ck "0" "$([ -f "$S2" ] && echo 1 || echo 0)" "★ 便条一个字都没落（不是只写一半）"
ck "0" "$([ -f "$R2" ] && grep -c '^R ' "$R2" || echo 0)" "★ 历史也没长"
ckhas "$TMP/2.out" "另一个人在写" "★ 说清是「另一个人在写」"
ckhas "$TMP/2.out" "两份都不记" "★ 而且说清代价：两份都不记（不许悄悄只写一份）"
kill "$HOLD_PID" 2>/dev/null
wait "$HOLD_PID" 2>/dev/null

# ============================================================================
echo "=== 段三：便条那把锁被占 → 历史也不许长（对称）==="
# ============================================================================
R3="$TMP/r3.txt"; S3="$TMP/s3.txt"
rm -f "$R3" "$S3" "$R3.lock" "$S3.lock"
$CK --fleet "$F2" --key "$KEY1" --runs "$R3" > /dev/null 2>&1   # 先垫一条历史
base3=$(grep -c '^R ' "$R3")
hold_bg "$S3.lock" 5
$CK --fleet "$F2" --key "$KEY1" --runs "$R3" --save "$S3" > "$TMP/3.out" 2>&1
ck "1" "$?" "退出码不变"
ck "$base3" "$(grep -c '^R ' "$R3")" "★ 历史没长（便条那份没锁到，就不许单写历史）"
ck "0" "$([ -f "$S3" ] && echo 1 || echo 0)" "便条也没写"
ckhas "$TMP/3.out" "便条" "★ 点名是便条那一份没拿到"
kill "$HOLD_PID" 2>/dev/null
wait "$HOLD_PID" 2>/dev/null

# ============================================================================
echo "=== 段四：只给 --save → 没记上也不许说「两份都不记」 ==="
# ============================================================================
S4="$TMP/s4.txt"
rm -f "$S4" "$S4.lock"
hold_bg "$S4.lock" 5
$CK --fleet "$F2" --key "$KEY1" --save "$S4" > "$TMP/4.out" 2>&1
ck "1" "$?" "退出码不变"
ck "0" "$([ -f "$S4" ] && echo 1 || echo 0)" "便条没写"
ckhas "$TMP/4.out" "这一趟没记上" "★ 只说「没记上」（本来就没要历史）"
cknot "$TMP/4.out" "两份都不记" "★ 不许说「两份都不记」—— 那是句假话"
kill "$HOLD_PID" 2>/dev/null
wait "$HOLD_PID" 2>/dev/null

# ============================================================================
echo "=== 段五：八个同时带 --save + --runs（两把锁的真正考验）==="
# ============================================================================
R5="$TMP/r5.txt"; S5="$TMP/s5.txt"
rm -f "$R5" "$S5" "$R5.lock" "$S5.lock"
pids=""
for i in 1 2 3 4 5 6 7 8; do
    $CK --fleet "$F2" --key "$KEY1" --runs "$R5" --save "$S5" --lock-wait 8000 > "$TMP/5.$i.out" 2>&1 &
    pids="$pids $!"
done
for p in $pids; do wait "$p" 2>/dev/null; done
ck "8" "$(grep -c '^R ' "$R5")" "★ 八趟全记上了"
ck "0" "$(grep '^R ' "$R5" | awk '{print $2}' | sort | uniq -d | wc -l)" "★ 没有重号"
ck "1" "$([ "$(runs_sec "$R5")" = "$(save_sec "$S5")" ] && echo 1 || echo 0)" \
    "★ 便条和历史的最后一条仍是同一趟（$(runs_sec "$R5")）"

# ============================================================================
echo "=== 段六：--lock-wait 与 --runs-wait 同义；参数校验 ==="
# ============================================================================
R6="$TMP/r6.txt"; rm -f "$R6" "$R6.lock"
$CK --fleet "$F2" --key "$KEY1" --runs "$R6" > /dev/null 2>&1
hold_bg "$R6.lock" 5
t0=$(date +%s%N)
$CK --fleet "$F2" --key "$KEY1" --runs "$R6" --lock-wait 0 > "$TMP/6.out" 2>&1
t1=$(date +%s%N)
ms=$(( (t1 - t0) / 1000000 ))
ck "1" "$([ "$ms" -lt 1500 ] && echo 1 || echo 0)" "★ --lock-wait 0 真的没等（用了 ${ms} 毫秒）"
ckhas "$TMP/6.out" "没等" "★ 话里说清「没等」"
kill "$HOLD_PID" 2>/dev/null
wait "$HOLD_PID" 2>/dev/null

$CK --lock-wait 0 > /dev/null 2>&1
ck "2" "$?" "--lock-wait 但 --runs/--save 都没给 → 退 2"
$CK --fleet "$F2" --save "$S4" --lock-wait abc > /dev/null 2>&1
ck "2" "$?" "--lock-wait 不是数字 → 退 2"

# ============================================================================
echo "=== 段七：单台那条线 --save 被占 → 快照不动，并说「没跟上次比」 ==="
# ============================================================================
S7="$TMP/s7.txt"; rm -f "$S7" "$S7.lock"
$CK --deny-ledger "$LA" --stream "$SA" --envelope "$EA" --key "$KEY1" --save "$S7" \
    > "$TMP/7a.out" 2>&1
ck "1" "$([ -s "$S7" ] && echo 1 || echo 0)" "先正常跑一趟，快照落下来了"
H7a=$(sha256sum "$S7" | cut -c1-16)

hold_bg "$S7.lock" 4
$CK --deny-ledger "$LA" --stream "$SA" --envelope "$EA" --key "$KEY1" \
    --baseline "$S7" --save "$S7" --lock-wait 0 > "$TMP/7b.out" 2>&1
ck "0" "$?" "退出码不变（材料本身是好的，仍退 0 —— 没记上不影响结论）"
ck "$H7a" "$(sha256sum "$S7" | cut -c1-16)" "★ 快照没被动过（一个字没写）"
ckhas "$TMP/7b.out" "没跟上次比" "★ 说清「这一趟没跟上次比」"
cknot "$TMP/7b.out" "没有上次" "★ 不许说成「没有上次的便条」（那是另一件事）"
kill "$HOLD_PID" 2>/dev/null
wait "$HOLD_PID" 2>/dev/null

echo ""
echo "--------------------------------"
echo "通过 $PASS 项，失败 $FAIL 项"
[ "$FAIL" -eq 0 ] || exit 1

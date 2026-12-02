#!/usr/bin/env bash
# ============================================================================
# m63_e2e.sh —— M63：写历史之前先拿锁
#
# M62 的指纹只能**事后**看出来「这份被两台机器写过」。
# 这一版管**当场**：两个人同时跑巡检，第二个进不去，明说「没记」，
# 而不是两个人各读到同一个「最后一条」，各写一行同一个序号。
#
# 锁是 <--runs>.lock。为什么不用 runs 文件本身：
#   文件「存不存在」有语义（不存在 = 第一次跑，要写头行、写 v3），
#   为了加锁先 O_CREAT 把它建出来，就把「第一次跑」伪装成「文件已存在」。
#
# 六段（端口 13592 只用来造一份真车材料）：
#   1 正常跑 → 记上一条，旁边多一个 .lock
#   2 别人占着锁（5 秒）→ 默认等 2 秒等不到 → 明说，行数不变
#   3 --runs-wait 0 → 立刻给结论，不偷偷等
#   4 --runs-wait 3000 + 对方 0.6 秒就放 → 等得到，记上
#   5 八个同时跑 → 序号 1..8 一条不多一条不少、没有重号
#   6 参数校验：--runs-wait 没 --runs / 不是数字 / 负数
#
# 用法：bash tools/m63_e2e.sh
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
PORT=13592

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
# ★ 一定要等 ready：fork 之后谁先跑是不确定的，不等就可能「占锁的那个还没拿起，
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
echo "=== 段一：正常跑一趟 → 记上，旁边多一个 .lock ==="
# ============================================================================
R1="$TMP/r1.txt"
rm -f "$R1" "$R1.lock"
$CK --fleet "$F2" --key "$KEY1" --runs "$R1" > "$TMP/1.out" 2>&1
ck "1" "$?" "跑得动（不通过，退 1）"
ck "1" "$([ -f "$R1.lock" ] && echo 1 || echo 0)" "★ 旁边多了个锁文件（$R1.lock）"
ck "1" "$(grep -c '^R ' "$R1")" "历史里一条"
ck "0001" "$(grep '^R ' "$R1" | awk '{print $2}')" "序号是 0001"
cknot "$TMP/1.out" "另一个人在写" "没人和我抢 → 一个字不提锁"

# ============================================================================
echo "=== 段二：别人占着锁 5 秒 → 默认等 2 秒等不到 → 明说，不写 ==="
# ============================================================================
hold_bg "$R1.lock" 5
$CK --fleet "$F2" --key "$KEY1" --runs "$R1" > "$TMP/2.out" 2>&1
rc2=$?
ck "1" "$rc2" "★ 退出码不变（结论还是算出来了，只是这次没记）"
ckhas "$TMP/2.out" "另一个人在写" "★ 明说「另一个人在写」（不是闷头覆盖）"
ckhas "$TMP/2.out" "这次没记" "★ 而且说清「没记」"
ck "1" "$(grep -c '^R ' "$R1")" "★ 行数一点没变（没抢着往里塞）"
kill "$HOLD_PID" 2>/dev/null
wait "$HOLD_PID" 2>/dev/null

# ============================================================================
echo "=== 段三：--runs-wait 0 → 立刻给结论，不偷偷等 ==="
# ============================================================================
hold_bg "$R1.lock" 5
t0=$(date +%s%N)
$CK --fleet "$F2" --key "$KEY1" --runs "$R1" --runs-wait 0 > "$TMP/3.out" 2>&1
t1=$(date +%s%N)
ms=$(( (t1 - t0) / 1000000 ))
ck "1" "$([ "$ms" -lt 1500 ] && echo 1 || echo 0)" "★ wait=0 真的没等（用了 ${ms} 毫秒）"
ckhas "$TMP/3.out" "没等" "★ 话里说清「没等」"
ck "1" "$(grep -c '^R ' "$R1")" "还是那一条"
kill "$HOLD_PID" 2>/dev/null
wait "$HOLD_PID" 2>/dev/null

# ============================================================================
echo "=== 段四：对方 0.6 秒就放，我肯等 3 秒 → 等得到，记上 ==="
# ============================================================================
hold_bg "$R1.lock" 0.6
$CK --fleet "$F2" --key "$KEY1" --runs "$R1" --runs-wait 3000 > "$TMP/4.out" 2>&1
ck "2" "$(grep -c '^R ' "$R1")" "★ 等到了就记上（两条了）"
ck "0002" "$(grep '^R ' "$R1" | tail -1 | awk '{print $2}')" "★ 序号接着来（0002，没重号）"
cknot "$TMP/4.out" "另一个人在写" "既然等到了，就不提这件事"
wait "$HOLD_PID" 2>/dev/null

# ============================================================================
echo "=== 段五：八个同时跑（锁存在的全部理由）==="
# ============================================================================
R5="$TMP/r5.txt"
rm -f "$R5" "$R5.lock"
pids=""
for i in 1 2 3 4 5 6 7 8; do
    $CK --fleet "$F2" --key "$KEY1" --runs "$R5" --runs-wait 8000 > "$TMP/5.$i.out" 2>&1 &
    pids="$pids $!"
done
for p in $pids; do wait "$p" 2>/dev/null; done
ck "8" "$(grep -c '^R ' "$R5")" "★ 八趟全记上了（一条不多一条不少）"
ck "0" "$(grep '^R ' "$R5" | awk '{print $2}' | sort | uniq -d | wc -l)" \
    "★ 没有重号（这就是锁的全部意义）"
ck "8" "$(grep '^R ' "$R5" | awk '{print $2 + 0}' | sort -n | tail -1)" "序号正好排到 8"

# ============================================================================
echo "=== 段六：参数校验 ==="
# ============================================================================
$CK --runs-wait 0 > /dev/null 2>&1
ck "2" "$?" "没 --runs 却给 --runs-wait → 退 2（不静默接受一个什么都不做的参数）"
$CK --fleet "$F2" --runs "$R1" --runs-wait abc > /dev/null 2>&1
ck "2" "$?" "--runs-wait 不是数字 → 退 2"
$CK --fleet "$F2" --runs "$R1" --runs-wait -1 > /dev/null 2>&1
ck "2" "$?" "--runs-wait 负数 → 退 2"

echo "=== 段七：路径根本用不了 → 归「历史没写进去」，不是「有人在写」 ==="
# 这是 m45 段八暴露的那条：busy 是「等一会儿就好」，
# failed 是「这个路径根本用不了」——后者要人去看，不能糊成「等一下」。
$CK --fleet "$F2" --key "$KEY1" --runs "$TMP/no_such_dir/h.txt" > "$TMP/7.out" 2>&1
ck "1" "$(grep -cF '历史没写进去' "$TMP/7.out")" "★ 目录不存在 → 说「历史没写进去」（要人去看）"
cknot "$TMP/7.out" "另一个人在写" "★ 不是「另一个人在写」（那是另一类：等一下就好）"

echo ""
echo "--------------------------------"
echo "通过 $PASS 项，失败 $FAIL 项"
[ "$FAIL" -eq 0 ] || exit 1

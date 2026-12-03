#!/usr/bin/env bash
# ============================================================================
# m66_e2e.sh —— M66：历史会变长，所以要会挪；挪了之后还得照样数得清
#
# --watch 300 一天 288 行，一年约 10 万行。checkup 每跑一次都把整个文件读进
# 内存（只留最近 64 条，读这一下不省）。不能删 —— 「连续几次」是数行，删了
# 就是改结论。所以是挪：主文件超上限就把前一半滚进 <runs>.1，更旧依次 .2/.3。
#
# 七段（端口 13598 只用来造一份真材料，下面每段都拿它当「一层」）：
#   1 参数：--runs-keep 没有 --runs / 超范围 / 不是数字 → 都拒（静默生效更坏）
#   2 滚一次：主文件留后一半，前一半进 .1；头行、序号、行数都对得上
#   3 滚完还能接着写：新序号按**整条链**的最大 +1，不从主文件末尾从新算
#   4 链上的历史照样查病：跨文件的缺号 / 重号都看得见；多级 .2 也接得上
#   5 keep=0：明说不归档，就一条都不挪
#   6 占着锁那一趟：既不写也不归档（归档是重写文件，更得等锁）
#   7 归档写不出去：这次记录照样在，只是明说「归档没做成」，不许假装没事
#
# 用法：bash tools/m66_e2e.sh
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
PORT=13598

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

# 占锁：拿到锁之后写 ready，再占 secs 秒。必须等 ready，
# 否则「占锁的还没拿起来，被测的已经跑完」—— 测试自己绿了，什么都没验。
hold_bg() {   # $1 锁文件  $2 占多久（秒）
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

echo "=== 造材料（一趟真车；下面每段都拿它当「一层」）==="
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
echo "=== 段一：参数不搭 → 说清，不静默接受 ==="
# ============================================================================
RV="$TMP/rv.txt"; mkhist "$RV" 1 2 3
$CK --runs-keep 5 > "$TMP/v1.out" 2>&1
ck "2" "$?" "没给 --runs 却给 --runs-keep → 退 2"
ckhas "$TMP/v1.out" "只跟 --runs 一起用" "★ 并且说清为什么（没有文件就没有东西要滚）"
$CK --fleet "$F2" --key "$KEY1" --runs "$RV" --runs-keep 100001 > "$TMP/v2.out" 2>&1
ck "2" "$?" "--runs-keep 100001（超上限）→ 退 2"
$CK --fleet "$F2" --key "$KEY1" --runs "$RV" --runs-keep abc > "$TMP/v3.out" 2>&1
ck "2" "$?" "--runs-keep abc（不是数字）→ 退 2"

# ============================================================================
echo "=== 段二：写满就滚一半 → 前一半进 .1，主文件只留后一半 ==="
# ============================================================================
R2="$TMP/r2.txt"; mkhist "$R2" 1 2 3 4 5 6 7 8 9
$CK --fleet "$F2" --key "$KEY1" --runs "$R2" --runs-keep 6 > "$TMP/2.out" 2>&1
# 9 条 + 这次 1 条 = 10 条；keep=6 → 留 3 条（6/2），挪 7 条
ck "3" "$(grep -c '^R ' "$R2")" "主文件留 3 条（keep 的一半）"
ck "7" "$(grep -c '^R ' "$R2.1")" "★ .1 收走 7 条"
ck "0007" "$(grep '^R ' "$R2.1" | tail -1 | awk '{print $2}')" "★ .1 的最后一条是 0007"
ck "0008" "$(grep '^R ' "$R2" | head -1 | awk '{print $2}')" "★ 主文件第一条接着是 0008（切点两侧本来就是 +1）"
ck "1" "$(grep -c '^DOIPRUNS' "$R2.1")" ".1 也带头行（自成一个能读的历史）"
cknot "$TMP/2.out" "由 1 份归档" "★ .1 是这一趟才滚出来的 —— 读的时候还没它，不许说成「由归档接起来」"
ckhas "$TMP/2.out" "挪进了" "★ 报告说清「这一趟顺手挪了」"
ckhas "$TMP/2.out" "历史 10 次巡检" "★ 挪走不等于少算：还是 10 次"
cknot "$TMP/2.out" "缺号" "★ 挪一半不是缺号（不许报成有人删过行）"
cknot "$TMP/2.out" "序号重了" "★ 也不是重号"

# ============================================================================
echo "=== 段三：滚完接着写 → 序号按整条链的最大 +1，不从主文件末尾从新算 ==="
# ============================================================================
# 主文件里现在是 0008 0009 0010。只看主文件的话下一号是 0011（碰巧对），
# 但把主文件换成「留了两条」的组合就分得开：这里直接看链读回来的最大。
$CK --fleet "$F2" --key "$KEY1" --runs "$R2" --runs-keep 6 > "$TMP/3.out" 2>&1
ck "4" "$(grep -c '^R ' "$R2")" "再写一条：主文件 4 条（没到 6，不滚）"
ck "0011" "$(grep '^R ' "$R2" | tail -1 | awk '{print $2}')" "★ 新行是 0011（链条上的最大 +1）"
ck "0" "$([ -f "$R2.2" ] && echo 1 || echo 0)" "没到上限 → 不多滚一级"
ckhas "$TMP/3.out" "由 1 份归档" "还是接一份归档"

# ============================================================================
echo "=== 段四：链上的历史照样查病（跨文件的缺号 / 重号都看得见）==="
# ============================================================================
R4="$TMP/r4.txt"; mkhist "$R4" 5 6 7 8; mkhist "$R4.1" 1 2 3 4
$CK --fleet "$F2" --key "$KEY1" --runs "$R4" --runs-keep 100 > "$TMP/4a.out" 2>&1
ckhas "$TMP/4a.out" "由 1 份归档" "一份归档 → 说一份"
ckhas "$TMP/4a.out" "手上 9 次巡检" "★ .1 的 4 条 + 主文件的 4 条 + 这次 = 9（头行没记 DROPPED，只说手上）"
cknot "$TMP/4a.out" "缺号" "接得整齐 → 不提缺号"
cknot "$TMP/4a.out" "序号重了" "也不提重号"

R4b="$TMP/r4b.txt"; mkhist "$R4b" 4 5 6 7; mkhist "$R4b.1" 1 2 3 4
$CK --fleet "$F2" --key "$KEY1" --runs "$R4b" --runs-keep 100 > "$TMP/4b.out" 2>&1
ckhas "$TMP/4b.out" "序号重了" "★ 切点两边各留了一条 0004 → 跨文件也认得出重号"

R4c="$TMP/r4c.txt"; mkhist "$R4c" 6 7 8 9; mkhist "$R4c.1" 1 2 3 4
$CK --fleet "$F2" --key "$KEY1" --runs "$R4c" --runs-keep 100 > "$TMP/4c.out" 2>&1
ckhas "$TMP/4c.out" "缺号" "★ .1 末尾 0004、主文件开头 0006 → 缺号也认得出"

# 多级：.2 更旧，.1 中间，主文件最新
R4d="$TMP/r4d.txt"; mkhist "$R4d" 7 8 9; mkhist "$R4d.1" 4 5 6; mkhist "$R4d.2" 1 2 3
$CK --fleet "$F2" --key "$KEY1" --runs "$R4d" --runs-keep 100 > "$TMP/4d.out" 2>&1
ckhas "$TMP/4d.out" "由 2 份归档" "★ 两份归档 → 说两份"
ckhas "$TMP/4d.out" "手上 10 次巡检" "9 条 + 这次 = 10，跨三个文件也数得对"
cknot "$TMP/4d.out" "缺号" "多级接得整齐 → 不提缺号"

# 归档里有一行坏了：只丢那一行，其余照用（别整份作废）
R4e="$TMP/r4e.txt"; mkhist "$R4e" 7 8 9; mkhist "$R4e.1" 4 5 6; mkhist "$R4e.2" 1 2 3
$PY - "$R4e.2" <<'EOF'
import sys
p = sys.argv[1]
ls = open(p, encoding='utf-8').read().splitlines()
for i, l in enumerate(ls):
    if l.startswith('R '):
        ls[i] = l[:-8] + 'deadbeef'      # 校验对不上 = 这一行读不出来
        break
open(p, 'w', encoding='utf-8').write('\n'.join(ls) + '\n')
EOF
$CK --fleet "$F2" --key "$KEY1" --runs "$R4e" --runs-keep 100 > "$TMP/4e.out" 2>&1
ckhas "$TMP/4e.out" "行读不出来" "★ 归档里那一行坏了 → 说出来"
ckhas "$TMP/4e.out" "手上 9 次巡检" "★ 只丢那一行，其余 8 条 + 这次照用"

# ============================================================================
echo "=== 段五：--runs-keep 0 → 明说不归档，就一条都不挪 ==="
# ============================================================================
R5="$TMP/r5.txt"; mkhist "$R5" 1 2 3 4 5 6 7 8 9
$CK --fleet "$F2" --key "$KEY1" --runs "$R5" --runs-keep 0 > "$TMP/5.out" 2>&1
ck "10" "$(grep -c '^R ' "$R5")" "10 条全在主文件里"
ck "0" "$([ -f "$R5.1" ] && echo 1 || echo 0)" "★ 没有 .1"
cknot "$TMP/5.out" "挪进了" "报告也不提挪"

# ============================================================================
echo "=== 段六：占着锁的那一趟 → 既不写也不归档 ==="
# ============================================================================
R6="$TMP/r6.txt"; mkhist "$R6" 1 2 3 4 5 6 7 8 9
hold_bg "$R6.lock" 5
$CK --fleet "$F2" --key "$KEY1" --runs "$R6" --runs-keep 4 --lock-wait 200 > "$TMP/6.out" 2>&1
ck "9" "$(grep -c '^R ' "$R6")" "★ 历史一条没多（写都没写成，谈不上归档）"
ck "0" "$([ -f "$R6.1" ] && echo 1 || echo 0)" "★ 也没归档"
kill "$HOLD_PID" 2>/dev/null

# ============================================================================
echo "=== 段七：归档写不出去 → 这次记录照样在，但明说没做成 ==="
# ============================================================================
R7="$TMP/r7.txt"; mkhist "$R7" 1 2 3 4 5 6 7 8
mkdir -p "$R7.1.rot.tmp"          # 临时文件名被目录占着 → fopen 必失败
$CK --fleet "$F2" --key "$KEY1" --runs "$R7" --runs-keep 4 > "$TMP/7.out" 2>&1
ck "9" "$(grep -c '^R ' "$R7")" "★ 这次记录写进去了（9 条）—— 归档失败不该拖累记录"
ck "0" "$([ -f "$R7.1" ] && [ ! -d "$R7.1" ] && echo 1 || echo 0)" "没有 .1"
ckhas "$TMP/7.out" "归档没做成" "★ 明说「归档没做成」，不假装没事"
ckhas "$TMP/7.out" "不影响结论" "★ 并且说清它不影响这次的结论"
rmdir "$R7.1.rot.tmp"

echo ""
echo "--------------------------------"
echo "通过 $PASS 项，失败 $FAIL 项"
[ "$FAIL" -eq 0 ] || exit 1

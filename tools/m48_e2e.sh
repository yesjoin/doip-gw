#!/usr/bin/env bash
# ============================================================================
# m48_e2e.sh —— M48：两份记录对得上吗（便条 vs 历史最后一行）
#
# 六段，全程只跑一趟真车（材料三台都通过），其余靠复制/手改便条与历史：
#   1 两份一致 → 不出声
#   2 便条被改成 222（校验重算）→ 报「同一趟的两个样子」
#   3 便条有历史没 / 历史有便条没 分开说，而且按 矛盾 → 漏记 排
#   4 只给便条不给历史 → 没有第二份，不打（不是「对得上」）
#   5 只给历史不给便条 → 同上
#   6 有矛盾也照样出结论、退出码不变
#
# 用法：bash tools/m48_e2e.sh [端口，默认 13562]
# ============================================================================
set -u
PORT="${1:-13562}"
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

cksec() { awk '$1=="C"{print $3; exit}' "$1"; }

mkhist() {
    local out="$1"; shift
    printf 'DOIPRUNS 1\n' > "$out"
    local l
    for l in "$@"; do printf '%s\n' "$l" >> "$out"; done
}

# 改便条里一台车的三位状态，并把 SUM 重算出来（等价于「有人手改过」）
tamper_state() {
    "$PY" - "$1" "$2" "$3" <<'PY'
import sys, hashlib
path, car, new = sys.argv[1], sys.argv[2], sys.argv[3]
lines = open(path, encoding='utf-8').read().splitlines()
out = []
for l in lines:
    if l.startswith('SUM '):
        continue
    if l.startswith('C '):
        p = l.split(' ')
        if p[1] == car:
            p[3] = new
        l = ' '.join(p)
    out.append(l)
b = '\n'.join(out) + '\n'
open(path, 'w', encoding='utf-8').write(b + 'SUM ' + hashlib.sha256(b.encode()).hexdigest()[:16] + '\n')
PY
}

echo "=== 造材料（一趟真车，三台都通过）==="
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

F3="$TMP/fleet3.txt"
mkfleet "$F3" "车A|$LA|$SA|$EA" "车B|$LA|$SA|$EA" "车C|$LA|$SA|$EA"

# 基础件：一趟干净的便条 + 一行历史（三台 000）
BASE_CK="$TMP/base_ck.txt"; BASE_RUNS="$TMP/base_runs.txt"
"$CK" --fleet "$F3" --key "$KEY1" --save "$BASE_CK" --runs "$BASE_RUNS" > "$TMP/base.out" 2>&1
ck "3" "$(grep -cE '^C ' "$BASE_CK")" "基础便条三台车"
ck "1" "$(grep -c '^R ' "$BASE_RUNS")" "基础历史一行"

# ============================================================================
echo "=== 段一：两份一致 → 不出声 ==="
# ============================================================================
cp "$BASE_CK" "$TMP/ck1.txt"; cp "$BASE_RUNS" "$TMP/r1.txt"
"$CK" --fleet "$F3" --key "$KEY1" --baseline "$TMP/ck1.txt" --save "$TMP/ck1.txt" \
      --runs "$TMP/r1.txt" > "$TMP/1.out" 2>&1
ck "0" "$?" "照样退 0"
ck "0" "$(grep -cF '两份记录' "$TMP/1.out")" "★ 一致时不打这一段（不是好消息也要报）"

# ============================================================================
echo "=== 段二：便条被改过 → 同一趟的两个样子 ==="
# ============================================================================
cp "$BASE_CK" "$TMP/ck2.txt"; cp "$BASE_RUNS" "$TMP/r2.txt"
tamper_state "$TMP/ck2.txt" 车A 222
"$CK" --fleet "$F3" --key "$KEY1" --baseline "$TMP/ck2.txt" --save "$TMP/ck2.txt" \
      --runs "$TMP/r2.txt" > "$TMP/2.out" 2>&1
ck "0" "$?" "有矛盾也退 0（材料都是好的）"
ck "1" "$(grep -cF '两份记录（便条 vs 历史最后一行）' "$TMP/2.out")" "★ 打得出这一段"
ck "1" "$(grep -cF '· 车A：便条写 222，历史写 000' "$TMP/2.out")" "★ 两份各写什么，摆出来"
ck "0" "$(grep -cF '· 车B：' "$TMP/2.out")" "对得上的车不点名"
ck "1" "$(grep -cF '这次照常出结论' "$TMP/2.out")" "说清「不影响这次结论」"

# ============================================================================
echo "=== 段三：漏记这台 vs 多记那台，分开说 ==="
# ============================================================================
cp "$BASE_CK" "$TMP/ck3.txt"
# 历史最后一行：车A 222（与便条的 000 冲突）、车B 000（对得上）、车D 000（便条里没有）
S3=$(cksec "$TMP/ck3.txt")
mkhist "$TMP/r3.txt" "$(runline 1 "$S3" '车A:222' '车B:000' '车D:000')"
"$CK" --fleet "$F3" --key "$KEY1" --baseline "$TMP/ck3.txt" --save "$TMP/ck3.txt" \
      --runs "$TMP/r3.txt" > "$TMP/3.out" 2>&1
ck "1" "$(grep -cF '· 车A：便条写 000，历史写 222' "$TMP/3.out")" "车A：状态冲突"
ck "1" "$(grep -cF '· 车C：便条里有（000），历史最后一次没记这台' "$TMP/3.out")" \
    "★ 车C：便条有、历史没（措辞不是「冲突」）"
ck "1" "$(grep -cF '· 车D：历史最后一次有（000），便条里没有这台' "$TMP/3.out")" \
    "★ 车D：历史有、便条没"
ck "车A,车C,车D" "$(awk '/两份记录/{f=1;next} /^---/{f=0} f' "$TMP/3.out" | grep -oE '^  · 车[ACD]：' | sed 's/^  · //;s/：//' | paste -sd,)" \
    "★ 顺序：矛盾 → 漏记（A, C, D）"

# ============================================================================
echo "=== 段四：只有便条，没有历史 → 不打 ==="
# ============================================================================
cp "$BASE_CK" "$TMP/ck4.txt"
"$CK" --fleet "$F3" --key "$KEY1" --baseline "$TMP/ck4.txt" --save "$TMP/ck4.txt" \
      > "$TMP/4.out" 2>&1
ck "0" "$?" "没有历史也照跑"
ck "0" "$(grep -cF '两份记录' "$TMP/4.out")" "★ 没有第二份就说不了「对得上」——整段不打"

# ============================================================================
echo "=== 段五：只有历史，没有便条 → 不打 ==="
# ============================================================================
cp "$BASE_RUNS" "$TMP/r5.txt"
"$CK" --fleet "$F3" --key "$KEY1" --runs "$TMP/r5.txt" > "$TMP/5.out" 2>&1
ck "0" "$?" "没有便条也照跑"
ck "0" "$(grep -cF '两份记录' "$TMP/5.out")" "★ 同样不打"

# ============================================================================
echo "=== 段六：排在「连着看」前面 ==="
# ============================================================================
ck "1" "$(awk '/两份记录/{a=NR} /连着看/{b=NR} END{print (a<b)?1:0}' "$TMP/2.out")" \
    "★ 底子对不上要先说，再说「连续几次」"

# ============================================================================
clean_state
echo "=== 结果：通过 $PASS 项，失败 $FAIL 项 ==="
if [ "${KEEP:-0}" = "1" ]; then echo "（临时目录留着：$TMP）"; else rm -rf "$TMP"; fi
[ "$FAIL" -eq 0 ] || exit 1

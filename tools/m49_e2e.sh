#!/usr/bin/env bash
# ============================================================================
# m49_e2e.sh —— M49：变了才记（循环模式下的历史）
#
# 三段，全程只跑一趟真车（材料三台都通过），之后靠复制与手改：
#   1 单趟模式不受影响：跑两次就留两条，哪怕状态一模一样
#   2 循环模式：第一趟记一条；后面状态没变的趟不记，也不误报「两份记录不一致」
#   3 循环模式：材料坏了、状态翻面 → 记下来
#
# 用法：bash tools/m49_e2e.sh [端口，默认 13564]
# ============================================================================
set -u
PORT="${1:-13564}"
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

# ============================================================================
echo "=== 段一：单趟模式不受影响（跑几次留几条）==="
# ============================================================================
R1="$TMP/r1.txt"; C1="$TMP/c1.txt"
"$CK" --fleet "$F3" --key "$KEY1" --save "$C1" --runs "$R1" > "$TMP/1a.out" 2>&1
ck "0" "$?" "第一趟退 0"
ck "1" "$(grep -c '^R ' "$R1")" "★ 第一趟就留一条"
"$CK" --fleet "$F3" --key "$KEY1" --baseline "$C1" --save "$C1" --runs "$R1" > "$TMP/1b.out" 2>&1
ck "2" "$(grep -c '^R ' "$R1")" "★ 状态一模一样，第二趟照样留一条（单趟就是「跑一次记一次」）"

# ============================================================================
echo "=== 段二 / 三：循环模式 —— 不变不记，变了才记 ==="
# ============================================================================
R2="$TMP/r2.txt"; C2="$TMP/c2.txt"
rm -f "$R2"
"$CK" --fleet "$F3" --key "$KEY1" --baseline "$C2" --save "$C2" --runs "$R2" \
      --watch 2 > "$TMP/w.out" 2>&1 &
wpid=$!
sleep 5
n_mid=$(grep -c '^R ' "$R2" 2>/dev/null || echo 0)
ck "1" "$n_mid" "★ 循环跑了约 3 趟，历史里只有 1 条（第一趟，之后没变）"

# 把账改坏一位 → 状态翻面 → 应当记一条
sed -i '2s/./X/2' "$LA"
sleep 5
kill -TERM "$wpid" 2>/dev/null
wait "$wpid"; wrc=$?
sleep 0.2
ck "0" "$wrc" "SIGTERM 之后干净退 0"
ck "2" "$(grep -c '^R ' "$R2")" "★ 状态翻面之后多了一条（2 条）"
ck "1" "$(grep -qF '车A:200' "$R2" && echo 1 || echo 0)" "★ 最后那条记的是 200（账层翻面，流与信封仍通过）"
ck "1" "$(grep -qF '（历史没记：跟最后一条一样）' "$TMP/w.out" && echo 1 || echo 0)" \
    "★ 没记的那几趟在运行日志里说清了原因（沉默档不打报告）"
ck "0" "$(grep -cF '两份记录' "$TMP/w.out")" \
    "★ 也不误报「两份记录不一致」（历史最后一行不是上一趟，秒对不上就不比）"
ck "1" "$(grep -qF '车队便条：已写' "$TMP/w.out" && echo 1 || echo 0)" "便条照滚（心跳还在）"

# ============================================================================
clean_state
echo "=== 结果：通过 $PASS 项，失败 $FAIL 项 ==="
if [ "${KEEP:-0}" = "1" ]; then echo "（临时目录留着：$TMP）"; else rm -rf "$TMP"; fi
[ "$FAIL" -eq 0 ] || exit 1

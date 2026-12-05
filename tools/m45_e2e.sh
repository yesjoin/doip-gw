#!/usr/bin/env bash
# ============================================================================
# m45_e2e.sh —— M45：巡检历史（这台是第一次坏，还是已经坏了三天）
#
# 八段，全程只跑一趟真车（三台车共用一份材料），其余靠"造一份过去的历史"：
#   1 第一次跑：历史里只有这一次，头行与一行 R 都写出来
#   2 第二次跑：没有哪台车跟上次不一样（连续通过不占行）
#   3 连续不通过：预置两次不通过 + 这次真的不通过 → 「连续 3 次不通过」
#   4 恢复：预置两次不通过 + 这次通过 → 「这次通过（上次不通过）」
#   5 断档：序号缺一号 → 报「有人删过行」
#   6 坏行：三行里改坏一行 → 只丢那一行，其余照用
#   7 互斥：--runs 不给 --fleet / 与 --watch 一起 → 退 2
#   8 写不进去：历史目录不存在 → 强制全说，但退出码不改
#
# 用法：bash tools/m45_e2e.sh [端口，默认 13548]
# ============================================================================
set -u
PORT="${1:-13548}"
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

# 造一行历史（含行尾 8hex 校验）
runline() {
    local seq="$1" sec="$2"; shift 2
    local b
    b="R $(printf '%04d' "$seq") $(printf '%08d' "$sec")"
    local c
    for c in "$@"; do b="$b $c"; done
    printf '%s %s\n' "$b" "$(printf '%s' "$b" | sha256sum | cut -c1-8)"
}

# 造一份历史文件：mkhist <out> <行文本>...
mkhist() {
    local out="$1"; shift
    printf 'DOIPRUNS 1\n' > "$out"
    local l
    for l in "$@"; do printf '%s\n' "$l" >> "$out"; done
}

# ---- 一趟真车 ----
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

# 坏账：改一位，让「越权账」这一层读不出来 → 那台车判「不通过」
LA_BAD="$TMP/a_l_bad.txt"
cp "$LA" "$LA_BAD"
sed -i '2s/./X/2' "$LA_BAD"

F3="$TMP/fleet3.txt"
mkfleet "$F3" "车A|$LA|$SA|$EA" "车B|$LA|$SA|$EA" "车C|$LA|$SA|$EA"
F3B="$TMP/fleet3bad.txt"
mkfleet "$F3B" "车A|$LA_BAD|$SA|$EA" "车B|$LA|$SA|$EA" "车C|$LA|$SA|$EA"

# ============================================================================
echo "=== 段一：第一次跑，历史里只有这一次 ==="
# ============================================================================
H="$TMP/h1.txt"
rm -f "$H"
"$CK" --fleet "$F3" --key "$KEY1" --runs "$H" > "$TMP/1.out" 2>&1
ck "0" "$?" "三台车全通过 → 退 0"
ck "1" "$(grep -cF '历史里只有这一次巡检' "$TMP/1.out")" "★ 第一次跑说清「历史里只有这一次」"
ck "1" "$(head -1 "$H" | grep -qE '^DOIPRUNS [1234]( TZ=-?[0-9]+)?( M=[0-9a-f]{8})?( SIG=[0-9a-f]{32})?$' && echo 1 || echo 0)" "历史头行写出来了（M53 起新文件是 v2；M56 起还带 TZ=；M61 起还带 M=）"
ck "1" "$(grep -c '^R ' "$H")" "只有一行 R（就是这次）"
ck "1" "$(grep -cF '这次记上了' "$TMP/1.out")" "并说清这次记上了"

# ============================================================================
echo "=== 段二：第二次跑，没有哪台车跟上次不一样 ==="
# ============================================================================
"$CK" --fleet "$F3" --key "$KEY1" --runs "$H" > "$TMP/2.out" 2>&1
ck "0" "$?" "还是一样 → 退 0"
ck "2" "$(grep -c '^R ' "$H")" "★ 两行历史（追加不覆盖）"
ck "1" "$(grep -cF '没有哪台车跟上次不一样' "$TMP/2.out")" "★ 连续通过不占行（好消息不吵）"
ck "0" "$(grep -cF '连续 2 次通过' "$TMP/2.out")" "不报「连续 N 次通过」"

# ============================================================================
echo "=== 段三：连续不通过 ==="
# ============================================================================
H3="$TMP/h3.txt"
BAD1=$(runline 1 23733 "车A:200")
BAD2=$(runline 2 23734 "车A:200")
mkhist "$H3" "$BAD1" "$BAD2"
"$CK" --fleet "$F3B" --key "$KEY1" --runs "$H3" > "$TMP/3.out" 2>&1
ck "1" "$?" "车A 账读不出来 → 退 1"
ck "1" "$(grep -cF '连续 3 次不通过' "$TMP/3.out")" "★ 核心：这台是第三次坏，不是第一次"
ck "1" "$(grep -cF '· 车A：连续 3 次不通过' "$TMP/3.out")" "点名车A"
ck "3" "$(grep -c '^R ' "$H3")" "历史追加到第三行"
ck "1" "$(grep -cF '连着看（历史 3 次巡检）' "$TMP/3.out")" "表头说清看过几次"

# ============================================================================
echo "=== 段四：恢复（上次不通过，这次通过） ==="
# ============================================================================
H4="$TMP/h4.txt"
mkhist "$H4" "$(runline 1 23733 "车A:200")" "$(runline 2 23734 "车A:200")"
"$CK" --fleet "$F3" --key "$KEY1" --runs "$H4" > "$TMP/4.out" 2>&1
ck "0" "$?" "这次全通过 → 退 0"
ck "1" "$(grep -cF '· 车A：这次通过（上次不通过）' "$TMP/4.out")" "★ 修复也要说得出来"
ck "0" "$(grep -cF '连续' "$TMP/4.out")" "不把钱说成「连续」"

# ============================================================================
echo "=== 段五：序号缺号（有人删过行） ==="
# ============================================================================
H5="$TMP/h5.txt"
mkhist "$H5" "$(runline 1 23733 "车A:000")" "$(runline 3 23735 "车A:000")"
"$CK" --fleet "$F3" --key "$KEY1" --runs "$H5" > "$TMP/5.out" 2>&1
ck "1" "$(grep -cF '序号缺号' "$TMP/5.out")" "★ 缺号要说出来"
ck "1" "$(grep -cF '有人删过行' "$TMP/5.out")" "并说清它意味着什么"
ck "1" "$(grep -cF '可能因此少算' "$TMP/5.out")" "说清对「连续几次」的影响"

# ============================================================================
echo "=== 段六：坏行只丢那一行 ==="
# ============================================================================
H6="$TMP/h6.txt"
GOOD1=$(runline 1 23733 "车A:000")
BROKEN=$(runline 2 23734 "车A:000")
BROKEN=$(printf '%s\n' "$BROKEN" | sed 's/车A:000/车A:200/')
GOOD3=$(runline 3 23735 "车A:000")
mkhist "$H6" "$GOOD1" "$BROKEN" "$GOOD3"
"$CK" --fleet "$F3" --key "$KEY1" --runs "$H6" > "$TMP/6.out" 2>&1
ck "0" "$?" "坏的只是历史里的一行，不影响这次的结论"
ck "1" "$(grep -cF '1 行读不出来' "$TMP/6.out")" "★ 坏行数得出来"
ck "1" "$(grep -cF '其余行照用' "$TMP/6.out")" "并说清其余照用"
ck "1" "$(grep -cF '连着看（历史 3 次巡检）' "$TMP/6.out")" "剩下的三行仍算进历史"

# ============================================================================
echo "=== 段七：互斥 ==="
# ============================================================================
"$CK" --runs "$TMP/x.txt" --deny-ledger "$LA" > "$TMP/7a.out" 2>&1
ck "2" "$?" "--runs 不给 --fleet → 退 2"
"$CK" --fleet "$F3" --key "$KEY1" --runs "$TMP/x.txt" --watch 5 > "$TMP/7b.out" 2>&1
ck "2" "$?" "--runs + --watch → 退 2（循环几小时就把 64 次占满）"

# ============================================================================
echo "=== 段八：历史写不进去 → 强制全说，但退出码不改 ==="
# ============================================================================
"$CK" --fleet "$F3" --key "$KEY1" --runs "$TMP/no_such_dir/h.txt" --quiet > "$TMP/8.out" 2> "$TMP/8.err"
ck "0" "$?" "历史写不进去，三台车仍全通过 → 仍退 0"
ck "1" "$(grep -cF '历史没写进去' "$TMP/8.out")" "★ 说清历史没写进去"
ck "1" "$(grep -cF '趋势从此算不准' "$TMP/8.err")" "并说清为什么要因此出声"
ck "1" "$(grep -cF '=== 车队巡检：3 台车 ===' "$TMP/8.out")" "被强制成全说（不是沉默）"

# ============================================================================
clean_state
echo "=== 结果：通过 $PASS 项，失败 $FAIL 项 ==="
if [ "${KEEP:-0}" = "1" ]; then
    echo "（临时目录留着：$TMP）"
else
    rm -rf "$TMP"
fi
[ "$FAIL" -eq 0 ] || exit 1

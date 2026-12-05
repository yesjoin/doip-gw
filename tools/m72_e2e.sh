#!/usr/bin/env bash
# ============================================================================
# m72_e2e.sh —— M72：删几行、再补几行，条数还变多了
#
# M71 只在「条数一样」时比链指纹。删掉末尾两行、再补三行，条数还变多了：
#   · M70 三个数（DROPPED / 条数 / 最大序号）全变大，不响
#   · M71 条数不一样，直接不比
# 于是「最后那几条被整段换掉」安安静静地过去了（M72 开工前先跑过一遍，退 0）。
#
# M72 让锚多记「最后那一行是谁」：ROW=<8 位小写十六进制>（就是那一行的行尾 sha）。
# 下次巡检按序号认回来，不看条数：
#   同序号还在、行指纹不一样 → 那一行被换过
#   同序号在窗口里找不到     → 那一行被删了
#   序号比窗口还老           → 被滚出去了，不问
#
# 八段（不需要 vcan0）：
#   1 第一趟：建 v3 锚（八段 + MAC）
#   2 第二趟：一致 → 沉默
#   3 ★ 删末尾两行 + 补三行（条数 5→6）→ 指纹不比、数量不响，只有「按序号认人」抓得住
#   4 ★ 删末尾一行 + 补两行（同序号换了内容）→ 抓
#   5 只删不补（条数变少）→ 先撞 M70 的「序号退回去了」（说明分工，不是这条在管）
#   6 M71 写的 v2 锚 → 明说「没记最后那一行是谁」，不误判
#   7 反证：没动过的基线 → 绿
#   8 不给 --anchor → 一个字都不提锚
#
# 用法：bash tools/m72_e2e.sh
# ============================================================================
set -u
CK=./build/doip-checkup
KEY=$(printf '1%.0s' $(seq 64))
TMP="$(mktemp -d)"
FAIL=0
PASS=0
BASE=1764000000

ck() {
    local want="$1" got="$2" what="$3"
    if [ "$want" = "$got" ]; then PASS=$((PASS + 1)); printf '[ok ] %s\n' "$what"
    else FAIL=$((FAIL + 1)); printf '[FAIL] %s（期望 %s，实到 %s）\n' "$what" "$want" "$got"; fi
}
ckhas() {
    local f="$1" pat="$2" what="$3"
    if grep -qF -- "$pat" "$f"; then PASS=$((PASS + 1)); printf '[ok ] %s\n' "$what"
    else FAIL=$((FAIL + 1)); printf '[FAIL] %s（没找到「%s」）\n' "$what" "$pat"; fi
}
cknot() {
    local f="$1" pat="$2" what="$3"
    if grep -qF -- "$pat" "$f"; then FAIL=$((FAIL + 1)); printf '[FAIL] %s（不该有「%s」）\n' "$what" "$pat"
    else PASS=$((PASS + 1)); printf '[ok ] %s\n' "$what"; fi
}

mac()  { printf '%s' "doip-deny|stream|$1" | openssl dgst -sha256 -mac HMAC \
         -macopt "hexkey:$KEY" -r | cut -c1-32; }
hsig() { printf '%s' "doip-runs|head|$1" | openssl dgst -sha256 -mac HMAC \
         -macopt "hexkey:$KEY" -r | cut -c1-32; }
amac() { printf '%s' "doip-anchor|v1|$1" | openssl dgst -sha256 -mac HMAC \
         -macopt "hexkey:$KEY" -r | cut -c1-32; }

mkstream() {
    local f="$1" p
    {
        printf 'DOIPSTREAM 1\n'
        p="S 000001 0E00 22 F190 3 1 0 000003E8"; printf '%s %s\n' "$p" "$(mac "$p")"
        p="H 000002 000007D0";                    printf '%s %s\n' "$p" "$(mac "$p")"
        p="Z 000003 000007D0 000003";             printf '%s %s\n' "$p" "$(mac "$p")"
    } > "$f"
}

row() {   # $1 序号 $2 墙钟 $3 格
    local b
    b=$(printf 'R %04d %08d %d 11112222 %s' "$1" $((1000 + $1)) "$2" "$3")
    printf '%s %s\n' "$b" "$(printf '%s' "$b" | sha256sum | cut -c1-8)"
}

mkhist() {   # $1 文件 $2 DROPPED
    local r="$1" dd="$2" core
    core="DOIPRUNS 3 TZ=28800 DROPPED=$dd"
    {
        printf '%s SIG=%s\n' "$core" "$(hsig "$core")"
        row 1 $((BASE + 60))  车A:200
        row 2 $((BASE + 120)) 车A:200
        row 3 $((BASE + 180)) 车A:200
    } > "$r"
}

mkfleet() {
    local canon
    canon=$(printf 'FLEET 1\nT 车A|-|%s|-' "$2")
    printf '%s\nSUM %s\n' "$canon" "$(printf '%s\n' "$canon" | sha256sum | cut -c1-16)" > "$1/f"
}

run_ck() {   # $1 目录 [附加参数…]
    local d="$1"; shift
    "$CK" --fleet "$d/f" --runs "$d/r" "$@" > "$d/out" 2>&1
    echo $?
}

# 把一份 v3 锚降级成 M71 的 v2 锚：头行 3→2，去掉每行最后那段行指纹，MAC 重算
downgrade_v2() {
    python3 - "$1" "$KEY" <<'PY'
import hmac, hashlib, sys
p, key = sys.argv[1], bytes.fromhex(sys.argv[2])
lines = open(p, encoding='utf-8').read().split('\n')
out = []
for l in lines:
    if l.startswith('DOIPANCHOR 3') or l.startswith('DOIPANCHOR 4') or l.startswith('DOIPANCHOR 5') or l.startswith('DOIPANCHOR 6') or l.startswith('DOIPANCHOR 7'):
        out.append('DOIPANCHOR 2'); continue
    if l.startswith('A '):
        body = ' '.join(l.split(' MAC=')[0].split(' ')[:8])   # 只留 A + 六段 + 链指纹（= v2）
        mac = hmac.new(key, ('doip-anchor|v1|' + body).encode(), hashlib.sha256).hexdigest()[:32]
        out.append(body + ' MAC=' + mac); continue
    out.append(l)
open(p, 'w', encoding='utf-8').write('\n'.join(out))
PY
}

[ -x "$CK" ] || { echo "[FAIL] 没有 $CK（doip-checkup）"; exit 1; }

echo "=== 材料 ==="
mkstream "$TMP/s"
D="$TMP/base"; mkdir -p "$D"; mkfleet "$D" "$TMP/s"; mkhist "$D/r" 0
A="$D/anchor.txt"

# ============================================================================
echo "=== 段一：第一趟 → 建 v3 锚（多记「最后那一行是谁」）==="
# ============================================================================
ck 0 "$(run_ck "$D" --key "$KEY" --runs-keep 100 --anchor "$A")" "第一趟 → 退 0"
ck 1 "$(grep -cE '^DOIPANCHOR (3|4|5|6|7)$' "$A")" "★ 锚头行是 M72 的版本"
ck 1 "$(grep -cE '^A [0-9]{6} [0-9]{8} [0-9]+ [0-9]+ [0-9]+ [0-9]{8} [0-9a-f]{32} [0-9a-f]{8}( [0-9a-f]{8} [0-9a-f]{32})?( [0-9]+ [0-9a-f]{32})?( P=[0-9a-f]{16})?( M=[0-9a-f]{8})? MAC=[0-9a-f]{32}$' "$A")" \
   "★ 锚行八段：… 链指纹 + 最后那一行的指纹 + MAC"

# ============================================================================
echo "=== 段二：第二趟 → 一致就沉默 ==="
# ============================================================================
ck 0 "$(run_ck "$D" --key "$KEY" --runs-keep 100 --anchor "$A")" "第二趟 → 退 0"
cknot "$D/out" "外锚" "★ 一致是默认，不占版面"

# ============================================================================
echo "=== 段三：★ 删末尾两行 + 补三行（条数 5→6，序号接得上）==="
# ============================================================================
D3="$TMP/d3"; cp -a "$D" "$D3"
now=$(date +%s)
head -n -2 "$D3/r" > "$D3/r.new"
row 4 $((now - 120)) 车X:777 >> "$D3/r.new"
row 5 $((now - 60))  车X:777 >> "$D3/r.new"
row 6 "$now"         车X:777 >> "$D3/r.new"
mv "$D3/r.new" "$D3/r"
ck 1 "$(run_ck "$D3" --key "$KEY" --runs-keep 100 --anchor "$D3/anchor.txt")" \
   "删两行补三行 → 退 1"
ckhas "$D3/out" "锚记过的那一行被换过" "★ 按序号认人：同序号、换了内容"
ckhas "$D3/out" "不看条数" "★ 说清这一条跟 M71 的分工（M71 条数一变就不比）"
cknot "$D3/out" "账里的行被换过" "★ M71 那条这次不响（条数变了，它不比 —— 不是它错）"

# ============================================================================
echo "=== 段四：★ 删末尾一行 + 补两行（同序号换了内容）==="
# ============================================================================
D4="$TMP/d4"; cp -a "$D" "$D4"
now=$(date +%s)
head -n -1 "$D4/r" > "$D4/r.new"
row 5 $((now - 60)) 车Y:888 >> "$D4/r.new"
row 6 "$now"        车Y:888 >> "$D4/r.new"
mv "$D4/r.new" "$D4/r"
ck 1 "$(run_ck "$D4" --key "$KEY" --runs-keep 100 --anchor "$D4/anchor.txt")" \
   "删一行补两行 → 退 1"
ckhas "$D4/out" "锚记过的那一行被换过" "★ 同序号 5 换了内容，抓"

# ============================================================================
echo "=== 段五：只删不补（条数变少）→ 先撞 M70 的「序号退回去了」==="
# ============================================================================
D5="$TMP/d5"; cp -a "$D" "$D5"
head -n -2 "$D5/r" > "$D5/r.new"; mv "$D5/r.new" "$D5/r"
ck 1 "$(run_ck "$D5" --key "$KEY" --runs-keep 100 --anchor "$D5/anchor.txt")" "只删不补 → 退 1"
ckhas "$D5/out" "账里少了行（序号退回去了）" "★ 这一种 M70 就抓住了（分工：数量的事归它）"

# ============================================================================
echo "=== 段六：M71 写的 v2 锚 → 说清「没记最后那一行是谁」 ==="
# ============================================================================
D6="$TMP/d6"; cp -a "$D" "$D6"
downgrade_v2 "$D6/anchor.txt"
ck 0 "$(run_ck "$D6" --key "$KEY" --runs-keep 100 --anchor "$D6/anchor.txt")" \
   "老锚 + 没动过的账 → 退 0"
ckhas "$D6/out" "还是 M71 的格式" "★ 明说这一趟比不了「最后那一行」"
ck 1 "$(grep -cE '^A .* [0-9a-f]{8}( [0-9a-f]{8} [0-9a-f]{32})?( [0-9]+ [0-9a-f]{32})?( P=[0-9a-f]{16})?( M=[0-9a-f]{8})? MAC=' "$D6/anchor.txt")" "这一趟起写的是 v3 行（带行指纹）"

# ============================================================================
echo "=== 段七：反证 —— 没动过的基线再跑一趟 ==="
# ============================================================================
ck 0 "$(run_ck "$D" --key "$KEY" --runs-keep 100 --anchor "$A")" "★ 没动过 → 退 0"
cknot "$D/out" "外锚" "★ 红变绿：外锚段消失"

# ============================================================================
echo "=== 段八：不给 --anchor → 一个字都不提锚 ==="
# ============================================================================
ck 0 "$(run_ck "$D" --key "$KEY" --runs-keep 100)" "不给锚 → 照常退 0"
cknot "$D/out" "外锚" "★ 不提锚"

echo ""
echo "--------------------------------"
echo "通过 $PASS 项，失败 $FAIL 项"
rm -rf "$TMP"
[ "$FAIL" -eq 0 ] || exit 1

#!/usr/bin/env bash
# ============================================================================
# m73_e2e.sh —— M73：删中间几行、末尾再补几行（同一批序号上的内容被换过）
#
# M71 只在「条数一样」时比链指纹；M72 只认「最后那一行是谁」。于是：
#   删掉中间一行、末尾再补两行 → 条数还变多了
#     · M70 三个数（DROPPED / 条数 / 最大序号）全变大，不响
#     · M71 条数不一样，直接不比
#     · M72 最后那一行没动，不响
#   又安安静静地过去了（M73 开工前先跑过一遍，退 0）。
#
# M73 让锚再记一段**按序号窗口**的东西：
#   WIN=<8hex 位图> <32hex 指纹>   窗口 = 序号落在 [K-31, K] 的那 32 个位置
#   位图第 i 位 = 「第 K-31+i 行当时在不在」；指纹 = 那些行按序号滚出来的摘要。
# K 是那一趟锚自己记下的最大序号，窗口**不跟着账往前走**，追加的新行撑不走它。
# 位图不一样 → 该在的不在（删了）/ 不该在的冒出来（序号重排）；
# 位图一样而指纹不一样 → 序号一个不多一个不少，内容被换了。
# 缺的全在「现在最老的那一行」下面 → 是滚出去，不比，不冤枉。
#
# 八段（不需要 vcan0）：
#   1 第一趟：建 v4 锚（十段 + 位图 + 指纹 + MAC）
#   2 第二趟：一致 → 沉默
#   3 ★ 删中间一行 + 末尾补两行（条数 3→4）→ 只有窗口抓得住
#   4 ★ 中间一行换个内容 + 末尾补一行（条数 3→4，序号没变）→ 只有窗口抓得住
#   5 只删不补（条数变少）→ 先撞 M70 的「序号退回去了」（说明分工）
#   6 M72 写的 v3 锚 → 明说「没记序号窗口」，不误判
#   7 反证：没动过的基线 → 绿
#   8 不给 --anchor → 一个字都不提锚
#
# 用法：bash tools/m73_e2e.sh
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

# 把一份 v4 锚降级成 M72 的 v3 锚：头行 4→3，去掉每行最后两段（位图 + 窗口指纹），MAC 重算
downgrade_v3() {
    python3 - "$1" "$KEY" <<'PY'
import hmac, hashlib, sys
p, key = sys.argv[1], bytes.fromhex(sys.argv[2])
lines = open(p, encoding='utf-8').read().split('\n')
out = []
for l in lines:
    if l.startswith('DOIPANCHOR 4') or l.startswith('DOIPANCHOR 5') or l.startswith('DOIPANCHOR 6') or l.startswith('DOIPANCHOR 7'):
        out.append('DOIPANCHOR 3'); continue
    if l.startswith('A '):
        body = ' '.join(l.split(' MAC=')[0].split(' ')[:9])   # 只留到行指纹（= v3）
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
echo "=== 段一：第一趟 → 建 v4 锚（多记「序号窗口」）==="
# ============================================================================
ck 0 "$(run_ck "$D" --key "$KEY" --runs-keep 100 --anchor "$A")" "第一趟 → 退 0"
ck 1 "$(grep -cE '^DOIPANCHOR (4|5|6|7)$' "$A")" "★ 锚头行是 M73 的版本"
ck 1 "$(grep -cE '^A [0-9]{6} [0-9]{8} [0-9]+ [0-9]+ [0-9]+ [0-9]{8} [0-9a-f]{32} [0-9a-f]{8} [0-9a-f]{8} [0-9a-f]{32}( [0-9]+ [0-9a-f]{32})?( P=[0-9a-f]{16})?( M=[0-9a-f]{8})? MAC=[0-9a-f]{32}$' "$A")" \
   "★ 锚行十段：… 链指纹 + 最后一行 + 窗口位图 + 窗口指纹 + MAC"

# ============================================================================
echo "=== 段二：第二趟 → 一致就沉默 ==="
# ============================================================================
ck 0 "$(run_ck "$D" --key "$KEY" --runs-keep 100 --anchor "$A")" "第二趟 → 退 0"
cknot "$D/out" "外锚" "★ 一致是默认，不占版面"

# ============================================================================
echo "=== 段三：★ 删中间一行 + 末尾补两行（条数 5→6，最后一行没动）==="
# ============================================================================
# 跑过两趟后账里是 5 条（原有的 3 条 + 巡检自己记的 2 条）；砍掉第 2 行，末尾补两条。
D3="$TMP/d3"; cp -a "$D" "$D3"
now=$(date +%s)
{ sed -n '1,2p' "$D3/r"; sed -n '4,6p' "$D3/r"; } > "$D3/r.new"
mv "$D3/r.new" "$D3/r"
row 6 $((now + 10)) 车X:777 >> "$D3/r"    # 墙钟要晚于锚记的最后一次，别去撞 M70 的「时间倒回去了」
row 7 $((now + 20)) 车X:777 >> "$D3/r"
ck 1 "$(run_ck "$D3" --key "$KEY" --runs-keep 100 --anchor "$D3/anchor.txt")" \
   "删中间补末尾 → 退 1"
ckhas "$D3/out" "锚记过第 2 行在窗口里，账里却找不到了" "★ 窗口位图：中间那一行不见了"
cknot "$D3/out" "账里的行被换过" "★ M71 那条这次不响（条数变了，它不比 —— 不是它错）"
cknot "$D3/out" "锚记过的那一行被换过" "★ M72 那条这次也不响（最后那一行没动）"
cknot "$D3/out" "锚记过的那一行不见了" "★ 同上：M72 只看最后那一行"

# ============================================================================
echo "=== 段四：★ 中间一行换个内容 + 末尾补一行（条数 5→6，序号一个没变）==="
# ============================================================================
D4="$TMP/d4"; cp -a "$D" "$D4"
now=$(date +%s)
{ sed -n '1p' "$D4/r"; sed -n '2p' "$D4/r"; row 2 $((BASE + 120)) 车Y:888; sed -n '4,6p' "$D4/r"; } \
    > "$D4/r.new"
mv "$D4/r.new" "$D4/r"
row 6 $((now + 10)) 车Y:888 >> "$D4/r"
ck 1 "$(run_ck "$D4" --key "$KEY" --runs-keep 100 --anchor "$D4/anchor.txt")" \
   "改中间内容补末尾 → 退 1"
ckhas "$D4/out" "内容却换了" "★ 窗口指纹：序号一个不多一个不少，内容被换"
cknot "$D4/out" "账里的行被换过" "★ M71 那条不响（条数变了）"
cknot "$D4/out" "锚记过的那一行被换过" "★ M72 那条不响（最后那一行没动）"

# ============================================================================
echo "=== 段五：只删不补（条数变少）→ 先撞 M70 的「序号退回去了」==="
# ============================================================================
D5="$TMP/d5"; cp -a "$D" "$D5"
head -n -1 "$D5/r" > "$D5/r.new"; mv "$D5/r.new" "$D5/r"
ck 1 "$(run_ck "$D5" --key "$KEY" --runs-keep 100 --anchor "$D5/anchor.txt")" "只删不补 → 退 1"
ckhas "$D5/out" "账里少了行（序号退回去了）" "★ 这一种 M70 就抓住了（分工：数量的事归它）"

# ============================================================================
echo "=== 段六：M72 写的 v3 锚 → 说清「没记序号窗口」 ==="
# ============================================================================
D6="$TMP/d6"; cp -a "$D" "$D6"
downgrade_v3 "$D6/anchor.txt"
ck 0 "$(run_ck "$D6" --key "$KEY" --runs-keep 100 --anchor "$D6/anchor.txt")" \
   "老锚 + 没动过的账 → 退 0"
ckhas "$D6/out" "还是 M72 的格式" "★ 明说这一趟比不了「同一批序号」"
ck 1 "$(grep -cE '^A .* [0-9a-f]{8} [0-9a-f]{32}( [0-9]+ [0-9a-f]{32})?( P=[0-9a-f]{16})?( M=[0-9a-f]{8})? MAC=' "$D6/anchor.txt")" "这一趟起写的是 v4 行（带窗口）"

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

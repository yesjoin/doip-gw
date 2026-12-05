#!/usr/bin/env bash
# ============================================================================
# m74_e2e.sh —— M74：窗口之外的老行也不能白改
#
# M73 的窗口只有 32 个位置。账跑到 42 条时窗口是 11～42，第 5 条已经出了窗口：
#   删掉第 5 条、末尾补 43、44
#     · 条数 42 → 43，变多了 → M71 不比
#     · 末尾那一行（42）没动 → M72 不响
#     · 窗口 11～42 一条没碰 → M73 不响
#   → 巡检退 0（M74 开工前跑过，见验收报告 §1）。
#
# M74 按**序号分桶**（一桶 32 条），桶一满就固化：
#   BUCKET=<到第几桶> <32hex 桶链摘要>
# 下一趟重算前 N 桶：
#   摘要不一样              → 老行被换过（kBucketChanged）
#   中间某桶缺了一条、新的都在 → 老行被删了（kBucketSet，点名第几条）
#   缺的全是最低那一段       → 从头上滚出去了，不比，不冤枉
#
# 八段（不需要 vcan0）：
#   1 第一趟：建 v5 锚（十三段 + 桶号 + 桶链摘要 + MAC）
#   2 第二趟：一致 → 沉默
#   3 ★ 删窗口外的第 5 条 + 末尾补两条 → 只有「桶」抓得住
#   4 ★ 换窗口外第 7 条的内容 + 末尾补一条 → 只有「桶」抓得住
#   5 只删不补（条数变少）→ 先撞 M70 的「账里少了行」
#   6 M73 写的 v4 锚 → 明说「没记窗口之外那几桶」，不误判
#   7 反证：没动过的基线 → 绿
#   8 不给 --anchor → 一个字都不提锚
#
# 用法：bash tools/m74_e2e.sh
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
    b=$(printf 'R %08d %08d %d 11112222 %s' "$1" $((1000 + $1)) "$2" "$3")
    printf '%s %s\n' "$b" "$(printf '%s' "$b" | sha256sum | cut -c1-8)"
}

mkhist() {   # $1 文件 $2 DROPPED $3 条数
    local r="$1" dd="$2" n="$3" core i
    core="DOIPRUNS 3 TZ=28800 DROPPED=$dd"
    {
        printf '%s SIG=%s\n' "$core" "$(hsig "$core")"
        for i in $(seq 1 "$n"); do row "$i" $((BASE + i * 10)) 车A:200; done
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

del_seq() {  # $1 文件 $2 序号
    python3 - "$1" "$2" <<'PY'
import sys
p, want = sys.argv[1], int(sys.argv[2])
lines = [l for l in open(p, encoding='utf-8').read().split('\n') if l.strip()]
out = [l for l in lines if not (l.startswith('R ') and int(l.split()[1]) == want)]
open(p, 'w', encoding='utf-8').write('\n'.join(out) + '\n')
PY
}

swap_seq() {  # $1 文件 $2 序号 $3 新的格
    python3 - "$1" "$2" "$3" <<'PY'
import sys
p, want, cells = sys.argv[1], int(sys.argv[2]), sys.argv[3]
lines = [l for l in open(p, encoding='utf-8').read().split('\n') if l.strip()]
out = []
for l in lines:
    if l.startswith('R ') and int(l.split()[1]) == want:
        head = ' '.join(l.split()[:5])          # R 序号 秒 墙钟 机器指纹
        body = head + ' ' + cells
        import hashlib
        out.append(body + ' ' + hashlib.sha256(body.encode()).hexdigest()[:8])
    else:
        out.append(l)
open(p, 'w', encoding='utf-8').write('\n'.join(out) + '\n')
PY
}

# 把一份 v5 锚降级成 M73 的 v4 锚：头行 5→4，去掉最后两段（桶号、桶链摘要），MAC 重算
downgrade_v4() {
    python3 - "$1" "$KEY" <<'PY'
import hmac, hashlib, sys
p, key = sys.argv[1], bytes.fromhex(sys.argv[2])
lines = open(p, encoding='utf-8').read().split('\n')
out = []
for l in lines:
    if l.startswith('DOIPANCHOR 5') or l.startswith('DOIPANCHOR 6') or l.startswith('DOIPANCHOR 7'):
        out.append('DOIPANCHOR 4'); continue
    if l.startswith('A '):
        body = ' '.join(l.split(' MAC=')[0].split(' ')[:11])   # 只留到窗口指纹（= v4；桶号、桶链摘要、P= 都去掉）
        mac = hmac.new(key, ('doip-anchor|v1|' + body).encode(), hashlib.sha256).hexdigest()[:32]
        out.append(body + ' MAC=' + mac); continue
    out.append(l)
open(p, 'w', encoding='utf-8').write('\n'.join(out))
PY
}

[ -x "$CK" ] || { echo "[FAIL] 没有 $CK（doip-checkup）"; exit 1; }

echo "=== 材料 ==="
mkstream "$TMP/s"
D="$TMP/base"; mkdir -p "$D"; mkfleet "$D" "$TMP/s"; mkhist "$D/r" 0 40
A="$D/anchor.txt"

# ============================================================================
echo "=== 段一：第一趟 → 建 v5 锚（多记「窗口之外那几桶」）==="
# ============================================================================
ck 0 "$(run_ck "$D" --key "$KEY" --runs-keep 500 --anchor "$A")" "第一趟 → 退 0"
ck 1 "$(grep -cE '^DOIPANCHOR (5|6|7)$' "$A")" "★ 锚头行是 M74 起的版本"
ck 1 "$(grep -cE '^A [0-9]{6} [0-9]{8} [0-9]+ [0-9]+ [0-9]+ [0-9]{8} [0-9a-f]{32} [0-9a-f]{8} [0-9a-f]{8} [0-9a-f]{32} [0-9]+ [0-9a-f]{32}( P=[0-9a-f]{16})?( M=[0-9a-f]{8})? MAC=[0-9a-f]{32}$' "$A")" \
   "★ 锚行十三/十四段：… 窗口位图 + 窗口指纹 + 桶号 + 桶链摘要（+ P=）+ MAC"

# ============================================================================
echo "=== 段二：第二趟 → 一致就沉默 ==="
# ============================================================================
ck 0 "$(run_ck "$D" --key "$KEY" --runs-keep 500 --anchor "$A")" "第二趟 → 退 0"
cknot "$D/out" "外锚" "★ 一致是默认，不占版面"

# ============================================================================
echo "=== 段三：★ 删窗口外的第 5 条 + 末尾补两条（42 → 43）==="
# ============================================================================
D3="$TMP/d3"; cp -a "$D" "$D3"
now=$(date +%s)
del_seq "$D3/r" 5
row 43 $((now + 10)) 车X:777 >> "$D3/r"
row 44 $((now + 20)) 车X:777 >> "$D3/r"
ck 1 "$(run_ck "$D3" --key "$KEY" --runs-keep 500 --anchor "$D3/anchor.txt")" \
   "删老行补新行 → 退 1"
ckhas "$D3/out" "第 5 条（在已经满了的第 1 桶里）不见了" "★ 桶：窗口之外的老行少了一条，还点得出第几条"
cknot "$D3/out" "账里的行被换过" "★ M71 那条不响（条数变了）"
cknot "$D3/out" "同一批序号上的内容被换过" "★ M73 那条不响（第 5 条在窗口外）"

# ============================================================================
echo "=== 段四：★ 换窗口外第 7 条的内容 + 末尾补一条（42 → 43）==="
# ============================================================================
D4="$TMP/d4"; cp -a "$D" "$D4"
now=$(date +%s)
swap_seq "$D4/r" 7 车Y:888
row 43 $((now + 10)) 车Y:888 >> "$D4/r"
ck 1 "$(run_ck "$D4" --key "$KEY" --runs-keep 500 --anchor "$D4/anchor.txt")" \
   "换老行内容补新行 → 退 1"
ckhas "$D4/out" "早就满了，这次重算的摘要却不一样" "★ 桶链摘要：条数变多、末尾没动、窗口没碰，也躲不过"
cknot "$D4/out" "同一批序号上的内容被换过" "★ M73 那条不响（第 7 条在窗口外）"

# ============================================================================
echo "=== 段五：只删不补（条数变少）→ 先撞 M70 的「账里少了行」==="
# ============================================================================
D5="$TMP/d5"; cp -a "$D" "$D5"
del_seq "$D5/r" 5
ck 1 "$(run_ck "$D5" --key "$KEY" --runs-keep 500 --anchor "$D5/anchor.txt")" "只删不补 → 退 1"
ckhas "$D5/out" "账里少了行" "★ 这一种 M70 就抓住了（分工：数量的事归它）"

# ============================================================================
echo "=== 段六：M73 写的 v4 锚 → 说清「没记窗口之外那几桶」 ==="
# ============================================================================
D6="$TMP/d6"; cp -a "$D" "$D6"
downgrade_v4 "$D6/anchor.txt"
ck 0 "$(run_ck "$D6" --key "$KEY" --runs-keep 500 --anchor "$D6/anchor.txt")" \
   "老锚 + 没动过的账 → 退 0"
ckhas "$D6/out" "还是 M73 的格式" "★ 明说这一趟比不了窗口之外的老行"
ck 1 "$(grep -cE '^A .* P=[0-9a-f]{16}( M=[0-9a-f]{8})? MAC=' "$D6/anchor.txt")" "这一趟起写的是 v6 行（带 P=）"

# ============================================================================
echo "=== 段七：反证 —— 没动过的基线再跑一趟 ==="
# ============================================================================
ck 0 "$(run_ck "$D" --key "$KEY" --runs-keep 500 --anchor "$A")" "★ 没动过 → 退 0"
cknot "$D/out" "外锚" "★ 红变绿：外锚段消失"

# ============================================================================
echo "=== 段八：不给 --anchor → 一个字都不提锚 ==="
# ============================================================================
ck 0 "$(run_ck "$D" --key "$KEY" --runs-keep 500)" "不给锚 → 照常退 0"
cknot "$D/out" "外锚" "★ 不提锚"

echo ""
echo "--------------------------------"
echo "通过 $PASS 项，失败 $FAIL 项"
rm -rf "$TMP"
[ "$FAIL" -eq 0 ] || exit 1

#!/usr/bin/env bash
# ============================================================================
# m75_e2e.sh —— M75：锚自己也得连成一条链
#
# M74 之后，锚行一条条都 MAC 过：改一行会被抓。可「整行删掉一行」不用改任何东西 ——
# 剩下的行各自还是好的，M70～M74 比的又只是「最后一行锚」：
#   删掉锚文件中间那一行 → 重新跑一趟，rc=0，一个字都不提（M75 开工前跑过，见验收报告 §1）。
#
# M75 让每行锚记下「上一整行是谁」（P=），锚就连成一条链：
#   链上每一行的 P= 必须等于上一整行的 sha256 前 16 位（第一行对种子）
#   中间少一段       → 接不上（kAnchorLink，退 1）
#   两行对调 / 换行  → 接不上
#   老格式（没有 P=）→ 不硬判，只说明「这一段还看不出来」
#
# 八段（不需要 vcan0）：
#   1 第一趟：建 v6 锚（十四段，末段 P=）
#   2 第二趟：一致 → 沉默
#   3 ★ 删掉锚文件中间那一行 → 退 1，点出第几行
#   4 ★ 两行锚对调 → 退 1
#   5 只删锚的尾巴、账没动 → 不比，不误报（边界：截断归「双方一起回滚」）
#   6 M74 写的 v5 锚 → 明说「前面的行没记前驱」，这一趟起接上
#   7 反证：没动过的基线 → 绿
#   8 不给 --anchor → 一个字都不提锚
#
# 用法：bash tools/m75_e2e.sh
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

del_aline() {   # $1 锚文件 $2 第几条 A 行（从 1 数，头行不算）
    python3 - "$1" "$2" <<'PY'
import sys
p, want = sys.argv[1], int(sys.argv[2])
lines = [l for l in open(p, encoding='utf-8').read().split('\n') if l.strip()]
out, seen = [], 0
for l in lines:
    if l.startswith('A '):
        seen += 1
        if seen == want:
            continue
    out.append(l)
open(p, 'w', encoding='utf-8').write('\n'.join(out) + '\n')
PY
}

swap_aline() {   # $1 锚文件 $2 $3 两条 A 行（从 1 数）
    python3 - "$1" "$2" "$3" <<'PY'
import sys
p, a, b = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
lines = [l for l in open(p, encoding='utf-8').read().split('\n') if l.strip()]
idx = [i for i, l in enumerate(lines) if l.startswith('A ')]
ia, ib = idx[a - 1], idx[b - 1]
lines[ia], lines[ib] = lines[ib], lines[ia]
open(p, 'w', encoding='utf-8').write('\n'.join(lines) + '\n')
PY
}

# 把锚降级成 M74 的 v5：头行 6→5，去掉末段 P=（MAC 重算）
downgrade_v5() {
    python3 - "$1" "$KEY" <<'PY'
import hmac, hashlib, sys
p, key = sys.argv[1], bytes.fromhex(sys.argv[2])
lines = open(p, encoding='utf-8').read().split('\n')
out = []
for l in lines:
    if l.startswith('DOIPANCHOR 6') or l.startswith('DOIPANCHOR 7'):
        out.append('DOIPANCHOR 5'); continue
    if l.startswith('A '):
        toks = [x for x in l.split(' MAC=')[0].split(' ') if not x.startswith('P=') and not x.startswith('M=')]
        body = ' '.join(toks)   # 去掉 P= 和 M=（降级到 v5）
        mac = hmac.new(key, ('doip-anchor|v1|' + body).encode(), hashlib.sha256).hexdigest()[:32]
        out.append(body + ' MAC=' + mac); continue
    out.append(l)
open(p, 'w', encoding='utf-8').write('\n'.join(out))
PY
}

[ -x "$CK" ] || { echo "[FAIL] 没有 $CK（doip-checkup）"; exit 1; }

GENESIS=$(printf '%s' 'doip-anchor|genesis|v1|' | sha256sum | cut -c1-16)

echo "=== 材料 ==="
mkstream "$TMP/s"
D="$TMP/base"; mkdir -p "$D"; mkfleet "$D" "$TMP/s"; mkhist "$D/r" 0 40
A="$D/anchor.txt"

# ============================================================================
echo "=== 段一：第一趟 → 建 v6 锚（十四段，末段 P=）==="
# ============================================================================
ck 0 "$(run_ck "$D" --key "$KEY" --runs-keep 500 --anchor "$A")" "第一趟 → 退 0"
ck 1 "$(grep -cE '^DOIPANCHOR (6|7)$' "$A")" "★ 锚头行是 M75 起的版本（6 或 7 都算）"
ck 1 "$(grep -cE '^A .* [0-9]+ [0-9a-f]{32} P=[0-9a-f]{16}( M=[0-9a-f]{8})? MAC=[0-9a-f]{32}$' "$A")" \
   "★ 锚行十四段：… 桶链摘要 + P=（前驱）+ MAC"
ck 1 "$(grep -cE " P=$GENESIS( M=[0-9a-f]{8})? MAC=" "$A")" "第一行的前驱就是种子（不是随便一个常量）"

# ============================================================================
echo "=== 段二：第二趟 → 一致就沉默 ==="
# ============================================================================
ck 0 "$(run_ck "$D" --key "$KEY" --runs-keep 500 --anchor "$A")" "第二趟 → 退 0"
cknot "$D/out" "外锚" "★ 一致是默认，不占版面"
ck 2 "$(grep -c '^A ' "$A")" "锚里两条（两趟）"

# ============================================================================
echo "=== 段三：★ 删掉锚文件中间那一行 ==="
# ============================================================================
D3="$TMP/d3"; cp -a "$D" "$D3"
del_aline "$D3/anchor.txt" 1
ck 1 "$(run_ck "$D3" --key "$KEY" --runs-keep 500 --anchor "$D3/anchor.txt")" \
   "删中间一行锚 → 退 1"
ckhas "$D3/out" "锚自己断了（中间少了一行）" "★ 说得出是哪一条：链断了"
ckhas "$D3/out" "第 1 行记的「上一行」对不上" "★ 点得出第几行"
cknot "$D3/out" "账里少了行" "★ 账根本没动，不许赖账"
ck 2 "$(grep -c '^A ' "$D3/anchor.txt")" "这一趟照样追加一行（断也接着往下记）"

# ============================================================================
echo "=== 段四：★ 两行锚对调 ==="
# ============================================================================
D4="$TMP/d4"; cp -a "$D" "$D4"
swap_aline "$D4/anchor.txt" 1 2
ck 1 "$(run_ck "$D4" --key "$KEY" --runs-keep 500 --anchor "$D4/anchor.txt")" \
   "对调两行锚 → 退 1"
ckhas "$D4/out" "锚自己断了" "★ 第一行记的前驱已经不是种子了"

# ============================================================================
echo "=== 段五：只砍锚的尾巴、账没动 → 不误报（边界）==="
# ============================================================================
D5="$TMP/d5"; cp -a "$D" "$D5"
del_aline "$D5/anchor.txt" 2
ck 0 "$(run_ck "$D5" --key "$KEY" --runs-keep 500 --anchor "$D5/anchor.txt")" \
   "砍掉最后一行锚 → 退 0（账没少，不能冤枉）"
cknot "$D5/out" "锚自己断了" "★ 尾部截断连得上，这里不装能抓"

# ============================================================================
echo "=== 段六：M74 写的 v5 锚 → 说清「前面没记前驱」 ==="
# ============================================================================
D6="$TMP/d6"; cp -a "$D" "$D6"
downgrade_v5 "$D6/anchor.txt"
ck 0 "$(run_ck "$D6" --key "$KEY" --runs-keep 500 --anchor "$D6/anchor.txt")" \
   "老锚 + 没动过的账 → 退 0"
ckhas "$D6/out" "还是 M74 的格式" "★ 明说这一段还看不出来"
ck 1 "$(tail -1 "$D6/anchor.txt" | grep -cE '^A .* P=[0-9a-f]{16} M=[0-9a-f]{8} MAC=')" "这一趟起写的是 v7 行（带 P= 和 M=）"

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

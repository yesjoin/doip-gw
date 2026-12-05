#!/usr/bin/env bash
# ============================================================================
# m70_e2e.sh —— M70：账在别处也记一份
#
# M69 给头行签了名，但签名和账躺在同一个目录里：
#   · 把签名整笔抹掉 → 判「没签」，跟 M68 之前的老文件分不出来
#   · 有密钥的人改完数再重签一遍 → 验得过
# 根子是同一件事：**判断用的材料，和要被判断的东西，在一起。**
#
# M70 每趟巡检往另一个文件追加一行（锚）：DROPPED / 链上条数 / 最大序号 / 墙钟。
# 锚只增不减，所以它记过的最大值是下界 —— 账变得比它小，就是被改过。
#
# 九段（不需要 vcan0 —— 校的是账，材料全是手造的真格式行）：
#   1 第一趟：建锚，明说「第一次用」和「要和账分开放」
#   2 第二趟：一致 → 沉默
#   3 ★ 改小 DROPPED、还把签名重算了一遍 → 签名沉默，只有锚抓得住
#   4 ★ 抹掉签名 + 改小 → 签名沉默（判「没签」），锚抓得住
#   5 ★ 删掉账里最后两行（签名没动，签名本来就管不着行）→ 锚抓得住
#   6 锚被改一位 → 判「锚被改过」，不是「账不对」
#   7 锚被整份删掉 → 只说「第一次用，或者被删了」——这两件事分不出来
#   8 不给 --anchor → 一个字都不提锚
#   9 反证：把第 3 段改回去 → 绿
#
# 用法：bash tools/m70_e2e.sh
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

mac() { printf '%s' "doip-deny|stream|$1" | openssl dgst -sha256 -mac HMAC \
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

row() {
    local b
    b=$(printf 'R %04d %08d %d 11112222 车A:200' "$1" $((1000 + $1)) "$2")
    printf '%s %s\n' "$b" "$(printf '%s' "$b" | sha256sum | cut -c1-8)"
}

# 一份签过名的历史：头行 DROPPED=$1，三条行
mkhist() {
    local r="$1" dd="$2" core
    core="DOIPRUNS 3 TZ=28800 DROPPED=$dd"
    {
        printf '%s SIG=%s\n' "$core" "$(hsig "$core")"
        row 1 $((BASE + 60)); row 2 $((BASE + 120)); row 3 $((BASE + 180))
    } > "$r"
}

# 头行改成 DROPPED=$2 并重签（模拟「有密钥的人改完再签一遍」）
rehead() {
    local r="$1" dd="$2" core
    core=$(head -1 "$r" | sed 's/ SIG=[0-9a-f]*$//')
    core=$(printf '%s' "$core" | sed "s/DROPPED=[0-9]*/DROPPED=$dd/")
    { printf '%s SIG=%s\n' "$core" "$(hsig "$core")"; tail -n +2 "$r"; } > "$r.new"
    mv "$r.new" "$r"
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

[ -x "$CK" ] || { echo "[FAIL] 没有 $CK（doip-checkup）"; exit 1; }

echo "=== 材料 ==="
mkstream "$TMP/s"
D="$TMP/a"; mkdir -p "$D"; mkfleet "$D" "$TMP/s"; mkhist "$D/r" 7
A="$D/anchor.txt"
echo "（历史：主头行 DROPPED=7、三条行，签名用 KEY；锚放在 $A）"

# ============================================================================
echo "=== 段一：第一趟 → 建锚，明说第一次用、要和账分开放 ==="
# ============================================================================
ck 0 "$(run_ck "$D" --key "$KEY" --runs-keep 100 --anchor "$A")" "第一趟 → 退 0（账没坏）"
ckhas "$D/out" "第一次用锚（或者锚被删了" "★ 分不清是第一次还是被删了 —— 两句都说"
ckhas "$D/out" "锚要和账分开放" "★ 说清前提：放同一个目录等于没锚"
# M71 起锚是 v2（多一段链指纹）：老版本号也认，这个断言只问「头行写出来了没有」
ck 1 "$(grep -cE '^DOIPANCHOR (1|2)$' "$A")" "锚头行写出来了（只写一份）"
ck 1 "$(grep -c '^A ' "$A")" "锚里一行（这一趟）"
ck 1 "$(grep -cE '^A [0-9]{6} [0-9]{8} [0-9]+ 7 [0-9]+ [0-9]{8}( [0-9a-f]{32})? MAC=[0-9a-f]{32}$' "$A")" \
   "★ 锚行记的是账里的样子：DROPPED=7、六段 + MAC"

# ============================================================================
echo "=== 段二：第二趟 → 一致就沉默 ==="
# ============================================================================
ck 0 "$(run_ck "$D" --key "$KEY" --runs-keep 100 --anchor "$A")" "第二趟 → 退 0"
cknot "$D/out" "外锚" "★ 一致是默认，不占版面"
ck 2 "$(grep -c '^A ' "$A")" "锚追加了第二行（只增不减）"

# ============================================================================
echo "=== 段三：★ 改小 DROPPED，还把签名重算了一遍 ==="
# ============================================================================
rehead "$D/r" 1
ck 1 "$(run_ck "$D" --key "$KEY" --runs-keep 100 --anchor "$A")" "改小 + 重签 → 退 1"
cknot "$D/out" "--- 头行的签名 ---" "★ 签名验得过 —— M69 对这一种说不出话"
cknot "$D/out" "对账（头行的账 vs 归档）" "没有归档，M68 对账本来就不跑"
ckhas "$D/out" "--- 外锚（账在别处也记了一份）---" "★ 只有锚开口"
ckhas "$D/out" "账被改小了" "★ 点名是哪一条"
ckhas "$D/out" "锚里记过 DROPPED=7" "★ 说清锚记的是几、现在读到的是几"

# ============================================================================
echo "=== 段四：★ 把签名整笔抹掉，再改小 ==="
# ============================================================================
core=$(head -1 "$D/r" | sed 's/ SIG=[0-9a-f]*$//' | sed 's/DROPPED=[0-9]*/DROPPED=0/')
{ printf '%s\n' "$core"; tail -n +2 "$D/r"; } > "$D/r.new"; mv "$D/r.new" "$D/r"
ck 1 "$(run_ck "$D" --key "$KEY" --runs-keep 100 --anchor "$A")" "撤签 + 改小 → 退 1"
cknot "$D/out" "--- 头行的签名 ---" "★ 撤签之后签名段一个字不说（判「没签」）"
ckhas "$D/out" "账被改小了" "★ 锚照样抓得住"

# ============================================================================
echo "=== 段五：★ 签名不动，删掉账里最后两行 ==="
# ============================================================================
rehead "$D/r" 7
head -n -2 "$D/r" > "$D/r.new"; mv "$D/r.new" "$D/r"
ck 1 "$(run_ck "$D" --key "$KEY" --runs-keep 100 --anchor "$A")" "删行 → 退 1"
cknot "$D/out" "--- 头行的签名 ---" "★ 签名本来就管不着行（它只签头行那一句）"
ckhas "$D/out" "账里少了行" "★ 锚抓的是「见过第几次，现在只到第几次」"

# ============================================================================
echo "=== 段六：锚被改一位 → 判锚，不判账 ==="
# ============================================================================
cp "$A" "$A.bak"
python3 - "$A" <<'PY'
import sys
p = sys.argv[1]
lines = open(p, encoding='utf-8').read().split('\n')
for i, l in enumerate(lines):
    if l.startswith('A '):
        j = l.find(' MAC=') + 6
        lines[i] = l[:j] + ('a' if l[j] != 'a' else 'b') + l[j+1:]
        break
open(p, 'w', encoding='utf-8').write('\n'.join(lines))
PY
ck 1 "$(run_ck "$D" --key "$KEY" --runs-keep 100 --anchor "$A")" "锚被改 → 退 1"
ckhas "$D/out" "锚被改过" "★ 说清「锚被改过」，不混成「账不对」"
cknot "$D/out" "账被改小了" "★ 两件事分开说"
cp "$A.bak" "$A"

# ============================================================================
echo "=== 段七：锚被整份删掉 → 只说「第一次，或者被删了」 ==="
# ============================================================================
rm -f "$A"
ck 0 "$(run_ck "$D" --key "$KEY" --runs-keep 100 --anchor "$A")" "锚没了 → 不冤枉账（退 0）"
ckhas "$D/out" "第一次用锚（或者锚被删了" "★ 分不清就说分不清"
ck 1 "$(grep -c '^A ' "$A")" "这次重新建了一份"

# ============================================================================
echo "=== 段八：不给 --anchor → 一个字都不提锚 ==="
# ============================================================================
ck 0 "$(run_ck "$D" --key "$KEY" --runs-keep 100)" "不给锚 → 照常退 0"
cknot "$D/out" "外锚" "★ 不提锚（M69 的行为一个字没变）"

# ============================================================================
echo "=== 段九：反证 —— 把第 3 段那个数改回去 ==="
# ============================================================================
rehead "$D/r" 7
ck 0 "$(run_ck "$D" --key "$KEY" --runs-keep 100 --anchor "$A")" "★ 改回去 → 退 0（判据不是永远亮着）"
cknot "$D/out" "外锚" "★ 红变绿：外锚段消失"

echo ""
echo "--------------------------------"
echo "通过 $PASS 项，失败 $FAIL 项"
rm -rf "$TMP"
[ "$FAIL" -eq 0 ] || exit 1

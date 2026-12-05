#!/usr/bin/env bash
# ============================================================================
# m71_e2e.sh —— M71：条数保住了，内容还是能被换
#
# M70 的锚只记三个数：DROPPED / 链上条数 / 最大序号。这三个都只增不减，
# 所以「改小」躲不过 —— 但也正因为只看数量，把一行删掉再补一行、
# 序号接得上，三个数一个都没变小，M70 一句话不说。
#
# M71 让锚再多记一个「整条链按顺序滚出来的指纹」：
#     h0 = sha256("doip-chain|v1|")，h = sha256(h ‖ 每条数据行 ‖ "\n")
# 条数一样、指纹不一样 → 中间的内容被动过。条数不一样就不比（追加、滚动都会变条数）。
#
# 八段（不需要 vcan0，材料是手造的真格式行）：
#   1 第一趟：建 v2 锚，锚行里带链指纹
#   2 第二趟：一致 → 沉默（指纹也比过了，只是不说）
#   3 ★ 改一行内容、把行尾 sha 重算一遍 → 签名沉默、M70 三个数全不动，只有指纹开口
#   4 反证：同一份没动过的材料再跑一趟 → 绿
#   5 ★ 把最后一条整行换掉（同序号、同条数）→ 抓
#   6 手加一行（条数变了）→ 不比指纹，不误报
#   7 M70 写的 v1 锚 → 明说是老格式、不误判，这一趟起按新格式记
#   8 不给 --anchor → 一个字都不提锚
#
# ★ 每一段攻击都从「同一份没动过的基线」拷一份出来做：
#   锚记的是「最近一次看到的样子」，被改过之后它就记住了改后的样子 ——
#   在同一份材料上「再改回去」并不等于「回到没改过」，那本来也该红。
#   所以反证用没动过的基线，不用被污染过的那份。
#
# 用法：bash tools/m71_e2e.sh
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

# 改第 $2 条 R 行的第 $3 列，并把行尾的 sha 重算一遍
# —— 模拟「有写权限、没密钥」的人：行自己看着是自洽的。
# 列号（从 0 数）：0=R 1=序号 2=开机秒 3=墙钟 4=指纹 5=格 6=行尾 sha
editcell() {
    python3 - "$1" "$2" "$3" "$4" <<'PY'
import hashlib, sys
p, k, field, val = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
lines = open(p, encoding='utf-8').read().split('\n')
idx = [i for i, l in enumerate(lines) if l.startswith('R ')]
i = idx[k - 1]
parts = lines[i].split(' ')
parts[field] = val
body = ' '.join(parts[:6])
lines[i] = body + ' ' + hashlib.sha256(body.encode()).hexdigest()[:8]
open(p, 'w', encoding='utf-8').write('\n'.join(lines))
PY
}

run_ck() {   # $1 目录 [附加参数…]
    local d="$1"; shift
    "$CK" --fleet "$d/f" --runs "$d/r" "$@" > "$d/out" 2>&1
    echo $?
}

[ -x "$CK" ] || { echo "[FAIL] 没有 $CK（doip-checkup）"; exit 1; }

echo "=== 材料 ==="
mkstream "$TMP/s"
D="$TMP/base"; mkdir -p "$D"; mkfleet "$D" "$TMP/s"; mkhist "$D/r" 0
A="$D/anchor.txt"
echo "（历史：三条行、DROPPED=0；锚放在 $A）"

# ============================================================================
echo "=== 段一：第一趟 → 建 v2 锚，锚行里带链指纹 ==="
# ============================================================================
ck 0 "$(run_ck "$D" --key "$KEY" --runs-keep 100 --anchor "$A")" "第一趟 → 退 0"
ck 1 "$(grep -cE '^DOIPANCHOR (2|3|4|5|6|7)$' "$A")" "★ 锚头行是 M71 起的版本"
ck 1 "$(grep -c '^A ' "$A")" "锚里一行"
ck 1 "$(grep -cE '^A [0-9]{6} [0-9]{8} [0-9]+ [0-9]+ [0-9]+ [0-9]{8} [0-9a-f]{32}( [0-9a-f]{8})?( [0-9a-f]{8} [0-9a-f]{32})?( [0-9]+ [0-9a-f]{32})?( P=[0-9a-f]{16})?( M=[0-9a-f]{8})? MAC=[0-9a-f]{32}$' "$A")" \
   "★ 锚行多了一段：链指纹（32 位十六进制），后面才是 MAC"

# ============================================================================
echo "=== 段二：第二趟 → 一致就沉默 ==="
# ============================================================================
ck 0 "$(run_ck "$D" --key "$KEY" --runs-keep 100 --anchor "$A")" "第二趟 → 退 0"
cknot "$D/out" "外锚" "★ 指纹也比过了，只是不说（一致是默认）"

# ============================================================================
echo "=== 段三：★ 改一行内容，行尾 sha 重算一遍（从基线拷一份来改）==="
# ============================================================================
D3="$TMP/d3"; cp -a "$D" "$D3"
editcell "$D3/r" 3 5 "车A:999"
ck 1 "$(run_ck "$D3" --key "$KEY" --runs-keep 100 --anchor "$D3/anchor.txt")" \
   "改内容 + 重算行尾 sha → 退 1"
cknot "$D3/out" "--- 头行的签名 ---" "★ 签名只签头行，改行它说不出话"
ckhas "$D3/out" "账里的行被换过" "★ 指纹开口，点名是哪一条"
ckhas "$D3/out" "条数还是" "★ 说清：条数一条没少，换的是内容"
ckhas "$D3/out" "M70 那三个数看不见" "★ 把「为什么以前抓不到」也写出来"

# ============================================================================
echo "=== 段四：反证 —— 同一份没动过的基线再跑一趟 ==="
# ============================================================================
ck 0 "$(run_ck "$D" --key "$KEY" --runs-keep 100 --anchor "$A")" \
   "★ 没动过的材料 → 退 0（判据不是永远亮着）"
cknot "$D/out" "外锚" "★ 红变绿：外锚段消失"

# ============================================================================
echo "=== 段五：★ 把最后一条整行换掉（同序号、同条数）==="
# ============================================================================
D5="$TMP/d5"; cp -a "$D" "$D5"
last=$(grep -c '^R ' "$D5/r")
editcell "$D5/r" "$last" 4 "deadbeef"    # 机器指纹只认 8 位小写十六进制
editcell "$D5/r" "$last" 5 "车B:777"
ck 1 "$(run_ck "$D5" --key "$KEY" --runs-keep 100 --anchor "$D5/anchor.txt")" "整行换掉 → 退 1"
ckhas "$D5/out" "账里的行被换过" "★ 条数和最大序号都没退，照样抓得住"

# ============================================================================
echo "=== 段六：手加一行（条数变了）→ 不比指纹，不误报 ==="
# ============================================================================
D6="$TMP/d6"; cp -a "$D" "$D6"
row 90 "$(date +%s)" 车C:100 >> "$D6/r"    # 墙钟要「现在」，不能比账里最后一条还早
ck 0 "$(run_ck "$D6" --key "$KEY" --runs-keep 100 --anchor "$D6/anchor.txt")" \
   "多了一行 → 不误报（退 0）"
cknot "$D6/out" "账里的行被换过" "★ 条数不一样就不比 —— 追加是正常的事"

# ============================================================================
echo "=== 段七：M70 写的 v1 锚 → 说清是老格式，不误判 ==="
# ============================================================================
D7="$TMP/d7"; mkdir -p "$D7"; mkfleet "$D7" "$TMP/s"; mkhist "$D7/r" 0
A7="$D7/anchor.txt"
core=$(printf 'A %06u %08llu %llu %llu %llu %08u' 1 1764000000 $((BASE + 180)) 0 3 3)
printf 'DOIPANCHOR 1\n%s MAC=%s\n' "$core" "$(amac "$core")" > "$A7"
ck 0 "$(run_ck "$D7" --key "$KEY" --runs-keep 100 --anchor "$A7")" "老锚 + 没改过的账 → 退 0"
ckhas "$D7/out" "还是 M70 的格式" "★ 明说这份锚没记指纹，这一类改法这一趟看不出来"
ck 1 "$(grep -c '^DOIPANCHOR 1$' "$A7")" "头行版本号不改（追加写，不为了改版本号重写整份文件）"
ck 1 "$(grep -cE '^A .* [0-9a-f]{32}( [0-9a-f]{8})?( [0-9a-f]{8} [0-9a-f]{32})?( [0-9]+ [0-9a-f]{32})?( P=[0-9a-f]{16})?( M=[0-9a-f]{8})? MAC=[0-9a-f]{32}$' "$A7")" \
   "★ 这一趟起写的是新格式（带链指纹）"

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

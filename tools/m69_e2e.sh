#!/usr/bin/env bash
# ============================================================================
# m69_e2e.sh —— M69：头行也得签个名
#
# M68 结尾自己写了边界：能发现「主比 .1 小」，发现不了「两个都被改小、
# 而且仍然按顺序」。改一个数会被抓，改两个就不会 —— 对账把钥匙又交回给了
# 能改文件的人。
#
# M69 给头行加一笔 SIG=（HMAC-SHA256，域分离 "doip-runs|head|"），
# 滚动时重签；没带密钥就只剥不签。
#
# 九段（不需要 vcan0 —— 校的是签名，材料全是手造的真格式行）：
#   1 带密钥跑一份真历史 → 不说话（签过了是默认）
#   2 手改主文件 DROPPED（7→1）→ 名，退 1
#   3 ★ 主和 .1 一起改小（都改成 1）→ **对账沉默**，只有签名抓得住
#   4 不给密钥 → 只标未验证，不喊被改过，退 0
#   5 换一把密钥 → 判坏（不是「不知道」），退 1
#   6 老文件（头行本来就没 SIG）→ 沉默，退 0
#   7 没带密钥滚动 → 签名撤掉，并且明说「下次带 --key 会重新签上」
#   8 滚动后带密钥再跑 → 重新签上，又安静
#   9 反证：把第 3 段那两个数改回去 → 红变绿
#
# 用法：bash tools/m69_e2e.sh
# ============================================================================
set -u
CK=./build/doip-checkup
KEY=$(printf '1%.0s' $(seq 64))
KEY2=$(printf '2%.0s' $(seq 64))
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

# 头行签名：HMAC(key, "doip-runs|head|" + core) 的前 16 字节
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

row() {   # $1 seq $2 wall
    local b
    b=$(printf 'R %04d %08d %d 11112222 车A:200' "$1" $((1000 + $1)) "$2")
    printf '%s %s\n' "$b" "$(printf '%s' "$b" | sha256sum | cut -c1-8)"
}

# 一份带签名的历史：$1 目录；$2..$5 四个 DROPPED（主 .1 .2 .3）；每级 3 条
mkh() {
    local d="$1" dm="$2" d1="$3" d2="$4" d3="$5"
    local seq=1 core
    for lvl in 3 2 1; do
        eval "local dd=\$d$lvl"
        core="DOIPRUNS 3 TZ=28800 DROPPED=$dd"
        {
            printf '%s SIG=%s\n' "$core" "$(hsig "$core")"
            local i; for i in 1 2 3; do row "$seq" $((BASE + seq * 60)); seq=$((seq + 1)); done
        } > "$d/r.$lvl"
    done
    core="DOIPRUNS 3 TZ=28800 DROPPED=$dm"
    {
        printf '%s SIG=%s\n' "$core" "$(hsig "$core")"
        local i; for i in 1 2 3; do row "$seq" $((BASE + seq * 60)); seq=$((seq + 1)); done
    } > "$d/r"
}

mkfleet() {
    local canon
    canon=$(printf 'FLEET 1\nT 车A|-|%s|-' "$2")
    printf '%s\nSUM %s\n' "$canon" "$(printf '%s\n' "$canon" | sha256sum | cut -c1-16)" > "$1/f"
}

run_ck() {   # $1 目录 [$2 key] [--runs-keep N]
    local d="$1"; shift
    "$CK" --fleet "$d/f" --runs "$d/r" "$@" > "$d/out" 2>&1
    echo $?
}

[ -x "$CK" ] || { echo "[FAIL] 没有 $CK（doip-checkup）"; exit 1; }

echo "=== 材料 ==="
mkstream "$TMP/s"
D="$TMP/ok"; mkdir -p "$D"; mkfleet "$D" "$TMP/s"; mkh "$D" 7 4 4 1
echo "（链：主 7 / .1 4 / .2 4 / .3 1，四个头行都签了名，签名用 KEY1）"

# ============================================================================
echo "=== 段一：签过的历史，带密钥跑 → 一句不多说 ==="
# ============================================================================
ck 0 "$(run_ck "$D" --key "$KEY" --runs-keep 100)" "带密钥巡检 → 退 0"
cknot "$D/out" "头行的签名" "★ 签过了是默认，不占版面"
ck 1 "$(grep -c 'SIG=' "$D/r")" "头行只有一笔 SIG（不是写了两遍）"

# ============================================================================
echo "=== 段二：只改主文件的一个数（7→1）→ 对账和签名都抓 ==="
# ============================================================================
D2="$TMP/one"; mkdir -p "$D2"; mkfleet "$D2" "$TMP/s"; mkh "$D2" 7 4 4 1
sed -i '1s/DROPPED=7/DROPPED=1/' "$D2/r"
ck 1 "$(run_ck "$D2" --key "$KEY" --runs-keep 100)" "改过头行 → 退 1"
ckhas "$D2/out" "--- 头行的签名 ---" "★ 签名单独占一段"
ckhas "$D2/out" "1 级头行的签名对不上" "★ 点名几级不对（这里 1 级）"
ckhas "$D2/out" "头行被改过，或者换了密钥" "★ 说清两种可能，不替人下结论"
ckhas "$D2/out" "对账（头行的账 vs 归档）" "这一种 M68 也抓得到（主 1 < .1 4）"

# ============================================================================
echo "=== 段三：★ 主和 .1 一起改小 —— 对账沉默，只有签名抓得住 ==="
# ============================================================================
D3="$TMP/both"; mkdir -p "$D3"; mkfleet "$D3" "$TMP/s"; mkh "$D3" 7 4 4 1
# 四级一起改成 1：主 ≥ .1 ≥ .2 ≥ .3 仍然成立、差额 0 —— M68 的三条判据全过
sed -i '1s/DROPPED=7/DROPPED=1/' "$D3/r"
sed -i '1s/DROPPED=4/DROPPED=1/' "$D3/r.1" "$D3/r.2"
sed -i '1s/DROPPED=1 /DROPPED=0 /' "$D3/r.3"    # 1 → 0：这一级也一起改了（SIG 在后面，不能用行尾锚）
ck 1 "$(run_ck "$D3" --key "$KEY" --runs-keep 100)" "四级一起改 → 退 1"
cknot "$D3/out" "对账（头行的账 vs 归档）" "★ M68 的三条判据全部成立 —— 它对这一种说不出话"
ckhas "$D3/out" "4 级头行的签名对不上" "★ 签名把四级全抓出来"
ckhas "$D3/out" "这份历史的数一个都别信" "★ 明说数字不可信（不是「不知道」，是「别信」）"

# ============================================================================
echo "=== 段四：不给密钥 → 只标未验证，不喊被改过 ==="
# ============================================================================
run_ck "$D3" --runs-keep 100 > /dev/null
cknot "$D3/out" "头行的签名" "★ 没带密钥就不许喊「被改过」"
ckhas "$D3/out" "资料不全" "★ 但要说清「没验」（流式账那边照旧「资料不全」）"

# ============================================================================
echo "=== 段五：换一把密钥 → 判坏，不是「不知道」 ==="
# ============================================================================
D5="$TMP/wrongkey"; mkdir -p "$D5"; mkfleet "$D5" "$TMP/s"; mkh "$D5" 7 4 4 1
ck 1 "$(run_ck "$D5" --key "$KEY2" --runs-keep 100)" "密钥不对 → 退 1"
ckhas "$D5/out" "头行被改过，或者换了密钥" "★ 两种可能都说（程序分不清是哪一种）"

# ============================================================================
echo "=== 段六：老文件（头行本来就没 SIG）→ 沉默，退 0 ==="
# ============================================================================
D6="$TMP/old"; mkdir -p "$D6"; mkfleet "$D6" "$TMP/s"; mkh "$D6" 7 4 4 1
sed -i '1s/ SIG=[0-9a-f]*$//' "$D6/r"
sed -i '1s/ SIG=[0-9a-f]*$//' "$D6/r.1"
ck 0 "$(run_ck "$D6" --key "$KEY" --runs-keep 100)" "老文件带密钥跑 → 退 0"
cknot "$D6/out" "头行的签名" "★ 没签不是坏 —— 老文件不该天天被点名"

# ============================================================================
echo "=== 段七：没带密钥滚动 → 签名撤掉，并且明说 ==="
# ============================================================================
D7="$TMP/roll"; mkdir -p "$D7"; mkfleet "$D7" "$TMP/s"; mkh "$D7" 7 4 4 1
run_ck "$D7" --runs-keep 2 > /dev/null
ck 0 "$(grep -c 'SIG=' "$D7/r")" "★ 头行的 SIG 被撤掉（不留一个注定验不过的）"
ckhas "$D7/out" "这次没带密钥，头行的签名撤掉了" "★ 撤了要说，不静默降级"
ck 1 "$([ -s "$D7/r.1" ] && echo 1 || echo 0)" "滚动真的发生了（.1 新的）"

# ============================================================================
echo "=== 段八：滚动完带密钥再滚一次 → 重新签上，又安静 ==="
# ============================================================================
# ★ 追加不重写头行：所以要等**下一次滚动**才签得上，不是下一趟巡检。
#   这一点必须自己先认，不然界面上会以为「带 key 跑一趟就修好了」。
run_ck "$D7" --key "$KEY" --runs-keep 1 > /dev/null
ck 1 "$(grep -c 'SIG=' "$D7/r")" "★ 带密钥再滚一次 → 头行又签上了"
run_ck "$D7" --key "$KEY" --runs-keep 100 > /dev/null
cknot "$D7/out" "头行的签名" "★ 签上之后不吭声"

# ============================================================================
echo "=== 段九：反证 —— 把第 3 段那两个数改回去 ==="
# ============================================================================
sed -i '1s/DROPPED=1/DROPPED=7/' "$D3/r"
sed -i '1s/DROPPED=1/DROPPED=4/' "$D3/r.1" "$D3/r.2"
sed -i '1s/DROPPED=0 /DROPPED=1 /' "$D3/r.3"
ck 0 "$(run_ck "$D3" --key "$KEY" --runs-keep 100)" "★ 改回去 → 退 0（这条判据不是永远亮着）"
cknot "$D3/out" "头行的签名" "★ 红变绿：签名段消失"
cknot "$D3/out" "对账（头行的账 vs 归档）" "对账段也不出现"

echo ""
echo "--------------------------------"
echo "通过 $PASS 项，失败 $FAIL 项"
rm -rf "$TMP"
[ "$FAIL" -eq 0 ] || exit 1

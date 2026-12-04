#!/usr/bin/env bash
# ============================================================================
# m68_e2e.sh —— M68：头行的账，用归档对一遍
#
# M67 让头行记了「滚出去多少」，可那个数字只有一个来源：头行自己。
# 头行没签名 —— 谁都能把它改小，改完报告还一本正经地说「一共 13 次」。
#
# M68 拿归档去对：主文件的数、.1 .2 .3 各自冻结的数、各份的行数、
# 还有行里的墙钟（第二个不依赖头行的来源）。对不上就点名。
#
# 七段（不需要 vcan0 —— 这一套校的是账，不是链路，材料全是手造的真格式行）：
#   1 正常：主 7 ≥ .1 4 ≥ .2 4 ≥ .3 1，时间一路向前 → 一句都不多说
#   2 ★ 主被改小成 1（.1 还是 4）→ 点名「头行被改小，或文件被换过」+ 少了 3 次
#   3 ★ 归档被调位（.2 写 12，.1 只写 9）→ 点名第几级
#   4 ★ 时间往回走（主文件那几条比 .1 还早）→ 点名，且不摆数字（总数是平的）
#   5 老文件（主头行没 DROPPED）→ 说「没记」，不许喊「对不上」
#   6 没归档（只有主文件）→ 没滚过，不许喊「对不上」
#   7 反证：第 2 段那份改回来 → 又安静（红是真的会红，绿也是真的会绿）
#
# 用法：bash tools/m68_e2e.sh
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
    if [ "$want" = "$got" ]; then
        PASS=$((PASS + 1)); printf '[ok ] %s\n' "$what"
    else
        FAIL=$((FAIL + 1)); printf '[FAIL] %s（期望 %s，实到 %s）\n' "$what" "$want" "$got"
    fi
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

# 一段流：头行 + 一条挡回 + 一条心跳 + 收尾（MAC 与 C++ 端同一个口径）
mac() { printf '%s' "doip-deny|stream|$1" | openssl dgst -sha256 -mac HMAC \
        -macopt "hexkey:$KEY" -r | cut -c1-32; }

mkstream() {
    local f="$1" p
    {
        printf 'DOIPSTREAM 1\n'
        p="S 000001 0E00 22 F190 3 1 0 000003E8";    printf '%s %s\n' "$p" "$(mac "$p")"
        p="H 000002 000007D0";                        printf '%s %s\n' "$p" "$(mac "$p")"
        p="Z 000003 000007D0 000003";                 printf '%s %s\n' "$p" "$(mac "$p")"
    } > "$f"
}

# 一条 v3 行：R 序号4 秒8 墙钟 指纹 cells… 校验8（校验 = sha256(行)[:8]）
row() {   # $1 seq $2 wall
    local b
    b=$(printf 'R %04d %08d %d 11112222 车A:200' "$1" $((1000 + $1)) "$2")
    printf '%s %s\n' "$b" "$(printf '%s' "$b" | sha256sum | cut -c1-8)"
}

# 造一整条链：$1 目录；$2..$5 四个 DROPPED（主 .1 .2 .3）；每级 3 条，序号连号
mkh() {
    local d="$1" dm="$2" d1="$3" d2="$4" d3="$5"
    local seq=1 i
    for lvl in 3 2 1; do
        eval "local dd=\$d$lvl"
        {
            printf 'DOIPRUNS 3 TZ=28800 DROPPED=%s\n' "$dd"
            for i in 1 2 3; do row "$seq" $((BASE + seq * 60)); seq=$((seq + 1)); done
        } > "$d/r.$lvl"
    done
    {
        printf 'DOIPRUNS 3 TZ=28800 DROPPED=%s\n' "$dm"
        for i in 1 2 3; do row "$seq" $((BASE + seq * 60)); seq=$((seq + 1)); done
    } > "$d/r"
}

mkfleet() {   # $1 目录 $2 流文件
    local canon
    canon=$(printf 'FLEET 1\nT 车A|-|%s|-' "$2")
    printf '%s\nSUM %s\n' "$canon" "$(printf '%s\n' "$canon" | sha256sum | cut -c1-16)" > "$1/f"
}

run_ck() {    # $1 目录
    "$CK" --fleet "$1/f" --key "$KEY" --runs "$1/r" --runs-keep 100 > "$1/out" 2>&1
    echo $?
}

[ -x "$CK" ] || { echo "[FAIL] 没有 $CK（doip-checkup）"; exit 1; }
[ -d "$TMP" ] || { echo "[FAIL] 建不了临时目录"; exit 1; }

echo "=== 材料 ==="
mkstream "$TMP/s"
D="$TMP/ok"; mkdir -p "$D"; mkfleet "$D" "$TMP/s"; mkh "$D" 7 4 4 1
echo "（链：主 7 / .1 4 / .2 4 / .3 1，每级 3 条，序号连号 —— 这是一份滚过 .3 的正常历史）"

# ============================================================================
echo "=== 段一：正常的账要安静 ==="
# ============================================================================
ck 0 "$(run_ck "$D")" "正常历史 → 退 0"
cknot "$D/out" "对账" "★ 对得上就一句都不多说（一致是默认）"
ckhas "$D/out" "其中 7 次已经滚出去" "M67 的「一共」照旧说得出来"

# ============================================================================
echo "=== 段二：主文件头行被改小（1 < .1 的 4）==="
# ============================================================================
D2="$TMP/below"; mkdir -p "$D2"; mkfleet "$D2" "$TMP/s"; mkh "$D2" 1 4 4 1
run_ck "$D2" > /dev/null
ckhas "$D2/out" "--- 对账（头行的账 vs 归档）---" "★ 对不上要单独占一段"
ckhas "$D2/out" "主文件头行写 DROPPED=1，.1 写 DROPPED=4" "★ 两个数都摆出来"
ckhas "$D2/out" "头行被改小" "★ 说人话：被改小，或文件被换过"
ckhas "$D2/out" "头行少了 3 次" "★ 少了多少次也说出来（不是含糊一句「对不上」）"
ckhas "$D2/out" "这份历史的账别当准" "★ 明说这份账不能当准 —— 不是把报告作废"
ckhas "$D2/out" "结论" "★ 对不上账不耽误出结论（照常判车）"

# ============================================================================
echo "=== 段三：归档被调位（.2 写 12，比更新的 .1 还大）==="
# ============================================================================
D3="$TMP/mono"; mkdir -p "$D3"; mkfleet "$D3" "$TMP/s"; mkh "$D3" 9 9 12 4
run_ck "$D3" > /dev/null
ckhas "$D3/out" ".2 写 DROPPED=12，比它更新的 .1 的 9 还大" "★ 点名是哪一级"
ckhas "$D3/out" "归档被调过位置" "★ 说清这可能是什么事"
cknot "$D3/out" "头行少了" "★ 这一种不是「少记」，不许套那句（事实要分得清）"

# ============================================================================
echo "=== 段四：时间往回走（第二个独立来源）==="
# ============================================================================
D4="$TMP/time"; mkdir -p "$D4"; mkfleet "$D4" "$TMP/s"; mkh "$D4" 7 4 4 1
# 把主文件那三条的墙钟改早，校验跟着重算 —— 头行一个字不动，只有行的时间不对
python3 - "$D4/r" "$BASE" <<'PYEOF'
import hashlib, sys
path, base = sys.argv[1], int(sys.argv[2])
lines = open (path, encoding="utf-8").read ().splitlines ()
out = [lines[0]]
for i, ln in enumerate (lines[1:]):
    f = ln.split (" ")
    f[3] = str (base - 900 + i * 60)
    body = " ".join (f[:6])                       # R 序号 秒 墙钟 指纹 cells
    out.append (body + " " + hashlib.sha256 (body.encode ()).hexdigest ()[:8])
open (path, "w", encoding="utf-8").write ("\n".join (out) + "\n")
PYEOF
run_ck "$D4" > /dev/null
ckhas "$D4/out" "行的时间往回走了" "★ 头行的数全对，行的时间不对 → 照样点名"
ckhas "$D4/out" "第 .1 级之后" "★ 点名断在哪一环"
cknot "$D4/out" "两头算" "★ 这一种总数是平的，不摆数字（摆了只会让人多算一遍）"

# ============================================================================
echo "=== 段五：老文件（主头行没 DROPPED）→ 说没记，不许说对不上 ==="
# ============================================================================
D5="$TMP/old"; mkdir -p "$D5"; mkfleet "$D5" "$TMP/s"; mkh "$D5" 0 4 4 1
sed -i '1s/ DROPPED=0$//' "$D5/r"
run_ck "$D5" > /dev/null
cknot "$D5/out" "对账（头行的账 vs 归档）" "★ 没记 DROPPED 就不许喊「对不上」"
ckhas "$D5/out" "更早滚出去多少，这份历史没记" "★ 老实说不知道（M67 的老话照旧）"

# ============================================================================
echo "=== 段六：没归档（只有主文件）→ 没滚过，没什么可对 ==="
# ============================================================================
D6="$TMP/noarch"; mkdir -p "$D6"; mkfleet "$D6" "$TMP/s"
{ printf 'DOIPRUNS 3 TZ=28800 DROPPED=0\n'; row 1 $((BASE + 60)); row 2 $((BASE + 120)); } > "$D6/r"
run_ck "$D6" > /dev/null
cknot "$D6/out" "对账（头行的账 vs 归档）" "★ 没归档就不喊对不上"
ck 1 "$(grep -c '历史 3 次巡检' "$D6/out")" "链上就是全部（两条 + 这次）"

# ============================================================================
echo "=== 段七：反证 —— 把段二那个改回去，必须又安静 ==="
# ============================================================================
D7="$TMP/again"; mkdir -p "$D7"; mkfleet "$D7" "$TMP/s"; mkh "$D7" 1 4 4 1
run_ck "$D7" > /dev/null
ckhas "$D7/out" "对账（头行的账 vs 归档）" "改小的时候会红（先确认红过）"
sed -i '1s/DROPPED=1/DROPPED=4/' "$D7/r"      # 只动这一个数，别的一个字不改
run_ck "$D7" > /dev/null
cknot "$D7/out" "对账（头行的账 vs 归档）" "★ 改回去 → 红变绿（这条判据不是永远亮着）"

echo ""
echo "--------------------------------"
echo "通过 $PASS 项，失败 $FAIL 项"
rm -rf "$TMP"
[ "$FAIL" -eq 0 ] || exit 1

#!/usr/bin/env bash
# ============================================================================
# m76_e2e.sh —— M76：锚对着哪份账，得说出来
#
# M75 之后，锚自己连成链了。可它没说「我是对着哪份账记的」：
#   · 换台机器巡检（或者把别处的锚拷过来），锚上的数根本不是这份账的 ——
#     比下去全是「账里少了行」「序号退回去了」，冤枉账；
#   · 反过来，拿一份别处的锚顶上去，本机账的改动就被「比错了对象」掩盖。
# 拿 M75 的二进制实跑：把 A 的锚拷到 B（B 的账是另一台机器记的），
#   B 的巡检报「账里少了行（序号退回去了）」—— 账一个字没动（见验收报告 §1）。
#
# M76 让每行锚记下「这份账是哪台机器记的」（M=8 位，与历史行同一个口径）：
#   锚上的 M 和这次账里的 M 不一样 → 只说「锚不是这份账的」，这一趟不比、不判账（退 0）
#   老锚没记 M                    → 不硬判，明说「这一趟只能照旧比」
#   账里本来就没指纹（老 v1/v2）   → 无处可比，也不硬判
#
# 八段（不需要 vcan0）：
#   1 第一趟：建 v7 锚（十五段，M= 在 P= 之后）
#   2 第二趟：一致 → 沉默（M 一样）
#   3 ★ 把锚改成「另一个机器记的」→ 只说锚不是这份账的，不判账、退 0
#   4 ★ 同一份锚 + 账真被改小 → 仍然只说「不是这份账的」（foreign 时不比 —— 边界）
#   5 这一趟已写下本机 M → 再跑一趟沉默（换手之后接上）
#   6 M75 的 v6 锚（有 P= 没 M=）→ 明说「这一趟只能照旧比」，退 0
#   7 反证：干净基线再跑 → 沉默
#   8 不给 --anchor → 一个字都不提锚
#
# 用法：bash tools/m76_e2e.sh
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

row() {   # $1 序号 $2 墙钟 $3 机器指纹 $4 格
    local b
    b=$(printf 'R %08d %08d %d %s %s' "$1" $((1000 + $1)) "$2" "$3" "$4")
    printf '%s %s\n' "$b" "$(printf '%s' "$b" | sha256sum | cut -c1-8)"
}

mkhist() {   # $1 文件 $2 DROPPED $3 条数
    local r="$1" dd="$2" n="$3" core i
    core="DOIPRUNS 3 TZ=28800 DROPPED=$dd"
    {
        printf '%s SIG=%s\n' "$core" "$(hsig "$core")"
        for i in $(seq 1 "$n"); do row "$i" $((BASE + i * 10)) 0904960e 车A:200; done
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

# 把一份锚整份改成「另一个机器记的」：每行换上新的 M=，重算 MAC，再重连 P= 链。
# 这就是「从别处拷了一份锚过来」的样子 —— 内部完全自洽，只是对着的不是这份账。
reforge_m() {   # $1 锚文件 $2 新的机器指纹
    python3 - "$1" "$2" "$KEY" <<'PY'
import hmac, hashlib, sys
p, newm, key = sys.argv[1], sys.argv[2], bytes.fromhex(sys.argv[3])
lines = [l for l in open(p, encoding='utf-8').read().split('\n') if l.strip()]
hdr = [l for l in lines if not l.startswith('A ')]
rows = [l for l in lines if l.startswith('A ')]
def mac_of(body):
    return hmac.new(key, ('doip-anchor|v1|' + body).encode(), hashlib.sha256).hexdigest()[:32]
genesis = hashlib.sha256(b'doip-anchor|genesis|v1|').hexdigest()[:16]
out, prev = [], genesis
for l in rows:
    body = l.split(' MAC=')[0]
    toks = [t for t in body.split(' ') if not t.startswith('M=')]
    toks = [t for t in toks if not t.startswith('P=')]
    toks.append('M=' + newm)
    body = ' '.join(toks[:-1]) + ' P=' + prev + ' ' + toks[-1]
    line = body + ' MAC=' + mac_of(body)
    out.append(line)
    prev = hashlib.sha256(line.encode()).hexdigest()[:16]
open(p, 'w', encoding='utf-8').write('\n'.join(hdr + out) + '\n')
PY
}

# 把锚降级成 M75 的 v6：头行 7→6，去掉 M= 段（MAC 重算、P= 重连）
downgrade_v6() {
    python3 - "$1" "$KEY" <<'PY'
import hmac, hashlib, sys
p, key = sys.argv[1], bytes.fromhex(sys.argv[2])
lines = [l for l in open(p, encoding='utf-8').read().split('\n') if l.strip()]
hdr, rows = [], []
for l in lines:
    if l.startswith('DOIPANCHOR 7'): hdr.append('DOIPANCHOR 6')
    elif l.startswith('A '): rows.append(l)
    else: hdr.append(l)
def mac_of(body):
    return hmac.new(key, ('doip-anchor|v1|' + body).encode(), hashlib.sha256).hexdigest()[:32]
genesis = hashlib.sha256(b'doip-anchor|genesis|v1|').hexdigest()[:16]
out, prev = [], genesis
for l in rows:
    toks = [t for t in l.split(' MAC=')[0].split(' ') if not t.startswith('M=') and not t.startswith('P=')]
    body = ' '.join(toks) + ' P=' + prev
    line = body + ' MAC=' + mac_of(body)
    out.append(line)
    prev = hashlib.sha256(line.encode()).hexdigest()[:16]
open(p, 'w', encoding='utf-8').write('\n'.join(hdr + out) + '\n')
PY
}

[ -x "$CK" ] || { echo "[FAIL] 没有 $CK（doip-checkup）"; exit 1; }

MINE=$(./build/doip-machine 2>/dev/null || true)   # 本机的机器指纹（有这个工具就用它）
[ -n "$MINE" ] || MINE=0904960e

echo "=== 材料 ==="
mkstream "$TMP/s"
D="$TMP/base"; mkdir -p "$D"; mkfleet "$D" "$TMP/s"; mkhist "$D/r" 0 6
A="$D/anchor.txt"

# ============================================================================
echo "=== 段一：第一趟 → 建 v7 锚（十五段，M= 在 P= 之后）==="
# ============================================================================
ck 0 "$(run_ck "$D" --key "$KEY" --runs-keep 500 --anchor "$A")" "第一趟 → 退 0"
ck 1 "$(grep -c '^DOIPANCHOR 7$' "$A")" "★ 锚头行是 M76 的版本"
ck 1 "$(grep -cE '^A .* P=[0-9a-f]{16} M=[0-9a-f]{8} MAC=[0-9a-f]{32}$' "$A")" \
   "★ 锚行十五段：… P=（前驱）+ M=（机器指纹）+ MAC"
ckhas "$A" " M=$MINE " "★ 记的就是这份账的机器指纹"

# ============================================================================
echo "=== 段二：第二趟 → 一致就沉默 ==="
# ============================================================================
ck 0 "$(run_ck "$D" --key "$KEY" --runs-keep 500 --anchor "$A")" "第二趟 → 退 0"
cknot "$D/out" "外锚" "★ 一致是默认，不占版面"

# ============================================================================
echo "=== 段三：★ 把锚改成「另一个机器记的」→ 只说这一句，不判账 ==="
# ============================================================================
D3="$TMP/d3"; cp -a "$D" "$D3"
reforge_m "$D3/anchor.txt" 11112222
ck 0 "$(run_ck "$D3" --key "$KEY" --runs-keep 500 --anchor "$D3/anchor.txt")" \
   "★ 锚不是这份账的 → 退 0（不冤枉账）"
ckhas "$D3/out" "锚不是这份账的" "★ 说得出是哪一条"
ckhas "$D3/out" "锚上记的是 11112222 记的那份账" "★ 两边都点出来"
cknot "$D3/out" "账里少了行" "★ 不再误报「账里少了行」"
ckhas "$D3/anchor.txt" " M=$MINE " "这一趟新写的锚行记的是这份账的机器指纹"

# ============================================================================
echo "=== 段四：★ 同一份「别处的锚」+ 账真被改小 → 仍然只说「不是这份账的」==="
# ============================================================================
D4="$TMP/d4"; cp -a "$D" "$D4"
reforge_m "$D4/anchor.txt" 11112222
python3 - "$D4/r" <<'PY'
import sys
p = sys.argv[1]
lines = [l for l in open(p, encoding='utf-8').read().split('\n') if l.strip()]
out, seen = [], 0
for l in lines:
    if l.startswith('R '):
        seen += 1
        if seen > 3: continue
    out.append(l)
open(p, 'w', encoding='utf-8').write('\n'.join(out) + '\n')
PY
ck 0 "$(run_ck "$D4" --key "$KEY" --runs-keep 500 --anchor "$D4/anchor.txt")" \
   "★ 锚不对着这份账 → 这一趟不比，退 0"
cknot "$D4/out" "账里少了行" "★ 这一种也说出来：foreign 的时候不比（边界，不装能抓）"

# ============================================================================
echo "=== 段五：换手之后接上 —— 再跑一趟就沉默了 ==="
# ============================================================================
ck 0 "$(run_ck "$D3" --key "$KEY" --runs-keep 500 --anchor "$D3/anchor.txt")" "★ 再来一趟 → 退 0"
cknot "$D3/out" "锚不是这份账的" "★ 沉默（最后一行锚已经是本机记的了）"

# ============================================================================
echo "=== 段六：M75 的 v6 锚（有 P= 没 M=）→ 明说「只能照旧比」==="
# ============================================================================
D6="$TMP/d6"; cp -a "$D" "$D6"
downgrade_v6 "$D6/anchor.txt"
ck 0 "$(run_ck "$D6" --key "$KEY" --runs-keep 500 --anchor "$D6/anchor.txt")" \
   "老锚 + 没动过的账 → 退 0"
ckhas "$D6/out" "还是 M75 的格式" "★ 明说这一趟只能照旧比"
ck 1 "$(grep -cE '^A .* M=[0-9a-f]{8} MAC=' "$D6/anchor.txt")" "这一趟起写的是 v7 行（带 M=）"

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

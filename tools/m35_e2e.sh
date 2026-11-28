#!/usr/bin/env bash
# ============================================================================
# m35_e2e.sh —— M35 端到端：越权账的签名（DOIPDENY 2 / SIG）
#
# 段一  网关带 --deny-sign-key 跑一次，撞 4 次 → 账是 DOIPDENY 2 + SIG 行；
#       不给 --key 去读：能读（退 0），但必须报「有签名，但没验」——不是坏账，也不是可信
# 段二  给对的 --key：验过（退 0）；给错的 --key：判坏（退 1）；key 长度不对：用法错（退 2）
# 段三  改一位账（并把 SUM 重算）：
#         不给 key → 读得通（**这就是没签名的账的处境**：改了也看不出来）
#         给 key   → 判坏，而且拦住它的是 SIG 不是 SUM（"重算 SUM 也救不了"）
#       再跑两份（一份签名、一份 v1）合并：--key 全验；不给 key 报「2 份没验」
#       合并里有改过的份 → 整次不给（与「一份坏」同一口径）
#
# 用法：bash tools/m35_e2e.sh [port] [port2]
# ============================================================================
set -u
PORT="${1:-13514}"
PORT2="${2:-13515}"
GW=./build/doip-gateway
ECU=./build/stub-ecu
DN=./build/doip-deny
PY=python3
STD="stdbuf -oL -eL"
HERE="$(cd "$(dirname "$0")" && pwd)"
TMP="$(mktemp -d)"
FAIL=0
PASS=0

# 固定的两把测试密钥（64 位十六进制）。写死才可复现，别用随机。
KEY1=1111111111111111111111111111111111111111111111111111111111111111
KEY2=2222222222222222222222222222222222222222222222222222222222222222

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

# 跑一次：起 ECU + 网关（防火墙 + DID 白名单 + 越权账 [+ 签名]），让指定 SA 撞 times 次。
run_once() {
    local port="$1" sa="$2" times="$3" ledger="$4" sign="${5:-}"
    clean_state
    $STD "$ECU" --iface vcan0 --rx 18DA00F1 --tx 18DAF100 --vin LSVCC0000C7654321 --hw 03 \
        --battery-mv 12100 --delay-ms 8 --seconds 14 \
        --flash --flash-block 34 --flash-max 65536 --secure > "$TMP/ecu.$port.log" 2>&1 &
    sleep 1.2
    local signarg=()
    if [ -n "$sign" ]; then signarg=(--deny-sign-key "$sign"); fi
    $STD "$GW" --iface vcan0 --port "$port" --seconds 9 \
        --route 0x0006:18DA00F1:18DAF100:网关ECU --power-mode 1 \
        --enforce-ops --grant 0E00:read --grant 0E01:write --default-grant read \
        --did-guard --did-default guarded --did F1B0:secret \
        --deny-ledger "$ledger" "${signarg[@]}" > "$TMP/gw.$port.log" 2>&1 &
    local gwpid=$!
    sleep 1.0
    $PY "$HERE/m34_check.py" "$port" "$sa" "$times" > "$TMP/hit.$sa.$port.log" 2>&1
    local rc=$?
    wait "$gwpid" 2>/dev/null
    sleep 0.2
    return $rc
}

# 改一条账（把次数 00000004 改成 00000006）并把 SUM 重算 —— 模拟「会重算校验和的改账人」。
# SIG 行原样留着，所以签名必然对不上。
forge() {
    local src="$1" dst="$2"
    $PY - "$src" "$dst" <<'PYEOF' 2>/dev/null
import hashlib, sys
src, dst = sys.argv[1], sys.argv[2]
lines = open(src, encoding='utf-8').read().rstrip('\n').split('\n')
sum_i = next(i for i, l in enumerate(lines) if l.startswith('SUM '))
for i, l in enumerate(lines):
    if l.startswith('D '):
        lines[i] = l[:21] + '00000006' + l[29:]
        break
pre = '\n'.join(lines[:sum_i]) + '\n'
lines[sum_i] = 'SUM ' + hashlib.sha256(pre.encode()).hexdigest()[:16]
open(dst, 'w', encoding='utf-8').write('\n'.join(lines) + '\n')
PYEOF
}

echo "=== 环境 ==="
[ -d /sys/class/net/vcan0 ] || { echo "[FAIL] vcan0 不存在"; exit 1; }
die() { echo "[FAIL] $1"; clean_state; exit 1; }
[ -x "$GW" ] || die "没有 $GW"
[ -x "$ECU" ] || die "没有 $ECU"
[ -x "$DN" ] || die "没有 $DN"

# ============================================================================
echo "=== 段一：带签名跑一次 —— 账是 DOIPDENY 2，不给 key 只能「未验证」 ==="
# ============================================================================
run_once "$PORT" 0E00 4 "$TMP/d1.txt" "$KEY1"
ck "0" "$?" "run1：签名模式下撞 4 次全中"
ck "4" "$(sed -n 's/^HIT_33=//p' "$TMP/hit.0E00.$PORT.log")" "run1 撞中 4 次"
ck "1" "$(grep -cF 'DOIPDENY 2' "$TMP/d1.txt")" "账头是 DOIPDENY 2"
ck "0" "$(grep -cF 'DOIPDENY 1' "$TMP/d1.txt")" "不是 v1（旧格式）"
ck "1" "$(grep -cE '^SIG [0-9a-f]{32}$' "$TMP/d1.txt")" "有一行 SIG，正好 32 位小写十六进制"
ck "1" "$(grep -cF '账会签名（DOIPDENY 2' "$TMP/gw.$PORT.log")" "启动横幅就说清了账会签名"
ck "1" "$(grep -cF 'DOIPDENY 2 已签名' "$TMP/gw.$PORT.log")" "退账时说清写出去的是签名版"

"$DN" --ledger "$TMP/d1.txt" > "$TMP/one.log" 2>&1
ck "0" "$?" "不给 key 也能读（不是坏账）"
ck "1" "$(grep -cF '签名：有，但没验' "$TMP/one.log")" "明确报「有签名，但没验」"
ck "1" "$(grep -cF '未验证' "$TMP/one.log")" "并把「未验证」这个词说出来（不冒充可信）"
ck "1" "$(grep -cF '合计：4 次挡回，1 条记录' "$TMP/one.log")" "不给 key 也不影响统计（4 次 / 1 条）"

# ============================================================================
echo "=== 段二：给对的 key 验过，给错的 key 判坏 ==="
# ============================================================================
"$DN" --ledger "$TMP/d1.txt" --key "$KEY1" > "$TMP/ok.log" 2>&1
ck "0" "$?" "对的 key → 退 0"
ck "1" "$(grep -cF '签名：通过' "$TMP/ok.log")" "报「签名：通过」"
ck "1" "$(grep -cF 'HMAC-SHA256 前 16 字节对得上' "$TMP/ok.log")" "说清验的是什么"
ck "1" "$(grep -cF '合计：4 次挡回，1 条记录' "$TMP/ok.log")" "验过之后统计照旧"

"$DN" --ledger "$TMP/d1.txt" --key "$KEY2" > "$TMP/badkey.log" 2>&1
ck "1" "$?" "错的 key → 退 1（判坏，不给「差不多」的结论）"
ck "1" "$(grep -cF '签名不符' "$TMP/badkey.log")" "理由说「签名不符」"
grep -qF '不是这把密钥签的' "$TMP/badkey.log"; ck "0" "$?" "并给第二种可能：密钥不对"
ck "0" "$(grep -cF '合计：' "$TMP/badkey.log")" "判坏时一个统计都不给"

"$DN" --ledger "$TMP/d1.txt" --key "1111" > "$TMP/shortkey.log" 2>&1
ck "2" "$?" "key 长度不对 → 用法错（退 2）"
ck "1" "$(grep -cF '要 64 位十六进制' "$TMP/shortkey.log")" "并说明要什么格式"

# ============================================================================
echo "=== 段三：改一位再重算 SUM —— SUM 拦不住，SIG 拦得住 ==="
# ============================================================================
forge "$TMP/d1.txt" "$TMP/forged.txt"
ck "1" "$(grep -cF '00000006' "$TMP/forged.txt")" "改账人把次数 4 改成了 6"
cmp -s "$TMP/d1.txt" "$TMP/forged.txt"; ck "1" "$?" "两份账确实不一样了（cmp 不同返 1）"

# 不给 key：读得通 —— 这正是「没有签名的账」的真实处境（改了也看不出来）
"$DN" --ledger "$TMP/forged.txt" > "$TMP/f1.log" 2>&1
ck "0" "$?" "改过的账不给 key 也能读（退 0）"
ck "1" "$(grep -cF '未验证' "$TMP/f1.log")" "但只能标「未验证」"

# 给 key：判坏，而且拦住它的是 SIG（SUM 已经被改账人重算过了）
"$DN" --ledger "$TMP/forged.txt" --key "$KEY1" > "$TMP/f2.log" 2>&1
ck "1" "$?" "改过的账给 key → 退 1"
ck "1" "$(grep -cF '签名不符' "$TMP/f2.log")" "理由：签名不符"
ck "0" "$(grep -cF '校验和不符' "$TMP/f2.log")" "不是校验和不符 —— 证明 SUM 已被重算、拦住它的是 SIG"

# 再跑两份：一份签名（2 次）、一份 v1（1 次），给合并用
run_once "$PORT2" 0E00 2 "$TMP/d2.txt" "$KEY1"
ck "0" "$?" "run2：签名模式撞 2 次全中"
ck "2" "$(sed -n 's/^HIT_33=//p' "$TMP/hit.0E00.$PORT2.log")" "run2 撞中 2 次"

run_once "$PORT" 0E00 1 "$TMP/d3.txt"
ck "0" "$?" "run3：不带签名撞 1 次全中"
ck "1" "$(grep -cF 'DOIPDENY 1' "$TMP/d3.txt")" "run3 的账是 v1（没给密钥就不签）"

# 合并：给 key → 两份签名的都验过，v1 的一份不参与验签（它本来就没有）
"$DN" --merge "$TMP/d1.txt" "$TMP/d2.txt" "$TMP/d3.txt" --key "$KEY1" > "$TMP/m1.log" 2>&1
ck "0" "$?" "合并 + 对的 key → 退 0"
ck "1" "$(grep -cF '签名：2/3 份带签名且全部验过' "$TMP/m1.log")" "报清 2/3 份带签名、全部验过"
ck "1" "$(grep -cF '合计：7 次挡回，1 组记录' "$TMP/m1.log")" "合计 4+2+1=7 次"
ck "1" "$(grep -cF '×7  （每份：4/2/1）' "$TMP/m1.log")" "分布 4/2/1"

# 合并不给 key → 能读，但必须报「其中 2 份没验」
"$DN" --merge "$TMP/d1.txt" "$TMP/d2.txt" "$TMP/d3.txt" > "$TMP/m2.log" 2>&1
ck "0" "$?" "合并不给 key → 退 0（没验不等于坏账）"
ck "1" "$(grep -cF '其中 2 份没验' "$TMP/m2.log")" "报清 2 份没验"

# 合并里混进改过的一份：给 key 就整次不给（与「一份坏」同一口径）
"$DN" --merge "$TMP/d1.txt" "$TMP/forged.txt" --key "$KEY1" > "$TMP/m3.log" 2>&1
ck "1" "$?" "合并里有改过的份 → 退 1"
ck "1" "$(grep -cF '越权账合并失败' "$TMP/m3.log")" "明确报失败"
ck "1" "$(grep -cF '2 份里有 1 份读不出来' "$TMP/m3.log")" "点名几份里坏几份"
ck "0" "$(grep -cF '合计：' "$TMP/m3.log")" "坏的时候一个合计都不给"

clean_state
echo ""
echo "通过 $PASS 项，失败 $FAIL 项"
[ "$FAIL" -eq 0 ] || exit 1

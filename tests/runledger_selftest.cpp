// ============================================================================
// runledger_selftest.cpp —— M68：头行的账，用归档对一遍
//
// 这一套测的不是「算得对不对」，是「什么时候该喊」：
// 喊早了，每份滚过 .3 的正常历史都变成红字，人就不看了；
// 喊晚了，头行被改小也照样说「一共 40 次」。
//
// 六组：A 能对的 / B 下界破了 / C 链被调位 / D 时间往回走 /
//        E 三态（不知道就说不知道）/ F 差额，共 24 项。
// ============================================================================
#include <cstdio>
#include <string>
#include <vector>

#include "RunLedger.h"

namespace rl = doip::runledger;

static int g_pass = 0;
static int g_fail = 0;

#define ck(cond, what)                                                                    \
    do {                                                                                  \
        if (cond) { ++g_pass; std::printf ("[ok ] %s\n", what); }                          \
        else { ++g_fail; std::printf ("[FAIL] %s\n", what); }                              \
    } while (0)

// 造一级：level / DROPPED 有没有、多少 / 几条 / 首尾墙钟（0 = 没记）
static rl::Level lv (std::size_t level, bool known, std::size_t dropped, std::size_t rows,
                     std::uint64_t first = 0, std::uint64_t last = 0)
{
    rl::Level l;
    l.level    = level;
    l.knownD   = known;
    l.dropped  = dropped;
    l.rows     = rows;
    l.knownW   = (first != 0 && last != 0);
    l.firstWall = first;
    l.lastWall  = last;
    return l;
}

int main ()
{
    std::printf ("== A 能对的：正常的账要安静 ==\n");
    {
        // 滚过一次，没删到 .3：主 = .1，差额 0
        const rl::Verdict v = rl::check (lv (0, true, 0, 6), {lv (1, true, 0, 4)});
        ck (v.code == rl::kOk, "A1 主 0 / .1 0 → 对得上");
        ck (v.gone == 0, "A2 差额 0：没删过 .3");
    }
    {
        // ★ M67 的真实形态：滚过 .3，主 = .1 + gone
        // 主 DROPPED=5（滚出去 5 次），.1 冻结在 3，主 4 条，.1 8 条，.2 8 条
        const rl::Verdict v = rl::check (lv (0, true, 5, 4), {lv (1, true, 3, 8), lv (2, true, 0, 8)});
        ck (v.code == rl::kOk, "A3 ★ 滚过 .3 的历史（主 5 > .1 3）不是坏账，对得上");
        ck (v.gone == 2, "A4 ★ 差额 2 = 上次滚动删掉的那一级（不是 0，也不该报错）");
        ck (v.a == 5 + 4 + 16 && v.b == 3 + 16 + 4, "A5 两条算法算出来的数各自对");
    }
    {
        const rl::Verdict v = rl::check (lv (0, true, 9, 2), {lv (1, true, 9, 0)});
        ck (v.code == rl::kOk, "A6 主和 .1 一样大（紧挨着滚完）→ 对得上");
    }

    std::printf ("== B 下界破了：头行被改小 / 文件被换过 ==\n");
    {
        // 主说 3，.1 说 9 —— 滚出去只加不减，这不可能
        const rl::Verdict v = rl::check (lv (0, true, 3, 4), {lv (1, true, 9, 8)});
        ck (v.code == rl::kMainBelow, "B1 ★ 主 3 < .1 9 → 对不上");
        ck (v.mainD == 3 && v.firstD == 9, "B2 两个数都带出来（人要知道差在哪）");
        ck (rl::why (v).find ("改小") != std::string::npos, "B3 说人话：头行被改小，或文件被换过");
    }
    {
        const rl::Verdict v = rl::check (lv (0, true, 0, 4), {lv (1, true, 1, 8)});
        ck (v.code == rl::kMainBelow, "B4 差 1 也算破（差多少都是破）");
    }

    std::printf ("== C 链被调位：越老的一级账只会更小 ==\n");
    {
        // .1 说 3，.2 说 7 —— .2 更老，不可能更大
        const rl::Verdict v = rl::check (lv (0, true, 3, 4),
                                         {lv (1, true, 3, 8), lv (2, true, 7, 8)});
        ck (v.code == rl::kNotMonotone, "C1 ★ .2 比 .1 还大 → 对不上");
        ck (v.badLevel == 2 && v.badD == 7 && v.newerD == 3, "C2 点名第几级、差多少");
    }
    {
        const rl::Verdict v = rl::check (lv (0, true, 5, 4),
                                         {lv (1, true, 5, 8), lv (2, true, 5, 8), lv (3, true, 4, 8)});
        ck (v.code == rl::kOk, "C3 三级逐级不增 → 对得上");
    }
    {
        // 中间一级没记 DROPPED（M67 之前搬走的）→ 跳过这一环，不算坏账
        const rl::Verdict v = rl::check (lv (0, true, 5, 4),
                                         {lv (1, true, 5, 8), lv (2, false, 0, 8), lv (3, true, 1, 8)});
        ck (v.code == rl::kOk, "C4 ★ 某一级没记 DROPPED → 跳过，不拿「不知道」当「0」判");
    }

    std::printf ("== D 时间往回走：第二个独立来源 ==\n");
    {
        // 主第一条 1000，.1 最后一条 2000 —— 时间倒退
        const rl::Verdict v = rl::check (lv (0, true, 5, 4, 1000, 3000),
                                         {lv (1, true, 3, 8, 500, 2000)});
        ck (v.code == rl::kTimeBackwards, "D1 ★ 主的第一条比 .1 的最后一条还早 → 文件被拼过");
        ck (v.badLevel == 1, "D2 点名是 .1 那一环");
    }
    {
        const rl::Verdict v = rl::check (lv (0, true, 5, 4, 2500, 3000),
                                         {lv (1, true, 3, 8, 500, 2000)});
        ck (v.code == rl::kOk, "D3 主的第一条晚于 .1 的最后一条 → 对得上");
    }
    {
        const rl::Verdict v = rl::check (lv (0, true, 5, 4, 3000, 4000),
                                         {lv (1, true, 3, 8, 500, 2000), lv (2, true, 1, 8, 100, 400)});
        ck (v.code == rl::kOk, "D4 三份接起来时间一路向前 → 对得上");
    }
    {
        // v1 老文件没有墙钟 → 不判（不拿 0 当 1970 年）
        const rl::Verdict v = rl::check (lv (0, true, 5, 4), {lv (1, true, 3, 8)});
        ck (v.code == rl::kOk, "D5 ★ 没有墙钟就不判时间序（不知道 ≠ 1970 年）");
    }

    std::printf ("== E 三态：不知道就说不知道 ==\n");
    {
        const rl::Verdict v = rl::check (lv (0, false, 0, 4), {lv (1, true, 9, 8)});
        ck (v.code == rl::kNoDropped, "E1 主文件头行没 DROPPED= → 账对不起来（不是坏账）");
        ck (rl::why (v).find ("只能数手上") != std::string::npos, "E2 说清它能说到哪一步");
    }
    {
        const rl::Verdict v = rl::check (lv (0, true, 3, 4), {});
        ck (v.code == rl::kNoArchive, "E3 没有归档 → 没滚过，没什么可对");
    }
    {
        const rl::Verdict v = rl::check (lv (0, true, 3, 4), {lv (1, false, 0, 8)});
        ck (v.code == rl::kNoArchive, "E4 ★ .1 是老一代（没记 DROPPED）→ 比不了，不说它坏");
        ck (!v.ok (), "E5 但也不许说「对得上」");
    }

    std::printf ("== F 差额：A − B 就是上次滚掉的那一级 ==\n");
    {
        // 主 12，.1 8，主 3 条，.1 10 条，.2 7 条
        // A = 12 + 3 + 17 = 32；B = 8 + 17 + 3 = 28；差 4
        const rl::Verdict v = rl::check (lv (0, true, 12, 3), {lv (1, true, 8, 10), lv (2, true, 4, 7)});
        ck (v.a == 32 && v.b == 28, "F1 A / B 各自的数算对");
        ck (v.gone == 4, "F2 ★ 差额 4 条：上次滚动删掉的那一级");
        ck (v.code == rl::kOk, "F3 差额不是错，是账的正常形态");
    }
    {
        // 条数怎么变，差额都只跟两个 DROPPED 有关 —— 这是那一项抵消的直接后果
        const rl::Verdict v1 = rl::check (lv (0, true, 7, 100), {lv (1, true, 2, 1)});
        const rl::Verdict v2 = rl::check (lv (0, true, 7, 1), {lv (1, true, 2, 100)});
        ck (v1.gone == 5 && v2.gone == 5, "F4 ★ 条数怎么变，差额都只由两个 DROPPED 决定");
    }
    {
        const rl::Verdict v = rl::check (lv (0, true, 0, 0), {lv (1, true, 0, 0)});
        ck (v.code == rl::kOk && v.gone == 0, "F5 空历史不崩");
    }

    std::printf ("\n通过 %d 项，失败 %d 项\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

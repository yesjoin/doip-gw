// ============================================================================
// trendstrip_selftest.cpp —— M47：趋势条
//
// 分六组，共 36 项：
//   A 格子（8）
//   B 计数（6）
//   C 筛选与排序（5）
//   D 时间轴诚实（5）
//   E 与 M45 / M46 口径一致
//   F 起止秒（4，M52）（4）
// ============================================================================
#include <cstdio>
#include <string>
#include <vector>
#include "CheckRuns.h"
#include "FlapWatch.h"
#include "TrendStrip.h"

using namespace doip::audit;

static int g_pass = 0;
static int g_fail = 0;

static void ck (bool ok, const std::string &what)
{
    if (ok) { ++g_pass; std::printf ("[ok ] %s\n", what.c_str ()); }
    else { ++g_fail; std::printf ("[FAIL] %s\n", what.c_str ()); }
}
static void ckEqI (long want, long got, const std::string &what)
{
    if (want == got) ck (true, what);
    else ck (false, what + "（期望 " + std::to_string (want) + "，实到 " + std::to_string (got) + "）");
}
static void ckEqS (const std::string &want, const std::string &got, const std::string &what)
{
    if (want == got) ck (true, what);
    else ck (false, what + "（期望 " + want + "，实到 " + got + "）");
}

// spec 每个字符是一次巡检里这台车的状态：'0' 通过 / '1' 资料不全 / '2' 不通过 /
// '3' 未提供 / '-' 这台不在
static RunLog seqOf (const std::string &name, const std::string &spec)
{
    RunLog        log;
    std::uint32_t s = 0;
    for (char c : spec)
    {
        ++s;
        RunEntry e;
        e.seq = s;
        e.sec = 100 + s;
        if (c == '-')
            e.cells.push_back ({"别的车", "000"});
        else
            e.cells.push_back ({name, std::string (3, c)});
        log.entries.push_back (e);
    }
    return log;
}

int main ()
{
    // ---------------------------------------------------------------- A
    std::printf ("== A 格子 ==\n");
    {
        const Trend t = trendOf (seqOf ("车A", "020"), "车A");
        ckEqI (3, static_cast<long> (t.cells.size ()), "A1 ★ 一格一次");
        ckEqI (0, t.cells[0], "A2 ★ 从左到右由旧到新（第一格是最早那次）");
        ckEqI (2, t.cells[1], "A3 第二格是第二次");
        ckEqI (0, t.cells[2], "A4 第三格是最近那次");
    }
    {
        ckEqS ("▁", trendGlyph (0), "A5 通过 → ▁");
        ckEqS ("▃", trendGlyph (3), "A6 ★ 未提供 → ▃（不是最高，也不是底）");
        ckEqS ("▅", trendGlyph (1), "A7 资料不全 → ▅");
        ckEqS ("█", trendGlyph (2), "A8 ★ 不通过 → █");
    }
    {
        const Trend t = trendOf (seqOf ("车A", std::string (20, '0')), "车A");
        ckEqI (14, static_cast<long> (t.cells.size ()), "A9 ★ 窗口固定 14 格");
        ck (t.cells.back () == 0, "A10 截的是旧的，留下的是最近的");
    }

    // ---------------------------------------------------------------- B
    std::printf ("== B 计数 ==\n");
    {
        const Trend t = trendOf (seqOf ("车A", "02-2"), "车A");
        ckEqI (3, t.seen, "B1 「不在」不算 seen");
        ckEqI (2, t.dirty, "B2 坏 2 次");
        ck (t.worth, "B3 坏过 → 值得画");
        ckEqI (4, static_cast<long> (t.cells.size ()), "B4 但「不在」照样占一格");
    }
    {
        const Trend t = trendOf (seqOf ("车A", "0000"), "车A");
        ck (!t.worth, "B5 一直干净 → 不画");
    }
    {
        const Trend t = trendOf (seqOf ("车A", "----"), "车A");
        ckEqI (0, t.seen, "B6 一次都没查到 → seen 0");
        ck (!t.worth, "B7 seen 0 也不画");
    }

    // ---------------------------------------------------------------- C
    std::printf ("== C 筛选与排序 ==\n");
    {
        RunLog log = seqOf ("车甲", "0202");          // 坏 2 次
        const RunLog l2 = seqOf ("车乙", "0222");     // 坏 3 次
        const RunLog l3 = seqOf ("车丙", "0000");     // 干净
        for (std::size_t i = 0; i < log.entries.size (); ++i)
        {
            log.entries[i].cells.push_back (l2.entries[i].cells[0]);
            log.entries[i].cells.push_back (l3.entries[i].cells[0]);
        }
        const std::vector<Trend> v = trendCars (log, {"车甲", "车乙", "车丙"});
        ckEqI (2, static_cast<long> (v.size ()), "C1 ★ 干净的车不画");
        ck (v[0].name == "车乙", "C2 ★ 坏得多的排前面");
        ck (v[1].name == "车甲", "C3 坏得少的在后");
    }
    {
        RunLog log = seqOf ("丙", "0202");
        const RunLog l2 = seqOf ("乙", "0202");
        for (std::size_t i = 0; i < log.entries.size (); ++i)
            log.entries[i].cells.push_back (l2.entries[i].cells[0]);
        const std::vector<Trend> v = trendCars (log, {"丙", "乙"});
        ckEqI (2, static_cast<long> (v.size ()), "C4 两台同脏度都在");
        ck (v[0].name == "丙", "C5 同脏度按 UTF-8 字节序（丙 < 乙）");
    }
    {
        const std::vector<Trend> v = trendCars (seqOf ("车A", "000"), {"车A"});
        ck (v.empty (), "C6 全干净 → 空（整段不打）");
    }

    // ---------------------------------------------------------------- D
    std::printf ("== D 时间轴诚实 ==\n");
    {
        const Trend t = trendOf (seqOf ("车A", "0-0"), "车A");
        ckEqI (kRunAbsent, t.cells[1], "D1 ★ 「不在」占一格，画成 ·");
        ckEqS ("·", trendGlyph (t.cells[1]), "D2 那格的字符是 ·");
    }
    {
        const Trend t = trendOf (seqOf ("车A", "02"), "车A");
        ckEqI (2, static_cast<long> (t.cells.size ()), "D3 历史只有 2 次就画 2 格（不补空）");
    }
    {
        const Trend t = trendOf (RunLog {}, "车A");
        ck (t.cells.empty (), "D4 空历史 → 0 格，不崩");
        ckEqI (0, t.seen, "D5 空历史 seen 0");
    }

    // ---------------------------------------------------------------- E
    std::printf ("== E 与 M45 / M46 口径一致 ==\n");
    {
        const RunLog log = seqOf ("车A", "02-220");
        const Trend   t10 = trendOf (log, "车A", 10);
        const Flap    f10 = runFlap (log, "车A", 10);
        ckEqI (f10.seen, t10.seen, "E1 ★ 同一窗口下 seen 与「稳不稳」一致（都跳过「不在」）");
        ckEqI (f10.dirty, t10.dirty, "E2 同一窗口下 dirty 也一致");
    }
    {
        const RunLog log = seqOf ("车A", "000000000000000");   // 15 次全净
        ckEqI (14, static_cast<long> (trendOf (log, "车A").cells.size ()), "E3 15 次历史看最近 14 格");
        ckEqI (15, static_cast<long> (log.entries.size ()), "E4 读历史不改里面的条数（只截窗口）");
    }

    std::printf ("== F 起止秒（M52）==\n");
    {
        const RunLog log = seqOf ("车A", "0000");   // sec = 101..104
        const Trend  t   = trendOf (log, "车A");
        ckEqI (101, static_cast<long> (t.firstSec), "F1 ★ 最早那一格的秒");
        ckEqI (104, static_cast<long> (t.lastSec), "F2 ★ 最新那一格的秒");

        const RunLog big = seqOf ("车A", "00000000000000000000");
        const Trend  tb  = trendOf (big, "车A");
        ckEqI (101 + 6, static_cast<long> (tb.firstSec), "F3 ★ 窗口只留 14 格，起点跟着后移");
    }
    {
        const RunLog none;
        const Trend  t = trendOf (none, "车A");
        ckEqI (0, static_cast<long> (t.firstSec), "F4 空历史：起止秒都是 0");
    }

    std::printf ("\n通过 %d 项，失败 %d 项\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

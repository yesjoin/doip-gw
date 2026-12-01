// ============================================================================
// flapwatch_selftest.cpp —— M46：时好时坏（抖动）
//
// 分七组，共 43 项：
//   A 判据（10）
//   B 窗口（6）
//   C 「不在」不是干净也不是脏（6）
//   D 计数（6）
//   E 排序与筛选（4）
//   F 与 M45 的分工（4）
//   G 起止秒（4，M52）
// ============================================================================
#include <cstdio>
#include <string>
#include <vector>
#include "CheckRuns.h"
#include "FlapWatch.h"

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

// spec 每个字符是一次巡检里这台车的状态：'0' 通过 / '2' 不通过 / '-' 这台不在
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
            e.cells.push_back ({"别的车", "000"});   // 这台没被查
        else
            e.cells.push_back ({name, std::string (3, c)});
        log.entries.push_back (e);
    }
    return log;
}

int main ()
{
    // ---------------------------------------------------------------- A
    std::printf ("== A 判据 ==\n");
    {
        const RunLog log = seqOf ("车A", "020202");
        const Flap   f   = runFlap (log, "车A");
        ck (f.flapping, "A1 ★ 脏 净 脏 净 脏 净 → 时好时坏");
        ckEqI (3, f.dirty, "A2 坏 3 次");
        ckEqI (3, f.bouts, "A3 坏成 3 段（中间好过两次）");
        ckEqI (6, f.seen, "A4 出现 6 次");
    }
    {
        const Flap f = runFlap (seqOf ("车A", "222"), "车A");
        ck (!f.flapping, "A5 连续坏 3 次 → 不算抖动（那是「连着看」的事）");
        ckEqI (0, f.flips, "A6 一次都没切换");
    }
    {
        const Flap f = runFlap (seqOf ("车A", "020"), "车A");
        ck (!f.flapping, "A7 ★ 只坏过一次（净 脏 净）→ 不报");
    }
    {
        const Flap f = runFlap (seqOf ("车A", "0000"), "车A");
        ck (!f.flapping, "A8 一直干净 → 不报");
        ckEqI (0, f.dirty, "A9 坏 0 次");
    }
    {
        const Flap f = runFlap (seqOf ("车A", "0220"), "车A");
        ck (!f.flapping, "A10 ★ 净 脏 脏 净 = 一段故障修好了，不是抖动 → 不报");
    }

    // ---------------------------------------------------------------- B
    std::printf ("== B 窗口 ==\n");
    {
        // 12 次：最早两次脏，后面 10 次净 → 最近 10 次里是干净的
        const Flap f = runFlap (seqOf ("车A", "220000000000"), "车A");
        ckEqI (10, f.seen, "B1 ★ 只看最近 10 次");
        ckEqI (0, f.dirty, "B2 最早的两次脏已经不在窗口里");
        ck (!f.flapping, "B3 因此不报（窗口外的事不追）");
    }
    {
        // 14 次：净脏净脏在最近 10 次里
        const Flap f = runFlap (seqOf ("车A", "0000020202020"), "车A");
        ckEqI (10, f.seen, "B4 窗口截在 10");
        ck (f.flapping, "B5 窗口里的来回仍然认得出");
    }
    {
        const Flap f = runFlap (seqOf ("车A", "020"), "车A", 2);
        ckEqI (2, f.seen, "B6 窗口可以更小（纯逻辑测试用）");
    }

    // ---------------------------------------------------------------- C
    std::printf ("== C 「不在」不是干净也不是脏 ==\n");
    {
        // 脏 不在 脏 不在 脏 → 若把「不在」当干净，就是极端抖动
        const Flap f = runFlap (seqOf ("车A", "2-2-2"), "车A");
        ckEqI (3, f.seen, "C1 ★ 「不在」的那些次不计数");
        ckEqI (3, f.dirty, "C2 三次都是坏");
        ckEqI (0, f.flips, "C3 ★ 跳过「不在」后，其实是连续坏（不是抖动）");
        ck (!f.flapping, "C4 因此不误报成抖动");
    }
    {
        const Flap f = runFlap (seqOf ("车A", "---"), "车A");
        ckEqI (0, f.seen, "C5 一次都没出现 → seen 0");
        ck (!f.flapping, "C6 不报");
    }
    {
        const Flap f = runFlap (seqOf ("车A", "02-020"), "车A");
        ckEqI (5, f.seen, "C7 中间夹一次「不在」不影响计数");
        ck (f.flapping, "C8 仍然认得出抖动");
    }

    // ---------------------------------------------------------------- D
    std::printf ("== D 计数 ==\n");
    {
        const Flap f = runFlap (seqOf ("车A", "022002"), "车A");
        ckEqI (3, f.dirty, "D1 三次不干净都算坏");
        ckEqI (2, f.bouts, "D2 坏成 2 段");
        ckEqI (6, f.seen, "D3 出现 6 次");
    }
    {
        // 资料不全、未提供都算「不干净」（不是只有不通过才叫坏）
        const Flap a = runFlap (seqOf ("车A", "010101"), "车A");
        ck (a.flapping, "D4 资料不全来回切 → 也算抖动");
        const Flap b = runFlap (seqOf ("车A", "030303"), "车A");
        ck (b.flapping, "D5 未提供来回切 → 也算抖动");
    }

    // ---------------------------------------------------------------- E
    std::printf ("== E 排序与筛选 ==\n");
    {
        RunLog log;
        // 车甲：脏 2 次；车乙：脏 3 次；车丙：干净
        log = seqOf ("车甲", "020200");
        RunLog log2 = seqOf ("车乙", "020202");
        for (std::size_t i = 0; i < log2.entries.size () && i < log.entries.size (); ++i)
            log.entries[i].cells.push_back (log2.entries[i].cells[0]);
        for (auto &e : log.entries) e.cells.push_back ({"车丙", "000"});

        const std::vector<Flap> v = flapCars (log, {"车甲", "车乙", "车丙"});
        ckEqI (2, static_cast<long> (v.size ()), "E1 只返回真的在抖的两台");
        ck (v[0].name == "车乙", "E2 ★ 坏得多的排前面");
        ck (v[1].name == "车甲", "E3 坏得少的在后");
    }
    {
        // 同脏度按名字
        RunLog log = seqOf ("丙", "0202");
        RunLog l2  = seqOf ("乙", "0202");
        for (std::size_t i = 0; i < log.entries.size (); ++i)
            log.entries[i].cells.push_back (l2.entries[i].cells[0]);
        const std::vector<Flap> v = flapCars (log, {"丙", "乙"});
        ckEqI (2, static_cast<long> (v.size ()), "E4 两台同脏度都在");
        ck (v[0].name == "丙", "E5 同脏度按名字字节序（UTF-8：丙 < 乙）");
    }
    {
        const std::vector<Flap> v = flapCars (seqOf ("车A", "000"), {"车A"});
        ck (v.empty (), "E6 没抖动的 → 空（这一段就不打）");
    }

    // ---------------------------------------------------------------- F
    std::printf ("== F 与 M45 的分工 ==\n");
    {
        const RunLog log = seqOf ("车A", "222");
        const Flap   f   = runFlap (log, "车A");
        const Streak s   = runStreak (log, "车A");
        ckEqI (3, s.count, "F1 连续坏：M45 说「连续 3 次」");
        ck (!f.flapping, "F2 连续坏：M46 不说话（不抢 M45 的活）");
    }
    {
        const RunLog log = seqOf ("车A", "0202");
        const Flap   f   = runFlap (log, "车A");
        const Streak s   = runStreak (log, "车A");
        ck (f.flapping, "F3 抖动：M46 说「时好时坏」");
        ckEqI (1, s.count, "F4 ★ 抖动时 M45 只能报「连续 1 次」—— 这就是它的盲区");
    }

    std::printf ("== G 起止秒（M52）==\n");
    {
        const RunLog log = seqOf ("车A", "0202");   // sec = 101,102,103,104
        const Flap   f   = runFlap (log, "车A");
        ckEqI (102, static_cast<long> (f.firstDirtySec), "G1 ★ 第一次不干净是第 2 次（sec 102）");
        ckEqI (104, static_cast<long> (f.lastDirtySec), "G2 ★ 最近一次不干净是第 4 次（sec 104）");
    }
    {
        const RunLog log = seqOf ("车A", "000");
        const Flap   f   = runFlap (log, "车A");
        ckEqI (0, static_cast<long> (f.firstDirtySec), "G3 全干净：没有起止秒");
        ckEqI (0, static_cast<long> (f.lastDirtySec), "G4 全干净：最近一次也是 0");
    }

    std::printf ("\n通过 %d 项，失败 %d 项\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

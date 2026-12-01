// ============================================================================
// clockjump_selftest.cpp —— M54：这份历史里时钟跳过几次
//
// 为什么要单独一套：判据不是「墙钟变了」，而是
//   **墙钟走的速度和开机秒走的速度对不上**（同段）
//   **墙钟往回退**（跨重启，因为关机多久不知道，突进不判）
// 这两条不是一回事，容易写成一个。
//
// 分七组，共 37 项。
// ============================================================================
#include <cstdio>
#include <string>
#include <vector>
#include "ClockJump.h"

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
    else ck (false, what + "（期望 " + std::to_string (want) + "，实到 " + std::to_string (got) +
                        "）");
}
static void ckIs (const std::string &want, const std::string &got, const std::string &what)
{
    if (want == got) ck (true, what);
    else ck (false, what + "（期望「" + want + "」，实到「" + got + "」）");
}

// 造一条：sec / wall
static RunEntry entry (std::uint32_t seq, std::uint32_t sec, std::uint64_t wall)
{
    RunEntry e;
    e.seq = seq;
    e.sec = sec;
    e.wall = wall;
    e.cells.push_back ({"车A", "000"});
    return e;
}

// 正常走：sec 与 wall 同步推进
static RunLog normalLog ()
{
    RunLog log;
    log.v2 = true;
    // sec 100/130/160，wall 1764512400 起每 30 秒
    log.entries.push_back (entry (1, 100, 1764512400ull));
    log.entries.push_back (entry (2, 130, 1764512430ull));
    log.entries.push_back (entry (3, 160, 1764512460ull));
    return log;
}

int main ()
{
    std::printf ("== A 找跳变（同段：比速度）==\n");
    {
        ckEqI (0, static_cast<long> (scanClockJumps (normalLog ()).jumps.size ()),
               "A1 两条轴同步走 → 没跳");

        RunLog back = normalLog ();
        back.entries[2].wall = 1764499800ull;   // 往回退 3.5 小时
        const ClockScan s = scanClockJumps (back);
        ckEqI (1, static_cast<long> (s.jumps.size ()), "A2 ★ 墙钟往回退 → 找到一处");
        ck (s.jumps[0].backwards, "A3 ★ 标成「往回」");
        ckEqI (2, static_cast<long> (s.jumps[0].at), "A4 位置是「第 3 条之前」（0 基下标 2）");

        RunLog fwd = normalLog ();
        fwd.entries[1].wall = 1764512430ull + 7200;   // 往前跳 2 小时
        fwd.entries[2].wall = 1764512460ull + 7200;   // 后面跟着走，只跳一次
        const ClockScan f = scanClockJumps (fwd);
        ckEqI (1, static_cast<long> (f.jumps.size ()), "A5 ★ 墙钟往前跳（sec 只走了 30 秒）→ 找到一处");
        ck (!f.jumps[0].backwards, "A6 标成「往前」");
    }

    std::printf ("== B 阈值 60 秒 ==\n");
    {
        RunLog ok = normalLog ();
        ok.entries[2].wall = ok.entries[1].wall + 30 + 60;   // 多走 60 秒，正好在阈值上
        ckEqI (0, static_cast<long> (scanClockJumps (ok).jumps.size ()),
               "B1 差 60 秒 → 当抖动，不报");

        RunLog bad = normalLog ();
        bad.entries[2].wall = bad.entries[1].wall + 30 + 61;
        ckEqI (1, static_cast<long> (scanClockJumps (bad).jumps.size ()),
               "B2 ★ 差 61 秒 → 报（60 是闭区间上界）");
        ckEqI (61, static_cast<long> (scanClockJumps (bad).jumps[0].delta - 30),
               "B3 跳变的大小是「墙钟差 - 开机秒差」");
    }

    std::printf ("== C 跨重启：只抓倒退 ==\n");
    {
        RunLog cross = normalLog ();
        cross.entries[2].sec  = 20;              // 重启，开机秒归零
        cross.entries[2].wall = 1764512460ull;   // 墙钟照常往前走（关机 30 秒）
        ckEqI (0, static_cast<long> (scanClockJumps (cross).jumps.size ()),
               "C1 跨重启墙钟照常走 → 不报");

        RunLog jump = normalLog ();
        jump.entries[2].sec  = 20;
        jump.entries[2].wall = 1764417600ull;   // 倒退 1 天
        const ClockScan s = scanClockJumps (jump);
        ckEqI (1, static_cast<long> (s.jumps.size ()), "C2 ★ 跨重启墙钟倒退 → 报");
        ck (s.jumps[0].acrossRestart, "C3 ★ 标出「这一跳跨在重启上」");

        RunLog leap = normalLog ();
        leap.entries[2].sec  = 20;
        leap.entries[2].wall = 1764512460ull + 86400ull * 3;   // 关机三天再开机
        ckEqI (0, static_cast<long> (scanClockJumps (leap).jumps.size ()),
               "C4 ★ 跨重启的突进不判（关机多久是不知道的）");
    }

    std::printf ("== D 没墙钟就不判 ==\n");
    {
        RunLog v1;
        v1.entries.push_back (entry (1, 100, 0));
        v1.entries.push_back (entry (2, 130, 0));
        const ClockScan s = scanClockJumps (v1);
        ckEqI (0, static_cast<long> (s.known), "D1 v1 历史一条墙钟都没有");
        ck (!s.enough, "D2 ★ 判不了就说判不了（enough = false）");
        ckEqI (0, static_cast<long> (s.jumps.size ()), "D3 一条都不报");

        RunLog mix;
        mix.entries.push_back (entry (1, 100, 1764512400ull));
        mix.entries.push_back (entry (2, 130, 0));   // 这条没记
        mix.entries.push_back (entry (3, 160, 1764499800ull));   // 跟谁比都不该报
        const ClockScan m = scanClockJumps (mix);
        ckEqI (2, static_cast<long> (m.known), "D4 ★ 中间那条没记墙钟 → 那段跳过，不瞎比");
    }

    std::printf ("== E 说人话 ==\n");
    {
        ckIs ("30 秒", spanText (30), "E1 秒");
        ckIs ("5 分钟", spanText (300), "E2 分钟");
        ckIs ("5 分钟多一点", spanText (319), "E3 不整的时候说「多一点」");
        ckIs ("3 小时", spanText (10800), "E4 小时");
        ckIs ("2 天", spanText (172800), "E5 天");
        ckIs ("往回 3 小时", jumpWords (ClockJump{0, 0, 0, -10800, true, false}), "E6 ★ 方向 + 大小");
        ckIs ("往前 2 小时", jumpWords (ClockJump{0, 0, 0, 7200, false, false}), "E7 往前");
    }

    std::printf ("== F 边界 ==\n");
    {
        RunLog empty;
        ck (!scanClockJumps (empty).enough, "F1 空历史判不了");
        RunLog one;
        one.entries.push_back (entry (1, 100, 1764512400ull));
        ck (!scanClockJumps (one).enough, "F2 ★ 只有一条：没有「之间」，判不了");
        RunLog two;
        two.entries.push_back (entry (1, 100, 1764512400ull));
        two.entries.push_back (entry (2, 130, 1764512430ull));
        ck (scanClockJumps (two).enough, "F3 两条就判得了");
    }

    std::printf ("== G 这一跳像不像「一个整时区」，方向说是哪一头被搞混（M58/M59）==\n");
    {
        ClockJump j;
        j.delta = -28800;   // 往回 8 小时
        ck (jumpLooksLikeZone (j, 8 * 3600, 0), "G1 ★ 历史 +8、现在 UTC，往回 8 小时正好是时区差");
        ck (!jumpLooksLikeZone (j, 0, 0), "G2 ★ 两边同一个时区：没有整时区可比，不认");
        ck (!jumpLooksLikeZone (j, 5 * 3600, 0), "G3 差 5 小时 → 不是 8 小时，不认");
        ClockJump k;
        k.delta = 28800;   // 往前 8 小时
        ck (jumpLooksLikeZone (k, 0, 8 * 3600), "G4 换回来也是：现在 +8、历史 UTC，往前 8 小时");
        ClockJump m;
        m.delta = -28859;   // 差 59 秒（校表抖动）
        ck (jumpLooksLikeZone (m, 8 * 3600, 0), "G5 差 59 秒仍算「像」（在 60 秒抖动内）");
        ClockJump n;
        n.delta = -28921;   // 差 121 秒
        ck (!jumpLooksLikeZone (n, 8 * 3600, 0), "G6 差 121 秒就不算「像」了");
        ClockJump h;
        h.delta = -19800;   // +5:30 换成 UTC，往回 5 小时 30 分
        ck (jumpLooksLikeZone (h, 5 * 3600 + 1800, 0), "G7 +5:30 的时区差也认得（不是只有整小时）");

        // M59：改时区不动 epoch，真凶是「表盘 / UTC 搞混」——它可能是**往前**那一头，
        // 而 M58 的判据只认同号，恰好漏掉这一半。
        ClockJump f;
        f.delta = 28800;   // 墙钟往前跳 8 小时：「把本地表盘当成 UTC」的签名
        ck (jumpLooksLikeZone (f, 8 * 3600, 0), "G8 ★ 往前 8 小时也认（M58 只认同号，漏掉的正是这一半）");
        ck (zoneMixWords (f).find ("本地表盘当成 UTC") != std::string::npos,
            "G9 往前那一跳说是「把本地表盘当成 UTC 记了」");
        ck (zoneMixWords (j).find ("UTC 当成表盘") != std::string::npos,
            "G10 往回那一跳说是「把 UTC 当成表盘记了」");
    }

    std::printf ("\n通过 %d 项，失败 %d 项\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

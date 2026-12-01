// ============================================================================
// segmenttime_selftest.cpp —— M52：给「一段」挂上时间
//
// 分五组，共 22 项：
//   A 单条的时间说法（5）
//   B 窗口起止的说法（7）
//   C 跨重启（5）
//   D 与 M50/M51 一致（3）
//   E 边界（2）
// ============================================================================
#include <cstdio>
#include <string>
#include <vector>
#include "CheckRuns.h"
#include "RestartMark.h"
#include "SegmentTime.h"

using namespace doip::audit;

static int g_pass = 0;
static int g_fail = 0;

static void ck (bool ok, const std::string &what)
{
    if (ok) { ++g_pass; std::printf ("[ok ] %s\n", what.c_str ()); }
    else { ++g_fail; std::printf ("[FAIL] %s\n", what.c_str ()); }
}

static void ckIs (const std::string &want, const std::string &got, const std::string &what)
{
    if (want == got) ck (true, what);
    else ck (false, what + "（期望「" + want + "」，实到「" + got + "」）");
}

static RunLog logOf (const std::vector<std::uint32_t> &secs)
{
    RunLog log;
    std::uint32_t seq = 1;
    for (std::uint32_t s : secs)
    {
        RunEntry e;
        e.seq = seq++;
        e.sec = s;
        e.cells.push_back ({"车A", "000"});
        log.entries.push_back (e);
    }
    return log;
}

static Span spanOf (std::uint32_t a, std::uint32_t b) { return Span{true, a, b}; }

int main ()
{
    // ---------------------------------------------------------------- A
    std::printf ("== A 单条的时间说法 ==\n");
    {
        const RunLog   log = logOf ({100, 600});
        const Timeline t   = scanRestarts (log);
        ckIs ("刚刚", momentWords (t, log, 600, 600), "A1 就是这一条：刚刚");
        ckIs ("5 分钟前", momentWords (t, log, 600, 300), "A2 300 秒前：5 分钟前");
        ckIs ("1 小时前", momentWords (t, log, 7200, 3600), "A3 3600 秒前：1 小时前");

        const RunLog   old = logOf ({2100, 2200, 40});
        const Timeline to  = scanRestarts (old);
        ckIs ("上一次开机里", momentWords (to, old, 40, 2200), "A4 ★ 在旧纪元 → 上一次开机里");
        const RunLog   many = logOf ({5000, 10, 200, 5});
        const Timeline tm   = scanRestarts (many);
        ckIs ("更早的一次开机里", momentWords (tm, many, 120, 5000),
              "A5 ★ 跨了两次重启 → 更早的一次开机里");
    }

    // ---------------------------------------------------------------- B
    std::printf ("== B 窗口起止的说法 ==\n");
    {
        const RunLog   log = logOf ({600, 1200, 1800});
        const Timeline t   = scanRestarts (log);
        ckIs ("这段从 20 分钟前到现在", spanWords (t, log, 1800, spanOf (600, 1800)).text,
              "B1 ★ 全在同一段：从 X 到现在");
        ckIs ("就是这一趟", spanWords (t, log, 1800, spanOf (1800, 1800)).text,
              "B2 ★ 只有一格：「从 X 到 X」不成话");

        SpanWords w = spanWords (t, log, 1800, Span{});
        ck (!w.known, "B3 没有 span → 不给说法（不编）");

        const RunLog   br = logOf ({2100, 2200, 40, 90});
        const Timeline tb = scanRestarts (br);
        ckIs ("上一次开机到现在（中间重启过）",
              spanWords (tb, br, 90, spanOf (2100, 90)).text,
              "B4 ★ 起点在旧纪元、终点在现在");
        ckIs ("这一段整个在上一次开机里",
              spanWords (tb, br, 90, spanOf (2100, 2200)).text,
              "B5 ★ 整段都在旧纪元 —— 不能说「到现在」");

        const RunLog   m3 = logOf ({5000, 10, 200, 5, 60});
        const Timeline t3 = scanRestarts (m3);
        ckIs ("这一段整个在更早的一次开机里",
              spanWords (t3, m3, 60, spanOf (5000, 5000)).text,
              "B6 跨两次重启的旧段");
        ck (spanWords (tb, br, 90, spanOf (2100, 90)).text.find ("到现在") != std::string::npos,
            "B7 跨段但终点在现在 → 说法里保留「到现在」");
    }

    // ---------------------------------------------------------------- C
    std::printf ("== C 跨重启 ==\n");
    {
        // 一次重启：旧段 2100..2200，新段 40..90
        const RunLog   log = logOf ({2100, 2200, 40, 90});
        const Timeline t   = scanRestarts (log);
        ck (spanWords (t, log, 90, spanOf (2100, 2200)).text.find ("到现在") == std::string::npos,
            "C1 ★ 整段在旧纪元时，不许出现「到现在」");
        ck (spanWords (t, log, 90, spanOf (40, 90)).text.find ("重启") == std::string::npos,
            "C2 ★ 整段在新纪元时，不提重启（没跨）");
        ckIs ("刚刚", momentWords (t, log, 90, 90), "C3 新纪元里的「刚刚」照常");
        ckIs ("上一次开机里", momentWords (t, log, 90, 2100), "C4 旧纪元里的那条");
        ck (spanWords (t, log, 90, Span{false, 0, 0}).text.empty (), "C5 空 span 的文本是空的");
    }

    // ---------------------------------------------------------------- D
    std::printf ("== D 与 M50/M51 一致 ==\n");
    {
        const RunLog   log = logOf ({600, 1200});
        const Timeline t   = scanRestarts (log);
        ckIs (doip::timewords::agoWords (1800, 600), momentWords (t, log, 1800, 600),
              "D1 ★ 同段时与 M50 的 agoWords 完全一致（不另立一套）");
        ck (momentWords (t, log, 1800, 600).find ("前") != std::string::npos,
            "D2 同段说法带「前」字");
        ck (momentWords (t, log, 1800, 600).find ("重启") == std::string::npos,
            "D3 同段不出现「重启」字样");
    }

    // ---------------------------------------------------------------- E
    std::printf ("== E 边界 ==\n");
    {
        const RunLog   one = logOf ({100});
        const Timeline t   = scanRestarts (one);
        ckIs ("刚刚", momentWords (t, one, 100, 100), "E1 只有一条也能说话");
        ckIs ("就是这一趟", spanWords (t, one, 100, spanOf (100, 100)).text,
              "E2 单条窗口也成话（不出现「从 X 到 X」）");
    }

    std::printf ("\n=== 结果：通过 %d 项，失败 %d 项 ===\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

// ============================================================================
// restartmark_selftest.cpp —— M51：历史里的重启点
//
// 分五组，共 30 项：
//   A 找断崖（9）
//   B 分段（6）
//   C 段尾（4）
//   D 跨重启的说法（8）
//   E 与 M50 的接口（3）
// ============================================================================
#include <cstdio>
#include <string>
#include <vector>
#include "CheckRuns.h"
#include "RestartMark.h"
#include "TimeWords.h"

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

static void ckIs (const std::string &want, const std::string &got, const std::string &what)
{
    if (want == got) ck (true, what);
    else ck (false, what + "（期望「" + want + "」，实到「" + got + "」）");
}

static RunEntry run (std::uint32_t seq, std::uint32_t sec, const std::string &car, const std::string &state)
{
    RunEntry e;
    e.seq  = seq;
    e.sec  = sec;
    e.cells.push_back ({car, state});
    return e;
}

static RunLog logOf (const std::vector<std::uint32_t> &secs)
{
    RunLog log;
    std::uint32_t seq = 1;
    for (std::uint32_t s : secs) log.entries.push_back (run (seq++, s, "车A", "000"));
    return log;
}

int main ()
{
    // ---------------------------------------------------------------- A
    std::printf ("== A 找断崖 ==\n");
    {
        ckEqI (0, static_cast<long> (scanRestarts (RunLog ()).restarts.size ()), "A1 空历史：没有断崖");
        ckEqI (0, static_cast<long> (scanRestarts (logOf ({100})).restarts.size ()), "A2 只有一条：没有断崖");
        ckEqI (0, static_cast<long> (scanRestarts (logOf ({100, 200, 300})).restarts.size ()),
               "A3 一直往前走：没有断崖");

        const Timeline once = scanRestarts (logOf ({2100, 2200, 40, 90}));
        ckEqI (1, static_cast<long> (once.restarts.size ()), "A4 ★ 2200 → 40：一处断崖");
        ckEqI (2, static_cast<long> (once.restarts[0].at), "A5 断在第 2 条之前（0 起）");
        ckEqI (2200, once.restarts[0].before, "A6 断崖前那条的秒留着");
        ckEqI (40, once.restarts[0].after, "A7 断崖后那条的秒留着");

        ckEqI (0, static_cast<long> (scanRestarts (logOf ({100, 100, 200})).restarts.size ()),
               "A8 ★ 同一秒里记两条不算断崖（严格小于才算）");

        const Timeline twice = scanRestarts (logOf ({5000, 10, 200, 5, 60}));
        ckEqI (2, static_cast<long> (twice.restarts.size ()), "A9 ★ 两处断崖都找出来");
    }

    // ---------------------------------------------------------------- B
    std::printf ("== B 分段 ==\n");
    {
        const RunLog   log = logOf ({2100, 2200, 40, 90});
        const Timeline t   = scanRestarts (log);
        ckEqI (2, static_cast<long> (t.epochCount ()), "B1 一处断崖 → 两段");
        ckEqI (0, static_cast<long> (t.epochOf (0)), "B2 第 0 条在第一段");
        ckEqI (0, static_cast<long> (t.epochOf (1)), "B3 第 1 条也在第一段");
        ckEqI (1, static_cast<long> (t.epochOf (2)), "B4 ★ 第 2 条已经在第二段");
        ckEqI (1, static_cast<long> (t.epochOf (3)), "B5 第 3 条在第二段");

        const Timeline three = scanRestarts (logOf ({5000, 10, 200, 5, 60}));
        ckEqI (3, static_cast<long> (three.epochCount ()), "B6 两处断崖 → 三段");
    }

    // ---------------------------------------------------------------- C
    std::printf ("== C 段尾 ==\n");
    {
        const RunLog   log = logOf ({2100, 2200, 40, 90});
        const Timeline t   = scanRestarts (log);
        ckEqI (2200, t.epochTail (0, log), "C1 第一段的结尾是 2200（那次开机跑到这儿）");
        ckEqI (90, t.epochTail (1, log), "C2 第二段的结尾是 90");
        ckEqI (0, t.epochTail (0, logOf ({7})), "C3 单条的历史：段尾就是它自己");
        ckEqI (2, static_cast<long> (t.epochEnd (0, log)), "C4 ★ 段尾下标 = 断崖位置（第 0 段到下标 2 为止）");
    }

    // ---------------------------------------------------------------- D
    std::printf ("== D 跨重启的说法 ==\n");
    {
        // 同一段里变过：照 M50 说
        RunLog log = logOf ({100, 200, 300});
        log.entries[1].cells[0].state = "200";   // 200 那条变坏
        log.entries[2].cells[0].state = "200";
        LastMove mv;
        mv.found = true;
        mv.sec   = 200;
        const When same = whenChanged (log, mv, 500);
        ck (same.known, "D1 同段：有结论");
        ckIs ("5 分钟前变的", same.text, "D2 ★ 同段照 M50 的算法（300 秒 → 5 分钟前）");
        ckIs ("", same.note, "D3 同段不加「重启过几次」的注");

        // 跨一次重启
        RunLog log2 = logOf ({2100, 2200, 40, 90});
        log2.entries[1].cells[0].state = "200";
        log2.entries[2].cells[0].state = "200";
        log2.entries[3].cells[0].state = "200";
        LastMove mv2;
        mv2.found = true;
        mv2.sec   = 2200;
        const When cross = whenChanged (log2, mv2, 90);
        ck (cross.known, "D4 跨段：有结论");
        ckIs ("重启前那一趟变的", cross.text, "D5 ★ 变化点就是那次开机的最后一趟");
        ckIs ("那之后重启过 1 次", cross.note, "D6 ★ 注里说清重启过几次");

        // 跨一次重启，但段内还有距离
        RunLog log3 = logOf ({500, 1200, 2000, 30, 60});
        log3.entries[2].cells[0].state = "200";
        log3.entries[3].cells[0].state = "200";
        log3.entries[4].cells[0].state = "200";
        LastMove mv3;
        mv3.found = true;
        mv3.sec   = 2000;
        const When cross3 = whenChanged (log3, mv3, 60);
        ckIs ("重启前那一趟变的", cross3.text, "D7 变化点正好是段尾 → 同一句话");

        LastMove mv4;
        mv4.found = true;
        mv4.sec   = 500;
        const When far = whenChanged (log3, mv4, 60);
        ckIs ("重启前 25 分钟变的", far.text, "D8 ★ 段内距离照算（2000-500=1500 秒）");
    }

    // ---------------------------------------------------------------- E
    std::printf ("== E 与 M50 的接口 ==\n");
    {
        RunLog log = logOf ({100, 200});
        LastMove mv;
        mv.found = false;
        ck (!whenChanged (log, mv, 300).known, "E1 没有变化点 → 不给时间（M50 的「不挂时间」）");

        RunLog log2 = logOf ({100, 200});
        log2.entries[1].cells[0].state = "200";
        LastMove mv2;
        mv2.found = true;
        mv2.sec   = 200;
        ckIs ("1 分钟前变的", whenChanged (log2, mv2, 260).text,
              "E2 ★ 同段说法与 M50 完全一致（不另立一套）");

        RunLog log3 = logOf ({100, 200});
        LastMove mv3;
        mv3.found = true;
        mv3.sec   = 200;
        const When w = whenChanged (log3, mv3, 260);
        ck (w.text.find ("分钟前变的") != std::string::npos && w.note.empty (),
            "E3 同段时不出现「重启」字样");
    }

    std::printf ("\n=== 结果：通过 %d 项，失败 %d 项 ===\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

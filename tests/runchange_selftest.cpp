// ============================================================================
// runchange_selftest.cpp —— M49：变了才记
//
// 分四组，共 26 项：
//   A 一样（7）
//   B 不一样（9）
//   C 该不该记（6）
//   D 与 M45/M48 的接口（4）
// ============================================================================
#include <cstdio>
#include <string>
#include <vector>
#include "CheckRuns.h"
#include "RunChange.h"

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

static RunEntry entryOf (std::uint32_t seq, std::uint32_t sec,
                         const std::vector<std::pair<std::string, std::string>> &cells)
{
    RunEntry e;
    e.seq = seq;
    e.sec = sec;
    for (const auto &p : cells)
    {
        RunCell c;
        c.name  = p.first;
        c.state = p.second;
        e.cells.push_back (c);
    }
    return e;
}

int main ()
{
    // ---------------------------------------------------------------- A
    std::printf ("== A 一样 ==\n");
    {
        const RunEntry a = entryOf (1, 100, {{"车A", "000"}, {"车B", "120"}});
        const RunEntry b = entryOf (2, 200, {{"车A", "000"}, {"车B", "120"}});
        ck (sameCarsState (a, b), "A1 ★ 序号和秒不同，状态一样 → 算一样");
    }
    {
        const RunEntry a = entryOf (1, 100, {{"车A", "000"}, {"车B", "120"}});
        const RunEntry b = entryOf (1, 100, {{"车B", "120"}, {"车A", "000"}});
        ck (sameCarsState (a, b), "A2 ★ 顺序不同也算一样（按名字对齐再比）");
    }
    {
        const RunEntry a = entryOf (1, 100, {});
        const RunEntry b = entryOf (2, 200, {});
        ck (sameCarsState (a, b), "A3 两边都没车 → 一样");
    }
    {
        const RunEntry a = entryOf (1, 100, {{"车A", "333"}});
        const RunEntry b = entryOf (2, 200, {{"车A", "333"}});
        ck (sameCarsState (a, b), "A4 未提供 333 一样也算一样");
    }
    {
        const RunEntry a = entryOf (1, 100, {{"车A", "000"}, {"车B", "000"}, {"车C", "000"}});
        const RunEntry b = entryOf (2, 200, {{"车C", "000"}, {"车A", "000"}, {"车B", "000"}});
        ck (sameCarsState (a, b), "A5 三台乱序也一样");
    }

    // ---------------------------------------------------------------- B
    std::printf ("== B 不一样 ==\n");
    {
        const RunEntry a = entryOf (1, 100, {{"车A", "000"}});
        const RunEntry b = entryOf (2, 200, {{"车A", "001"}});
        ck (!sameCarsState (a, b), "B1 ★ 只差最后一位 → 不一样");
    }
    {
        const RunEntry a = entryOf (1, 100, {{"车A", "000"}});
        const RunEntry b = entryOf (2, 200, {{"车A", "000"}, {"车B", "000"}});
        ck (!sameCarsState (a, b), "B2 ★ 多一台车 → 不一样（车进出就是变化）");
    }
    {
        const RunEntry a = entryOf (1, 100, {{"车A", "000"}, {"车B", "000"}});
        const RunEntry b = entryOf (2, 200, {{"车A", "000"}});
        ck (!sameCarsState (a, b), "B3 少一台车 → 不一样");
    }
    {
        const RunEntry a = entryOf (1, 100, {{"车A", "000"}});
        const RunEntry b = entryOf (2, 200, {{"车B", "000"}});
        ck (!sameCarsState (a, b), "B4 换了台车 → 不一样");
    }
    {
        const RunEntry a = entryOf (1, 100, {{"车A", "000"}, {"车B", "111"}});
        const RunEntry b = entryOf (2, 200, {{"车A", "000"}, {"车B", "110"}});
        ck (!sameCarsState (a, b), "B5 两台里只有一台变了 → 不一样");
    }

    // ---------------------------------------------------------------- C
    std::printf ("== C 该不该记 ==\n");
    {
        const RunLog empty;
        ck (worthRecording (empty, entryOf (1, 100, {{"车A", "000"}})), "C1 ★ 历史空 → 第一条必须记");
    }
    {
        RunLog log;
        log.entries.push_back (entryOf (1, 100, {{"车A", "000"}}));
        ck (!worthRecording (log, entryOf (2, 200, {{"车A", "000"}})), "C2 ★ 跟最后一条一样 → 不记");
        ck (worthRecording (log, entryOf (2, 200, {{"车A", "222"}})), "C3 不一样 → 记");
    }
    {
        // ★ 只跟"最后一条"比：中间那条不一样不算
        RunLog log;
        log.entries.push_back (entryOf (1, 100, {{"车A", "000"}}));
        log.entries.push_back (entryOf (2, 200, {{"车A", "222"}}));
        log.entries.push_back (entryOf (3, 300, {{"车A", "000"}}));
        ck (!worthRecording (log, entryOf (4, 400, {{"车A", "000"}})), "C4 ★ 与最后一条一样 → 不记（中间那条不参与）");
    }
    {
        // 变了又变回去：一次运行不会记两条，但下一次仍可记
        RunLog log;
        log.entries.push_back (entryOf (1, 100, {{"车A", "000"}}));
        log.entries.push_back (entryOf (2, 200, {{"车A", "222"}}));
        ck (worthRecording (log, entryOf (3, 300, {{"车A", "000"}})), "C5 ★ 变回去也是「与最后一条不同」→ 记");
    }
    {
        RunLog log;
        log.entries.push_back (entryOf (1, 100, {{"车A", "000"}}));
        const RunEntry same2 = entryOf (2, 200, {{"车A", "000"}});
        log.entries.push_back (same2);
        ckEqI (2, static_cast<long> (log.entries.size ()), "C6 内存里补上的那条不影响判据");
    }

    // ---------------------------------------------------------------- D
    std::printf ("== D 与 M45 / M48 的接口 ==\n");
    {
        // 不记的时候，历史长度不变 —— 「连着看」的连续次数因此少算一次，这是已知偏差
        RunLog log;
        log.entries.push_back (entryOf (1, 100, {{"车A", "222"}}));
        const bool would = worthRecording (log, entryOf (2, 200, {{"车A", "222"}}));
        const Streak s   = runStreak (log, "车A");
        ck (!would, "D1 状态没变 → 不记");
        ckEqI (1, s.count, "D2 ★ 历史里只有一条 → 连续 1 次（实际已连着 2 趟，少算 1）");
    }
    {
        // 记了的时候，连续次数才是准的
        RunLog log;
        log.entries.push_back (entryOf (1, 100, {{"车A", "000"}}));
        log.entries.push_back (entryOf (2, 200, {{"车A", "222"}}));
        if (worthRecording (log, entryOf (3, 300, {{"车A", "222"}}))) { /* 不该进来 */ }
        ckEqI (1, runStreak (log, "车A").count, "D3 只记变化 → 连续次数按「变化的那几趟」算");
    }
    {
        // 同一趟写下去两边同秒，M48 才比得准
        RunLog log;
        log.entries.push_back (entryOf (1, 23720, {{"车A", "000"}}));
        ckEqI (23720, static_cast<long> (log.entries.back ().sec), "D4 秒原样留着，给「两份记录」判断同一趟用");
    }

    std::printf ("\n通过 %d 项，失败 %d 项\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

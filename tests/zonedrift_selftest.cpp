// ============================================================================
// zonedrift_selftest.cpp —— M60：整份历史都偏一个时区，看得见吗
//
// 为什么单独一套：这套判据和 M54 的「跳变」不是一回事。
//   M54 看两条之间墙钟**走的速度**对不对；
//   M60 看历史那次开机的**起点**对不对 —— 一条跳变都没有时也要能判。
//
// 拿的是一条硬等式：同一次开机里 wall - uptime 恒定，等于那次开机的 epoch 基准。
//   历史最后一次开机的基准 比 这台机器这一次的基准 还晚 → 不可能。
//
// 分五组，共 18 项。
// ============================================================================
#include <cstdio>
#include <string>
#include <vector>
#include "ZoneDrift.h"

using namespace doip::audit;

static int g_pass = 0;
static int g_fail = 0;

#define ck(cond, what)                                                                    \
    do {                                                                                  \
        if (cond) { ++g_pass; std::printf ("[ok ] %s\n", what); }                          \
        else { ++g_fail; std::printf ("[FAIL] %s\n", what); }                              \
    } while (0)

// 造一条：开机第 sec 秒，墙钟 wall
static RunEntry entry (std::uint32_t seq, std::uint32_t sec, std::uint64_t wall)
{
    RunEntry e;
    e.seq  = seq;
    e.sec  = sec;
    e.wall = wall;
    return e;
}

int main ()
{
    // 这台机器此刻：开机 3600 秒，墙钟 1796000000 → B_now = 1795996400
    const std::uint64_t nowWall = 1796000000ull;
    const std::uint32_t nowSec  = 3600;
    const std::int64_t  bNow    = static_cast<std::int64_t> (nowWall) - nowSec;

    std::printf ("== A 正常：历史那次开机更早（该不吭声）==\n");
    {
        // 历史最后一次开机在 bNow - 3 天，开机第 600 秒记的
        RunLog log;
        const std::int64_t bHist = bNow - 3 * 86400;
        log.entries.push_back (entry (1, 300, static_cast<std::uint64_t> (bHist + 300)));
        log.entries.push_back (entry (2, 600, static_cast<std::uint64_t> (bHist + 600)));
        const Drift d = scanZoneDrift (log, nowWall, nowSec);
        ck (d.known && !d.impossible, "A1 历史比这台机器早 → 正常（关机三天，本来就该早）");
        ck (d.skew < 0, "A2 skew 是负的（历史基准更早）");
        ck (!d.looksLikeZone, "A3 不快一个整时区，也不归因");
    }

    std::printf ("== B 整份历史偏晚一个整时区（把表盘当 UTC）==\n");
    {
        RunLog log;
        // 记录端把 +8 的表盘当 UTC 写 → 每条墙钟都大 8 小时
        const std::int64_t bHist = bNow + 28800;   // 正好比现在这次开机晚 8 小时
        log.entries.push_back (entry (1, 300, static_cast<std::uint64_t> (bHist + 300)));
        log.entries.push_back (entry (2, 600, static_cast<std::uint64_t> (bHist + 600)));
        const Drift d = scanZoneDrift (log, nowWall, nowSec);
        ck (d.known && d.impossible, "B1 ★ 历史那次开机比这一次还晚 → 不可能（硬错误）");
        ck (d.looksLikeZone, "B2 ★ 正好一个整时区 → 说「像把表盘当成了 UTC」");
        ck (d.at == 1, "B3 拿的是最后一条（越新越准）");
    }

    std::printf ("== C 偏了，但不是整时区 ==\n");
    {
        RunLog log;
        const std::int64_t bHist = bNow + 3 * 3600 + 600;   // 晚 3 小时 10 分（不是 15 分钟的倍数）
        log.entries.push_back (entry (1, 600, static_cast<std::uint64_t> (bHist + 600)));
        const Drift d = scanZoneDrift (log, nowWall, nowSec);
        ck (d.impossible, "C1 还是「不可能」");
        ck (!d.looksLikeZone, "C2 ★ 不是整时区，就不往「表盘当 UTC」上归因");
    }

    std::printf ("== D 整时区的边界与抖动 ==\n");
    {
        RunLog log;
        // 正好 14 小时（最东到最西的上限）
        const std::int64_t b14 = bNow + 14 * 3600;
        log.entries.push_back (entry (1, 100, static_cast<std::uint64_t> (b14 + 100)));
        ck (scanZoneDrift (log, nowWall, nowSec).looksLikeZone, "D1 14 小时（东西半球极限）算整时区");

        // 15 小时：超出任何现实时区
        const std::int64_t b15 = bNow + 15 * 3600;
        RunLog l2;
        l2.entries.push_back (entry (1, 100, static_cast<std::uint64_t> (b15 + 100)));
        ck (!scanZoneDrift (l2, nowWall, nowSec).looksLikeZone, "D2 15 小时不算（现实里没有这个时区）");

        // 59 秒：当表差，不报
        RunLog l3;
        l3.entries.push_back (entry (1, 100, static_cast<std::uint64_t> (bNow + 59 + 100)));
        ck (!scanZoneDrift (l3, nowWall, nowSec).impossible, "D3 快 59 秒是表差，不报");

        // 121 秒：哪怕不是整时区，也已经是「不可能」
        RunLog l4;
        l4.entries.push_back (entry (1, 100, static_cast<std::uint64_t> (bNow + 121 + 100)));
        ck (scanZoneDrift (l4, nowWall, nowSec).impossible, "D4 快 121 秒就报「不可能」");
    }

    std::printf ("== E 判不了的时候别硬判 ==\n");
    {
        RunLog v1;   // 老格式：没有墙钟
        v1.entries.push_back (entry (1, 100, 0));
        v1.entries.push_back (entry (2, 200, 0));
        ck (!scanZoneDrift (v1, nowWall, nowSec).known, "E1 一条墙钟都没有 → 判不了，不吭声");

        RunLog ok;
        ok.entries.push_back (entry (1, 100, static_cast<std::uint64_t> (bNow + 100)));
        ck (!scanZoneDrift (ok, 0, nowSec).known, "E2 不知道「现在」几点（nowWall=0）→ 判不了");

        RunLog empty;
        ck (!scanZoneDrift (empty, nowWall, nowSec).known, "E3 没有历史 → 判不了");
    }

    std::printf ("== F 这一次刚写的那条要跳过（不然是自问自答）==\n");
    {
        RunLog log;
        const std::int64_t bHist = bNow + 28800;   // 以前的记录整体偏晚 8 小时
        log.entries.push_back (entry (1, 500, static_cast<std::uint64_t> (bHist + 500)));
        log.entries.push_back (entry (2, 600, static_cast<std::uint64_t> (bHist + 600)));
        // 这一次巡检刚追加的一条：sec 正好是 nowSec，基准必然等于 bNow
        log.entries.push_back (entry (3, nowSec, static_cast<std::uint64_t> (nowWall)));
        const Drift d = scanZoneDrift (log, nowWall, nowSec);
        ck (d.known && d.impossible, "F1 ★ 跳过这一次那条，仍然看得出以前整体偏了");
        ck (d.at == 1, "F2 用的是「以前」的最后一条（第 2 条），不是刚写的第 3 条");

        RunLog only;
        only.entries.push_back (entry (1, nowSec, static_cast<std::uint64_t> (nowWall)));
        ck (!scanZoneDrift (only, nowWall, nowSec).known,
            "F3 只有这一次这一条 → 无从比，判不了（不硬说「对得上」）");
    }

    std::printf ("\n通过 %d 项，失败 %d 项\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

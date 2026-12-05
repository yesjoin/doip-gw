// ============================================================================
// headzone_selftest.cpp —— M56：这份历史是在哪个时区记的
//
// 三件事：
//   · 头行怎么带时区，带坏了怎么拒（不猜）
//   · 新文件写不写 TZ、老文件改不改头
//   · 「几点」按给定时区说：+8 记的历史，在 +0 打开仍是 16:27 而不是 08:27
//
// 分六组，共 30 项。
// ============================================================================
#include <cstdio>
#include <string>
#include "CheckRuns.h"
#include "LocalZone.h"
#include "WallClock.h"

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
static void ckEqI (long want, long got, const std::string &what)
{
    if (want == got) ck (true, what);
    else ck (false, what + "（期望 " + std::to_string (want) + "，实到 " + std::to_string (got) +
                        "）");
}

// 造一份最小的 v2 历史：头行手给，一条记录
static std::string logWithHead (const std::string &head, std::uint64_t wall)
{
    doip::audit::RunEntry e;
    e.seq = 1;
    e.sec = 100;
    e.wall = wall;
    e.cells.push_back ({"车A", "000"});
    return head + "\n" + doip::audit::runLineText (e, true);
}

int main ()
{
    using namespace doip;

    // ---- A 头行解析（7 项）----
    {
        bool v2 = false, zk = false; int zs = 0; std::string why;
        ck (audit::parseHead ("DOIPRUNS 1", v2, zk, zs, why) && !v2 && !zk,
            "A1 DOIPRUNS 1 → v1，没有时区");
        ck (audit::parseHead ("DOIPRUNS 2", v2, zk, zs, why) && v2 && !zk,
            "A2 DOIPRUNS 2 → v2，时区未知（老文件，不猜）");
        ck (audit::parseHead ("DOIPRUNS 2 TZ=28800", v2, zk, zs, why) && v2 && zk &&
                zs == 28800,
            "A3 TZ=28800 → 东八区，认得出来");
        ck (audit::parseHead ("DOIPRUNS 2 TZ=-18000", v2, zk, zs, why) && zs == -18000,
            "A4 负偏移（西五区）也认");
        ck (audit::parseHead ("DOIPRUNS 2 TZ=19800", v2, zk, zs, why) && zs == 19800,
            "A5 半小时时区 19800（+5:30）不被截断");
        ck (audit::parseHead ("DOIPRUNS 4", v2, zk, zs, why) && v2,
            "A6 版本行 4 认（M77 起是真的：每行多一列锚行数）");
        ck (!audit::parseHead ("DOIPRUNS 2 TZ=abc", v2, zk, zs, why),
            "A7 TZ 不是十进制就不认整份（宁可不读，不猜）");
    }

    // ---- B 带秒的偏移（3 项）----
    {
        bool v2 = false, zk = false; int zs = 0; std::string why;
        ck (audit::parseHead ("DOIPRUNS 2 TZ=0", v2, zk, zs, why) && zk && zs == 0,
            "B1 TZ=0 → 真的在 UTC，和「没记」分得开");
        ck (audit::parseHead ("DOIPRUNS 2 TZ=-30", v2, zk, zs, why) && zs == -30,
            "B2 TZ=-30（半小时的西侧）承得住");
        ck (!audit::parseHead ("DOIPRUNS 2 TZ=", v2, zk, zs, why), "B3 TZ= 后面是空的 → 不认");
    }

    // ---- C 整份读进来（4 项）----
    {
        audit::RunLog log; std::string why;
        const bool ok = audit::runParse (logWithHead ("DOIPRUNS 2 TZ=28800", 1764500000), log, why);
        ck (ok && log.v2, "C1 带 TZ 头行的历史照读，且认作 v2");
        ck (ok && log.zoneKnown && log.zoneSec == 28800, "C2 时区跟着整份一起读出来");
        ck (ok && log.entries.size () == 1, "C3 行本身照旧解析（头行多一个字段不影响行格式）");

        audit::RunLog old; std::string w2;
        const bool ok2 = audit::runParse (logWithHead ("DOIPRUNS 2", 1764500000), old, w2);
        ck (ok2 && old.v2 && !old.zoneKnown, "C4 老 v2（头行没 TZ）仍读得动，只是时区未知");
    }

    // ---- D 「几点」按给定时区说（7 项）----
    // 挑一个固定的绝对时刻：2025-11-30 16:27（UTC+8）
    const std::uint64_t wall = 1764491220ull;   // 2025-11-30 08:27 UTC
    const std::uint64_t now  = wall + 600;      // 10 分钟后
    ckIs ("11 月 30 日 16:27", wallclock::clockTextIn (wall, now, 8 * 3600),
          "D1 +8 记的历史，按 +8 说就是 16:27");
    ckIs ("11 月 30 日 08:27", wallclock::clockTextIn (wall, now, 0),
          "D2 同一个绝对时刻，按 UTC 说就是 08:27");
    ckIs ("11 月 30 日 03:27", wallclock::clockTextIn (wall, now, -5 * 3600),
          "D3 按 -5 说就是 03:27");
    ck (wallclock::clockTextIn (wall, now, 8 * 3600) != wallclock::clockTextIn (wall, now, 0),
        "D4 换了时区，说出来的时刻必须不一样（这就是这个参数的意义）");
    ckIs ("不知道几点", wallclock::clockTextIn (wallclock::kWallUnknown, now, 8 * 3600),
          "D5 没记墙钟就还是「不知道几点」");
    ck (wallclock::clockTextIn (wall, now, 5 * 3600 + 30 * 60).find ("13:57") != std::string::npos,
        "D6 +5:30 说得出 13:57（分钟不丢）");
    ck (wallclock::clockTextIn (wall, now, 8 * 3600).find ("11 月 30 日") != std::string::npos &&
            wallclock::clockTextIn (wall, now, 8 * 3600).find ("2025") == std::string::npos,
        "D7 同年只写「11 月 30 日」，不啰嗦年份");
    (void) ckEqI;

    // ---- E 跨年带上年份（4 项）----
    {
        // +8 看：w2 = 2025-12-31 20:00，n2 = 2026-01-01 02:00（跨年）
        const std::uint64_t w2 = 1767182400ull;   // 2025-12-31 12:00 UTC
        const std::uint64_t n2 = 1767204000ull;   // 2025-12-31 18:00 UTC = 2026-01-01 02:00 (+8)
        const std::string   t  = wallclock::clockTextIn (w2, n2, 8 * 3600);
        ck (t.find ("2025") != std::string::npos, "E1 跨年了就要写年份（不然「12 月 31 日」是哪年）");
        ck (wallclock::clockTextIn (w2, n2, 0) != t, "E2 跨年时换时区同样改变年份/日期");
        ck (wallclock::wallWhenIn (n2, w2, 8 * 3600).find ("小时前") != std::string::npos,
            "E3 wallWhenIn 的相对量照旧（差值不受时区影响）");
        ck (wallclock::wallWhenIn (n2, w2, 8 * 3600).find ("2025") != std::string::npos,
            "E4 wallWhenIn 的绝对量按给定时区说");
    }

    // ---- F 报告里那一句说明（4 项）----
    {
        const std::string m = zone::zoneMismatchLine (8 * 3600, 0);
        ck (m.find ("UTC+8") != std::string::npos && m.find ("UTC+0") != std::string::npos,
            "F1 两边的时区都点出来");
        ck (m.find ("仍按 UTC+8 解释") != std::string::npos,
            "F2 说清下面的时刻按哪个说（最容易被误会的一条）");
        ck (m.find ("时钟") == std::string::npos,
            "F3 M58 起抬头不再替「时钟」段指认（那件事挪到那一跳自己的行上了）");
        ck (zone::zoneMismatchLine (8 * 3600, 8 * 3600).find ("仍按") != std::string::npos,
            "F4 两边一样时这行也能生成（调用方负责不调它）");
        ck (m.find ("改过时区") == std::string::npos,
            "F5 M59 起不说「中间改过时区」（墙钟是 epoch，改时区不动它，历史里没这个证据）");
    }

    std::printf ("\n通过 %d 项，失败 %d 项\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

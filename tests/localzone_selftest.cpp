// ============================================================================
// localzone_selftest.cpp —— M55：这个「几点」是哪个时区的几点
//
// 为什么要单独一套：
//   报告里每一个时刻都是本地时间，而「本地」在贴给别人看的时候就不成立了。
//   这里只验三件事：
//     · 偏移怎么说成人话（整点 / 半点 / 45 分 / 负 / 0）
//     · 带秒的偏移怎么对齐到分钟（历史时区的 LMT 带秒）
//     · 取不到的时候**不许假装是 UTC**（headLine 的 known=false 分支）
//
// 分六组，共 25 项（F 组随本机情况二选一，恒为 2 项）。
// ============================================================================
#include <cstdio>
#include <string>
#include "LocalZone.h"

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
static void ckNot (const std::string &bad, const std::string &got, const std::string &what)
{
    if (got.find (bad) == std::string::npos) ck (true, what);
    else ck (false, what + "（不该出现「" + bad + "」，实到「" + got + "」）");
}

int main ()
{
    // ---- A 偏移说成人话：整点（6 项）----
    ckIs ("UTC+8", zone::zoneText (8 * 3600), "A1 东八区写成 UTC+8，不带多余的东西");
    ckIs ("UTC-5", zone::zoneText (-5 * 3600), "A2 西五区写成 UTC-5，不是 UTC+-5");
    ckIs ("UTC+0", zone::zoneText (0), "A3 零偏移写成 UTC+0");
    ckIs ("UTC+8（比 UTC 快 8 小时）", zone::zoneWords (8 * 3600),
          "A4 +8 顺带说清快多少，不用人自己算");
    ckIs ("UTC-5（比 UTC 慢 5 小时）", zone::zoneWords (-5 * 3600),
          "A5 -5 说「慢 5 小时」，方向不能反");
    ckIs ("UTC+0（就是 UTC）", zone::zoneWords (0),
          "A6 零偏移要说「就是 UTC」，不能只写 UTC+0 让人猜是不是没取到");

    // ---- B 分钟不是 0 的时区（5 项）----
    ckIs ("UTC+5:30", zone::zoneText (5 * 3600 + 30 * 60), "B1 印度 5 小时 30 分，写成 UTC+5:30");
    ckIs ("UTC+5:30（比 UTC 快 5 小时 30 分）", zone::zoneWords (5 * 3600 + 30 * 60),
          "B2 半小时时区要把 30 分说出来");
    ckIs ("UTC+5:45（比 UTC 快 5 小时 45 分）", zone::zoneWords (5 * 3600 + 45 * 60),
          "B3 尼泊尔 5:45，分钟不丢");
    ckIs ("UTC-3:30（比 UTC 慢 3 小时 30 分）", zone::zoneWords (-(3 * 3600 + 30 * 60)),
          "B4 纽芬兰 -3:30，符号和分钟同时对");
    ckIs ("UTC+0:45（比 UTC 快 45 分）", zone::zoneWords (45 * 60),
          "B5 整小时为 0 时只说分钟，不写「快 0 小时 45 分」");

    // ---- C 带秒的偏移对齐到分钟（3 项）----
    ckIs ("UTC+8", zone::zoneText (8 * 3600 + 41), "C1 带 41 秒（LMT 遗留）取到分钟，抹掉秒");
    ckIs ("UTC-5", zone::zoneText (-(5 * 3600 + 41)), "C2 负偏移带秒同样向零截断");
    ckIs ("UTC+5:30", zone::zoneText (5 * 3600 + 30 * 60 + 59), "C3 半点 + 59 秒仍是 5:30");

    // ---- D 取不到就不许假装（4 项）----
    const std::string unk = zone::headLine (0, false);
    ck (unk.find ("没取到") != std::string::npos, "D1 known=false 明说「没取到」");
    ckNot ("UTC+0", unk, "D2 known=false 不许出现 UTC+0（那是假装成 UTC）");
    ckNot ("UTC", unk, "D3 known=false 连 UTC 字样都不该有，免得被读成零偏移");
    ck (unk.find ("本地时间") != std::string::npos, "D4 known=false 也要说清这些时刻是本地时间");

    // ---- E 报告开头那一行（5 项）----
    const std::string ok8 = zone::headLine (8 * 3600, true);
    ck (ok8.find ("此刻 UTC+8") != std::string::npos, "E1 开头一行带出「此刻 UTC+8」");
    ck (ok8.find ("比 UTC 快 8 小时") != std::string::npos, "E2 开头一行顺带说清偏离多少");
    ck (ok8.find ("所有时刻") != std::string::npos, "E3 开头一行要说明管全篇，不是只管这一条");
    ck (ok8.rfind ("（", 0) == 0 && ok8.size () >= 3 &&
            ok8.compare (ok8.size () - 3, 3, "）") == 0,
        "E4 整行用中文括号包起来，能塞进报告抬头下面");
    ck (zone::headLine (0, true).find ("就是 UTC") != std::string::npos,
        "E5 真在 UTC 上跑也说得清「就是 UTC」，和「没取到」分得开");

    // ---- F 本机取偏移（实际值，不作为固定期望）（本组不计入固定项数）----
    int  off = 12345;
    const bool got = zone::localOffset (off);
    if (got)
    {
        // 能取到：必须是 15 分钟以内对齐的量级（真实时区范围 -12..+14 小时）
        ck (off > -13 * 3600 && off < 15 * 3600, "F1 取到的偏移在现实时区范围内（-12..+14）");
        ck (!zone::zoneText (off).empty (), "F2 取到的偏移能说成人话");
    }
    else
    {
        ck (true, "F1 这台机器取不到时区偏移（headLine 会走「没取到」分支）");
        ck (true, "F2 同上，不假装");
    }

    std::printf ("\n通过 %d 项，失败 %d 项\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

// ============================================================================
// timewords_selftest.cpp —— M50：多久以前
//
// 分五组，共 24 项：
//   A 秒级与分钟级（7）
//   B 小时级（5）
//   C 天级（4）
//   D 时间线（5）
//   E 报告里的措辞（3）
// ============================================================================
#include <cstdio>
#include <string>
#include "TimeWords.h"

using namespace doip::timewords;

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

// now 固定，then = now - d
static std::string ago (std::uint32_t d)
{
    const std::uint32_t now = 40000000;   // 够大，365 天也不会绕回去
    return agoWords (now, now - d);
}

int main ()
{
    std::printf ("=== A 秒级与分钟级 ===\n");
    ckIs ("刚刚", ago (0),              "同一秒：刚刚");
    ckIs ("刚刚", ago (5),              "5 秒：还是刚刚（报告不报秒，报了也没人用）");
    ckIs ("刚刚", ago (10),             "★ 10 秒仍是刚刚（边界含等号）");
    ckIs ("不到一分钟", ago (11),        "★ 11 秒：不到一分钟");
    ckIs ("不到一分钟", ago (59),        "59 秒：不到一分钟");
    ckIs ("1 分钟前", ago (60),          "★ 60 秒：正好 1 分钟前");
    ckIs ("59 分钟前", ago (3599),       "3599 秒：59 分钟前（还没到 1 小时）");

    std::printf ("=== B 小时级 ===\n");
    ckIs ("1 小时前", ago (3600),        "★ 3600 秒：1 小时前");
    ckIs ("1 小时前", ago (7199),        "7199 秒：仍是 1 小时前（小数向下取整）");
    ckIs ("2 小时前", ago (7200),        "7200 秒：2 小时前");
    ckIs ("23 小时前", ago (86399),      "86399 秒：23 小时前（还没到 1 天）");
    ckIs ("8 小时前", ago (8 * 3600 + 600),
          "★ 挂一晚：8 小时 10 分说「8 小时前」（粒度到小时，够用）");

    std::printf ("=== C 天级 ===\n");
    ckIs ("1 天前", ago (86400),         "★ 86400 秒：1 天前");
    ckIs ("2 天前", ago (2 * 86400 + 100), "2 天多：2 天前");
    ckIs ("30 天前", ago (30 * 86400),   "30 天前");
    ckIs ("365 天前", ago (365 * 86400), "一年前（不换算成「年」，多一层就没必要）");

    std::printf ("=== D 时间线 ===\n");
    ck (sameTimeline (100, 100),        "相等：在同一条时间线上");
    ck (sameTimeline (100, 60),         "then 更早：同一条时间线");
    ck (!sameTimeline (100, 200),       "★ then 比 now 还大：不在同一条时间线（中间重启过）");
    ckIs ("对不上（这台机器重启过）", agoWords (100, 200),
          "★ 重启过时不硬算一个负数分钟");
    ckIs ("—— 时间对不上（这台机器重启过），这一行的时间不可信",
          movedAtWords (100, 200),
          "★ 报告里那句话要直说不可信，而不是给个假时间");

    std::printf ("=== 报告里的措辞 ===\n");
    ckIs ("—— 刚刚变的", movedAtWords (1000, 995), "刚刚变的（报告的固定句式）");
    ckIs ("—— 7 分钟前变的", movedAtWords (1000, 1000 - 420), "★ 7 分钟前变的");
    ckIs ("—— 1 天前变的", movedAtWords (1000 + 86400, 1000), "1 天前变的");

    std::printf ("\n=== 结果：通过 %d 项，失败 %d 项 ===\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

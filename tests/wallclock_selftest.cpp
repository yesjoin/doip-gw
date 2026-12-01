// ============================================================================
// wallclock_selftest.cpp —— M53：墙钟（几点 / 多久以前 / 相对 + 绝对）
//
// 为什么单独一套：墙钟是**另一条时间轴**，它的坑跟开机秒不一样
//   开机秒：只活在这一次开机里，但单调、不受校时影响
//   墙钟  ：跨重启连续，但会跳（NTP / 手改 / 时区）
//
// 全部按 UTC 算（测试开头 setenv TZ），否则本地时区一变断言全红。
//
// 分五组，共 26 项。
// ============================================================================
#include <cstdlib>
#include <cstdio>
#include <ctime>
#include <string>
#include "WallClock.h"

namespace
{
int g_pass = 0;
int g_fail = 0;

void ck (bool cond, const std::string &what)
{
    if (cond) { ++g_pass; std::printf ("[ok ] %s\n", what.c_str ()); }
    else      { ++g_fail; std::printf ("[FAIL] %s\n", what.c_str ()); }
}

void ckIs (const std::string &want, const std::string &got, const std::string &what)
{
    if (want == got) { ++g_pass; std::printf ("[ok ] %s\n", what.c_str ()); }
    else
    {
        ++g_fail;
        std::printf ("[FAIL] %s（期望「%s」，实到「%s」）\n", what.c_str (), want.c_str (),
                     got.c_str ());
    }
}

// 2025-11-30 14:20:00 UTC 为基准
constexpr std::uint64_t kBase   = 1764512400ull;   // 11-30 14:20
constexpr std::uint64_t kPlus30 = 1764514200ull;   // 11-30 14:50（+30 分钟）
constexpr std::uint64_t kPlus5H = 1764530400ull;   // 11-30 19:20（+5 小时）
constexpr std::uint64_t kMinus3D = 1764253200ull;  // 11-27 14:20（-3 天）
constexpr std::uint64_t kLastYear = 1732976400ull; // 2024-11-30 14:20
}   // namespace

int main ()
{
    // 固定时区，否则断言跟着机器跑
    setenv ("TZ", "UTC", 1);
    tzset ();

    using namespace doip::wallclock;

    std::printf ("== A 几点（clockText）==\n");
    {
        ckIs ("11 月 30 日 14:20", clockText (kBase, kBase), "A1 同年只报月日时分");
        ckIs ("11 月 30 日 14:20", clockText (kBase, kPlus30), "A2 同一天也这样（不报星期）");
        ck (clockText (kLastYear, kBase).find ("2024 年") == 0,
            "A3 ★ 跨年补上年份（不补就没法分辨哪一年）");
        ckIs ("不知道几点", clockText (kWallUnknown, kBase), "A4 没记墙钟就说「不知道几点」");
        ck (clockText (kBase, kWallUnknown).find ("2025 年") == 0,
            "A5 没有「现在」当参照 → 保守带上年份");
        ckIs ("11 月 27 日 14:20", clockText (kMinus3D, kBase), "A6 三天前那天");
    }

    std::printf ("== B 多久以前（wallAgoWords）==\n");
    {
        ckIs ("30 分钟前", wallAgoWords (kPlus30, kBase), "B1 差 30 分钟");
        ckIs ("5 小时前", wallAgoWords (kPlus5H, kBase), "B2 差 5 小时");
        ckIs ("3 天前", wallAgoWords (kBase, kMinus3D), "B3 差 3 天");
        ckIs ("一年多以前", wallAgoWords (kBase, kLastYear), "B4 ★ 满一年就不报具体天数");
        ckIs ("不知道几点", wallAgoWords (kBase, kWallUnknown), "B5 没记墙钟");
        ckIs ("不知道几点", wallAgoWords (kWallUnknown, kBase), "B6 现在也没墙钟");
        ckIs ("时钟对不上（比现在还晚）", wallAgoWords (kBase, kPlus5H),
              "B7 ★ 比现在还晚 → 说对不上，不硬算");
        ckIs ("刚刚", wallAgoWords (kBase + 30, kBase + 10), "B8 60 秒内的表差当「刚刚」");
    }

    std::printf ("== C 相对 + 绝对（wallWhen）==\n");
    {
        ckIs ("3 天前（11 月 27 日 14:20）", wallWhen (kBase, kMinus3D),
              "C1 ★ 两个都给：多久 + 哪天");
        ckIs ("刚刚", wallWhen (kBase + 5, kBase + 3), "C2 刚刚不挂括号（挂上去是废话）");
        ck (wallWhen (kBase, kPlus5H).find ("时钟对不上") == 0 &&
                wallWhen (kBase, kPlus5H).find ("11 月 30 日 19:20") != std::string::npos,
            "C3 时钟跑到未来：说对不上 + 给出它说的时刻");
        ck (wallWhen (kBase, kLastYear).find ("2024 年") != std::string::npos,
            "C4 一年前的事带年份");
    }

    std::printf ("== D 分段的边（59 / 60 / 86399 / 86400）==\n");
    {
        ckIs ("刚刚", wallAgoWords (kBase + 59, kBase), "D1 59 秒还是刚刚");
        ckIs ("1 分钟前", wallAgoWords (kBase + 60, kBase), "D2 ★ 60 秒整跳一档");
        ckIs ("23 小时前", wallAgoWords (kBase + 86399, kBase), "D3 差 1 秒到 24 小时");
        ckIs ("1 天前", wallAgoWords (kBase + 86400, kBase), "D4 ★ 24 小时整跳一档");
    }

    std::printf ("== E 和 M50 的口径一致 ==\n");
    {
        // 同一套分段（刚刚 / 分钟 / 小时 / 天），换条轴不该换说法
        ckIs ("刚刚", wallAgoWords (kBase + 10, kBase), "E1 分段边界一致");
        ckIs ("59 分钟前", wallAgoWords (kBase + 3599, kBase), "E2 3599 秒报「59 分钟前」");
        ckIs ("1 小时前", wallAgoWords (kBase + 3600, kBase), "E3 3600 秒报「1 小时前」");
        ck (wallAgoWords (kPlus30, kBase).find ("前") != std::string::npos,
            "E4 除了「刚刚」，都带「前」字（拼进句子里才顺）");
    }

    std::printf ("\n通过 %d 项，失败 %d 项\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

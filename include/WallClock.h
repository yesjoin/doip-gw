#pragma once
// ============================================================================
// WallClock.h —— M53：把开机秒换成墙钟（到底是几点？）
//
// M50 解决了「多久以前」，M51 解决了「中间断过几次」，M52 给一段挂了起止。
// 可这三样都建立在一个东西上：**开机秒**。
//
//   开机秒的毛病是它只活在这一次开机里 —— 一重启就归零。
//   所以「重启前 10 分钟变的」说得出口，「前天下午变的」说不出口。
//
// ★ 墙钟是另一条轴，不替代开机秒
//   开机秒单调、不受校时影响 → **判重启只能用它**（M51 的判据不动）。
//   墙钟会跳（NTP、手改、时区）→ 只用来算「多久以前」和「几点」。
//   两条轴分工：谁更适合回答哪个问题就用谁。
//
// ★ 墙钟能跨重启，所以它比开机秒「长」
//   同一次开机里，开机秒更准（不受校时影响）；跨了重启，开机秒没用了，
//   墙钟还能说「3 天前」。这就是 M53 的全部收益。
//
// ★ 墙钟不可信的时候必须说不可信
//   wall == 0       老格式（v1 历史），根本没记
//   wall > now      比现在还晚 —— 校时跳过，或者有人在未来
//   差得太大        > 366 天，不硬算，说「差得太远」
//   不自动纠偏：没有可信参照，改了就是编。
// ============================================================================
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <string>

namespace doip
{
namespace wallclock
{

inline constexpr std::uint64_t kWallUnknown = 0;          // v1 历史 / 没记
inline constexpr std::uint64_t kYearSec     = 365ull * 86400ull;   // 满一年就不再数天数
inline constexpr std::uint64_t kFutureSlack = 60;         // 60 秒内的「未来」当表差，不算错

// epoch 秒 → 「11 月 30 日 14:20」；跨年补上年份。
// 本地时区：现场看的表就是本地表，不给 --tz 开关（那要一整套规则）。
inline std::string clockText (std::uint64_t wall, std::uint64_t nowWall)
{
    if (wall == kWallUnknown) return "不知道几点";

    const std::time_t t = static_cast<std::time_t> (wall);
    std::tm           tm{};
#if defined(_WIN32)
    if (localtime_s (&tm, &t) != 0) return "不知道几点";
#else
    if (localtime_r (&t, &tm) == nullptr) return "不知道几点";
#endif
    char buf[64];
    std::tm nowTm{};
    if (nowWall != kWallUnknown)
    {
        const std::time_t nt = static_cast<std::time_t> (nowWall);
#if defined(_WIN32)
        localtime_s (&nowTm, &nt);
#else
        localtime_r (&nt, &nowTm);
#endif
    }
    if (nowWall != kWallUnknown && nowTm.tm_year == tm.tm_year)
        std::snprintf (buf, sizeof buf, "%d 月 %d 日 %02d:%02d", tm.tm_mon + 1, tm.tm_mday,
                       tm.tm_hour, tm.tm_min);
    else
        std::snprintf (buf, sizeof buf, "%d 年 %d 月 %d 日 %02d:%02d", tm.tm_year + 1900,
                       tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min);
    return buf;
}

// epoch 秒 → 「11 月 30 日 14:20」，**按 offSec 那个时区**（M56）。
//
// ★ 为什么不能继续用 localtime
//   墙钟列里存的是「记的时候本机的墙上时间」。历史是在 UTC+8 记的，
//   现在人在 UTC+0 打开报告，localtime 会把它算成 08:27 —— 少说了 8 小时。
//   所以：把墙钟当 UTC 秒，加上 offSec，再用 gmtime 拆 —— 得到「那个时区此刻的表盘」。
//   不用 localtime，是因为它只会用「本机现在这个时区」。
inline std::string clockTextIn (std::uint64_t wall, std::uint64_t nowWall, int offSec)
{
    if (wall == kWallUnknown) return "不知道几点";

    const long long   shifted = static_cast<long long> (wall) + offSec;
    const std::time_t t       = static_cast<std::time_t> (shifted);
    std::tm           tm{};
#if defined(_WIN32)
    if (gmtime_s (&tm, &t) != 0) return "不知道几点";
#else
    if (gmtime_r (&t, &tm) == nullptr) return "不知道几点";
#endif
    char    buf[64];
    std::tm nowTm{};
    if (nowWall != kWallUnknown)
    {
        const long long   ns = static_cast<long long> (nowWall) + offSec;
        const std::time_t nt = static_cast<std::time_t> (ns);
#if defined(_WIN32)
        gmtime_s (&nowTm, &nt);
#else
        gmtime_r (&nt, &nowTm);
#endif
    }
    if (nowWall != kWallUnknown && nowTm.tm_year == tm.tm_year)
        std::snprintf (buf, sizeof buf, "%d 月 %d 日 %02d:%02d", tm.tm_mon + 1, tm.tm_mday,
                       tm.tm_hour, tm.tm_min);
    else
        std::snprintf (buf, sizeof buf, "%d 年 %d 月 %d 日 %02d:%02d", tm.tm_year + 1900,
                       tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min);
    return buf;
}

// 墙钟说的「多久以前」。和 M50 的 agoWords 段落一样，但走的是墙钟这条轴。
//   0           没记（v1）
//   比现在晚     时钟对不上
//   差得太远     > 366 天
inline std::string wallAgoWords (std::uint64_t nowWall, std::uint64_t wall)
{
    if (wall == kWallUnknown) return "不知道几点";
    if (nowWall == kWallUnknown) return "不知道几点";
    if (wall > nowWall + kFutureSlack) return "时钟对不上（比现在还晚）";

    const std::uint64_t d = nowWall > wall ? nowWall - wall : 0;
    if (d < 60) return "刚刚";
    if (d < 3600) return std::to_string (d / 60) + " 分钟前";
    if (d < 86400) return std::to_string (d / 3600) + " 小时前";
    if (d < kYearSec) return std::to_string (d / 86400) + " 天前";
    return "一年多以前";
}

// 「3 天前（11 月 28 日 14:20）」—— 相对 + 绝对，两个都给。
// 为什么两个都要：相对量回答「多久」，绝对量回答「哪天」。
// 只有相对量，翻报告时还得自己减；只有绝对量，读不出紧迫感。
inline std::string wallWhen (std::uint64_t nowWall, std::uint64_t wall)
{
    if (wall == kWallUnknown) return "不知道几点";
    const std::string a = wallAgoWords (nowWall, wall);
    const std::string c = clockText (wall, nowWall);
    if (a == "刚刚") return "刚刚";
    if (a.rfind ("时钟", 0) == 0 || a == "一年多以前") return a + "（" + c + "）";
    return a + "（" + c + "）";
}

// 同上，但绝对时刻按 offSec 那个时区说（M56）。
inline std::string wallWhenIn (std::uint64_t nowWall, std::uint64_t wall, int offSec)
{
    if (wall == kWallUnknown) return "不知道几点";
    const std::string a = wallAgoWords (nowWall, wall);
    const std::string c = clockTextIn (wall, nowWall, offSec);
    if (a == "刚刚") return "刚刚";
    return a + "（" + c + "）";
}

}   // namespace wallclock
}   // namespace doip

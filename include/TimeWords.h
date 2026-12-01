#pragma once
// ============================================================================
// TimeWords.h —— M50：多久以前（把秒换成人的时间感）
//
// M49 让历史只记「事变」，一晚上下来是一串事件。可这一串事件上写的是
// `00036602` —— 开机以来的第 36602 秒。看见它的人第一反应是「什么时候」，
// 而数字答不了。
//
// 这一步不发明新时间来源，只把**已经存在的那个秒**换成能读的话：
//
//   刚刚 / 不到一分钟 / N 分钟前 / N 小时前 / N 天前
//
// ★ 只知道「多久以前」，不知道「几点」
//   nowSec() 是开机以来的秒，不是墙钟。所以能说「3 小时前」，说不了
//   「昨晚 23:40」。这不是偷懒 —— 要说几点，得在历史行里加一个墙钟字段，
//   那是**格式变更**：老文件读不出来，所有断言重写。这一步不做，写进边界。
//
// ★ 时间对不上就说对不上
//   历史里的秒比现在还大 → 中间这台机器重启过（开机秒归零重数），
//   两个秒不在一条时间线上。这时候算出来的「负数分钟前」毫无意义，
//   必须直说，不能硬算一个数。
//
// ★ 粒度到「小时」为止
//   1 小时 59 分说「1 小时前」。巡检节奏是分钟级，报得更细没人用，
//   反而占地方。要看精确的，历史行里就是原始秒。
// ============================================================================
#include <cstdint>
#include <cstdio>
#include <string>

namespace doip
{
namespace timewords
{

// 两个秒还在不在一条时间线上。false = 中间重启过。
inline bool sameTimeline (std::uint32_t now, std::uint32_t then)
{
    return then <= now;
}

// 「多久以前」。调用前应先用 sameTimeline 判过；这里也兜一层，
// 免得调用方漏判后拿到一个假数。
inline std::string agoWords (std::uint32_t now, std::uint32_t then)
{
    if (!sameTimeline (now, then)) return "对不上（这台机器重启过）";

    const std::uint32_t d = now - then;
    char buf[64];

    if (d <= 10)               return "刚刚";
    if (d < 60)                return "不到一分钟";
    if (d < 3600)
    {
        std::snprintf (buf, sizeof buf, "%u 分钟前", static_cast<unsigned> (d / 60));
        return buf;
    }
    if (d < 86400)
    {
        std::snprintf (buf, sizeof buf, "%u 小时前", static_cast<unsigned> (d / 3600));
        return buf;
    }
    std::snprintf (buf, sizeof buf, "%u 天前", static_cast<unsigned> (d / 86400));
    return buf;
}

// 报告里那句话：`—— 7 分钟前变的` / `—— 时间对不上（这台机器重启过）`
inline std::string movedAtWords (std::uint32_t now, std::uint32_t then)
{
    if (!sameTimeline (now, then)) return "—— 时间对不上（这台机器重启过），这一行的时间不可信";
    return "—— " + agoWords (now, then) + "变的";
}

}   // namespace timewords
}   // namespace doip

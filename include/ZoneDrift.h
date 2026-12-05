#pragma once
// ============================================================================
// ZoneDrift.h —— M60：整份历史都偏一个时区，没有跳变，怎么看出来
//
// M54 抓「相邻两条之间墙钟跳了」，M58/M59 解释那一跳。
// 可要是记录端**从头到尾**都把本地表盘当成 UTC 写，history 里每一跳的
// **速度**都是对的（都偏同样的量），一条跳变都不会出现 ——
// 上面所有检查全部看不见。而报告里的「3 天前」一直多算 8 小时。
//
// ★ 唯一能用的硬关系：同一次开机里，wall - uptime 是个常数
//   墙钟是「开机时刻的 epoch + 已开机秒」，所以
//     wall_i - sec_i = 那次开机的 epoch 基准 B
//   这条等式不依赖任何猜测：同一台机器、同一次开机，B 恒定。
//
//   于是历史最后一次开机的基准 B_hist 和这台机器这一次的 B_now
//   之间只能有一种关系：
//     B_now - B_hist = 两次开机之间隔了多久   ≥ 0     （关机多久不知道，多大都行）
//     B_hist - B_now > 0                     不可能  （上一次开机在这一次之后）
//
// ★ 所以只抓一半，另一半诚实留白
//   历史整体**偏晚**（把 +8 的表盘当 UTC 记 → 所有墙钟比真时间大 8 小时）
//   → B_hist 比 B_now 还大 → 硬错误，抓得住。
//   历史整体**偏早**（把 UTC 当表盘记）
//   → B_hist 偏小，和「关机了很久」长得一模一样 → **分不开，不猜**。
//
// ★ 「一个整时区」是更强的一句话，但仍然只是「像」
//   B_hist - B_now 正好是 900 秒的整数倍、且不超过 14 小时 → 说「像把表盘当成了 UTC」。
//   校时恰好把表拨了 8 小时，也会命中。
// ============================================================================
#include <cstddef>
#include <cstdint>
#include <string>
#include "CheckRuns.h"
#include "WallClock.h"

namespace doip
{
namespace audit
{

inline constexpr std::int64_t kDriftSlack = 60;              // 60 秒内当表差，不算错
inline constexpr std::int64_t kZoneMaxSec = 14 * 3600;       // 最东到最西也就 14 小时
inline constexpr std::int64_t kZoneStep   = 15 * 60;         // 时区差都是 15 分钟的整数倍
inline constexpr std::int64_t kDriftRound  = 60;               // M70：报告按分钟说，秒级抖动不改结论

// skew 是「历史那次开机的基准」减「这一次的基准」。历史那条是 Δ 秒之前写的，
// 所以 skew 天然比真实偏移小 Δ 秒：8 小时的偏移量出来是 7:59:58，
// 按秒截断就变成「7 小时 59 分钟」，结论当场从「整时区」翻成「不是整时区」。
// 报告本来只说到分钟，就该先取整到分钟再判 —— 否则 1 秒的抖动会改结论。
inline std::int64_t roundNearMinute (std::int64_t s)
{
    const std::int64_t half = kDriftRound / 2;
    if (s >= 0) return (s + half) / kDriftRound * kDriftRound;
    return -(((-s) + half) / kDriftRound * kDriftRound);
}

struct Drift
{
    bool         known        = false;   // 两端都齐：历史里有一条带墙钟 + 知道「现在」
    bool         impossible   = false;   // 历史那次开机比这一次还晚 —— 时间不可能这样
    std::int64_t skew         = 0;       // B_hist - B_now（正 = 历史更晚）
    bool         looksLikeZone = false;  // skew 正好一个整时区
    std::size_t  at           = 0;       // 用的是第几条（0 基；跳过「这一次刚写的」那些）
};

inline Drift scanZoneDrift (const RunLog &log, std::uint64_t nowWall, std::uint32_t nowSec)
{
    Drift d;
    if (nowWall == wallclock::kWallUnknown) return d;   // 没有「现在」的表，无从比
    if (log.entries.empty ()) return d;

    // 从后往前找最后一条带墙钟、且**不是这一次巡检刚写的那条**。
    //
    // 为什么跳过 sec == nowSec 的那条：doip-checkup 每次跑都会把这一次追加进历史，
    // 它的基准照定义就等于 B_now（wall 和 sec 都是刚刚取的）—— 拿它比是自问自答，
    // 永远 skew = 0，这一段就永远不响。要问的是「**以前**记的那些对不对得上」。
    bool        found = false;
    std::size_t i     = log.entries.size ();
    while (i-- > 0)
    {
        const RunEntry &e = log.entries[i];
        if (e.wall == wallclock::kWallUnknown) continue;
        if (e.sec == nowSec) continue;
        found = true;
        break;
    }
    if (!found) return d;

    const RunEntry &e = log.entries[i];
    // B = 那次开机的 epoch 基准；两边都算成 int64，差可能是负的
    const std::int64_t bHist = static_cast<std::int64_t> (e.wall) - static_cast<std::int64_t> (e.sec);
    const std::int64_t bNow  = static_cast<std::int64_t> (nowWall) - static_cast<std::int64_t> (nowSec);

    d.known = true;
    d.at    = i;
    // M70：先取整到分钟再判、再报（理由见 roundNearMinute）
    d.skew  = roundNearMinute (bHist - bNow);

    d.impossible = d.skew > kDriftSlack;
    if (d.impossible && d.skew % kZoneStep == 0 && d.skew <= kZoneMaxSec)
        d.looksLikeZone = true;
    return d;
}

// 「快了 8 小时」这种说法（skew 是正数才有意义）
inline std::string driftText (std::int64_t skew)
{
    const std::int64_t s = skew < 0 ? -skew : skew;
    const std::int64_t h = s / 3600;
    const std::int64_t m = (s % 3600) / 60;
    if (h == 0) return std::to_string (m) + " 分钟";
    if (m == 0) return std::to_string (h) + " 小时";
    return std::to_string (h) + " 小时 " + std::to_string (m) + " 分钟";
}

}   // namespace audit
}   // namespace doip

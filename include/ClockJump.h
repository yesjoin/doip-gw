#pragma once
// ============================================================================
// ClockJump.h —— M54：这份历史里，时钟跳过几次？
//
// M53 给历史加了墙钟，于是「3 天前变的（11 月 28 日 16:27）」说得出口了。
// 但 M53 只在**你正好要比的那两个点**上判墙钟可不可信：那一条比现在还晚，
// 就说「时钟对不上」。反过来，整份历史里时钟跳过几次，没人知道。
//
// 而这件事直接影响开头那几段话的信誉：
//   「3 天前变的」是拿两个墙钟相减算出来的。中间要是有人校过表，
//   这个「3 天」就是错的——错多少，只有把跳变找出来才知道。
//
// ★ 判据：墙钟走的速度和开机秒走的速度对不上
//   同一次开机里，两条轴都在走，正常时 dwall ≈ dsec。
//   差得多（超过 60 秒）就是有人动了表，或者表自己在跳。
//
// ★ 跨重启时只能抓「倒退」，抓不了「突进」
//   跨了重启，dsec 没有意义（归零了）。两次开机之间关机了多久是不知道的，
//   所以墙钟突进多少都可能是正常的（关机三天再开机，墙钟就该进三天）。
//   但**倒退**永远不会正常：时间不会自己往回走。
//
// ★ 没有墙钟就不判
//   v1 历史（wall = 0）整段不打。宁可不说话，也不说「一切正常」——
//   没看过的部分不能说它没问题（M40 「资料不全不能当成没问题」同源）。
// ============================================================================
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>
#include "CheckRuns.h"

namespace doip
{
namespace audit
{

inline constexpr std::int64_t kJumpSlack = 60;   // 60 秒以内的差当抖动，不算跳

// 一条跳变
struct ClockJump
{
    std::size_t    at        = 0;   // 第 at 条之前跳的（0 基）
    std::uint64_t  before    = 0;   // 跳之前的墙钟
    std::uint64_t  after     = 0;   // 跳之后的墙钟
    std::int64_t   delta     = 0;   // after - before（负 = 往回走）
    bool           backwards = false;
    bool           acrossRestart = false;   // 这一跳正好跨在重启上
};

struct ClockScan
{
    std::vector<ClockJump> jumps;
    int  known   = 0;   // 有几条带墙钟
    int  total   = 0;   // 一共几条
    bool enough  = false;   // 至少两条带墙钟才判得了
};

// ★ M58/M59：这一跳的量是不是正好等于「一个整时区」？
//
// 为什么这件值得单独判：一跳在历史里就是墙钟一下子挪了一大截，
// 挪 5 分钟是校表，挪 8 小时就不是校表的常态了 —— 一定是别的事。
// 唯一能入手的地方是**量**：正好等于两地的差。
//
// ★ M59 更正：改时区**不会**让墙钟动
//   历史里的墙钟是 epoch 秒（`std::time(nullptr)`），它跟时区无关：
//   同一秒在 UTC / UTC+8 / UTC-5 下 `date +%s` 完全一样，
//   变的只是拆出来给人看的表盘。所以「中间改过时区」这句话
//   不能用来解释任何一跳 —— 数据里没有它的痕迹。
//
//   真能让墙钟正好挪一个整时区的，是一端把「本地表盘」和「UTC」搞混：
//     把本地表盘当 UTC 记 → 墙钟比真时间**晚**一个时区差 → delta = +|d|
//     把 UTC 当本地表盘记 → 墙钟比真时间**早**一个时区差 → delta = -|d|
//   两头都会发生，所以判据只看「量」，不看符号（M58 只认同号那一半，
//   恰好漏掉真正的原因那一半）。
//
// 所以这仍然是「像」，不是「是」：校时恰好差了 8 小时也会命中。
//
// 时区差为 0（两边同一个时区）时恒不命中：那时没有「整时区」可比。
inline bool jumpLooksLikeZone (const ClockJump &j, int headOff, int nowOff)
{
    const std::int64_t d  = static_cast<std::int64_t> (nowOff) - static_cast<std::int64_t> (headOff);
    const std::int64_t ad = d < 0 ? -d : d;
    if (ad == 0) return false;

    const std::int64_t aj   = j.delta < 0 ? -j.delta : j.delta;
    const std::int64_t diff = aj > ad ? aj - ad : ad - aj;
    return diff <= kJumpSlack;
}

// 这一跳的方向，翻译成「哪一头被搞混了」（M59）。
// 只判方向，判据在 jumpLooksLikeZone 里 —— 调用前应先问过它。
inline std::string zoneMixWords (const ClockJump &j)
{
    if (j.delta > 0) return "更像有一端把本地表盘当成 UTC 记了";
    return "更像有一端把 UTC 当成表盘记了";
}

// 秒数说成人话（给「差了 5 小时」这种地方用）
inline std::string spanText (std::int64_t s)
{
    if (s < 0) s = -s;
    if (s < 60) return std::to_string (s) + " 秒";
    if (s < 3600)
    {
        const std::int64_t m = s / 60;
        if (s % 60 != 0) return std::to_string (m) + " 分钟多一点";
        return std::to_string (m) + " 分钟";
    }
    if (s < 86400)
    {
        const std::int64_t h = s / 3600;
        if (s % 3600 != 0) return std::to_string (h) + " 小时多一点";
        return std::to_string (h) + " 小时";
    }
    const std::int64_t d = s / 86400;
    if (s % 86400 != 0) return std::to_string (d) + " 天多一点";
    return std::to_string (d) + " 天";
}

inline ClockScan scanClockJumps (const RunLog &log)
{
    ClockScan out;
    out.total = static_cast<int> (log.entries.size ());
    for (const RunEntry &e : log.entries)
        if (e.wall != 0) ++out.known;
    out.enough = out.known >= 2;

    for (std::size_t i = 1; i < log.entries.size (); ++i)
    {
        const RunEntry &p = log.entries[i - 1];
        const RunEntry &c = log.entries[i];
        if (p.wall == 0 || c.wall == 0) continue;   // 有一条没记，这一段判不了

        const std::int64_t dw = static_cast<std::int64_t> (c.wall) - static_cast<std::int64_t> (p.wall);
        const bool         cross = c.sec < p.sec;

        ClockJump j;
        j.at             = i;
        j.before         = p.wall;
        j.after          = c.wall;
        j.delta          = dw;
        j.backwards      = dw < 0;
        j.acrossRestart  = cross;

        if (cross)
        {
            // 跨重启：只抓倒退，突进不判（关机多久是不知道的）
            if (dw < -kJumpSlack) out.jumps.push_back (j);
            continue;
        }

        const std::int64_t ds = static_cast<std::int64_t> (c.sec) - static_cast<std::int64_t> (p.sec);
        const std::int64_t diff = dw - ds;
        if (diff < -kJumpSlack || diff > kJumpSlack) out.jumps.push_back (j);
    }
    return out;
}

// 「往回 5 小时」/「往前 2 小时」—— 跳变的方向和大小
inline std::string jumpWords (const ClockJump &j)
{
    return (j.delta < 0 ? "往回 " : "往前 ") + spanText (j.delta);
}

}   // namespace audit
}   // namespace doip

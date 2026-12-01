#pragma once
// ============================================================================
// RestartMark.h —— M51：找出历史里的重启点（一段时间轴被切断的地方）
//
// M50 把秒换成了「11 分钟前」，但留了一个明说的洞：
//   一重启，开机秒归零，历史里所有旧行的秒都比现在「大」，
//   于是整份历史的时间一起作废 —— 报告只能说「对不上」。
//
// 这是浪费。旧数据其实还在，只是**换了一条时间轴**。
// 而且这件事不难发现：同一台机器的开机秒只会往前走，
// 一旦出现 sec[i] < sec[i-1]，**这两条之间一定重启过**。
//
// ★ 断崖就是重启点
//   判据严格小于：同一秒里记两条不算重启（循环跑得快时会出现）。
//   ⚠ 有人手改过历史也会造成同样的断崖 —— 这里分不出来，
//     所以文案只说「这里断过」，不断言「一定是重启」。
//
// ★ 重启前后不许相减，但各自段内可以
//   第 1 段里「12 分钟前」和第 2 段里「3 分钟前」都是真的，
//   但「第 1 段的事发生在第 2 段之前多久」是算不出来的（缺一个偏移量）。
//   所以跨段的说法只能是「重启前 12 分钟变的」——段落内的相对量。
//
// ★ 段内单调是前提
//   scanRestarts 之后，每一段内的 sec 保证不减。
// ============================================================================
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>
#include "CheckRuns.h"
#include "WallClock.h"
#include "TimeWords.h"

namespace doip
{
namespace audit
{

// 一次断崖：第 at 条之前断了（at >= 1）。
// before / after 是断崖两边那两条的原始秒，只用来给人看。
struct Restart
{
    std::size_t   at     = 0;
    std::uint32_t before = 0;
    std::uint32_t after  = 0;
};

struct Timeline
{
    std::vector<Restart> restarts;   // 由旧到新

    std::size_t epochCount () const { return restarts.size () + 1; }

    // 第 i 条属于第几段（0 起）
    std::size_t epochOf (std::size_t i) const
    {
        std::size_t e = 0;
        for (const Restart &r : restarts)
            if (r.at <= i) ++e;
        return e;
    }

    // 第 e 段的最后一条下标（段内至少有一条；越界返回 log.entries.size ()）
    std::size_t epochEnd (std::size_t e, const RunLog &log) const
    {
        if (e < restarts.size ()) return restarts[e].at;
        return log.entries.size ();
    }

    // 第 e 段最后一条的秒 —— 也就是「那次开机跑到的最后一刻」
    std::uint32_t epochTail (std::size_t e, const RunLog &log) const
    {
        const std::size_t end = epochEnd (e, log);
        if (end == 0 || end > log.entries.size ()) return 0;
        return log.entries[end - 1].sec;
    }
};

inline Timeline scanRestarts (const RunLog &log)
{
    Timeline t;
    for (std::size_t i = 1; i < log.entries.size (); ++i)
        if (log.entries[i].sec < log.entries[i - 1].sec)   // 严格小于：同秒不算
            t.restarts.push_back ({i, log.entries[i - 1].sec, log.entries[i].sec});
    return t;
}

// 某一条秒属于第几段：从新往旧找第一条秒相同的（同秒多条时落在最新那条上）
inline std::size_t epochOfSec (const Timeline &t, const RunLog &log, std::uint32_t sec)
{
    for (std::size_t i = log.entries.size (); i-- > 0;)
        if (log.entries[i].sec == sec) return t.epochOf (i);
    return t.epochCount () - 1;
}

// ---- 「上次变是什么时候」的最终说法（M50 的时间词 + M51 的分段）----
// known = false 表示没有任何变化点，报告不该挂时间。
struct When
{
    bool        known = false;
    std::string text;    // 「11 分钟前变的」/「重启前 12 分钟变的」
    std::string note;    // 「那之后重启过 2 次」（同段则为空）
};

// agoWords 给的是「12 分钟前」，塞进「重启前 … 变的」会重复一个「前」
inline std::string dropTrailingQian (const std::string &s)
{
    static const std::string q = "前";
    if (s.size () >= q.size () && s.compare (s.size () - q.size (), q.size (), q) == 0)
        return s.substr (0, s.size () - q.size ());
    return s;
}

inline std::uint64_t wallOfSec (const RunLog &log, std::uint32_t sec)
{
    for (std::size_t i = log.entries.size (); i-- > 0;)
        if (log.entries[i].sec == sec) return log.entries[i].wall;
    return wallclock::kWallUnknown;
}

// M53：多给一个 nowWall。给了墙钟，**跨重启也能算真实间隔** ——
// 这正是「开机秒只活在这一次开机里」的解药：
//   跨段 + 有墙钟 → 「3 天前变的（11 月 28 日 14:20）」+ 注里说重启过几次
//   跨段 + 没墙钟 → 原样「重启前 12 分钟变的」（M51 的说法，仍然是对的）
//   同段 + 有墙钟 → 相对量照旧，括号里补一个绝对时刻
//   墙钟不可信（比现在还晚）→ 退回 M51 的说法，不硬算
inline When whenChanged (const RunLog &log, const LastMove &mv, std::uint32_t now,
                         std::uint64_t nowWall = wallclock::kWallUnknown,
                         int           offSec  = 0)
{
    When w;
    if (!mv.found) return w;

    const Timeline    t   = scanRestarts (log);
    const std::size_t e   = epochOfSec (t, log, mv.sec);
    const std::size_t nowE = t.epochCount () - 1;

    const std::uint64_t mvWall = wallOfSec (log, mv.sec);
    const bool          hasW   = mvWall != wallclock::kWallUnknown &&
                        nowWall != wallclock::kWallUnknown;

    w.known = true;
    if (e == nowE)
    {
        w.text = timewords::agoWords (now, mv.sec) + "变的";
        if (hasW) w.note = wallclock::clockTextIn (mvWall, nowWall, offSec);
        return w;
    }

    const std::size_t n = nowE - e;

    // 有墙钟：跨重启也算得出真实间隔
    if (hasW)
    {
        const std::string a = wallclock::wallAgoWords (nowWall, mvWall);
        if (a.rfind ("时钟", 0) != 0 && a != "不知道几点")
        {
            w.text = a + "变的";
            w.note = wallclock::clockTextIn (mvWall, nowWall, offSec) + "，那之后重启过 " +
                     std::to_string (n) + " 次";
            return w;
        }
    }

    // 跨了重启（且没有可信墙钟）：只报「那一次开机里，距它结束还有多久」
    const std::uint32_t tail = t.epochTail (e, log);
    const std::uint32_t d    = (tail >= mv.sec) ? tail - mv.sec : 0;
    if (d <= 10) w.text = "重启前那一趟变的";
    else         w.text = "重启前 " + dropTrailingQian (timewords::agoWords (tail, mv.sec)) + "变的";

    w.note = "那之后重启过 " + std::to_string (n) + " 次";
    return w;
}

}   // namespace audit
}   // namespace doip

#pragma once
// ============================================================================
// SegmentTime.h —— M52：给「一段」挂上时间（稳不稳 / 这几天）
//
// M50/M51 让「连着看」那一行有了时间（「11 分钟前变的」「重启前 10 分钟变的」）。
// 但报告里另外两段还是在说纯次数：
//   稳不稳 →「最近 10 次里坏了 6 次，分成 3 段」
//   这几天 →「▁█▁█▁」
// 两句都缺同一个东西：**这一段是什么时候的事**。
//
// ★ 这里不重新发明时间，只把「一段的起止」翻成话
//   机制完全沿用 M50/M51：同一段开机里用 agoWords，跨重启就说「上一次开机里」。
//   不另立一套说法。
//
// ★ 跨重启的「一段」不能说成一个区间
//   「从 3 小时前到现在」只有在同一个纪元里成立。
//   跨了重启就只剩两种诚实说法：
//     起点在旧纪元、终点在现在 → 「上一次开机到现在」
//     整段都在旧纪元           → 「上一次开机里」
//
// ★ 只说话，不判断
//   这里不回答「这段太长了吗」「该不该报警」——那是阈值和归因，
//   报告只给事实（与 M47「只画不评」同一个取舍）。
// ============================================================================
#include <cstdint>
#include <string>
#include "CheckRuns.h"
#include "RestartMark.h"
#include "TimeWords.h"

namespace doip
{
namespace audit
{

// 一个窗口的起止（秒）。has = false 表示窗口里没有可取的时间。
struct Span
{
    bool          has   = false;
    std::uint32_t first = 0;
    std::uint32_t last  = 0;
};

// 某一条的时间说法（不带「变的」）：
//   同段       → 「11 分钟前」
//   跨 1 次重启 → 「上一次开机里」
//   跨多次      → 「更早的一次开机里」
inline std::string momentWords (const Timeline &t, const RunLog &log, std::uint32_t now,
                                std::uint32_t sec)
{
    const std::size_t nowE = t.epochCount () - 1;
    const std::size_t e    = epochOfSec (t, log, sec);
    if (e == nowE) return timewords::agoWords (now, sec);
    if (nowE - e == 1) return "上一次开机里";
    return "更早的一次开机里";
}

// 「这一段是什么时候的」——报告里那一句
struct SpanWords
{
    bool        known = false;
    std::string text;
};

inline SpanWords spanWords (const Timeline &t, const RunLog &log, std::uint32_t now,
                            const Span &sp)
{
    SpanWords w;
    if (!sp.has) return w;

    const std::size_t nowE  = t.epochCount () - 1;
    const std::size_t eF    = epochOfSec (t, log, sp.first);
    const std::size_t eL    = epochOfSec (t, log, sp.last);

    w.known = true;
    if (eF == nowE && eL == nowE)
    {
        if (sp.first == sp.last)   // 只有一格：「从 X 到 X」不成话
        {
            w.text = "就是这一趟";
            return w;
        }
        w.text = "这段从 " + timewords::agoWords (now, sp.first) + "到现在";
        return w;
    }
    if (eL == nowE)   // 起点在旧纪元、终点在这段
    {
        w.text = "上一次开机到现在（中间重启过）";
        return w;
    }
    w.text = "这一段整个在" + momentWords (t, log, now, sp.first);
    return w;
}

}   // namespace audit
}   // namespace doip

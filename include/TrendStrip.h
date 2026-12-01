#pragma once
// ============================================================================
// TrendStrip.h —— M47：这三天是不是越来越差（趋势条）
//
// M45 说「连续几次」，M46 说「是不是在来回」。两句话都是**词语**，
// 能说的只有「坏了、好了、在抖」三种。现场看板的人要的是另一样东西：
//
//   「最近这两周，这台车是在变好还是在变坏？」
//
// 文字答不了这个。得给它一条**时间轴**——把每次巡检按时间排开，一格一次，
// 高度画成严重度。这就是这一步做的：不新增采集、不加参数、不改退出码，
// 只把 M45 那份历史换个画法。
//
// ★ 一格 = 一次巡检，从左到右由旧到新
//   方向写死在标题里，不靠读者猜。窗口固定 14 次（两周的量级），不开放参数——
//   与 M46 同一理由：可配的东西人人都会调，调到自己的问题看不见为止。
//
// ★ 柱高用「严重度」刻度，不是「类别优先级」
//   M45 报类别时是 不通过 > 资料不全 > 未提供 > 通过（未提供比通过重，
//   因为「没给」不等于「查过没问题」）。画柱高要的是单调刻度，正好是同一件事：
//     通过 ▁ / 未提供 ▃ / 资料不全 ▅ / 不通过 █
//   未提供排在资料不全下面，因为它至少说明「这次没查」，而资料不全说明
//   「查了一部分、没对上」——一个是不确定，一个是已知有问题。
//
// ★ 「不在」用 ·，不给高度
//   那次没查这台车，它既不是通过也不是通过不了的。给它任何高度都是编的。
//   M46 里「不在」被跳过；这里它必须占一格（否则时间轴会缩短、刻度就骗人），
//   所以画成最低的中点 ·。
//
// ★ 只画有问题的车
//   窗口里一次都没坏过 → 不画。报告里最吵的东西就是好消息（M42 起的口径）。
//   整队都干净 → 整段不打。
//
// ★ 只画不评
//   「在变差」这句话要斜率、要阈值、要上下文（是同一个故障反复，还是三个不同
//   故障？），一句话说不准。所以这一段只画图 + 一行刻度说明，不下结论——
//   与 M41「只报旧 → 新，不给变好变坏评语」同一取舍。
// ============================================================================
#include <algorithm>
#include <cstddef>
#include <string>
#include <vector>
#include "CheckRuns.h"

namespace doip
{
namespace audit
{

inline constexpr std::size_t kTrendWindow = 14;   // 只看最近 14 次（两周量级）

struct Trend
{
    std::string                      name;
    std::vector<int>                 cells;   // 每格一个类别号（kRunAbsent = 那次没查它）
    int                              seen    = 0;   // 窗口里查到过几次
    int                              dirty   = 0;   // 其中不干净几次
    bool                             worth   = false;   // 窗口里坏过 → 值得画
    std::uint32_t                    firstSec = 0;   // M52：最早那一格的秒
    std::uint32_t                    lastSec  = 0;   // M52：最新那一格的秒
};

// 类别 → 一格。返回 UTF-8 串（块字符是三字节，不能塞进 char）。
inline const char *trendGlyph (int cls)
{
    if (cls == kRunAbsent) return "·";
    switch (runSeverity (cls))
    {
    case 3: return "█";   // 不通过
    case 2: return "▅";   // 资料不全
    case 1: return "▃";   // 未提供
    default: return "▁";  // 通过
    }
}

inline Trend trendOf (const RunLog &log, const std::string &name,
                      std::size_t window = kTrendWindow)
{
    Trend t;
    t.name = name;

    // 从最近往前取够 window 格，再翻回时间顺序
    std::vector<int> newToOld;
    std::vector<std::uint32_t> secNewToOld;
    for (std::size_t i = log.entries.size (); i-- > 0 && newToOld.size () < window;)
    {
        newToOld.push_back (log.entries[i].classOf (name));
        secNewToOld.push_back (log.entries[i].sec);
    }
    std::reverse (newToOld.begin (), newToOld.end ());
    std::reverse (secNewToOld.begin (), secNewToOld.end ());
    t.cells = newToOld;
    if (!secNewToOld.empty ())
    {
        t.firstSec = secNewToOld.front ();
        t.lastSec  = secNewToOld.back ();
    }

    for (int c : t.cells)
    {
        if (c == kRunAbsent) continue;
        ++t.seen;
        if (c != 0) ++t.dirty;
    }
    t.worth = t.dirty > 0;
    return t;
}

// 只返回窗口里坏过的车；坏得多的在前，同数按名字（与 M46 一致）
inline std::vector<Trend> trendCars (const RunLog &log,
                                     const std::vector<std::string> &names,
                                     std::size_t window = kTrendWindow)
{
    std::vector<Trend> out;
    for (const std::string &n : names)
    {
        Trend t = trendOf (log, n, window);
        if (t.worth) out.push_back (t);
    }
    std::stable_sort (out.begin (), out.end (), [] (const Trend &a, const Trend &b) {
        if (a.dirty != b.dirty) return a.dirty > b.dirty;
        return a.name < b.name;
    });
    return out;
}

}   // namespace audit
}   // namespace doip

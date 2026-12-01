#pragma once
// ============================================================================
// FlapWatch.h —— M46：时好时坏（抖动）
//
// M45 能说「连续 3 次不通过」。但现场最难缠的不是这种：**它每次跑都好好的。**
//
//   第一次 通过 · 第二次 不通过 · 第三次 通过 · 第四次 不通过 · 第五次 通过
//
// 连续次数永远是 1 —— 每次都是「刚坏一次」或者「刚恢复」。M45 的判据看不出来，
// 但修车的人一眼就知道这台有问题。这类故障叫抖动（flapping）。
//
// ★ 判据：坏过 ≥ 2 次，而且要「坏成 ≥ 2 段」
//   数「切换次数」会数错：净 脏 脏 净 也切换了两次（进、出），但那只是**一段故障**
//   从发生到修好，不是来回。真正要抓的是「坏了、好了、又坏了」——
//   所以数的是**不干净的段数**（连续的不干净只算一段）。
//     - 净 脏 净          → 1 段，坏 1 次  → 不报（就叫坏过一次）
//     - 净 脏 脏 净       → 1 段，坏 2 次  → 不报（一段故障，修好了）
//     - 脏 净 脏          → 2 段，坏 2 次  → 报（坏了、好了、又坏了）
//     - 脏 脏 脏          → 1 段，坏 3 次  → 不报（那是「连着看」的事，M45 已说）
//
// ★ 只看「这台出现过的那些次」
//   某台车那次不在清单里（或那一行没这台），跳过它 —— 不当成干净，也不当成脏。
//   把「不在」算成干净，会让一台车在「下线又上线」时被误报成抖动；
//   算成脏，也一样错。它既不是干净也不是脏，它只是没被查。
//
// ★ 窗口固定 10 次，不开放参数
//   可配的东西人人都会去调，调到自己的问题看不见为止。
//   10 次是「一周两次、看五周」的量级，看得出来回；再长就轮到趋势图的事（本步不做）。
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

inline constexpr std::size_t kFlapWindow   = 10;   // 只看这台的最近 10 次
inline constexpr int         kFlapMinDirty = 2;    // 至少坏过两次
inline constexpr int         kFlapMinBouts = 2;    // 至少坏成两段（中间好过）

struct Flap
{
    std::string name;
    int         seen     = 0;   // 窗口里这台出现过几次（不含「不在」的那些次）
    int         dirty    = 0;   // 其中不干净几次（任何一层不通过 / 资料不全 / 未提供）
    int         bouts    = 0;   // 不干净分成了几段（连续的不干净只算一段）
    int         flips    = 0;   // 干净 ↔ 不干净 切换几次（只作展示，不作判据）
    std::uint32_t firstDirtySec = 0;   // M52：窗口里第一次不干净的秒
    std::uint32_t lastDirtySec  = 0;   // M52：窗口里最近一次不干净的秒
    bool        flapping = false;
};

inline Flap runFlap (const RunLog &log, const std::string &name,
                     std::size_t window = kFlapWindow)
{
    Flap f;
    f.name = name;

    // 从最近一次往前取，遇到「不在」就跳过（它既不是干净也不是脏）
    std::vector<int> seenNewToOld;   // 1 = 不干净, 0 = 干净
    std::vector<std::uint32_t> secNewToOld;
    for (std::size_t i = log.entries.size (); i-- > 0 && seenNewToOld.size () < window;)
    {
        const int c = log.entries[i].classOf (name);
        if (c == kRunAbsent) continue;
        seenNewToOld.push_back (c != 0 ? 1 : 0);
        secNewToOld.push_back (log.entries[i].sec);
    }

    std::reverse (seenNewToOld.begin (), seenNewToOld.end ());   // 变成时间顺序
    std::reverse (secNewToOld.begin (), secNewToOld.end ());
    f.seen = static_cast<int> (seenNewToOld.size ());
    for (int v : seenNewToOld)
        if (v != 0) ++f.dirty;
    for (std::size_t i = 0; i < seenNewToOld.size (); ++i)
    {
        if (seenNewToOld[i] != 0 && (i == 0 || seenNewToOld[i - 1] == 0)) ++f.bouts;
        if (i > 0 && seenNewToOld[i] != seenNewToOld[i - 1]) ++f.flips;
        if (seenNewToOld[i] != 0)
        {
            if (f.firstDirtySec == 0) f.firstDirtySec = secNewToOld[i];
            f.lastDirtySec = secNewToOld[i];
        }
    }

    // 「来回」至少要有两段（脏 净 脏），所以 bouts >= 2
    f.flapping = f.seen >= 3 && f.dirty >= kFlapMinDirty && f.bouts >= kFlapMinBouts;
    return f;
}

// 只返回真的在抖的，按「坏得多的排前面」，同次数按名字（结果必须可复现）
inline std::vector<Flap> flapCars (const RunLog &log, const std::vector<std::string> &names,
                                  std::size_t window = kFlapWindow)
{
    std::vector<Flap> out;
    for (const std::string &n : names)
    {
        Flap f = runFlap (log, n, window);
        if (f.flapping) out.push_back (f);
    }
    std::sort (out.begin (), out.end (), [] (const Flap &a, const Flap &b) {
        if (a.dirty != b.dirty) return a.dirty > b.dirty;
        return a.name < b.name;
    });
    return out;
}

}   // namespace audit
}   // namespace doip

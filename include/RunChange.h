#pragma once
// ============================================================================
// RunChange.h —— M49：变了才记（循环模式下的历史）
//
// M45 立过一条互斥：`--runs` 不能跟 `--watch` 一起用。理由很实在——
// 历史是「一次巡检一条」，循环每 60 秒一条，一小时就把最近 64 次灌满，
// 窗口里全是同一个状态，真正有用的「昨天 / 今天」全被挤掉。
//
// 但现场最想要的恰恰是「挂在那里一直跑，出问题就记下来」。互斥把这个用法掐死了。
//
// 解法的关键是想清楚：**循环模式和单趟模式的「一条」不是同一个东西。**
//
//   单趟：人跑了一次，就该留一条 —— 人想看的正是「我今天跑了几趟」。
//   循环：机器一直在跑，只记**变化** —— 不变的那些趟记下来只是把同一个状态抄一遍。
//
// 所以解开互斥，但循环模式下改成「变了才记」。
//
// ★ 判据是「与历史最后一条不同」，不是「与上一趟不同」
//   变了又变回去，不该记两条 —— 那不是两个事件，是同一个事件的两头。
//   与「最后一条」比，历史自然稀疏成一个事件流。
//
// ★ 第一趟必须记
//   历史是空的就没有「最后一条」，无从比 —— 这时一律记。
//
// ★ 只比三层状态，不比数字
//   账条数、流行数在变，但三层结论没变 → 不记。数字的起伏由 M44 的
//   「只有数字变了」管；历史记的是「结论什么时候翻面」。
//
// ★ 比的是「这一趟的车」，不是顺序
//   cells 的顺序跟着车队清单走，清单换过顺序不该算「变了」。按名字对齐再比。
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

// 两趟巡检的三层状态是否一样（不看序号，也不看秒）
inline bool sameCarsState (const RunEntry &a, const RunEntry &b)
{
    if (a.cells.size () != b.cells.size ()) return false;   // 车进出就是变了

    std::vector<RunCell> x = a.cells;
    std::vector<RunCell> y = b.cells;
    const auto byName = [] (const RunCell &p, const RunCell &q) { return p.name < q.name; };
    std::sort (x.begin (), x.end (), byName);
    std::sort (y.begin (), y.end (), byName);

    for (std::size_t i = 0; i < x.size (); ++i)
        if (x[i].name != y[i].name || x[i].state != y[i].state) return false;
    return true;
}

// 这次值不值得记一条
inline bool worthRecording (const RunLog &log, const RunEntry &now)
{
    if (log.entries.empty ()) return true;   // 第一条：没有可比的，记
    return !sameCarsState (log.entries.back (), now);
}

}   // namespace audit
}   // namespace doip

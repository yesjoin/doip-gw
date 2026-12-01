#pragma once
// ============================================================================
// RecordsAgree.h —— M48：两份记录对得上吗（便条 vs 历史最后一行）
//
// 同一个事实，现在存在两处：
//
//   便条  FLEETCHECK 1        → 上一趟结束时每台车的三层状态
//   历史  DOIPRUNS  最后一行  → 上一趟巡检记下的每台车三层状态
//
// 本该一模一样。但它们是**两次独立的写**：便条写失败、历史写成功，或者反过来，
// 就会差出一趟；文件被人手改过也一样。而在这之前，报告对这件事**一无所知**——
// 「连着看」照样算连续次数，「稳不稳」照样数段数，谁也不知道自己算的底子是歪的。
//
// 所以这一步只做一件事：把两份记录里同一台车的三位状态摆到一起比。
//
// ★ 只在两处都在时才比
//   只有便条（没开 --runs）或只有历史（没开 --baseline）→ 没有第二份，无从比对。
//   这不是「一致」，是「没法验」——所以整段不打，不能写成「两份对得上」。
//
// ★ 只在两份指着「同一趟」时才比（M49）
//   便条每趟都滚（心跳），历史只在变化时记（事件）。开了 --watch 之后，历史最后
//   一行往往是几趟以前的那次变化，拿它和便条比会天天报「不一致」。秒是唯一能说明
//   「这是哪一趟」的东西：同一趟写下去，两边同秒（doip_checkup 里一趟只取一次秒）。
//
// ★ 状态冲突和覆盖不同要分开说
//   - 两份都有这台、三个字符不同  → 真矛盾：同一趟的结论被写成了两个样子
//   - 便条有、历史最后一行没这台  → 上一次有一份没记全
//   - 历史有、便条没这台          → 同上，只是反过来
//   混成一句话会让人以为全是数值冲突，实际后两种是「有一份漏了这台」。
//
// ★ 只报不判
//   对不上只说明「有一份是旧的或被改过」，不猜是哪一份、也不改任何结论。
//   与 M41「只报旧 → 新」、M47「只画不评」同一取舍。
// ============================================================================
#include <algorithm>
#include <cstddef>
#include <string>
#include <vector>
#include "CheckRuns.h"
#include "CheckpointBaseline.h"
#include "FleetBaseline.h"

namespace doip
{
namespace audit
{

// 一台车的两份记录对不上
struct RecordGap
{
    std::string name;
    std::string inCheck;   // 便条里的三位（kind == 2 时为空）
    std::string inRuns;    // 历史最后一行里的三位（kind == 1 时为空）
    int         kind = 0;  // 0 状态冲突 / 1 便条有历史没 / 2 历史有便条没
};

struct RecordAgree
{
    std::vector<RecordGap> items;
    int                    compared = 0;   // 两份都对上、而且一样的台数
    bool                   ok () const { return items.empty (); }
};

// 便条里一台车 → 三位状态字符（与历史同一个字母表：0/1/2/3）
inline std::string snapshotState3 (const Snapshot &s)
{
    std::string t;
    t.assign (1, stateDigit (s.ledgerState));
    t += stateDigit (s.streamState);
    t += stateDigit (s.envState);
    return t;
}

// 历史某一次里一台车的三位状态；那一次没有这台 → 空串（与「三位都是 0」区分开）
inline std::string runEntryState3 (const RunEntry &e, const std::string &name)
{
    for (const RunCell &c : e.cells)
        if (c.name == name) return c.state;
    return std::string ();
}

inline RecordAgree checkRecords (const FleetCheckpoint &check, const RunLog &log)
{
    RecordAgree out;
    if (log.entries.empty ()) return out;   // 没有历史最后一行，无从比对
    if (check.cars.empty ()) return out;    // 便条里没车，没有秒可比

    const RunEntry &last = log.entries.back ();

    // ★ 只在两份指着「同一趟」时才比（M49）
    //   便条每趟都滚（心跳），历史只在变化时记（事件）。开了 --watch 之后，
    //   历史最后一行往往是几趟以前的那次变化 —— 拿它和便条比，每次都「不一致」，
    //   天天误报。秒是唯一能说明「这是哪一趟」的东西：同一趟写下去，两边同秒。
    if (last.sec != check.cars.front ().snap.sec) return out;

    for (const FleetLine &l : check.cars)
    {
        const std::string a = snapshotState3 (l.snap);
        const std::string b = runEntryState3 (last, l.name);
        if (b.empty ())
        {
            RecordGap g;
            g.name    = l.name;
            g.inCheck = a;
            g.kind    = 1;
            out.items.push_back (g);
        }
        else if (a == b)
        {
            ++out.compared;
        }
        else
        {
            RecordGap g;
            g.name    = l.name;
            g.inCheck = a;
            g.inRuns  = b;
            g.kind    = 0;
            out.items.push_back (g);
        }
    }

    // 反过来：历史最后一行有、便条里没有
    for (const RunCell &c : last.cells)
    {
        if (findCar (check, c.name) != nullptr) continue;
        RecordGap g;
        g.name   = c.name;
        g.inRuns = c.state;
        g.kind   = 2;
        out.items.push_back (g);
    }

    // 矛盾排前面，同样的问题按名字（可复现）
    std::stable_sort (out.items.begin (), out.items.end (),
                      [] (const RecordGap &x, const RecordGap &y) {
                          if (x.kind != y.kind) return x.kind < y.kind;
                          return x.name < y.name;
                      });
    return out;
}

}   // namespace audit
}   // namespace doip

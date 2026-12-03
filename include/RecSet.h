#pragma once
// ============================================================================
// RecSet.h —— 一次巡检要写两份记录时，写哪几份（M64）
//
// 【为什么这件事需要一个判据，而不是随手写】
//   车队巡检一趟要落两份东西：
//     · 便条（--save）  —— 下一趟拿它当「上次」，是**唯一基准**
//     · 历史（--runs）  —— 一行一趟的**流水**
//   这两份必须指的是**同一趟**。M48 就是拿「便条里的秒」和
//   「历史最后一行里的秒」比出来的：对不上就报「两份记录矛盾」。
//
//   两个人同时跑的时候，如果只锁住了一份（比如历史锁到了、便条被占着），
//   就会出现「历史里多了第 7 条，便条还停在 5」——
//   下一趟一跑，M48 立刻报矛盾，而且这个矛盾是**我们自己造出来的假警**。
//
//   所以规则很简单，但必须是一条明确写下来的规则：
//
//     该写两份，就两份都写；有一份拿不到，就两份都不写。
//
//   宁可这一趟什么都不记（人看得见「这次没记」），
//   也不要留下两份时好时坏、互相打架的记录。
//
// 【为什么不是「拿到哪份写哪份」】
//   因为便条是基准，不是流水。历史少一条，下一趟还能从流水里补出来
//   （「连续几次」按行数算）；便条少一次，中间那趟就**永远**丢了 ——
//   下一趟只会拿「再上一次」当上次，中间的坏掉被悄悄吞掉。
//
// 【为什么这里不说话术】
//   话术要说清「为什么没拿到」—— 是「另一个人在写」（等一会儿）还是
//   「加不上锁」（去看一眼）。那是锁的事（RunLock.h 的 lockWords），
//   这一层只知道「哪一份没拿到」，不该替锁编原因。
//
// 纯逻辑，不碰文件、不碰锁，好测。
// ============================================================================

namespace doip {
namespace recset {

// 这一趟少了哪一份（「少了」= 要写但没拿到锁）
enum class Missing
{
    none,
    runs,
    save,
    both
};

struct Plan
{
    bool    writeRuns = false;   // 历史写不写
    bool    writeSave = false;   // 便条写不写
    bool    all       = true;    // 该写的都写了（没写全就是 false）
    bool    wanted    = false;   // 这一趟有没有要写的东西
    Missing missing   = Missing::none;
};

inline const char *missingName (Missing m)
{
    switch (m)
    {
    case Missing::none: return "没少";
    case Missing::runs: return "历史";
    case Missing::save: return "便条";
    case Missing::both: return "历史与便条";
    }
    return "?";
}

// wantRuns / wantSave：命令里给没给 --runs / --save
// gotRuns  / gotSave ：对应的锁拿到了没有（没给的一律传 false，反正不看）
inline Plan plan (bool wantRuns, bool gotRuns, bool wantSave, bool gotSave)
{
    Plan p;
    p.wanted = wantRuns || wantSave;
    if (!p.wanted) return p;   // 什么都不用写：all = true、missing = none

    const bool runsOk = !wantRuns || gotRuns;
    const bool saveOk = !wantSave || gotSave;

    if (runsOk && saveOk)
    {
        p.writeRuns = wantRuns;
        p.writeSave = wantSave;
        return p;   // all = true
    }

    p.all = false;
    p.missing = (!runsOk && !saveOk) ? Missing::both
                : !runsOk            ? Missing::runs
                                     : Missing::save;
    // 一份都没写：既然要求「要么都写要么都不写」，到这里一定是两份都不写
    p.writeRuns = false;
    p.writeSave = false;
    return p;
}

}   // namespace recset
}   // namespace doip

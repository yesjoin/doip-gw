#pragma once
// ============================================================================
// WatchDecision.h —— M42：这一趟到底要不要出声
//
// M41 让巡检能"对着上次看"，但还得有人敲。现场真正要的是：
//   每天八点自己跑一遍，**有变化才通知人**。
// 于是问题从一个变成两个：
//   1 多久跑一次 —— 工具自己的事（--watch N）
//   2 这一趟要不要出声 —— 就是这个文件
//
// ★ 为什么"要不要出声"值得单独做成纯逻辑
//   它有三档，而且三档的判据各不相同：
//     沉默   = 数字没变、结论没变
//     摘要   = 只有数字变了（结论还是老样子，人只想知道"哪多了哪少了"）
//     全说   = 结论变了 / 第一次跑 / 便条坏了 / 便条没写出去
//   把这套判据塞在 printf 中间，就没法单测，也没法解释"为什么今天没报警"。
//
// ★ 最重要的一条：沉默必须留下心跳
//   静默模式最大的风险不是漏报，是**它死了你以为没事**。
//   所以两条硬规矩：
//     · 沉默的这一趟，基线照样滚动（文件的秒在变 = 它活着）
//     · 基线**没写出去**时，哪怕结论没变也必须出声 —— 否则沉默就成了"没有心跳的沉默"
// ============================================================================
#include <string>
#include "CheckpointBaseline.h"

namespace doip
{
namespace audit
{

enum class Speak
{
    Silence = 0,   // 一行不打
    Summary = 1,   // 只打"哪多了哪少了"
    Full    = 2,   // 整份报告
};

inline const char *speakName (Speak s)
{
    switch (s)
    {
    case Speak::Silence: return "沉默";
    case Speak::Summary: return "摘要";
    default: return "全说";
    }
}

struct Decision
{
    Speak       speak = Speak::Full;
    std::string why;   // 为什么这样决定（写进日志，回答"今天怎么没报警"）
};

// 由快照的三层状态反推"那一趟的退出码"。
// ★ 基线里刻意**不存退出码**：退出码本来就是三层状态的函数，
//   存进去就多了一个"能对不上"的地方（改了三层忘了改退出码 = 自相矛盾的文件）。
inline int exitOfSnapshot (const Snapshot &s)
{
    bool anyBad = false, anyWarn = false, anyOk = false, anyProvided = false;
    const int lanes[3] = {s.ledgerState, s.streamState, s.envState};
    for (int v : lanes)
    {
        if (v == 2) anyBad = true;
        else if (v == 1) anyWarn = true;
        else if (v == 0) anyOk = true;
        if (v != 3) anyProvided = true;
    }
    if (anyBad || anyWarn) return 1;
    if (!anyProvided) return 2;
    (void) anyOk;
    return 0;
}

// 三层状态里有没有任何一层变了
inline bool anyLayerChanged (const Snapshot &a, const Snapshot &b)
{
    return a.ledgerState != b.ledgerState || a.streamState != b.streamState ||
           a.envState != b.envState;
}

// 六个数字里有没有任何一个变了
inline bool anyNumberChanged (const Snapshot &a, const Snapshot &b)
{
    return a.ledgerRecords != b.ledgerRecords || a.ledgerHits != b.ledgerHits ||
           a.streamLines != b.streamLines || a.streamHits != b.streamHits ||
           a.beats != b.beats || a.anchors != b.anchors;
}

// 判据按优先级从高到低，先命中的说了算。
//   hasBefore   ：有没有上次（第一次跑）
//   beforeOk    ：上次的便条能不能读（读不出来 = 要人看一眼）
//   savedOk     ：这趟的便条写出去没有（写不出去 = 沉默没有心跳，必须喊）
inline Decision decideSpeak (bool hasBefore, bool beforeOk, const Snapshot &before,
                             const Snapshot &now, int nowExit, bool savedOk)
{
    Decision d;

    if (!hasBefore)
    {
        d.speak = Speak::Full;
        d.why   = "第一次跑，没有上次可比 —— 必须全说，否则不知道装没装对";
        return d;
    }
    if (!beforeOk)
    {
        d.speak = Speak::Full;
        d.why   = "上次的便条读不出来 —— 说不出「没变化」，那就只能全说";
        return d;
    }
    if (!savedOk)
    {
        d.speak = Speak::Full;
        d.why   = "这趟的便条没写出去 —— 沉默就没有心跳了，必须喊一声";
        return d;
    }
    const int beforeExit = exitOfSnapshot (before);
    if (nowExit != beforeExit)
    {
        d.speak = Speak::Full;
        d.why   = "结论变了（上次的退出码推出来是 " + std::to_string (beforeExit) +
                "，这次是 " + std::to_string (nowExit) + "）";
        return d;
    }
    if (anyLayerChanged (before, now))
    {
        d.speak = Speak::Full;
        d.why   = "有一层的状态变了（退出码没变也要说：资料不全 → 不通过 都是 1，但严重程度不同）";
        return d;
    }
    if (anyNumberChanged (before, now))
    {
        d.speak = Speak::Summary;
        d.why   = "只有数字变了，三层结论照旧";
        return d;
    }
    d.speak = Speak::Silence;
    d.why   = "数字与结论都没变";
    return d;
}

}   // namespace audit
}   // namespace doip

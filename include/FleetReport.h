#pragma once
// ============================================================================
// FleetReport.h —— M43：一个车队，一份清单
//
// M40–M42 的巡检都是"一台车、一套材料"。车队现场的问法不一样：
//
//   **"十台车各有一份账，我今天先看哪台？"**
//
// 注意这句话问的不是"有没有问题"，而是"先看哪台"。
// 所以这个文件做的不是清单，是**排序**——把最脏的排在最上面。
//
// ★ 三个取舍
//   1 排放前面：车队巡检的输出如果按名字排，人得从头扫到尾；
//     按脏度倒序，第一个就是今天该动手的那台。
//   2 一台坏不拖累其他台：跟 M40 的"逐层不早退"是同一个道理，车队更甚——
//     不能因为一台车的账读不出来，就看不到另外九台其实是好的。
//   3 名字不许重复：重复了输出就分不清谁是谁，那不是"数据问题"，是清单坏了。
//
// ★ 这一步**不做车队基线**（谁比上次脏了）
//   车队基线要做的事比"存一份快照"复杂：得逐台对、逐台报、还要回答
//   "一台车新出现、一台车消失"这些情况。那是下一步的事。
//   所以 --fleet 与 --quiet / --baseline 互斥，明确退 2 并说清为什么。
// ============================================================================
#include <algorithm>
#include <cstdint>
#include <string>
#include <vector>
#include "AuditReport.h"
#include "CheckpointBaseline.h"

namespace doip
{
namespace audit
{

struct FleetRow
{
    std::string name;       // 车名（人认的，不是 VIN——VIN 太长，报告里排不下）
    std::string ledger;     // 空 = 这台车没给这一层
    std::string stream;
    std::string envelope;
};

// ---- 清单解析 ----
// 格式（四段用竖线分隔，路径里不许有竖线）：
//   FLEET 1
//   T 车A|/tmp/a/ledger.txt|/tmp/a/stream.txt|/tmp/a/env.txt
//   SUM <16hex>
// 第二行之后可以有空行与 # 注释。
inline bool fleetParse (const std::string &text, std::vector<FleetRow> &out, std::string &why)
{
    out.clear ();
    why.clear ();

    std::vector<std::string> lines;
    std::size_t              pos = 0;
    while (pos <= text.size ())
    {
        std::size_t e = text.find ('\n', pos);
        if (e == std::string::npos) e = text.size ();
        std::string ln = text.substr (pos, e - pos);
        if (!ln.empty () && ln.back () == '\r') ln.pop_back ();
        lines.push_back (ln);
        if (e == text.size ()) break;
        pos = e + 1;
    }

    // 先挑出版本行与 SUM 行，其余是 T 行
    std::string version, sumLine;
    std::vector<std::string> body;
    for (const std::string &ln : lines)
    {
        if (ln.empty () || ln[0] == '#') continue;
        if (ln.rfind ("FLEET", 0) == 0) { version = ln; continue; }
        if (ln.rfind ("SUM ", 0) == 0) { sumLine = ln; continue; }
        body.push_back (ln);
    }

    if (version != "FLEET 1")
    {
        why = "清单第一行要是「FLEET 1」（现在读到的不是）";
        return false;
    }
    if (sumLine.empty ())
    {
        why = "清单缺 SUM 行（写到一半？）";
        return false;
    }
    if (body.empty ())
    {
        why = "清单里一台车都没有（一份空清单不是「车队全好」）";
        return false;
    }

    // SUM 覆盖「FLEET 1\n」+ 所有 T 行（按出现顺序，用 \n 连）
    std::string canon = "FLEET 1\n";
    for (const std::string &ln : body) canon += ln + "\n";
    const std::string want = "SUM " + Sha256::hex (Sha256::ofText (canon)).substr (0, 16);
    if (sumLine != want)
    {
        why = "清单的 SUM 对不上（被改过，或者不是一次写完的）";
        return false;
    }

    for (const std::string &ln : body)
    {
        if (ln.rfind ("T ", 0) != 0)
        {
            why = "清单里有一行不是 T 开头：「" + ln.substr (0, 24) + "」";
            return false;
        }
        const std::string f = ln.substr (2);
        std::string       parts[4];
        int               k = 0;
        std::size_t       p = 0;
        while (p <= f.size () && k < 4)
        {
            std::size_t bar = f.find ('|', p);
            if (bar == std::string::npos) bar = f.size ();
            parts[k++] = f.substr (p, bar - p);
            if (bar == f.size ()) break;
            p = bar + 1;
        }
        if (k != 4)
        {
            why = "T 行要有 4 段（名字|账|流|信封），实际 " + std::to_string (k);
            return false;
        }
        FleetRow row;
        row.name = parts[0];
        // 允许写成 - 表示"这台车没给这一层"
        row.ledger   = (parts[1] == "-") ? std::string () : parts[1];
        row.stream   = (parts[2] == "-") ? std::string () : parts[2];
        row.envelope = (parts[3] == "-") ? std::string () : parts[3];
        if (row.name.empty ())
        {
            why = "有一台车没有名字（报告里会分不清谁是谁）";
            return false;
        }
        // M44 补：车队便条是「C 名字 8 个数字」，名字一含空格，写进去再读回来
        // 就会错位——那会变成一条"永远对不上"的便条。在源头禁掉。
        if (row.name.find (' ') != std::string::npos)
        {
            why = "车名不许含空格：「" + row.name + "」（车队便条用空格分段）";
            return false;
        }
        for (const FleetRow &r : out)
            if (r.name == row.name)
            {
                why = "车名重复了：「" + row.name + "」—— 名字重复就无法判断哪一行是哪台";
                return false;
            }
        out.push_back (row);
    }
    return true;
}

// ---- 一台车的结果 ----
struct FleetEntry
{
    std::string name;
    Report      rep;
    Snapshot    snap;

    int  exitCode () const { return rep.exitCode (); }
    // 脏度：先看不通过几层，再看资料不全几层。只用于**排序**，不用于下结论。
    int  dirt () const
    {
        int d = static_cast<int> (rep.badCount ()) * 100 + static_cast<int> (rep.warnCount ()) * 10;
        // 三层都没给的车没有任何"坏"，但它也什么都没证明 ——
        // 排到好车前面去，跟"资料不全"同档。
        if (d == 0 && rep.okCount () == 0) d = 10;
        return d;
    }
    bool dirty () const { return rep.badCount () > 0 || rep.warnCount () > 0; }
};

struct FleetSummary
{
    std::vector<FleetEntry> entries;   // 已按脏度倒序（最脏在前），同分按名字升序
    std::size_t             badCars     = 0;
    std::size_t             warnCars    = 0;
    std::size_t             skippedCars = 0;   // 三层都没给：一台都没查成
    std::size_t             okCars      = 0;

    // ★ 「一台都没查成」不能算「通过」——这是 M40 那条口径在车队上的延续：
    //   没给 ≠ 查过没问题。它退 1（资料不全），不是 0。
    int exitCode () const
    {
        if (entries.empty ()) return 2;
        if (badCars > 0 || warnCars > 0 || skippedCars > 0) return 1;
        return 0;
    }

    // 最脏的那台（entries 已经排好序，但用名字重新找一遍更稳，不依赖调用方排序）
    const FleetEntry *dirtiest () const
    {
        const FleetEntry *best = nullptr;
        for (const FleetEntry &e : entries)
            if (best == nullptr || e.dirt () > best->dirt () ||
                (e.dirt () == best->dirt () && e.name < best->name))
                best = &e;
        return best;
    }

    std::string headline () const
    {
        if (entries.empty ()) return "清单里一台车都没有：没有可巡的东西（不是「车队全好」）";
        if (badCars > 0)
        {
            std::string s = std::to_string (entries.size ()) + " 台车里 " +
                            std::to_string (badCars) + " 台不通过";
            const FleetEntry *d = dirtiest ();
            if (d != nullptr && d->rep.badCount () > 0) s += " —— 先看「" + d->name + "」";
            if (warnCars > 0) s += "（另有 " + std::to_string (warnCars) + " 台资料不全）";
            if (skippedCars > 0) s += "（另有 " + std::to_string (skippedCars) + " 台一台都没查成）";
            s += "；这些车的材料不能拿来下结论";
            return s;
        }
        if (warnCars > 0 || skippedCars > 0)
        {
            std::string s = "没有发现被改，但 ";
            if (warnCars > 0) s += std::to_string (warnCars) + " 台车资料不全";
            if (warnCars > 0 && skippedCars > 0) s += "、";
            if (skippedCars > 0) s += std::to_string (skippedCars) + " 台一台都没查成";
            s += " —— 结论只能停在「不知道」，不能当成「没问题」";
            return s;
        }
        return std::to_string (okCars) + " 台车全都对得上：这次车队巡检没发现问题";
    }
};

// 排序：脏度倒序，同脏度按名字升序（结果必须可复现，不能依赖输入顺序）
inline FleetSummary fleetSummarize (std::vector<FleetEntry> in)
{
    std::stable_sort (in.begin (), in.end (), [] (const FleetEntry &a, const FleetEntry &b) {
        if (a.dirt () != b.dirt ()) return a.dirt () > b.dirt ();
        return a.name < b.name;
    });

    FleetSummary s;
    s.entries = std::move (in);
    for (const FleetEntry &e : s.entries)
    {
        if (e.rep.badCount () > 0) ++s.badCars;
        else if (e.rep.warnCount () > 0) ++s.warnCars;
        else if (e.rep.okCount () == 0) ++s.skippedCars;   // 三层都没给
        else ++s.okCars;
    }
    return s;
}

// 一行看三层（顺序固定：账 / 流 / 信封），写进报告让"差在哪"一眼可见
inline std::string fleetLanes (const FleetEntry &e)
{
    return std::string ("账 ") + stateName (e.rep.layers.size () > 0 ? e.rep.layers[0].state
                                                                     : LayerState::Skipped) +
           " / 流 " + stateName (e.rep.layers.size () > 1 ? e.rep.layers[1].state
                                                          : LayerState::Skipped) +
           " / 信封 " + stateName (e.rep.layers.size () > 2 ? e.rep.layers[2].state
                                                            : LayerState::Skipped);
}

}   // namespace audit
}   // namespace doip

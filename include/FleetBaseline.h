#pragma once
// ============================================================================
// FleetBaseline.h —— M44：车队便条（哪台车比上次脏了）
//
// M41 给"一台车"做了便条，M43 让巡检能一次看一个车队。
// 两者一合，现场下一个问题立刻出来：
//
//   **"昨天十台车都好好的，今天哪台出事了？"**
//
// 注意这句话问的不是"谁最脏"（M43 已经答了），而是"**谁变了**"。
// 车队里最脏的那台可能一直都很脏，真正要紧的是"今天新脏的"。
//
// ★ 三个取舍
//   1 逐台比，不整体比。整体比只能告诉你"车队变了"，说不出是哪台。
//   2 新车 / 消失的车也是变化，而且要单独说。"这台是新的"和"这台这次不见了"
//      是两种完全不同的情况，混进"数字变了"里就没法处理。
//   3 便条里不存退出码，只存三层状态（M42 的老规矩）——退出码是状态的函数，
//      存两遍就多一个能对不上的地方。
//
// ★ 与 M41 的单台便条**不复用同一个文件格式**
//   单台便条一台一个文件；车队便条一台一行，放在一个文件里。
//   混用会让"这份文件是哪台车的便条"变成一个问题——而它本来不是问题。
// ============================================================================
#include <algorithm>
#include <cstdint>
#include <string>
#include <vector>
#include "CheckpointBaseline.h"
#include "FleetReport.h"
#include "Sha256.h"
#include "WatchDecision.h"

namespace doip
{
namespace audit
{

// 一台车在车队便条里的一行
struct FleetLine
{
    std::string name;
    Snapshot    snap;
};

struct FleetCheckpoint
{
    std::vector<FleetLine> cars;
};

inline const FleetLine *findCar (const FleetCheckpoint &c, const std::string &name)
{
    for (const FleetLine &l : c.cars)
        if (l.name == name) return &l;
    return nullptr;
}

// ---- 序列化 ----
//   FLEETCHECK 1
//   C <名字> <秒8> <三层状态3> <账条数4> <账次数8> <流行6> <流挡6> <心跳6> <锚2>
//   SUM <16hex>
inline std::string fleetCheckBody (const FleetCheckpoint &c)
{
    std::string body = "FLEETCHECK 1\n";
    for (const FleetLine &l : c.cars)
        body += "C " + l.name + " " + pad (l.snap.sec, 8) + " " +
                stateDigit (l.snap.ledgerState) + stateDigit (l.snap.streamState) +
                stateDigit (l.snap.envState) + " " + pad (l.snap.ledgerRecords, 4) + " " +
                pad (l.snap.ledgerHits, 8) + " " + pad (l.snap.streamLines, 6) + " " +
                pad (l.snap.streamHits, 6) + " " + pad (l.snap.beats, 6) + " " +
                pad (l.snap.anchors, 2) + "\n";
    return body;
}

inline std::string fleetCheckText (const FleetCheckpoint &c)
{
    const std::string body = fleetCheckBody (c);
    return body + "SUM " + Sha256::hex (Sha256::ofText (body)).substr (0, 16) + "\n";
}

inline bool fleetCheckParse (const std::string &text, FleetCheckpoint &out, std::string &why)
{
    out.cars.clear ();
    why.clear ();

    // 切非空行
    std::vector<std::string> lines;
    std::size_t              pos = 0;
    while (pos <= text.size ())
    {
        std::size_t e = text.find ('\n', pos);
        if (e == std::string::npos) e = text.size ();
        std::string ln = text.substr (pos, e - pos);
        if (!ln.empty () && ln.back () == '\r') ln.pop_back ();
        if (!ln.empty ()) lines.push_back (ln);
        if (e == text.size ()) break;
        pos = e + 1;
    }
    if (lines.size () < 2)
    {
        why = "车队便条至少要两行（版本 / SUM），现在 " + std::to_string (lines.size ()) + " 行";
        return false;
    }
    if (lines[0] != "FLEETCHECK 1")
    {
        why = "车队便条版本行不对（要 FLEETCHECK 1）";
        return false;
    }

    // SUM 覆盖除最后一行外的全部
    std::string body;
    for (std::size_t i = 0; i + 1 < lines.size (); ++i) body += lines[i] + "\n";
    const std::string want = "SUM " + Sha256::hex (Sha256::ofText (body)).substr (0, 16);
    if (lines.back () != want)
    {
        why = "车队便条的 SUM 对不上（被改过，或者不是一次写完的）";
        return false;
    }

    for (std::size_t i = 1; i + 1 < lines.size (); ++i)
    {
        const std::string &ln = lines[i];
        if (ln.rfind ("C ", 0) != 0)
        {
            why = "车队便条里有一行不是 C 开头：「" + ln.substr (0, 24) + "」";
            return false;
        }
        // 名字 1 段 + 8 个数字段 = 9 段
        std::string parts[9];
        int         k = 0;
        std::size_t p = 2;
        while (p <= ln.size () && k < 9)
        {
            std::size_t sp = ln.find (' ', p);
            if (sp == std::string::npos) sp = ln.size ();
            parts[k++] = ln.substr (p, sp - p);
            if (sp == ln.size ()) break;
            p = sp + 1;
        }
        if (k != 9)
        {
            why = "车队便条的 C 行要有 9 段（名字 + 8 个数字），实际 " + std::to_string (k);
            return false;
        }
        FleetLine fl;
        fl.name = parts[0];
        if (fl.name.empty ())
        {
            why = "车队便条里有一台车没有名字";
            return false;
        }
        std::uint64_t sec = 0, lr = 0, lh = 0, sl = 0, sh = 0, bt = 0, an = 0;
        if (!deny::parseDec (parts[1], sec) || !deny::parseDec (parts[3], lr) ||
            !deny::parseDec (parts[4], lh) || !deny::parseDec (parts[5], sl) ||
            !deny::parseDec (parts[6], sh) || !deny::parseDec (parts[7], bt) ||
            !deny::parseDec (parts[8], an))
        {
            why = "车队便条里有不是十进制的数字（可能被压过或写坏了）";
            return false;
        }
        if (parts[2].size () != 3)
        {
            why = "车队便条的三层状态要是 3 个字符（0 通过 / 1 资料不全 / 2 不通过 / 3 未提供）";
            return false;
        }
        if (findCar (out, fl.name) != nullptr)
        {
            why = "车队便条里车名重复了：「" + fl.name + "」";
            return false;
        }
        fl.snap.sec           = static_cast<std::uint32_t> (sec);
        fl.snap.ledgerState   = digitState (parts[2][0]);
        fl.snap.streamState   = digitState (parts[2][1]);
        fl.snap.envState      = digitState (parts[2][2]);
        fl.snap.ledgerRecords = static_cast<std::uint32_t> (lr);
        fl.snap.ledgerHits    = static_cast<std::uint32_t> (lh);
        fl.snap.streamLines   = static_cast<std::uint32_t> (sl);
        fl.snap.streamHits    = static_cast<std::uint32_t> (sh);
        fl.snap.beats         = static_cast<std::uint32_t> (bt);
        fl.snap.anchors       = static_cast<std::uint32_t> (an);
        out.cars.push_back (fl);
    }
    if (out.cars.empty ())
    {
        why = "车队便条里一台车都没有（空便条说不出任何事）";
        return false;
    }
    return true;
}

inline bool fleetCheckSave (const std::string &path, const FleetCheckpoint &c, std::string &why)
{
    std::FILE *f = std::fopen (path.c_str (), "wb");
    if (f == nullptr)
    {
        why = "车队便条写不出去（打不开 " + path + "）";
        return false;
    }
    const std::string t  = fleetCheckText (c);
    const bool        ok = std::fwrite (t.data (), 1, t.size (), f) == t.size () &&
                    std::fflush (f) == 0;
    std::fclose (f);
    if (!ok) why = "车队便条写失败（" + path + "）";
    return ok;
}

inline bool fleetCheckLoad (const std::string &path, FleetCheckpoint &out, std::string &why)
{
    std::FILE *f = std::fopen (path.c_str (), "rb");
    if (f == nullptr)
    {
        why = "读不到车队便条 " + path;
        return false;
    }
    std::string text;
    char        buf[512];
    std::size_t n = 0;
    while ((n = std::fread (buf, 1, sizeof buf, f)) > 0) text.append (buf, n);
    std::fclose (f);
    return fleetCheckParse (text, out, why);
}

// ---- 对比 ----
struct CarChange
{
    std::string              name;
    int                      beforeExit = 0;
    int                      nowExit    = 0;
    bool                     appeared   = false;   // 新车
    bool                     vanished   = false;   // 这次清单里没有了
    bool                     laneMoved  = false;   // 层状态变了（比数字变要紧）
    std::vector<std::string> lines;                // 人话，给报告用
};

struct FleetDelta
{
    std::vector<CarChange> cars;   // 按名字排序，方便人逐条看

    bool empty () const { return cars.empty (); }
    bool laneMoved () const
    {
        for (const CarChange &c : cars)
            if (c.laneMoved) return true;
        return false;
    }
    bool numbersOnly () const
    {
        for (const CarChange &c : cars)
            if (c.laneMoved || c.appeared || c.vanished) return false;
        return !cars.empty ();
    }

    std::size_t appearedCount () const
    {
        std::size_t n = 0;
        for (const CarChange &c : cars)
            if (c.appeared) ++n;
        return n;
    }
    std::size_t vanishedCount () const
    {
        std::size_t n = 0;
        for (const CarChange &c : cars)
            if (c.vanished) ++n;
        return n;
    }
};

// before：上次的便条；now：这次跑出来的（每台车一份快照）
inline FleetDelta fleetDiff (const FleetCheckpoint &before, const FleetCheckpoint &now)
{
    FleetDelta d;

    for (const FleetLine &n : now.cars)
    {
        const FleetLine *b = findCar (before, n.name);
        CarChange        c;
        c.name = n.name;
        if (b == nullptr)
        {
            c.appeared = true;
            c.lines.push_back ("第一次出现（上次的便条里没有这台车）");
            d.cars.push_back (c);
            continue;
        }
        c.beforeExit = exitOfSnapshot (b->snap);
        c.nowExit    = exitOfSnapshot (n.snap);
        const std::vector<std::string> ch = describeChanges (b->snap, n.snap);
        if (!ch.empty ())
        {
            c.lines = ch;
            c.laneMoved = anyLayerChanged (b->snap, n.snap);
        }
        if (!ch.empty ()) d.cars.push_back (c);
    }

    for (const FleetLine &b : before.cars)
    {
        if (findCar (now, b.name) != nullptr) continue;
        CarChange c;
        c.name     = b.name;
        c.vanished = true;
        c.lines.push_back ("这次清单里没有了（车下线了？清单漏了一行？）");
        d.cars.push_back (c);
    }

    std::sort (d.cars.begin (), d.cars.end (),
               [] (const CarChange &a, const CarChange &b) { return a.name < b.name; });
    return d;
}

// ---- 这一趟要不要出声（M42 的三档，粒度换成"整个车队"）----
struct FleetSay
{
    Speak       speak = Speak::Full;
    std::string why;
};

inline FleetSay fleetDecideSpeak (bool hasBefore, bool beforeOk, const FleetDelta &d,
                                  bool savedOk)
{
    FleetSay s;
    if (!hasBefore)
    {
        s.speak = Speak::Full;
        s.why   = "第一次跑车队巡检，没有上次的车队便条可比";
        return s;
    }
    if (!beforeOk)
    {
        s.speak = Speak::Full;
        s.why   = "上次的车队便条读不出来 —— 说不出「谁没变」，那就只能全说";
        return s;
    }
    if (!savedOk)
    {
        s.speak = Speak::Full;
        s.why   = "这趟的车队便条没写出去 —— 沉默就没有心跳了，必须喊一声";
        return s;
    }
    if (d.empty ())
    {
        s.speak = Speak::Silence;
        s.why   = "每台车都没变";
        return s;
    }
    if (d.laneMoved () || d.appearedCount () > 0 || d.vanishedCount () > 0)
    {
        s.speak = Speak::Full;
        s.why   = "有车的层状态变了，或者有车进出清单 —— 结论层面的变化";
        return s;
    }
    s.speak = Speak::Summary;
    s.why   = "只有数字变了，每台车的三层结论照旧";
    return s;
}

}   // namespace audit
}   // namespace doip

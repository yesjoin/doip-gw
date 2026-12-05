#pragma once
// ============================================================================
// CheckRuns.h —— M45：巡检历史（这台是第一次坏，还是已经坏了三天？）
//
// M44 有了车队便条，能回答「哪台车比上次脏了」。但现场第三天早上问的是：
//
//   **「这台车是今天第一次坏，还是已经坏了三天没人管？」**
//
// 便条只有「上一份」，答不了这个问题。要答它，必须有**过去**。
//
// ★ 与便条的根本区别：便条可以覆盖，历史不能
//   便条每次重写整个文件（M44 的 --save）。历史只能**追加**——一覆盖，过去就没了。
//   所以这里不写「一份 SUM」：整份 SUM 每追加一次就得重写全文，那就不叫追加了。
//   改成**每行自带一个短校验**：一行坏了只丢这一行，其余照用。
//
// ★ 能推的就不存
//   行里只存「序号 + 秒 + 每台车三层状态」。总台数、几台不通过、几台没查成，
//   全部从状态推。存了就是多几个能对不上的地方（M42 退出码、M44 便条同一套理由）。
//
// ★ 删行会留空档
//   序号连续是这一套的老规矩（M36 流式账）。中间少一号，说明有人删了一行——
//   那不是「数据问题」，是「历史被动过」，必须说得出来。
// ============================================================================
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>
#include "CheckpointBaseline.h"   // pad
#include "DenyLedger.h"           // parseDec
#include "RunDup.h"               // M65：序号重号 / 回退 / 缺号分开判
#include "RunRotate.h"            // M66：主文件满了往哪滚
#include "RunTotal.h"             // M67：滚出去的次数记在头行
#include "RunLedger.h"            // M68：头行的账，用归档对一遍
#include "RunStamp.h"             // M69：头行也签个名
#include "Sha256.h"

namespace doip
{
namespace audit
{

inline constexpr std::size_t kRunKeep  = 64;   // 只看最近 64 次（读的时候截，不删文件）
inline constexpr int         kRunAbsent = 4;   // 「这台车不在那次巡检里」的类别号

// 三层状态的一位 → 类别（M40 的编号：0 通过 / 1 资料不全 / 2 不通过 / 3 未提供）
inline int runStateClass (char c)
{
    switch (c)
    {
    case '0': return 0;
    case '1': return 1;
    case '2': return 2;
    case '3': return 3;
    default: return 3;
    }
}

// 一台车三种状态合成一个类别：不通过 > 资料不全 > 未提供 > 通过。
// 顺序不是「越严重越靠前」的直觉排序 —— 未提供比通过严重（它没证明什么），
// 但比资料不全轻（资料不全至少查了一部分）。这跟 M43 的脏度口径一致。
inline int runSeverity (int cls)
{
    switch (cls)
    {
    case 2: return 3;
    case 1: return 2;
    case 3: return 1;
    default: return 0;
    }
}

inline int runWorstOf (const std::string &state3)
{
    int best = 0, bestW = -1;
    for (char c : state3)
    {
        const int cl = runStateClass (c);
        const int w  = runSeverity (cl);
        if (w > bestW) { bestW = w; best = cl; }
    }
    return best;
}

inline const char *runClassName (int cls)
{
    switch (cls)
    {
    case 0: return "通过";
    case 1: return "资料不全";
    case 2: return "不通过";
    case 3: return "没查成";
    default: return "不在";
    }
}

struct RunCell
{
    std::string name;
    std::string state;   // 3 个字符
};

struct RunEntry
{
    std::uint32_t seq  = 0;
    std::uint32_t sec  = 0;   // 开机秒（M45 起）
    std::uint64_t wall = 0;   // 墙钟 epoch 秒（M53 起；v1 历史是 0 = 没记）
    // M62：这一条是哪台机器记的（v3 起每行都带）。空 = 这一行没记（v1/v2）。
    std::string   machineTag;
    // M77：这一趟**读锚**的时候，锚文件里有多少行（v4 起每行都带）。
    //   known 为假 = 这一行没记（v3 及更老）—— 「没记」不等于「0 行」。
    //   多趟取最大值就是「锚至少长到过几行」，拿它去和手上的锚比长短。
    bool          anchorSeenKnown = false;
    std::uint32_t anchorSeen      = 0;

    std::vector<RunCell> cells;

    int classOf (const std::string &name) const
    {
        for (const RunCell &c : cells)
            if (c.name == name) return runWorstOf (c.state);
        return kRunAbsent;
    }

    int badCount () const
    {
        int n = 0;
        for (const RunCell &c : cells)
            if (runWorstOf (c.state) == 2) ++n;
        return n;
    }
};

struct RunLog
{
    std::vector<RunEntry> entries;        // 旧的在前，新的在后
    std::size_t           badLines  = 0;  // 读不出来的行数（只丢那一行）
    std::size_t           missing   = 0;  // 序号跳号数（有人删过行）
    // M65：序号出事的另外两种，和「缺号」分开记 —— 三种病三种治法。
    //   dupSeq  ：同一个序号写了两遍（写的时候没有锁，见 RunDup.h）
    //   backSeq ：序号往回走（文件被覆盖/拼接，比重复更乱）
    std::size_t           dupSeq    = 0;
    std::size_t           backSeq   = 0;
    std::size_t           fileCount = 0;  // 文件里一共有几行（含被截掉的）
    bool                  truncated = false;
    bool                  v2        = false;   // 这份历史带不带墙钟（M53）
    // M62：1 / 2 / 3。v3 = 每行多一列机器指纹。v2 仍然留着（= ver >= 2），
    // 老调用点不用改。
    int                   ver       = 1;
    // M56：这份历史是在哪个时区记的（头行 TZ=）。没有就是不知道 ——
    // 不知道就按「本机现在这个时区」解释，那是老行为。
    bool                  zoneKnown = false;
    int                   zoneSec   = 0;
    // M61：这份历史是哪台机器记的（头行 M=，8 位十六进制）。
    // 没有就是不知道 —— 那就不能拿「同一台机器」的硬判据（M60）去硬判。
    bool                  machineKnown = false;
    std::string           machineTag;
    // M67：已经滚出去（不再在链上）的巡检次数。droppedKnown 为假 = 这份历史没记，
    // 那时只能说「手上还有多少」，不能说「一共多少」。
    bool                  droppedKnown = false;
    std::size_t           dropped      = 0;
    // M69：主文件/这一份的头行原文（验签名用；算账不用它）
    std::string           head;

    bool empty () const { return entries.empty (); }
    const RunEntry *last () const { return entries.empty () ? nullptr : &entries.back (); }

    // 这份历史认不认「几点」：v2 才有墙钟列
    bool hasWall () const
    {
        if (!v2) return false;
        for (const RunEntry &e : entries)
            if (e.wall != 0) return true;
        return false;
    }
};

// M77：账里记过的「读到锚时锚有多少行」的最大值。
//   锚只增不减，所以这是个下界：手上的锚比它还短，只能是尾巴被删或换成了旧的一份。
//   返回 0 = 这份账里一条都没记（v3 及更老）—— 那时没有材料，不准判。
// M77：锚行数的下界 —— 从「最近一次重建」算起，记过的最大值。
//   为什么要从重建算起：锚整份被删、这一趟按新的一份建时，账里记 0。
//   新的一份是从 1 行重新数的，之前那个数（旧锚长到过几行）对它已经不成立了；
//   不从这儿断开，重建之后就永远拿旧数去比，天天冤枉（M77 自己踩过）。
inline std::uint32_t runAnchorSeenMax (const RunLog &log)
{
    std::uint32_t m = 0;
    for (std::size_t i = log.entries.size (); i-- > 0;)
    {
        const RunEntry &e = log.entries[i];
        if (!e.anchorSeenKnown) continue;
        if (e.anchorSeen > m) m = e.anchorSeen;
        if (e.anchorSeen == 0) break;   // 到最近一次重建为止
    }
    return m;
}

// M77：最近一条记过的「读到时锚有多少行」—— 就是上一趟写下的数。
//   判定锚有没有被砍，比的是它：上一趟见过 N 行，这一趟不到 N 就是被砍了。
//   返回 false = 这条账里没记（v3 及更老），不准判。
inline bool runAnchorSeenLast (const RunLog &log, std::uint32_t &out)
{
    for (std::size_t i = log.entries.size (); i-- > 0;)
        if (log.entries[i].anchorSeenKnown)
        {
            out = log.entries[i].anchorSeen;
            return true;
        }
    out = 0;
    return false;
}

// 墙钟是 10 位十进制（epoch 秒到 2286 年），不远超 12 位够用。
// ⚠ 不能直接复用 deny::parseDec —— 那个是 M33 账本的规矩，**限 8 位**，
//   喂 10 位的墙钟会一声不响地返回 false（M53 踩过，表现为「读不出来但不说原因」）。
inline bool parseWallDec (const std::string &s, std::uint64_t &out)
{
    out = 0;
    if (s.empty () || s.size () > 12) return false;
    for (char c : s)
    {
        if (c < '0' || c > '9') return false;
        out = out * 10 + static_cast<std::uint64_t> (c - '0');
    }
    return true;
}

// ---- 一行 ----
//   v1:  R <序号4> <秒8> <名字:状态3> ... <8hex>
//   v2:  R <序号4> <秒8> <墙钟10> <名字:状态3> ... <8hex>      ← M53
//   v3:  R <序号4> <秒8> <墙钟10> <机器8> <名字:状态3> ... <8hex>   ← M62
//   行尾 8hex = sha256(行前缀) 前 8 位
inline std::string runLineBodyVer (const RunEntry &e, int ver)
{
    std::string b = "R " + pad (e.seq, 4) + " " + pad (e.sec, 8);
    if (ver >= 2) b += " " + std::to_string (e.wall);
    if (ver >= 3) b += " " + (e.machineTag.empty () ? std::string ("-") : e.machineTag);
    // M77：再带一列「这一趟读锚时锚有多少行」。没记就写 -（有这一列但不知道）。
    if (ver >= 4) b += " AN=" + (e.anchorSeenKnown ? pad (e.anchorSeen, 6) : std::string ("-"));
    for (const RunCell &c : e.cells) b += " " + c.name + ":" + c.state;
    return b;
}

inline std::string runLineBody (const RunEntry &e, bool v2 = false)
{
    return runLineBodyVer (e, v2 ? 2 : 1);
}

inline std::string runLineTextVer (const RunEntry &e, int ver)
{
    const std::string b = runLineBodyVer (e, ver);
    return b + " " + Sha256::hex (Sha256::ofText (b)).substr (0, 8) + "\n";
}

inline std::string runLineText (const RunEntry &e, bool v2 = false)
{
    return runLineTextVer (e, v2 ? 2 : 1);
}

inline bool runParseLineVer (const std::string &lineIn, RunEntry &out, std::string &why,
                             int ver = 1)
{
    out = RunEntry ();
    why.clear ();
    // 容忍行尾的换行：runParse 切出来的行没有，直接递给它的字符串可能带着
    std::string line = lineIn;
    while (!line.empty () && (line.back () == '\n' || line.back () == '\r')) line.pop_back ();
    if (line.rfind ("R ", 0) != 0)
    {
        why = "历史里有一行不是 R 开头";
        return false;
    }
    // 切段
    std::vector<std::string> parts;
    std::size_t              p = 0;
    while (p <= line.size ())
    {
        std::size_t sp = line.find (' ', p);
        if (sp == std::string::npos) sp = line.size ();
        parts.push_back (line.substr (p, sp - p));
        if (sp == line.size ()) break;
        p = sp + 1;
    }
    if (parts.size () < 4)
    {
        why = "历史行太短（至少要 R + 序号 + 秒 + 校验）";
        return false;
    }
    // 行尾校验
    const std::string sum   = parts.back ();
    std::string       front = line;
    front.erase (front.size () - sum.size () - 1);
    if (sum != Sha256::hex (Sha256::ofText (front)).substr (0, 8))
    {
        why = "这一行的校验对不上（被改过，或者没写完）";
        return false;
    }
    std::uint64_t seq = 0, sec = 0;
    if (!deny::parseDec (parts[1], seq) || !deny::parseDec (parts[2], sec))
    {
        why = "历史行的序号或秒不是十进制";
        return false;
    }
    out.seq = static_cast<std::uint32_t> (seq);
    out.sec = static_cast<std::uint32_t> (sec);

    std::size_t firstCar = 3;
    if (ver >= 2)
    {
        std::uint64_t wall = 0;
        if (parts.size () < 5 || !parseWallDec (parts[3], wall))
        {
            why = "历史行是 v2（带墙钟），但墙钟那一列不是十进制";
            return false;
        }
        out.wall = wall;
        firstCar = 4;
    }
    if (ver >= 3)
    {
        // 机器指纹列：8 位小写十六进制，没记就写 -（有这一列但不知道，跟「没有这一列」不同）
        if (parts.size () < 6 || firstCar >= parts.size () - 1)
        {
            why = "历史行是 v3（带机器指纹），但少了一列";
            return false;
        }
        const std::string &tag = parts[firstCar];
        if (tag != "-")
        {
            bool ok = tag.size () == 8;
            for (char c : tag)
                if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) ok = false;
            if (!ok)
            {
                why = "历史行的机器指纹不是 8 位小写十六进制";
                return false;
            }
            out.machineTag = tag;
        }
        firstCar += 1;
    }
    if (ver >= 4)
    {
        // M77：锚行数列 —— AN=<六位以内十进制> 或 AN=-（这一趟没带锚 / 锚读不了）
        if (firstCar >= parts.size () - 1)
        {
            why = "历史行是 v4（带锚行数列），但少了一列";
            return false;
        }
        const std::string &an = parts[firstCar];
        if (an.rfind ("AN=", 0) != 0)
        {
            why = "历史行是 v4，锚行数那一列要写成 AN=<行数> 或 AN=-";
            return false;
        }
        const std::string num = an.substr (3);
        if (num != "-")
        {
            std::uint64_t n = 0;
            if (!deny::parseDec (num, n) || n > 999999)
            {
                why = "历史行里的锚行数不是六位以内的十进制";
                return false;
            }
            out.anchorSeenKnown = true;
            out.anchorSeen      = static_cast<std::uint32_t> (n);
        }
        firstCar += 1;
    }
    for (std::size_t i = firstCar; i + 1 < parts.size (); ++i)
    {
        const std::size_t colon = parts[i].rfind (':');        if (colon == std::string::npos || colon == 0 || parts[i].size () - colon - 1 != 3)
        {
            why = "历史行里有一台车的写法不对（要 名字:三位状态）";
            return false;
        }
        RunCell c;
        c.name  = parts[i].substr (0, colon);
        c.state = parts[i].substr (colon + 1);
        out.cells.push_back (c);
    }
    if (out.cells.empty ())
    {
        why = "历史行里一台车都没有";
        return false;
    }
    return true;
}

// 老接口（M52 起就在用）：只分 v1 / v2
inline bool runParseLine (const std::string &line, RunEntry &out, std::string &why,
                          bool v2 = false)
{
    return runParseLineVer (line, out, why, v2 ? 2 : 1);
}

// ---- 头行（M56 / M61 / M62）----
//   DOIPRUNS 1
//   DOIPRUNS 2
//   DOIPRUNS 2 TZ=<秒偏移>      ← 这份历史是在哪个时区记的
//   DOIPRUNS 2 TZ=… M=<8hex>    ← 这份历史是哪台机器记的（M61，整份只记一次）
//   DOIPRUNS 3 TZ=<秒偏移>      ← M62：每行自带机器指纹，头行不再写 M
//
// ★ M56/M61 为什么不升 v3
//   行格式一个字没变。TZ 只是「解码钥匙」，M 只是「整份的落款」——
//   加在头行不动行格式，升版本会让已有的每一份 v2 都变成「老格式」。
//
// ★ M62 为什么终于升了
//   M61 只记了「整份是谁建的」，中途换了机器继续追加就看不出来
//   （M61 自己写下的边界）。要逐条记，就得多一列 —— 行格式真变了。
//   所以：**新建文件写 v3；老文件继续按它自己的格式追加，一个字不改。**
//   读得懂 1 / 2 / 3 三种；不自动迁移（重写全文是人换新文件的事）。
//
// ★ v3 的头行不带 M=
//   每一条都带，头行再写一份就有两个真相，会打架。头行写 M= 按坏行处理。
//
// ★ TZ 缺了不猜
//   老 v2 文件没有 TZ —— 那就是「不知道当时在哪个时区」，
//   按本机现在这个时区解释（M53/M54 的老行为），并且报告里明说。
struct Head
{
    int         ver          = 1;   // 1 / 2 / 3
    bool        v2           = false;
    bool        zoneKnown    = false;
    int         zoneSec      = 0;
    bool        machineKnown = false;
    std::string machineTag;
    // M67：已经滚出去（不再在链上）的巡检次数。
    // ★ 不知道就是不知道：缺失不等于 0（见 RunTotal.h 的三态）。
    bool        droppedKnown = false;
    std::size_t dropped      = 0;
    // M69：头行的签名（32 位十六进制）。空 = 没签（老文件 / 写的时候没带密钥）。
    std::string sig;
};

inline bool parseHeadFull (const std::string &line, Head &h, std::string &why)
{
    h = Head ();

    // 按空格切
    std::vector<std::string> toks;
    std::size_t              i = 0;
    while (i < line.size ())
    {
        while (i < line.size () && line[i] == ' ') ++i;
        std::size_t b = i;
        while (i < line.size () && line[i] != ' ') ++i;
        if (i > b) toks.push_back (line.substr (b, i - b));
    }

    if (toks.size () < 2 || toks[0] != "DOIPRUNS")
    {
        why = "历史文件版本行不对（要 DOIPRUNS 1 / 2 / 2 TZ=… M=… / 3 TZ=… / 4 TZ=…）";
        return false;
    }
    if (toks[1] == "1")      { h.ver = 1; h.v2 = false; }
    else if (toks[1] == "2") { h.ver = 2; h.v2 = true; }
    else if (toks[1] == "3") { h.ver = 3; h.v2 = true; }
    else if (toks[1] == "4") { h.ver = 4; h.v2 = true; }
    else
    {
        why = "历史文件版本行不对（要 DOIPRUNS 1 / 2 / 2 TZ=… M=… / 3 TZ=… / 4 TZ=…）";
        return false;
    }

    bool sawZone = false;
    bool sawMach = false;
    for (std::size_t k = 2; k < toks.size (); ++k)
    {
        const std::string &t = toks[k];
        if (t.rfind ("TZ=", 0) == 0)
        {
            if (sawZone)
            {
                why = "历史文件版本行里的时区写了两遍";
                return false;
            }
            sawZone              = true;
            const std::string num = t.substr (3);
            if (num.empty () || num.size () > 7)
            {
                why = "历史文件版本行里的时区写坏了（要 TZ=<秒偏移>）";
                return false;
            }
            std::size_t j   = 0;
            bool        neg = false;
            if (num[0] == '-') { neg = true; j = 1; }
            if (j >= num.size ())
            {
                why = "历史文件版本行里的时区写坏了（只有一个负号）";
                return false;
            }
            long v = 0;
            for (; j < num.size (); ++j)
            {
                if (num[j] < '0' || num[j] > '9')
                {
                    why = "历史文件版本行里的时区不是十进制";
                    return false;
                }
                v = v * 10 + (num[j] - '0');
                // ±14 小时是现实时区的上限（UTC+14 基里巴斯）；留到 100000 只为挡住胡说
                if (v > 100000)
                {
                    why = "历史文件版本行里的时区大得不像时区";
                    return false;
                }
            }
            h.zoneKnown = true;
            h.zoneSec   = static_cast<int> (neg ? -v : v);
            continue;
        }
        if (t.rfind ("M=", 0) == 0)
        {
            if (h.ver >= 3)
            {
                // v3 每一条都带指纹，头行再写就是两个真相
                why = "历史文件是 v3（每行都带机器指纹），版本行里不该再写 M=";
                return false;
            }
            if (sawMach)
            {
                why = "历史文件版本行里的机器指纹写了两遍";
                return false;
            }
            sawMach              = true;
            const std::string tg = t.substr (2);
            bool              ok = tg.size () == 8;
            for (char c : tg)
                if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) ok = false;
            if (!ok)
            {
                why = "历史文件版本行里的机器指纹写坏了（要 M=<8 位小写十六进制>）";
                return false;
            }
            h.machineKnown = true;
            h.machineTag   = tg;
            continue;
        }
        if (t.rfind ("DROPPED=", 0) == 0)
        {
            if (h.droppedKnown)
            {
                why = "历史文件版本行里的 DROPPED= 写了两遍";
                return false;
            }
            std::size_t n = 0;
            if (!runtotal::parseCount (t.substr (8), n))
            {
                why = "历史文件版本行里的 DROPPED= 写坏了（要十进制，不超过一亿）";
                return false;
            }
            h.droppedKnown = true;
            h.dropped      = n;
            continue;
        }
        if (t.rfind ("SIG=", 0) == 0)
        {
            if (!h.sig.empty ())
            {
                why = "历史文件版本行里的 SIG= 写了两遍";
                return false;
            }
            const std::string sg = t.substr (4);
            bool              ok = sg.size () == runstamp::kSigLen;
            for (char c : sg)
                if (!runstamp::isHex (c)) { ok = false; break; }
            if (!ok)
            {
                why = "历史文件版本行里的 SIG= 写坏了（要 32 位十六进制）";
                return false;
            }
            h.sig = sg;
            continue;
        }
        why = "历史文件版本行里有看不懂的字段（只认 TZ= / M= / DROPPED= / SIG=）";
        return false;
    }

    // M69：SIG 必须是最末尾那一笔 —— 它签的是「前面整句」，
    // 中间再插东西，签名到底是签哪一版就说不清了。
    if (!h.sig.empty ())
    {
        std::string core, sig;
        bool        formed = false;
        runstamp::split (line, core, sig, &formed);
        if (!formed || sig != h.sig)
        {
            why = "历史文件版本行里的 SIG= 不在最后（它签的是前面那一整句）";
            return false;
        }
    }

    if (!h.v2 && (h.zoneKnown || h.machineKnown))
    {
        why = "历史文件是 v1，版本行里就不该有时区 / 机器指纹";
        return false;
    }
    return true;
}

// 老接口（M56 起就在用）：只关心版本和时区
inline bool parseHead (const std::string &line, bool &v2, bool &zoneKnown, int &zoneSec,
                       std::string &why)
{
    Head h;
    if (!parseHeadFull (line, h, why)) return false;
    v2        = h.v2;
    zoneKnown = h.zoneKnown;
    zoneSec   = h.zoneSec;
    return true;
}

// ---- 整份 ----
//   DOIPRUNS 1
//   R ...
//   R ...
// 头行之后全是 R 行；头行本身不带校验（它只有一个固定字符串，改一眼就看得见）。
inline bool runParse (const std::string &text, RunLog &out, std::string &why,
                      std::size_t keep = kRunKeep)
{
    out = RunLog ();
    why.clear ();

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
    if (lines.empty ())
    {
        why = "历史文件是空的";
        return false;
    }
    bool v2 = false;
    int  ver = 1;
    {
        Head h;
        if (!parseHeadFull (lines[0], h, why)) return false;
        ver              = h.ver;
        v2               = h.v2;
        out.zoneKnown    = h.zoneKnown;
        out.zoneSec      = h.zoneSec;
        out.machineKnown = h.machineKnown;
        out.machineTag   = h.machineTag;
        out.droppedKnown = h.droppedKnown;   // M67
        out.dropped      = h.dropped;
        out.head         = lines[0];         // M69：验签名要原文
    }
    out.v2  = v2;
    out.ver = ver;

    std::vector<RunEntry> all;
    for (std::size_t i = 1; i < lines.size (); ++i)
    {
        RunEntry    e;
        std::string w;
        if (!runParseLineVer (lines[i], e, w, ver))
        {
            ++out.badLines;   // 一行坏了只丢这一行 —— 追加式流水必须这样
            continue;
        }
        all.push_back (e);
    }
    if (all.empty ())
    {
        why = "历史文件里一行可读的巡检都没有";
        return false;
    }

    // 序号出没出过事：缺号 / 重号 / 回退，三种分开数（M65）。
    // 以前这里把 `<=` 全算成「缺号」，于是「同一趟被记了两遍」会被说成
    // 「有人删过行」—— 人会去一个空的地方找那一行。
    {
        std::vector<std::uint32_t> seqs;
        seqs.reserve (all.size ());
        for (const RunEntry &e : all) seqs.push_back (e.seq);
        const rundup::Report rr = rundup::scan (seqs);
        out.missing = rr.gaps;
        out.dupSeq  = rr.dups;
        out.backSeq = rr.backs;
    }

    out.fileCount = all.size ();
    // M66：读归档链时要先把整段拿全（否则拼接会丢中间段），
    // 由 runLoadChain 在合并之后统一截一次。默认仍是 64。
    if (keep != 0 && all.size () > keep)
    {
        out.truncated = true;
        all.erase (all.begin (), all.end () - static_cast<long> (keep));
    }
    out.entries = std::move (all);
    return true;
}

// 文件不存在 = 还没有历史（第一次跑），不算错。
inline bool runLoad (const std::string &path, RunLog &out, bool &exists, std::string &why,
                     std::size_t keep = kRunKeep)
{
    out    = RunLog ();
    exists = false;
    why.clear ();
    std::FILE *f = std::fopen (path.c_str (), "rb");
    if (f == nullptr)
    {
        out.entries.clear ();
        return true;   // 没历史不是错误
    }
    exists = true;
    std::string text;
    char        buf[512];
    std::size_t n = 0;
    while ((n = std::fread (buf, 1, sizeof buf, f)) > 0) text.append (buf, n);
    std::fclose (f);
    return runParse (text, out, why, keep);
}

// ---- M66：归档与「按归档链读」 ----

inline bool runFileExists (const std::string &p)
{
    std::FILE *f = std::fopen (p.c_str (), "rb");
    if (f == nullptr) return false;
    std::fclose (f);
    return true;
}

// M67：一份历史里有多少条数据行（只数 `R ` 开头的物理行，不校验内容）。
// 用在「最旧那一级归档要被删掉」之前 —— 数它是为了之后还能说出「滚出去几条」。
inline std::size_t runCountDataLines (const std::string &p)
{
    std::FILE *f = std::fopen (p.c_str (), "rb");
    if (f == nullptr) return 0;
    std::size_t n    = 0;
    bool        lineStart = true;
    char        c    = 0;
    while (std::fread (&c, 1, 1, f) == 1)
    {
        if (lineStart && c == 'R') ++n;   // 只认行首那个 R（「R 0001 …」）
        lineStart = (c == '\n');
    }
    std::fclose (f);
    return n;
}

// M68：把一份历史读出来的东西，压成「一级的账」。
// 墙钟只在 v2 起才有；v1 的老文件 firstWall/lastWall 留 0，时间序那一环跳过。
inline runledger::Level levelOf (std::size_t level, const RunLog &log)
{
    runledger::Level l;
    l.level   = level;
    l.knownD  = log.droppedKnown;
    l.dropped = log.dropped;
    l.rows    = log.fileCount;
    l.head    = log.head;      // M69：验签名用
    if (!log.entries.empty () && log.ver >= 2)
    {
        const std::uint64_t f = log.entries.front ().wall;
        const std::uint64_t t = log.entries.back ().wall;
        if (f != 0 && t != 0)
        {
            l.knownW    = true;
            l.firstWall = f;
            l.lastWall  = t;
        }
    }
    return l;
}

// 读一份历史，**不截断**（keep=0），好把各段完整拼起来。
// 读的是归档，坏了就丢那一份并计数 —— 不能因为最旧的一份坏了，把主文件也判死。
inline bool runLoadChain (const std::string &path, RunLog &out, bool &exists, std::string &why,
                          std::size_t *archivesRead = nullptr, std::size_t maxArch = 8,
                          std::vector<runledger::Level> *levels = nullptr)
{
    out = RunLog ();
    why.clear ();
    if (archivesRead) *archivesRead = 0;
    if (levels) levels->clear ();

    RunLog      main;
    bool        mainExists = false;
    std::string mainWhy;
    if (!runLoad (path, main, mainExists, mainWhy))   // 主文件坏了：不猜，直接报
    {
        why = mainWhy;
        return false;
    }

    std::vector<RunEntry> all;
    std::size_t           bad = 0, fc = 0, arch = 0;

    // 归档从最旧到最新（.N … .1），再接主文件 —— 行序就是时间序
    for (std::size_t n = maxArch; n-- > 0;)
    {
        const std::size_t  level = n + 1;
        const std::string  ap    = runrotate::archivePath (path, level);
        if (!runFileExists (ap)) continue;

        RunLog      a;
        bool        ae = false;
        std::string aw;
        if (!runLoad (ap, a, ae, aw, 0))
        {
            ++bad;   // 归档坏了只丢这一份
            continue;
        }
        all.insert (all.end (), a.entries.begin (), a.entries.end ());
        bad += a.badLines;
        fc  += a.fileCount;
        ++arch;

        // M68：每一级的账单独记一份 —— 后面要用它跟主文件头行对。
        // 只记「头行说什么、这一份里有多少条、第一/最后一条是哪一刻」，
        // 不记内容：对账要的是账，不是巡检详情。
        if (levels)
            levels->push_back (levelOf (level, a));
    }

    all.insert (all.end (), main.entries.begin (), main.entries.end ());
    bad += main.badLines;
    fc  += main.fileCount;

    exists = mainExists || arch > 0;
    if (!exists)
    {
        // 第一趟：主文件没有、归档也没有。这不是错，是「还没有历史」。
        // ★ 这一条是 M66 踩过的坑：把「all 为空」一律当成读坏了，
        //   结果第一趟巡检直接不写了，历史文件永远建不起来。
        out = main;
        if (archivesRead) *archivesRead = 0;
        return true;
    }
    if (all.empty ())
    {
        why = "历史文件里一行可读的巡检都没有";
        return false;
    }

    // 序号三种病在**拼完之后**重算：切点两侧本来是 +1 的关系，
    // 单看某一份都正常，接起来才知道连不连得上。
    std::size_t rGap = 0, rDup = 0, rBack = 0;
    {
        std::vector<std::uint32_t> seqs;
        seqs.reserve (all.size ());
        for (const RunEntry &e : all) seqs.push_back (e.seq);
        const rundup::Report rr = rundup::scan (seqs);
        rGap  = rr.gaps;
        rDup  = rr.dups;
        rBack = rr.backs;
    }

    out           = main;   // 头行信息（时区 / 指纹 / 版本）以主文件为准
    out.missing   = rGap;
    out.dupSeq    = rDup;
    out.backSeq   = rBack;
    out.fileCount = fc;
    out.badLines  = bad;
    out.truncated = false;
    if (all.size () > kRunKeep)
    {
        out.truncated = true;
        all.erase (all.begin (), all.end () - static_cast<long> (kRunKeep));
    }
    out.entries = std::move (all);
    if (archivesRead) *archivesRead = arch;
    if (levels)
    {
        // 归档是 .N … .1 的顺序收进来的，对账要「新的在前」
        std::reverse (levels->begin (), levels->end ());
        levels->insert (levels->begin (), levelOf (0, main));   // 主文件排第一
    }
    return true;
}

// 写一整份文本：先写临时文件，再 rename —— 半截文件比没有更坏
inline bool runWriteAtomic (const std::string &path, const std::string &text, std::string &why)
{
    const std::string tmp = path + ".rot.tmp";
    std::FILE        *f   = std::fopen (tmp.c_str (), "wb");
    if (f == nullptr)
    {
        why = "归档写不出去（打不开 " + tmp + "）";
        return false;
    }
    const bool ok = std::fwrite (text.data (), 1, text.size (), f) == text.size () &&
                    std::fflush (f) == 0;
    std::fclose (f);
    if (!ok)
    {
        std::remove (tmp.c_str ());
        why = "归档写失败（" + tmp + "）";
        return false;
    }
    if (std::rename (tmp.c_str (), path.c_str ()) != 0)
    {
        std::remove (tmp.c_str ());
        why = "归档改名失败（" + path + "）";
        return false;
    }
    return true;
}

// 主文件满了就滚：前面一半挪到 <runs>.1，更旧的依次往后。
// ★ 调用方必须持着历史那把锁（M63/M64）—— 这是重写文件，不是追加。
// ★ rotated 说的是「真滚了没有」：没满、keep=0、没文件都是「成功但没滚」。
//   调用方要按这个说话（M66 的坑：把「没滚」也算成滚了，报告就会天天说
//   「顺手挪了」，而文件根本没动）。
inline bool runRotate (const std::string &path, std::size_t keep, std::size_t maxArch,
                       std::string &why, bool &rotated, std::size_t *droppedNow = nullptr,
                       std::size_t *droppedTotal = nullptr, const auth::Secret *key = nullptr)
{
    why.clear ();
    rotated = false;
    if (droppedNow) *droppedNow = 0;
    if (droppedTotal) *droppedTotal = 0;
    if (keep == 0) return true;

    std::FILE *f = std::fopen (path.c_str (), "rb");
    if (f == nullptr) return true;   // 没有文件 = 没得滚
    std::string text;
    char        buf[4096];
    std::size_t n = 0;
    while ((n = std::fread (buf, 1, sizeof buf, f)) > 0) text.append (buf, n);
    std::fclose (f);

    // 切行（与 runParse 同一套切法）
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
    if (lines.empty ()) return true;

    std::size_t headEnd = 0;
    std::string head;
    if (lines[0].compare (0, 8, "DOIPRUNS") == 0)
    {
        head    = lines[0];
        headEnd = 1;
    }
    // M67：这一份原来记着「滚出去多少」—— 没有就是 0（论证：丢只发生在
    // .maxArch 存在时，而它不存在就说明从没丢过；M66 之前更是只增不减）。
    std::size_t base = 0;
    if (!head.empty ()) runtotal::readTag (head, base);

    std::vector<std::string> body (lines.begin () + static_cast<long> (headEnd), lines.end ());
    std::size_t              rcount = 0;
    for (const std::string &l : body)
        if (l.size () >= 2 && l[0] == 'R' && l[1] == ' ') ++rcount;

    const runrotate::Cut cut = runrotate::decide (rcount, keep);
    if (!cut.rotate) return true;

    // 切点：数够 cut.keepFrom 条 R 行之后的那个位置。
    // 坏行跟着前一段走（它们本来就在那个时间位置上）。
    std::size_t idx = 0, seen = 0;
    while (idx < body.size () && seen < cut.keepFrom)
    {
        if (body[idx].size () >= 2 && body[idx][0] == 'R' && body[idx][1] == ' ') ++seen;
        ++idx;
    }

    // 滚动：.maxArch 丢，.maxArch-1 → .maxArch，…，.1 → .2
    // M67：最旧那一级被删之前，先数清它有多少条 —— 那些巡检次数从这一刻起
    // 只剩头行里那个数字还记着。这就是「滚出去多少还数得回来」的全部依据。
    std::size_t gone = 0;
    for (std::size_t level = maxArch; level >= 2; --level)
    {
        const std::string from = runrotate::archivePath (path, level - 1);
        const std::string to   = runrotate::archivePath (path, level);
        if (!runFileExists (from)) continue;
        if (level == maxArch)
        {
            gone = runCountDataLines (to);   // 它此刻还在，先数再删
            std::remove (to.c_str ());       // 最旧的那份让位
        }
        std::rename (from.c_str (), to.c_str ());
    }

    // 写 .1：头行 + 前面那一段（头行是**搬走那一刻的样子**，DROPPED 也一起冻结）
    {
        std::string t;
        if (!head.empty ()) t += head + "\n";
        for (std::size_t i = 0; i < idx; ++i) t += body[i] + "\n";
        if (!runWriteAtomic (runrotate::archivePath (path, 1), t, why)) return false;
    }

    // 主文件：头行 + 留下的那一段
    {
        // M67：头行多一笔「滚出去多少」。原来没有这个字段就按 0 算 ——
        // 这条是准的：丢只发生在 .maxArch 存在时，而它不存在就说明从没丢过
        // （M66 之前更是只增不减）。写完这一趟，这份历史就有账了。
        std::string newHead = head;
        if (!head.empty ())
            newHead = runtotal::withTag (head, base + gone);
        // M69：DROPPED 变了，旧签名必然对不上 —— 有密钥就重签，
        // 没密钥就把 SIG 剥掉退回「没签」（留一个必坏的签名等于天天假报）。
        newHead = runstamp::withSig (newHead, key);
        std::string t;
        if (!newHead.empty ()) t += newHead + "\n";
        for (std::size_t i = idx; i < body.size (); ++i) t += body[i] + "\n";
        if (!runWriteAtomic (path, t, why)) return false;
    }
    rotated = true;   // 两份都写下去了，才算真滚过
    if (droppedNow) *droppedNow = gone;
    if (droppedTotal) *droppedTotal = base + gone;
    return true;
}

inline bool runNextSeq (const RunLog &log, std::uint32_t &next)
{
    if (log.entries.empty ()) { next = 1; return true; }
    // M65：取**整段里最大的**，不是「最后一条 + 1」。
    // 这份历史可能是被拼接/覆盖过的（序号回退），末尾那条不一定是最大的那条；
    // 按末尾算会算出「旧的号」再写一遍，等于接着制造重号。
    // 修不了过去，至少别再往里灌。
    std::uint32_t mx = 0;
    for (const RunEntry &e : log.entries)
        if (e.seq > mx) mx = e.seq;
    next = mx + 1;
    return true;
}

// 追加一行。文件不存在就先写头行 —— 追加式的好处是永远不用重写已有内容。
// v2 是 M53 的格式（多一列墙钟）。老文件（v1）继续按 v1 追加：
// **升级格式要重写全文，那是人换个新文件的事，程序不替人做决定。**
//
// M56：新文件的头行带上记的时候的时区（TZ=秒偏移）。zoneSec 传 kZoneUnset
// （或者不知道）就不带 —— 宁可不知道，也不编一个。
//
// M61：再带上机器指纹（M=8 位）。machineTag 传空就不带 —— 同上。
// 只在**新建文件**时写；已有文件的头行一个字不动（追加式的老规矩）。
//
// M62：写入版本由 ver 决定（1 / 2 / 3）。
//   ver = 3 → 新建时头行只写 `DOIPRUNS 3 [TZ=…]`（M 在每一行里），
//             每一行都带 machineTag；machineTag 空就写 `-`（有这一列但不知道）。
//   老文件继续用它自己的 ver 追加 —— 不偷偷升格式。
inline constexpr int kZoneUnset = -999999;

inline bool runAppend (const std::string &path, const RunEntry &e, bool fileExists,
                       std::string &why, bool v2 = false, int zoneSec = kZoneUnset,
                       const std::string &machineTag = std::string (), int ver = 0,
                       const auth::Secret *key = nullptr)
{
    if (ver == 0) ver = v2 ? 2 : 1;

    std::FILE *f = std::fopen (path.c_str (), fileExists ? "ab" : "wb");
    if (f == nullptr)
    {
        why = "历史文件写不进去（打不开 " + path + "）";
        return false;
    }
    std::string out;
    if (!fileExists)
    {
        if (ver == 1) out = "DOIPRUNS 1\n";
        else
        {
            out = (ver >= 4) ? "DOIPRUNS 4" : ((ver >= 3) ? "DOIPRUNS 3" : "DOIPRUNS 2");
            if (zoneSec != kZoneUnset) out += " TZ=" + std::to_string (zoneSec);
            // v3 的指纹在行里，头行不写（M62）；v4 同理（M77 的锚行数也在行里）
            if (ver < 3 && !machineTag.empty ()) out += " M=" + machineTag;
            // M69：新建头行就签上（没带密钥就不签 —— 三态里的「没签」）
            out = runstamp::withSig (out, key);
            out += "\n";
        }
    }
    RunEntry row = e;
    if (ver >= 3 && row.machineTag.empty ()) row.machineTag = machineTag;
    out += runLineTextVer (row, ver);
    const bool ok = std::fwrite (out.data (), 1, out.size (), f) == out.size () &&
                    std::fflush (f) == 0;
    std::fclose (f);
    if (!ok) why = "历史文件写失败（" + path + "）";
    return ok;
}

// ---- 这份历史被几台机器记过（M62）----
// v3 每行都带指纹；v1/v2 的行没有 —— 那就不参与（只能靠头行的 M=，见 M61）。
//
// ★ 为什么要扫全表而不是只看最后一条
//   「中途换了机器继续追加」正是 M61 写下的边界。只有逐条比，
//   才能说清「第几条起换的」。这也正是升 v3 的全部理由。
struct Machines
{
    int         count   = 0;      // 出现过几台不同的机器
    bool        changed = false;  // 中途换过
    std::size_t at      = 0;      // 第一次换的下标（0 基）
    std::string from, to;         // 换之前 / 换之后
    std::string first;            // 第一条记了指纹的行是哪台（count==1 时就是唯一那台）
};

inline Machines scanMachines (const RunLog &log)
{
    Machines                 m;
    std::vector<std::string> seen;
    std::string              prev;
    bool                     hasPrev = false;
    for (std::size_t i = 0; i < log.entries.size (); ++i)
    {
        const std::string &t = log.entries[i].machineTag;
        if (t.empty ()) continue;   // 没记指纹的行不参与
        if (m.first.empty ()) m.first = t;

        bool isNew = true;
        for (const std::string &s : seen)
            if (s == t) { isNew = false; break; }
        if (isNew) seen.push_back (t);

        if (hasPrev && t != prev && !m.changed)
        {
            m.changed = true;
            m.at      = i;
            m.from    = prev;
            m.to      = t;
        }
        prev    = t;
        hasPrev = true;
    }
    m.count = static_cast<int> (seen.size ());
    return m;
}

// 最后一段「连续同一台机器」的行。M60 的硬判据只在同一台机器上成立，
// 所以换了机器以后，只能拿最后那段比 —— 前面那台的基准跟这台没有可比性。
// 整份都没记指纹（v1/v2）时原样返回（那就是老行为）。
inline RunLog lastMachineSegment (const RunLog &log)
{
    RunLog out;
    out.badLines     = log.badLines;
    out.missing      = log.missing;
    out.dupSeq       = log.dupSeq;
    out.backSeq      = log.backSeq;
    out.fileCount    = log.fileCount;
    out.truncated    = log.truncated;
    out.v2           = log.v2;
    out.ver          = log.ver;
    out.zoneKnown    = log.zoneKnown;
    out.zoneSec      = log.zoneSec;
    out.machineKnown = log.machineKnown;
    out.machineTag   = log.machineTag;
    if (log.entries.empty ()) return out;

    const std::size_t n = log.entries.size ();

    // 基准 = 最后一条记了指纹的行（v3 里就是最后一条）
    std::string base;
    for (std::size_t k = n; k-- > 0;)
        if (!log.entries[k].machineTag.empty ()) { base = log.entries[k].machineTag; break; }

    std::size_t start = 0;
    for (std::size_t k = n; k-- > 0;)
    {
        const std::string &t = log.entries[k].machineTag;
        if (!t.empty () && t != base) { start = k + 1; break; }
    }
    out.entries.assign (log.entries.begin () + static_cast<std::ptrdiff_t> (start),
                        log.entries.end ());
    return out;
}

// ---- 连着看 ----
// kind  = 最近一次的类别（含这次）
// count = 同一类别连续出现了几次（含这次）
// prevKind = 连续块之前那次的类别（kRunAbsent = 那次这台不在；hasPrev 说明还有更早的）
struct Streak
{
    int  kind     = kRunAbsent;
    int  count    = 0;
    int  prevKind = kRunAbsent;
    bool hasPrev  = false;
    bool valid    = false;   // 历史里根本没有这次（写失败时）
};

inline Streak runStreak (const RunLog &log, const std::string &name)
{
    Streak s;
    if (log.entries.empty ()) return s;

    const int last = log.entries.back ().classOf (name);
    if (last == kRunAbsent) return s;   // 这次压根没查这台

    s.valid = true;
    s.kind  = last;
    s.count = 0;
    for (std::size_t i = log.entries.size (); i-- > 0;)
    {
        const int k = log.entries[i].classOf (name);
        if (k == last) { ++s.count; continue; }
        s.prevKind = k;
        s.hasPrev  = true;
        break;
    }
    return s;
}

// 这段要不要出现在报告里：连续 2 次以上的问题，或者「跟上次不一样」。
// 连续通过不报 —— 报告里最吵的东西就是好消息（M42 的「沉默」同一个道理）。
inline bool streakWorthTelling (const Streak &s)
{
    if (!s.valid) return false;
    if (s.count >= 2) return s.kind != 0;
    if (!s.hasPrev) return true;          // 历史里第一次记到这台
    return s.prevKind != s.kind;
}

// ---- 上次变是什么时候（M50）----
// 「连着坏 4 次」这话本身缺一个时间：是刚坏的，还是坏了三天了？
// 从历史末尾往前找「这台车跟上一趟不同」的那一趟，那一趟就是变化点。
//   found = false           历史里这台车从没变过（或只有一条），没有变化点
//   from / to               kRunAbsent 表示那一趟这台不在清单里（进出也算变化）
struct LastMove
{
    bool          found = false;
    std::uint32_t sec   = 0;
    int           from  = kRunAbsent;
    int           to    = kRunAbsent;
};

inline LastMove runLastMove (const RunLog &log, const std::string &name)
{
    LastMove m;
    if (log.entries.size () < 2) return m;
    for (std::size_t i = log.entries.size (); i-- > 1;)
    {
        const int nowK  = log.entries[i].classOf (name);
        const int prevK = log.entries[i - 1].classOf (name);
        if (nowK != prevK)
        {
            m.found = true;
            m.sec   = log.entries[i].sec;
            m.from  = prevK;
            m.to    = nowK;
            return m;
        }
    }
    return m;
}

}   // namespace audit
}   // namespace doip

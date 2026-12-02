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
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>
#include "CheckpointBaseline.h"   // pad
#include "DenyLedger.h"           // parseDec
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
    std::size_t           missing   = 0;  // 序号缺号数（有人删过行）
    std::size_t           fileCount = 0;  // 文件里一共有几行（含被截掉的）
    bool                  truncated = false;
    bool                  v2        = false;   // 这份历史带不带墙钟（M53）
    // M56：这份历史是在哪个时区记的（头行 TZ=）。没有就是不知道 ——
    // 不知道就按「本机现在这个时区」解释，那是老行为。
    bool                  zoneKnown = false;
    int                   zoneSec   = 0;
    // M61：这份历史是哪台机器记的（头行 M=，8 位十六进制）。
    // 没有就是不知道 —— 那就不能拿「同一台机器」的硬判据（M60）去硬判。
    bool                  machineKnown = false;
    std::string           machineTag;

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
//   行尾 8hex = sha256(行前缀) 前 8 位
inline std::string runLineBody (const RunEntry &e, bool v2 = false)
{
    std::string b = "R " + pad (e.seq, 4) + " " + pad (e.sec, 8);
    if (v2) b += " " + std::to_string (e.wall);
    for (const RunCell &c : e.cells) b += " " + c.name + ":" + c.state;
    return b;
}

inline std::string runLineText (const RunEntry &e, bool v2 = false)
{
    const std::string b = runLineBody (e, v2);
    return b + " " + Sha256::hex (Sha256::ofText (b)).substr (0, 8) + "\n";
}

inline bool runParseLine (const std::string &line, RunEntry &out, std::string &why,
                          bool v2 = false)
{
    out = RunEntry ();
    why.clear ();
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
    if (v2)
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
    for (std::size_t i = firstCar; i + 1 < parts.size (); ++i)
    {
        const std::size_t colon = parts[i].rfind (':');
        if (colon == std::string::npos || colon == 0 || parts[i].size () - colon - 1 != 3)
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

// ---- 头行（M56）----
//   DOIPRUNS 1
//   DOIPRUNS 2
//   DOIPRUNS 2 TZ=<秒偏移>      ← 这份历史是在哪个时区记的
//
// ★ 为什么不升 v3
//   行格式一个字没变，只是多了一条「解码钥匙」：墙钟列里存的还是本地时间，
//   TZ 告诉后来的人「这个本地时间是哪儿的本地时间」。
//   升版本会让已有的每一份 v2 都变成「老格式」，代价远大于收益。
//
// ★ TZ 缺了不猜
//   老 v2 文件没有 TZ —— 那就是「不知道当时在哪个时区」，
//   按本机现在这个时区解释（M53/M54 的老行为），并且报告里明说。
// ★ M61：头行再多一个可选的 M=<8 位十六进制> —— 这份历史是哪台机器记的
//   DOIPRUNS 2 TZ=28800 M=1a2b3c4d
//   键的顺序不固定（TZ 可以没有），但键都认；有不认识的键就整份不认 ——
//   版本行读不懂，后面的行也就没法确定怎么读。
//   仍然**不升 v3**：行格式一个字没变，跟 M56 的 TZ 一个道理。
struct Head
{
    bool        v2           = false;
    bool        zoneKnown    = false;
    int         zoneSec      = 0;
    bool        machineKnown = false;
    std::string machineTag;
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
        why = "历史文件版本行不对（要 DOIPRUNS 1 / 2 / 2 TZ=… M=…）";
        return false;
    }
    if (toks[1] == "1")      h.v2 = false;
    else if (toks[1] == "2") h.v2 = true;
    else
    {
        why = "历史文件版本行不对（要 DOIPRUNS 1 / 2 / 2 TZ=… M=…）";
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
        why = "历史文件版本行里有看不懂的字段（只认 TZ= 和 M=）";
        return false;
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
inline bool runParse (const std::string &text, RunLog &out, std::string &why)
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
    {
        Head h;
        if (!parseHeadFull (lines[0], h, why)) return false;
        v2               = h.v2;
        out.zoneKnown    = h.zoneKnown;
        out.zoneSec      = h.zoneSec;
        out.machineKnown = h.machineKnown;
        out.machineTag   = h.machineTag;
    }
    out.v2 = v2;

    std::vector<RunEntry> all;
    for (std::size_t i = 1; i < lines.size (); ++i)
    {
        RunEntry    e;
        std::string w;
        if (!runParseLine (lines[i], e, w, out.v2))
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

    // 序号必须严格递增（缺号 = 有人删过行）
    for (std::size_t i = 1; i < all.size (); ++i)
        if (all[i].seq <= all[i - 1].seq) ++out.missing;
        else if (all[i].seq != all[i - 1].seq + 1) ++out.missing;

    out.fileCount = all.size ();
    if (all.size () > kRunKeep)
    {
        out.truncated = true;
        all.erase (all.begin (), all.end () - static_cast<long> (kRunKeep));
    }
    out.entries = std::move (all);
    return true;
}

// 文件不存在 = 还没有历史（第一次跑），不算错。
inline bool runLoad (const std::string &path, RunLog &out, bool &exists, std::string &why)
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
    return runParse (text, out, why);
}

inline bool runNextSeq (const RunLog &log, std::uint32_t &next)
{
    if (log.entries.empty ()) { next = 1; return true; }
    next = log.entries.back ().seq + 1;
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
inline constexpr int kZoneUnset = -999999;

inline bool runAppend (const std::string &path, const RunEntry &e, bool fileExists,
                       std::string &why, bool v2 = false, int zoneSec = kZoneUnset,
                       const std::string &machineTag = std::string ())
{
    std::FILE *f = std::fopen (path.c_str (), fileExists ? "ab" : "wb");
    if (f == nullptr)
    {
        why = "历史文件写不进去（打不开 " + path + "）";
        return false;
    }
    std::string out;
    if (!fileExists)
    {
        if (!v2) out = "DOIPRUNS 1\n";
        else
        {
            out = "DOIPRUNS 2";
            if (zoneSec != kZoneUnset) out += " TZ=" + std::to_string (zoneSec);
            if (!machineTag.empty ()) out += " M=" + machineTag;
            out += "\n";
        }
    }
    out += runLineText (e, v2);
    const bool ok = std::fwrite (out.data (), 1, out.size (), f) == out.size () &&
                    std::fflush (f) == 0;
    std::fclose (f);
    if (!ok) why = "历史文件写失败（" + path + "）";
    return ok;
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

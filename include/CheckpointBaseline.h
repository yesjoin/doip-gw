#pragma once
// ============================================================================
// CheckpointBaseline.h —— M41：让巡检能"对着上次看"
//
// M40 的 doip-checkup 每次都是一张独立快照：三层过没过、各多少个数字。
// 但运维真正关心的往往是**趋势**：
//   "挡回次数上周 37，这周 412" 比 "这周 412" 有用得多。
//
// 所以把一个"便条"落盘，下次拿来比。
//
// ★ 为什么这个文件**不做定长、不签名**（跟账、信封刻意不同）
//   账和信封是**证据**：要能证明"没人改过我"，所以定长、每行 MAC、HMAC 签名。
//   基线是**便条**：它的作用只是"帮人看趋势"，谁改了它，最多让对比失真，
//   不会让一份坏账变成好账 —— 因为**所有结论都还建立在账本身**上。
//   把它做成第二份"证据"，维护成本和欺骗面都会翻倍，收益却是零。
//   只留一个 SUM 防手滑（半截、乱码），这是"防坏盘"不是"防人"。
//
// ★ 为什么对比只报数字，不给"变好/变坏"的评语
//   挡回次数从 12 涨到 412，可能是"有人在试探"，也可能是"驻场测试变狠了"。
//   程序不知道原因，就不该替人下判断。**只报变化，解释留给人。**
// ============================================================================
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>
#include "DenyLedger.h"   // parseDec
#include "Sha256.h"

namespace doip
{
namespace audit
{

// 层状态：与 AuditReport.h 的 LayerState 一致（0..3）。
// 这里故意用整数存，不 include AuditReport.h —— 基线文件是个"便条"，
// 格式要能独立读懂，不跟内部枚举绑死。
inline char stateDigit (int s) { return static_cast<char> ('0' + (s < 0 ? 3 : s > 3 ? 3 : s)); }
inline int  digitState (char c) { return (c >= '0' && c <= '3') ? (c - '0') : 3; }

struct Snapshot
{
    std::uint32_t sec          = 0;
    int           ledgerState  = 3;   // 3 = 未提供
    int           streamState  = 3;
    int           envState     = 3;
    std::uint32_t ledgerRecords = 0;
    std::uint32_t ledgerHits    = 0;
    std::uint32_t streamLines   = 0;
    std::uint32_t streamHits    = 0;   // 挡回条数（S 行）
    std::uint32_t beats         = 0;
    std::uint32_t anchors       = 0;   // 信封给了几处
};

inline std::string pad (std::uint32_t v, int width)
{
    std::string s = std::to_string (v);
    while (static_cast<int> (s.size ()) < width) s.insert (s.begin (), '0');
    return s;
}

inline std::string snapshotBody (const Snapshot &s)
{
    return "CHECKPOINT 1\nC " + pad (s.sec, 8) + " " + stateDigit (s.ledgerState) +
           stateDigit (s.streamState) + stateDigit (s.envState) + " " +
           pad (s.ledgerRecords, 4) + " " + pad (s.ledgerHits, 8) + " " +
           pad (s.streamLines, 6) + " " + pad (s.streamHits, 6) + " " + pad (s.beats, 6) +
           " " + pad (s.anchors, 2) + "\n";
}

inline std::string snapshotText (const Snapshot &s)
{
    const std::string body = snapshotBody (s);
    return body + "SUM " + Sha256::hex (Sha256::ofText (body)).substr (0, 16) + "\n";
}

inline bool snapshotParse (const std::string &text, Snapshot &out, std::string &why)
{
    why.clear ();
    // 切成非空行
    std::string lines[4];
    int         n = 0;
    std::size_t pos = 0;
    while (pos <= text.size () && n < 4)
    {
        std::size_t e = text.find ('\n', pos);
        if (e == std::string::npos) e = text.size ();
        std::string ln = text.substr (pos, e - pos);
        if (!ln.empty () && ln.back () == '\r') ln.pop_back ();
        if (!ln.empty ()) lines[n++] = ln;
        if (e == text.size ()) break;
        pos = e + 1;
    }
    if (n < 3)
    {
        why = "基线至少要三行（版本 / 数据 / SUM），现在 " + std::to_string (n) + " 行";
        return false;
    }
    if (lines[0] != "CHECKPOINT 1")
    {
        why = "基线版本行不对（要 CHECKPOINT 1）";
        return false;
    }
    // SUM 校验：覆盖前两行
    const std::string body = lines[0] + "\n" + lines[1] + "\n";
    const std::string want = "SUM " + Sha256::hex (Sha256::ofText (body)).substr (0, 16);
    if (lines[2] != want)
    {
        why = "基线的 SUM 对不上（文件被改过，或者不是一次写完的）";
        return false;
    }
    // C 行：C <sec8> <3 位状态> <lr4> <lh8> <sl6> <sh6> <bt6> <an2>
    if (lines[1].compare (0, 2, "C ") != 0)
    {
        why = "基线第二行要以 C 开头";
        return false;
    }
    const std::string f = lines[1].substr (2);
    // 手工切：8 段（秒 / 三层状态 / 条数 / 次数 / 行数 / 挡回 / 心跳 / 锚）
    std::string parts[8];
    int         k = 0;
    std::size_t p = 0;
    while (p <= f.size () && k < 8)
    {
        std::size_t sp = f.find (' ', p);
        if (sp == std::string::npos) sp = f.size ();
        parts[k++] = f.substr (p, sp - p);
        if (sp == f.size ()) break;
        p = sp + 1;
    }
    if (k != 8)
    {
        why = "基线的 C 行要有 8 段（秒 / 三层状态 / 条数 / 次数 / 行数 / 挡回 / 心跳 / 锚），实际 " +
              std::to_string (k);
        return false;
    }
    std::uint64_t sec = 0, lr = 0, lh = 0, sl = 0, sh = 0, bt = 0, an = 0;
    if (!deny::parseDec (parts[0], sec) || !deny::parseDec (parts[2], lr) ||
        !deny::parseDec (parts[3], lh) || !deny::parseDec (parts[4], sl) ||
        !deny::parseDec (parts[5], sh) || !deny::parseDec (parts[6], bt) ||
        !deny::parseDec (parts[7], an))
    {
        why = "基线里有不是十进制的数字（可能被压过或写坏了）";
        return false;
    }
    if (parts[1].size () != 3)
    {
        why = "三层状态要是 3 个字符（0 通过 / 1 资料不全 / 2 不通过 / 3 未提供）";
        return false;
    }
    // 锚数在 C 行的第 8 段（parts[7]），已经切好了。
    out.sec           = static_cast<std::uint32_t> (sec);
    out.ledgerState   = digitState (parts[1][0]);
    out.streamState   = digitState (parts[1][1]);
    out.envState      = digitState (parts[1][2]);
    out.ledgerRecords = static_cast<std::uint32_t> (lr);
    out.ledgerHits    = static_cast<std::uint32_t> (lh);
    out.streamLines   = static_cast<std::uint32_t> (sl);
    out.streamHits    = static_cast<std::uint32_t> (sh);
    out.beats         = static_cast<std::uint32_t> (bt);
    out.anchors       = static_cast<std::uint32_t> (an);
    return true;
}

inline bool snapshotSave (const std::string &path, const Snapshot &s, std::string &why)
{
    std::FILE *f = std::fopen (path.c_str (), "wb");
    if (f == nullptr)
    {
        why = "基线写不出去（打不开 " + path + "）";
        return false;
    }
    const std::string t = snapshotText (s);
    const bool ok = std::fwrite (t.data (), 1, t.size (), f) == t.size () &&
                    std::fflush (f) == 0;
    std::fclose (f);
    if (!ok) why = "基线写失败（" + path + "）";
    return ok;
}

inline bool snapshotLoad (const std::string &path, Snapshot &out, std::string &why)
{
    std::FILE *f = std::fopen (path.c_str (), "rb");
    if (f == nullptr)
    {
        why = "读不到基线 " + path;
        return false;
    }
    std::string text;
    char        buf[512];
    std::size_t n = 0;
    while ((n = std::fread (buf, 1, sizeof buf, f)) > 0) text.append (buf, n);
    std::fclose (f);
    return snapshotParse (text, out, why);
}

// ---- 对比：只报"变了什么"，不报"变好还是变坏" ----
inline const char *stateWord (int s)
{
    switch (s)
    {
    case 0: return "通过";
    case 1: return "资料不全";
    case 2: return "不通过";
    default: return "未提供";
    }
}

inline std::string deltaWord (long long d)
{
    if (d == 0) return "没变";
    return d > 0 ? "多了 " + std::to_string (d) : "少了 " + std::to_string (-d);
}

// before = 上次，after = 这次。返回人话行；空 vector 表示"完全没变化"。
inline std::vector<std::string> describeChanges (const Snapshot &before, const Snapshot &after)
{
    std::vector<std::string> out;
    struct L
    {
        const char *name;
        int         b, a;
    } lanes[3] = {{"越权账", before.ledgerState, after.ledgerState},
                  {"流式账", before.streamState, after.streamState},
                  {"信封", before.envState, after.envState}};
    for (const L &l : lanes)
        if (l.b != l.a)
            out.push_back (std::string (l.name) + " 从「" + stateWord (l.b) + "」变成「" +
                           stateWord (l.a) + "」");

    struct N
    {
        const char   *name;
        std::uint32_t b, a;
    } nums[6] = {{"越权账条数", before.ledgerRecords, after.ledgerRecords},
                 {"挡回次数", before.ledgerHits, after.ledgerHits},
                 {"流式账行数", before.streamLines, after.streamLines},
                 {"挡回条数", before.streamHits, after.streamHits},
                 {"心跳行数", before.beats, after.beats},
                 {"信封处数", before.anchors, after.anchors}};
    for (const N &n : nums)
        if (n.b != n.a)
            out.push_back (std::string (n.name) + " " + std::to_string (n.b) + " → " +
                           std::to_string (n.a) + "（" +
                           deltaWord (static_cast<long long> (n.a) -
                                      static_cast<long long> (n.b)) +
                           "）");
    return out;
}

}   // namespace audit
}   // namespace doip

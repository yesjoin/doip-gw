#pragma once
// ============================================================================
// DenyEnvelope.h —— M38：账的信封（把「Z 被删」也变成可判定）
//
// M37 之后，账自己能说「我完整」：最后一行是 Z，Z 的总数等于它自己的行号。
// 但它还有一个逃不掉的口子：
//   **Z 可以被删。** 删掉之后账就「退化」成 M36 的样子 —— 1..N 连续、全验过，
//   读出来只能报「未正常收尾（片段）」，不能判坏。
//   从文件内部看，「本来就没有 Z」和「Z 被人删了」是**一模一样**的。
//
// 所以要把一句话存到账文件**之外**去：
//   「这份账应该有 N 行，最后一行是这一条（MAC），整份文件的摘要是这个。」
// 这句话就是信封。两处都被改才成立；只改一处，另一处立刻露。
//
// ★ 信封格式（一行，定长 116）
//   E <总行数6> <末尾MAC32> <全文摘要32> <秒8> <信封MAC32>
//   E 0 / 空格1 / 总行数 2-7 / 空格8 / 末尾MAC 9-40 / 空格41 /
//   摘要 42-73 / 空格74 / 秒 75-82 / 空格83 / 信封MAC 84-115
//
//   总行数 = 账的**总行数（含收尾行 Z）**，十进制 6 位（与 seq 同一口径）
//   末尾MAC = 账**最后一行的 MAC**（正常就是 Z 行的 MAC）
//   摘要   = sha256(账文件**全部字节**，含换行) 的前 32 位 hex
//   信封MAC = HMAC-SHA256(key, "doip-deny|envelope|" + 上面整行) 前 16 字节
//
// ★ 为什么摘要要按「落盘后的字节」算，而不是边写边累计
//   边写边算等于信任"我以为我写了什么"；读回落盘文件算，才等于"实际写成了什么"。
//   写失败、flush 失败、磁盘满，都会被摘要如实反映出来。
//
// ★ 为什么必须先写 Z、再写信封（顺序不能反）
//   两次写之间一定有个窗口，进程随时可能死在那儿。两种顺序的窗口长得完全不一样：
//     先 Z 后信封 → 窗口里是「账完整、但没有信封」→ 读成「账完整、无旁证」= 不误报
//     先信封后 Z → 窗口里是「信封说有 N 行，账只有 N-1 行」→ 误报「账被截了」= 假警报
//   误报比漏报更伤：一次假警报之后，就没人再信这张表了。
//
// ★ 判坏口径
//   信封自己的 MAC 不符           → 信封被改过（退 1，不给结论）
//   总行数对不上                  → 账被删/加了行
//   末尾 MAC 对不上               → 结尾不是原来那一行（删 Z 后补一条 H 就是这种）
//   全文摘要对不上                → 账里有字节被改（每行 MAC 之外的第二道）
//   没有信封                      → 只能报「无旁证」，不是坏账（kill -9 / 掉电都长这样）
// ============================================================================
#include <string>
#include <vector>
#include "DenyStream.h"      // kLineS / kLineH / kLineZ / dec6 / hex8
#include "DenyLedger.h"      // parseDec
#include "Sha256.h"
#include "ActivationAuth.h"  // hmacSha256 / Secret

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string>

namespace doip
{
namespace deny
{

struct Envelope
{
    std::uint32_t total = 0;   // 账总行数（含收尾行）
    std::string   tailMac;     // 账最后一行的 MAC（32 hex）
    std::string   digest;      // 账全文 sha256 前 32 hex
    std::uint32_t sec = 0;
};

inline constexpr std::size_t kLineE = 116;

// 全账摘要：sha256(全部字节)，取前 32 位 hex。
//   取 32（128 位）而不是 16：这是"整份文件的身份"，不是"顺手防个手滑"。
inline std::string streamDigestOf (const std::string &text)
{
    return Sha256::hex (Sha256::ofText (text)).substr (0, 32);
}

// 按行种取 MAC：S 37 起、H 18 起、Z 25 起（与 M36/M37 的列位一致）。
inline std::string tailMacOfLine (const std::string &ln)
{
    if (ln.empty ()) return std::string ();
    if (ln[0] == 'S' && ln.size () >= kLineS) return ln.substr (37, 32);
    if (ln[0] == 'H' && ln.size () >= kLineH) return ln.substr (18, 32);
    if (ln[0] == 'Z' && ln.size () >= kLineZ) return ln.substr (25, 32);
    return std::string ();
}

inline std::string envelopePrefix (const Envelope &e)
{
    return "E " + dec6 (e.total) + " " + e.tailMac + " " + e.digest + " " + hex8 (e.sec);
}

inline std::string envelopeMacOf (const auth::Secret &key, const std::string &prefix)
{
    static const char *digits = "0123456789abcdef";
    const std::string msg = "doip-deny|envelope|" + prefix;
    const Sha256::Digest d =
        auth::hmacSha256 (key.data (), key.size (), msg.data (), msg.size ());
    std::string mac (32, '0');
    for (std::size_t i = 0; i < 16; ++i)
    {
        mac[i * 2]     = digits[(d[i] >> 4) & 0x0F];
        mac[i * 2 + 1] = digits[d[i] & 0x0F];
    }
    return mac;
}

inline std::string envelopeLine (const Envelope &e, const auth::Secret &key)
{
    const std::string pre = envelopePrefix (e);
    return pre + " " + envelopeMacOf (key, pre);
}

// 从账文件内容造信封。**读的是落盘字节**，不是"我以为写了什么"。
inline bool envelopeFromText (const std::string &text, std::uint32_t sec, Envelope &out,
                              std::string &why)
{
    if (text.empty ())
    {
        why = "账文件是空的，造不出信封";
        return false;
    }
    // 总行数：以 '\n' 计的行数；末尾没换行的残行也算一行（它可能是半截，但"存在"）
    std::size_t lines = 0;
    for (char c : text)
        if (c == '\n') ++lines;
    if (!text.empty () && text.back () != '\n') ++lines;

    // 最后一行（跳过末尾的换行/回车再往回找）
    std::size_t end = text.size ();
    while (end > 0 && (text[end - 1] == '\n' || text[end - 1] == '\r')) --end;
    std::size_t beg = 0;
    if (end > 0)
    {
        const std::size_t p = text.rfind ('\n', end - 1);
        beg = (p == std::string::npos) ? 0 : p + 1;
    }
    const std::string last = text.substr (beg, end - beg);
    const std::string mac  = tailMacOfLine (last);
    if (mac.empty ())
    {
        why = "账的最后一行不是完整的 S/H/Z 行，取不到 MAC（账本身可能就没收好尾）";
        return false;
    }

    out.total   = static_cast<std::uint32_t> (lines);
    out.tailMac = mac;
    out.digest  = streamDigestOf (text);
    out.sec     = sec;
    return true;
}

inline bool readWholeFile (const std::string &path, std::string &text, std::string &why)
{
    std::FILE *f = std::fopen (path.c_str (), "rb");
    if (f == nullptr)
    {
        why = "打不开 " + path;
        return false;
    }
    text.clear ();
    char buf[4096];
    std::size_t n = 0;
    while ((n = std::fread (buf, 1, sizeof buf, f)) > 0) text.append (buf, n);
    std::fclose (f);
    return true;
}

inline bool envelopeFromFile (const std::string &streamPath, std::uint32_t sec, Envelope &out,
                              std::string &why)
{
    std::string text;
    if (!readWholeFile (streamPath, text, why)) return false;
    return envelopeFromText (text, sec, out, why);
}

inline bool envelopeWrite (const std::string &path, const Envelope &e, const auth::Secret &key,
                           std::string &why)
{
    std::FILE *f = std::fopen (path.c_str (), "wb");
    if (f == nullptr)
    {
        why = "信封写不出去（打不开 " + path + "）";
        return false;
    }
    const std::string line = envelopeLine (e, key);
    if (std::fprintf (f, "%s\n", line.c_str ()) < 0 || std::fflush (f) != 0)
    {
        std::fclose (f);
        why = "信封写失败（" + path + "）";
        return false;
    }
    std::fclose (f);
    return true;
}

inline bool envelopeParse (const std::string &text, Envelope &out, std::string &why,
                           const auth::Secret *key = nullptr)
{
    why.clear ();
    // 只取第一行（信封是一行；末尾换行可有可无）
    std::size_t e = text.find ('\n');
    std::string ln = (e == std::string::npos) ? text : text.substr (0, e);
    if (!ln.empty () && ln.back () == '\r') ln.pop_back ();

    if (ln.size () != kLineE)
    {
        why = "信封长度不对（" + std::to_string (ln.size ()) + " / " + std::to_string (kLineE) +
              " 字符）";
        return false;
    }
    if (ln[0] != 'E' || ln[1] != ' ' || ln[8] != ' ' || ln[41] != ' ' || ln[74] != ' ' ||
        ln[83] != ' ')
    {
        why = "信封的列位不对（这一行不是 E 行，或者被压过空格）";
        return false;
    }
    std::uint64_t total = 0, sec = 0;
    if (!parseDec (ln.substr (2, 6), total))
    {
        why = "信封的总行数不是 6 位十进制";
        return false;
    }
    if (!keys::parseHex (ln.substr (75, 8), sec))
    {
        why = "信封的秒不是 8 位十六进制";
        return false;
    }
    if (key != nullptr && !macEquals (envelopeMacOf (*key, ln.substr (0, 83)), ln.substr (84, 32)))
    {
        why = "信封的 MAC 不符：信封本身被改过（或不是这把密钥签的）";
        return false;
    }
    out.total   = static_cast<std::uint32_t> (total);
    out.tailMac = ln.substr (9, 32);
    out.digest  = ln.substr (42, 32);
    out.sec     = static_cast<std::uint32_t> (sec);
    return true;
}

inline bool envelopeLoad (const std::string &path, Envelope &out, std::string &why,
                          const auth::Secret *key = nullptr)
{
    std::string text;
    if (!readWholeFile (path, text, why)) return false;
    return envelopeParse (text, out, why, key);
}

// 信封 vs 账：逐项比。**顺序有意**：先比"行数对不对"，再比"结尾对不对"，
//   最后比"字节对不对" —— 报出来的第一句应该是最能说明问题的那句。
struct EnvelopeVerdict
{
    enum Status
    {
        Match        = 0,   // 三项全对：账与信封是同一份
        TotalBad     = 1,   // 行数对不上（删/加了行）
        TailBad      = 2,   // 末尾 MAC 对不上（结尾换了人）
        DigestBad    = 3,   // 全文摘要对不上（有字节被改）
        NoLastLine   = 4    // 账里连完整的一行都没有
    };
    Status        status = Match;
    std::string   why;
    std::uint32_t total = 0;    // 账实际行数
    std::string   tailMac;      // 账实际末尾 MAC
    std::string   digest;       // 账实际摘要
};

inline EnvelopeVerdict envelopeCheck (const Envelope &e, const std::string &streamText)
{
    EnvelopeVerdict v;
    Envelope        actual;
    std::string     why;
    if (!envelopeFromText (streamText, e.sec, actual, why))
    {
        v.status = EnvelopeVerdict::NoLastLine;
        v.why    = why;
        return v;
    }
    v.total   = actual.total;
    v.tailMac = actual.tailMac;
    v.digest  = actual.digest;

    if (actual.total != e.total)
    {
        v.status = EnvelopeVerdict::TotalBad;
        v.why    = "信封说一共 " + std::to_string (e.total) + " 行（含头行），账里只有 " +
                   std::to_string (actual.total) + " 行（少了 " +
                   std::to_string (e.total > actual.total ? e.total - actual.total : 0) + " 行）";
        return v;
    }
    if (actual.tailMac != e.tailMac)
    {
        v.status = EnvelopeVerdict::TailBad;
        v.why    = "信封记的末尾是 " + e.tailMac.substr (0, 8) + "…，账里现在是 " +
                   actual.tailMac.substr (0, 8) + "…（结尾被换过）";
        return v;
    }
    if (actual.digest != e.digest)
    {
        v.status = EnvelopeVerdict::DigestBad;
        v.why    = "全文摘要对不上（信封 " + e.digest.substr (0, 8) + "… / 实际 " +
                   actual.digest.substr (0, 8) + "…）：账里有字节被改过";
        return v;
    }
    return v;
}

// ============================================================================
// M39：多处锚
//
//   一个锚的敌人是"连锚一起改"。两个锚的敌人就变成"必须同时改两处、还得改得一致"——
//   成本从一个文件变成两个文件 + 一次一致性协调。
//
//   但多锚真正的价值不在"更难改"，而在**不一致本身就是证据**：
//   两处信封不同，说明这份账至少有一段时间，某处被单独写过。
//   这跟"两处都对不上"性质完全不同：
//     - 两处都对不上账 → 账被人改了
//     - 一处对上、一处对不上 → **有人在账和其中一处之间做了手脚**（最可疑）
//     - 两处都对上账 → 至少这两个锚是同一个故事（仍然能被"两个都改"打败，但那要两次写入）
// ============================================================================
struct ManyVerdict
{
    enum Status
    {
        Agree    = 0,   // 全部锚都与账一致
        Disagree = 1,   // 全都不一致（账被改了）
        Partial  = 2,   // 有的对、有的不对 —— 锚之间不一致，最可疑
        None     = 3    // 一个锚都没给
    };
    Status      status  = None;
    std::string why;
    std::size_t matched = 0;
    std::size_t total   = 0;
    std::string firstBad;   // Partial 时，第一个不符的那处说了什么
};

inline ManyVerdict envelopeCheckMany (const std::vector<Envelope> &envs,
                                     const std::string           &streamText)
{
    ManyVerdict mv;
    mv.total = envs.size ();
    if (envs.empty ())
    {
        mv.status = ManyVerdict::None;
        mv.why    = "一个锚都没给";
        return mv;
    }
    for (const Envelope &e : envs)
    {
        const EnvelopeVerdict v = envelopeCheck (e, streamText);
        if (v.status == EnvelopeVerdict::Match)
            ++mv.matched;
        else if (mv.firstBad.empty ())
            mv.firstBad = v.why;
    }
    if (mv.matched == mv.total)
    {
        mv.status = ManyVerdict::Agree;
        mv.why    = std::to_string (mv.matched) + " 处锚都与账一致";
    }
    else if (mv.matched == 0)
    {
        mv.status = ManyVerdict::Disagree;
        mv.why    = "每一处锚都对不上账：" + mv.firstBad;
    }
    else
    {
        mv.status = ManyVerdict::Partial;
        mv.why    = std::to_string (mv.matched) + " 处对得上、" +
                    std::to_string (mv.total - mv.matched) + " 处对不上 —— " +
                    "锚之间自己不一致，说明账或某一处锚被单独动过（" + mv.firstBad + "）";
    }
    return mv;
}

}   // namespace deny
}   // namespace doip

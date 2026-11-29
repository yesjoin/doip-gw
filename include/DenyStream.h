#pragma once
// ============================================================================
// DenyStream.h —— M36/M37：流式越权账（一条一行，边写边落，逐行自证）
//
// M36 解决的问题：M33 聚合账的两个天生缺口
//   ① 32 组上限（撞得多就丢最旧，丢完只剩数字，追不到是谁）；
//   ② 退出时才落盘（kill -9 / 掉电，这一趟的账全没）。
//   做法：追加写，一条挡回一行，写完立刻 fflush。
//
// M37 解决 M36 留下的那条边界：**尾部整段被截掉**。
//   1..N 全连续、全验过，也可能原本写到 N+100 —— 文件自己证明不了"到第几条为止"。
//   做法两条：
//     ① 心跳行 H：没有挡回也每 N 秒写一行（带秒），账就有了"时间刻度"；
//     ② 收尾行 Z：正常退出时写最后一行，带总行数。
//   于是"完整性"从"不知道"变成"知道不知道"：
//     - 最后一行是 Z 且 Z 的总数对得上 → 正常收尾，一份完整的账；
//     - 没有 Z → 这份账只是"截至某秒的片段"（kill -9 / 掉电 / 有人抹了收尾）；
//     - Z 的总数对不上 → 中间被删过行（MAC 也会抓）。
//
// ★ 行格式（三种，定长）
//   DOIPSTREAM 1
//   S <seq6> <SA4> <SID2> <DID4> <需档1> <有档1> <原因1> <秒8> <MAC32>         69 字符
//   H <seq6> <秒8> <MAC32>                                                   50 字符
//   Z <seq6> <秒8> <总行数6> <MAC32>                                          57 字符
//
//   ★ 两种进制，各有各的理由（读的时候别弄反）
//     seq = **十进制** 6 位：它是"第几条"，人按条数读（10 就是 10，不是 16）；
//     秒  = **十六进制** 8 位：与 M33 的 D 行保持一致，只有它换了进制会被误解。
//   ★ 这一条 M36 埋过一个真 bug：写出十进制 seq、读回却用 parseHex ——
//     前 9 条同形看不出来，第 10 条起 10 被读成 16。M37 的测试样本必须 ≥10 条。
//
//   MAC = HMAC-SHA256(key, "doip-deny|stream|" + 行前缀) 的前 16 字节（32 位 hex）
//     三种行共用同一个域前缀 + 各自的首字符（S/H/Z）→ 互相冒充不了。
//
// ★ 判坏的硬口径（M36 + M37）
//   1) 序号 1,2,3… 连续（三种行共用一套序号）：少一条 = 有人删了行。
//   2) 每行 MAC 都对得上（给了密钥才判；没给只标"未验证"，同 M35 三态）。
//   3) 中间出现不完整行 = 判坏；**只有最后一行**可以不完整（进程死在写它那一刻）。
//   4) Z 必须是最后一行；Z 的总行数必须等于它自己的行号。
//
// ★ 心跳间隔**不判坏、只报**：SIGSTOP / 机器负载都可能把间隔拉长，
//   判坏会误伤；报告"第 X–Y 秒之间没心跳（差 Z 秒）"让人自己判断。
// ============================================================================
#include "DenyLedger.h"      // Reason / ops::Tier / kMaxEntries / parseDec
#include "KeyRingStore.h"    // keys::parseHex
#include "ActivationAuth.h"  // auth::hmacSha256 / auth::Secret

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

namespace doip
{
namespace deny
{

// 一条挡回。与 M33 的 Entry 比，这里没有 count：一条就是一次，不需要聚合。
struct StreamEntry
{
    std::uint16_t sa   = 0;
    std::uint8_t  sid  = 0;
    std::uint16_t did  = 0;
    ops::Tier     need = ops::Tier::None;
    ops::Tier     have = ops::Tier::None;
    Reason        why  = Reason::OpTier;
    std::uint32_t sec  = 0;
};

inline constexpr std::size_t kStreamMaxEntries = 999999;    // seq 只有 6 位
inline constexpr std::size_t kLineS = 69;                   // 挡回行
inline constexpr std::size_t kLineH = 50;                   // 心跳行
inline constexpr std::size_t kLineZ = 57;                   // 收尾行

// 十进制 6 位（seq / 总行数都是给人按条数读的）
inline std::string dec6 (std::size_t n)
{
    char buf[16];
    std::snprintf (buf, sizeof buf, "%06zu", n);
    return std::string (buf);
}

inline std::string hex8 (std::uint32_t v)
{
    char buf[16];
    std::snprintf (buf, sizeof buf, "%08X", static_cast<unsigned> (v));
    return std::string (buf);
}

// 行前缀（不含 MAC）。写端与读端共用，口径不会漂。
inline std::string streamPrefix (std::size_t seq, const StreamEntry &e)
{
    char buf[64];
    std::snprintf (buf, sizeof buf, "S %s %04X %02X %04X %u %u %u %s", dec6 (seq).c_str (),
                   static_cast<unsigned> (e.sa), static_cast<unsigned> (e.sid),
                   static_cast<unsigned> (e.did),
                   static_cast<unsigned> (static_cast<std::uint8_t> (e.need)),
                   static_cast<unsigned> (static_cast<std::uint8_t> (e.have)),
                   static_cast<unsigned> (static_cast<std::uint8_t> (e.why)), hex8 (e.sec).c_str ());
    return std::string (buf);
}

inline std::string beatPrefix (std::size_t seq, std::uint32_t sec)
{
    return "H " + dec6 (seq) + " " + hex8 (sec);
}

inline std::string closePrefix (std::size_t seq, std::uint32_t sec, std::size_t total)
{
    return "Z " + dec6 (seq) + " " + hex8 (sec) + " " + dec6 (total);
}

// MAC = HMAC-SHA256(key, "doip-deny|stream|" + 行前缀) 的前 16 字节。
inline std::string macHexOf (const auth::Secret &key, const std::string &prefix)
{
    static const char *digits = "0123456789abcdef";
    const std::string msg = "doip-deny|stream|" + prefix;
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

inline std::string streamLine (std::size_t seq, const StreamEntry &e, const auth::Secret &key)
{
    const std::string pre = streamPrefix (seq, e);
    return pre + " " + macHexOf (key, pre);
}

inline std::string beatLine (std::size_t seq, std::uint32_t sec, const auth::Secret &key)
{
    const std::string pre = beatPrefix (seq, sec);
    return pre + " " + macHexOf (key, pre);
}

inline std::string closeLine (std::size_t seq, std::uint32_t sec, std::size_t total,
                              const auth::Secret &key)
{
    const std::string pre = closePrefix (seq, sec, total);
    return pre + " " + macHexOf (key, pre);
}

// 固定时间比较（与 M35 同一写法：不提前 return）。
inline bool macEquals (const std::string &a, const std::string &b)
{
    if (a.size () != b.size ()) return false;
    unsigned acc = 0;
    for (std::size_t i = 0; i < a.size (); ++i)
        acc |= static_cast<unsigned> (static_cast<unsigned char> (a[i] ^ b[i]));
    return acc == 0;
}

// ---------------------------------------------------------------------------
// 写端：网关每挡回一次 append()；主循环每轮 tick()；正常退出 closeWithTail()。
// ---------------------------------------------------------------------------
class DenyStream
{
public:
    // 打开 = 截断旧文件 + 写头行。**一次运行一个文件**（seq 从 1 开始）。
    //   heartbeatSec = 0 → 不写心跳行（只留挡回行与收尾行）。
    bool open (const std::string &path, const auth::Secret &key, std::uint32_t heartbeatSec,
               std::string &why)
    {
        close ();
        std::FILE *f = std::fopen (path.c_str (), "wb");
        if (f == nullptr)
        {
            why = "打不开 " + path;
            return false;
        }
        if (std::fprintf (f, "DOIPSTREAM 1\n") < 0 || std::fflush (f) != 0)
        {
            std::fclose (f);
            why = "写头行失败（" + path + "）";
            return false;
        }
        f_             = f;
        key_           = key;
        seq_           = 0;
        path_          = path;
        heartbeatSec_  = heartbeatSec;
        hasBeat_       = false;
        lastBeatSec_   = 0;
        heartbeats_    = 0;
        writeFailures_ = 0;
        closed_        = false;
        return true;
    }

    void close ()
    {
        if (f_ != nullptr)
        {
            std::fclose (f_);
            f_ = nullptr;
        }
    }

    ~DenyStream () { close (); }

    bool        opened () const { return f_ != nullptr; }
    std::size_t written () const { return seq_; }          // 总行数（含 H/Z）
    std::size_t heartbeats () const { return heartbeats_; }
    bool        closed () const { return closed_; }
    std::size_t writeFailures () const { return writeFailures_; }
    const std::string &path () const { return path_; }

    void append (std::uint16_t sa, std::uint8_t sid, std::uint16_t did, ops::Tier need,
                 ops::Tier have, Reason why, std::uint32_t sec)
    {
        StreamEntry e;
        e.sa   = sa;
        e.sid  = sid;
        e.did  = did;
        e.need = need;
        e.have = have;
        e.why  = why;
        e.sec  = sec;
        writeLine (streamLine (seq_ + 1, e, key_));
    }

    // 主循环每轮调一次：到点就补一条心跳（没有挡回也写，这就是"时间刻度"）。
    void tick (std::uint32_t sec)
    {
        if (f_ == nullptr || heartbeatSec_ == 0) return;
        if (hasBeat_ && sec < lastBeatSec_ + heartbeatSec_) return;
        if (seq_ >= kStreamMaxEntries) { ++writeFailures_; return; }
        if (!writeLine (beatLine (seq_ + 1, sec, key_))) return;
        ++heartbeats_;
        hasBeat_     = true;
        lastBeatSec_ = sec;
    }

    // 正常退出时写收尾行。**它是"这份账完整"的唯一凭证**：
    //   没有 Z 的账只能算"片段"，不能冒充"完整"。
    //   写失败也要报（closed_ 保持 false）。
    bool closeWithTail (std::uint32_t sec, std::string &why)
    {
        if (f_ == nullptr) return true;
        if (seq_ >= kStreamMaxEntries)
        {
            why = "已到 " + std::to_string (kStreamMaxEntries) + " 行，写不下收尾行";
            return false;
        }
        const std::size_t total = seq_ + 1;   // 含 Z 自己
        if (!writeLine (closeLine (seq_ + 1, sec, total, key_)))
        {
            why = "写收尾行失败（账没有收尾，只能当片段读）";
            return false;
        }
        closed_ = true;
        return true;
    }

private:
    // 写一行 + fflush：不 fflush 就等于"kill -9 也丢"，那这一步白做。
    bool writeLine (const std::string &line)
    {
        if (f_ == nullptr) return false;
        if (std::fprintf (f_, "%s\n", line.c_str ()) < 0 || std::fflush (f_) != 0)
        {
            ++writeFailures_;
            return false;
        }
        ++seq_;
        return true;
    }

    std::FILE    *f_ = nullptr;
    auth::Secret  key_{};
    std::size_t   seq_ = 0;
    std::size_t   writeFailures_ = 0;
    std::string   path_;
    std::uint32_t heartbeatSec_ = 0;
    bool          hasBeat_      = false;
    std::uint32_t lastBeatSec_  = 0;
    std::size_t   heartbeats_   = 0;
    bool          closed_       = false;
};

// ---------------------------------------------------------------------------
// 读端：验 + 统计
// ---------------------------------------------------------------------------
class StreamLedger
{
public:
    static bool load (const std::string &path, StreamLedger &out, std::string &why,
                      const auth::Secret *key = nullptr)
    {
        std::FILE *f = std::fopen (path.c_str (), "rb");
        if (f == nullptr)
        {
            why = "打不开 " + path;
            return false;
        }
        std::string text;
        char buf[4096];
        std::size_t n = 0;
        while ((n = std::fread (buf, 1, sizeof buf, f)) > 0) text.append (buf, n);
        std::fclose (f);
        return parse (text, out, why, key);
    }

    static bool parse (const std::string &text, StreamLedger &out, std::string &why,
                       const auth::Secret *key = nullptr)
    {
        why.clear ();
        std::vector<std::string> lines;
        {
            std::string cur;
            for (char c : text)
            {
                if (c == '\n')
                {
                    if (!cur.empty () && cur.back () == '\r') cur.pop_back ();
                    lines.push_back (cur);
                    cur.clear ();
                }
                else
                {
                    cur.push_back (c);
                }
            }
            if (!cur.empty ()) lines.push_back (cur);   // 没有行尾 \n 的最后一截
        }

        if (lines.empty () || lines[0] != "DOIPSTREAM 1")
        {
            why = lines.empty () ? "文件是空的" : "第一行不是 DOIPSTREAM 1（读到「" + lines[0] + "」）";
            return false;
        }

        const std::size_t body = lines.size () - 1;
        if (body > kStreamMaxEntries)
        {
            why = "共 " + std::to_string (body) + " 行，超过上限 " +
                  std::to_string (kStreamMaxEntries);
            return false;
        }

        StreamLedger L;
        for (std::size_t i = 1; i < lines.size (); ++i)
        {
            const std::string &ln    = lines[i];
            const char         tag   = ln.empty () ? '?' : ln[0];
            const std::size_t  want  = (tag == 'S') ? kLineS : (tag == 'H') ? kLineH : (tag == 'Z') ? kLineZ : 0;

            if (want == 0)
            {
                why = "第 " + std::to_string (i) + " 行的首字符不是 S/H/Z（读到「" + ln.substr (0, 1) + "」）";
                return false;
            }
            // 只有最后一行允许不完整（进程死在写它的那一刻）
            if (ln.size () < want)
            {
                if (i + 1 == lines.size ())
                {
                    L.tailPartial_ = 1;
                    break;
                }
                why = "第 " + std::to_string (i) + " 行不完整（" + std::to_string (ln.size ()) +
                      " / " + std::to_string (want) + " 字符）：中间的行不该是半截的";
                return false;
            }
            if (ln.size () != want)
            {
                why = "第 " + std::to_string (i) + " 行长度不对（" + std::to_string (ln.size ()) +
                      " / " + std::to_string (want) + " 字符）";
                return false;
            }

            // 序号：三种行共用一套，必须连续
            std::uint64_t seq = 0;
            if (!parseDec (ln.substr (2, 6), seq))
            {
                why = "第 " + std::to_string (i) + " 行的序号不是 6 位十进制（这一格故意用十进制，别按十六进制读）";
                return false;
            }
            if (seq != i)
            {
                why = "第 " + std::to_string (i) + " 条的序号是 " + std::to_string (seq) +
                      "（应为 " + std::to_string (i) + "）：中间缺了行，或者被重排过";
                return false;
            }

            std::uint64_t sec = 0;
            if (tag == 'S')
            {
                std::uint64_t sa = 0, sid = 0, did = 0;
                if (!keys::parseHex (ln.substr (9, 4), sa) || !keys::parseHex (ln.substr (14, 2), sid) ||
                    !keys::parseHex (ln.substr (17, 4), did) || !keys::parseHex (ln.substr (28, 8), sec))
                {
                    why = "第 " + std::to_string (i) + " 行的字段不是十六进制";
                    return false;
                }
                const char nd = ln[22], hv = ln[24], rs = ln[26];
                if (nd < '0' || nd > '3' || hv < '0' || hv > '3' || rs < '0' || rs > '2')
                {
                    why = "第 " + std::to_string (i) + " 行的档位/原因越界";
                    return false;
                }
                const std::string pre    = ln.substr (0, 36);
                const std::string macGot = ln.substr (37, 32);
                if (key != nullptr && !macEquals (macHexOf (*key, pre), macGot))
                {
                    why = "第 " + std::to_string (i) + " 条的 MAC 不符：这一行被改过（或不是这把密钥写的）";
                    return false;
                }
                StreamEntry e;
                e.sa   = static_cast<std::uint16_t> (sa);
                e.sid  = static_cast<std::uint8_t> (sid);
                e.did  = static_cast<std::uint16_t> (did);
                e.need = static_cast<ops::Tier> (nd - '0');
                e.have = static_cast<ops::Tier> (hv - '0');
                e.why  = static_cast<Reason> (rs - '0');
                e.sec  = static_cast<std::uint32_t> (sec);
                L.entries_.push_back (e);
            }
            else if (tag == 'H')
            {
                if (!keys::parseHex (ln.substr (9, 8), sec))
                {
                    why = "第 " + std::to_string (i) + " 条心跳的秒不是十六进制";
                    return false;
                }
                const std::string pre    = ln.substr (0, 17);
                const std::string macGot = ln.substr (18, 32);
                if (key != nullptr && !macEquals (macHexOf (*key, pre), macGot))
                {
                    why = "第 " + std::to_string (i) + " 条心跳的 MAC 不符：这一行被改过";
                    return false;
                }
                ++L.heartbeats_;
            }
            else   // 'Z'
            {
                if (i + 1 != lines.size ())
                {
                    why = "第 " + std::to_string (i) + " 条是收尾行，但它不是最后一行：收尾之后不该再有记录";
                    return false;
                }
                std::uint64_t total = 0;
                if (!keys::parseHex (ln.substr (9, 8), sec) || !parseDec (ln.substr (18, 6), total))
                {
                    why = "第 " + std::to_string (i) + " 条收尾行的字段不是合法数字（秒十六进制 / 总行数十进制）";
                    return false;
                }
                const std::string pre    = ln.substr (0, 24);
                const std::string macGot = ln.substr (25, 32);
                if (key != nullptr && !macEquals (macHexOf (*key, pre), macGot))
                {
                    why = "第 " + std::to_string (i) + " 条收尾行的 MAC 不符：这一行被改过";
                    return false;
                }
                // 收尾行说"我一共有 N 行"，而它自己的行号就是 N —— 对不上就是中间少了行
                if (total != i)
                {
                    why = "收尾行说一共 " + std::to_string (total) + " 行，但实际到它只有 " +
                          std::to_string (i) + " 行：中间有行被删了";
                    return false;
                }
                L.closed_ = true;
            }

            ++L.totalLines_;
            if (tag == 'H' || tag == 'Z')
            {
                // 心跳间隔：只记最大的那个（判不判由调用方拿周期去比）
                if (L.hasBeat_)
                {
                    const std::uint32_t gap =
                        static_cast<std::uint32_t> (sec) - L.lastBeatSec_;
                    if (gap > L.maxBeatGap_)
                    {
                        L.maxBeatGap_      = gap;
                        L.gapFromSec_      = L.lastBeatSec_;
                        L.gapToSec_        = static_cast<std::uint32_t> (sec);
                    }
                }
                L.hasBeat_     = true;
                L.lastBeatSec_ = static_cast<std::uint32_t> (sec);
            }
            L.lastSec_ = static_cast<std::uint32_t> (sec);
        }

        L.verified_ = (key != nullptr);
        out = L;
        return true;
    }

    std::size_t size () const { return entries_.size (); }          // 挡回条数（S 行）
    std::size_t totalLines () const { return totalLines_; }         // 总行数（S+H+Z）
    std::size_t heartbeats () const { return heartbeats_; }
    const std::vector<StreamEntry> &entries () const { return entries_; }
    std::uint64_t totalHits () const { return entries_.size (); }
    std::size_t tailPartial () const { return tailPartial_; }
    bool verified () const { return verified_; }
    // 正常收尾（见到合法的 Z 行）= "这是一份完整的账"的唯一凭证
    bool closed () const { return closed_; }
    // 最大心跳间隔与它发生的位置（没有心跳时为 0）
    std::uint32_t maxBeatGap () const { return maxBeatGap_; }
    std::uint32_t gapFromSec () const { return gapFromSec_; }
    std::uint32_t gapToSec () const { return gapToSec_; }
    std::uint32_t lastSec () const { return lastSec_; }

    std::uint64_t hitsOfSa (std::uint16_t sa) const
    {
        std::uint64_t n = 0;
        for (const auto &e : entries_) if (e.sa == sa) n += 1;
        return n;
    }

    std::uint64_t hitsOfDid (std::uint16_t did) const
    {
        std::uint64_t n = 0;
        for (const auto &e : entries_) if (e.did == did) n += 1;
        return n;
    }

    std::uint32_t firstSec () const { return entries_.empty () ? 0 : entries_.front ().sec; }

private:
    std::vector<StreamEntry> entries_;
    std::size_t              totalLines_   = 0;
    std::size_t              heartbeats_   = 0;
    std::size_t              tailPartial_  = 0;
    bool                     verified_     = false;
    bool                     closed_       = false;
    bool                     hasBeat_      = false;
    std::uint32_t            lastBeatSec_  = 0;
    std::uint32_t            maxBeatGap_   = 0;
    std::uint32_t            gapFromSec_   = 0;
    std::uint32_t            gapToSec_     = 0;
    std::uint32_t            lastSec_      = 0;
};

}   // namespace deny
}   // namespace doip

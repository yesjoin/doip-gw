#pragma once
// ============================================================================
// DenyStream.h —— M36：流式越权账（一条挡回 = 一行，边跑边写，每行自证）
//
// M33 的聚合账有两个天生的缺口：
//   ① 32 组上限：撞得多就得丢最旧的，丢了就只剩个数字，追不到"是谁"；
//   ② 退出时才落盘：进程被 kill -9 / 掉电，这一趟的账全没了。
// M35 的签名解决"事后能不能证明没被改"，但没解决这两条。
//
// 这一步把账改成**追加写**：每挡回一次就往文件末尾加一行，写完立刻 fflush。
// 于是：
//   - 进程随时可能死，已经写下的行都还在（最多丢"正在写的那一行"）；
//   - 一条挡回一行，不聚合 → 不需要 32 组上限，也不丢；
//   - 每条带自己的秒，不需要"首秒/末秒"这种压缩。
//
// 代价与对策：
//   - 文件会长。一次运行几千条是常态 → 上限 999999 条（seq 只有 6 位）。
//   - 追加写没有"整份"概念 → 校验必须**逐行**做，所以每行自带 MAC。
//   - 每秒一次 fflush 是 fsync 之外最便宜的做法：进程死后数据在页缓存里也在，
//     真正掉电可能丢最后几行 —— 这个边界要说清，不假装是 WAL（没有 fsync）。
//
// ★ 行格式（定长 69，一条一行）
//   DOIPSTREAM 1
//   S <seq6> <SA4> <SID2> <DID4> <需档1> <有档1> <原因1> <秒8> <MAC32>
//
//   MAC = HMAC-SHA256(key, "doip-deny|stream|" + "<seq6> ... <秒8>") 的前 16 字节
//     - 前缀与 M35 的 "doip-deny|v2|" 不同：账与流是两种东西，同一把 secret 也不该撞；
//     - MAC 不覆盖自己那一格（否则算不出来）；覆盖 seq → 改序号就验不过。
//
// ★ 三条判坏的硬口径
//   1) 序号必须 1,2,3… 连续：少一条 = 有人删了行（空档是删不掉证据的）。
//   2) 任何一条 MAC 不符 = 判坏（给了密钥才判；没给密钥只标"未验证"，同 M35 三态）。
//   3) 中间出现不完整的行 = 判坏；**只有最后一行**可以不完整（进程死在写它的那一刻），
//      这一行直接忽略并在输出里说明 —— 假装它不存在，比假装它完整安全。
//
// ★ 这一步防不住的（写清楚，不吹）
//   - **尾部整段被截掉**：1..N 全连续、全验过，也可能原本写到 N+100。
//     流式账自己证明不了"到第几条为止"；要证明得在别处留一个"最后到几号"的锚点。
//   - **整份复制**（把同一条合法行粘两遍）：序号会重复 → 判坏，这个能抓。
// ============================================================================
#include "DenyLedger.h"      // Reason / ops::Tier / kMaxEntries 的口径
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

// 一行占 69 个字符（不含行尾 \n）。定长是为了让"形状校验"简单到能一眼看完。
inline constexpr std::size_t kStreamLineLen  = 69;
inline constexpr std::size_t kStreamMaxEntries = 999999;   // seq 只有 6 位

// 生成行前缀（不含 MAC）。写端与读端共用这一个函数，口径就不会漂。
inline std::string streamPrefix (std::size_t seq, const StreamEntry &e)
{
    char buf[64];
    std::snprintf (buf, sizeof buf, "S %06zu %04X %02X %04X %u %u %u %08X",
                   seq, static_cast<unsigned> (e.sa), static_cast<unsigned> (e.sid),
                   static_cast<unsigned> (e.did),
                   static_cast<unsigned> (static_cast<std::uint8_t> (e.need)),
                   static_cast<unsigned> (static_cast<std::uint8_t> (e.have)),
                   static_cast<unsigned> (static_cast<std::uint8_t> (e.why)),
                   static_cast<unsigned> (e.sec));
    return std::string (buf);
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

// 一整行（前缀 + 空格 + 32 位十六进制 MAC）。
inline std::string streamLine (std::size_t seq, const StreamEntry &e, const auth::Secret &key)
{
    const std::string pre = streamPrefix (seq, e);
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
// 写端：网关每挡回一次调一次 append()
// ---------------------------------------------------------------------------
class DenyStream
{
public:
    // 打开 = 截断旧文件 + 写头行。**一次运行一个文件**（seq 从 1 开始），
    //   与 M33/M34 的"一份账 = 一次运行"同一个口径，跨运行要另存。
    bool open (const std::string &path, const auth::Secret &key, std::string &why)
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
        f_   = f;
        key_ = key;
        seq_ = 0;
        path_ = path;
        writeFailures_ = 0;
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

    bool opened () const { return f_ != nullptr; }
    std::size_t written () const { return seq_; }
    // 写失败要报出来：账写不进去 ≠ 挡回没发生（挡回照旧，但得让人知道账缺了）。
    std::size_t writeFailures () const { return writeFailures_; }
    const std::string &path () const { return path_; }

    void append (std::uint16_t sa, std::uint8_t sid, std::uint16_t did, ops::Tier need,
                 ops::Tier have, Reason why, std::uint32_t sec)
    {
        if (f_ == nullptr) return;
        if (seq_ >= kStreamMaxEntries) { ++writeFailures_; return; }
        StreamEntry e;
        e.sa   = sa;
        e.sid  = sid;
        e.did  = did;
        e.need = need;
        e.have = have;
        e.why  = why;
        e.sec  = sec;
        const std::string line = streamLine (seq_ + 1, e, key_);
        if (std::fprintf (f_, "%s\n", line.c_str ()) < 0 || std::fflush (f_) != 0)
        {
            ++writeFailures_;
            return;
        }
        ++seq_;
    }

private:
    std::FILE    *f_ = nullptr;
    auth::Secret  key_{};
    std::size_t   seq_ = 0;
    std::size_t   writeFailures_ = 0;
    std::string   path_;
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

        StreamLedger L;
        const std::size_t body = lines.size () - 1;   // 头行之后的行数
        if (body > kStreamMaxEntries)
        {
            why = "共 " + std::to_string (body) + " 行，超过上限 " +
                  std::to_string (kStreamMaxEntries) + "（seq 只有 6 位）";
            return false;
        }

        for (std::size_t i = 1; i < lines.size (); ++i)
        {
            const std::string &ln = lines[i];
            // 只有最后一行允许不完整（进程死在写它的那一瞬间）
            if (ln.size () < kStreamLineLen)
            {
                if (i + 1 == lines.size ())
                {
                    L.tailPartial_ = 1;
                    break;
                }
                why = "第 " + std::to_string (i) + " 行不完整（" + std::to_string (ln.size ()) +
                      " / " + std::to_string (kStreamLineLen) + " 字符）：中间的行不该是半截的";
                return false;
            }
            if (ln.size () != kStreamLineLen)
            {
                why = "第 " + std::to_string (i) + " 行长度不对（" + std::to_string (ln.size ()) +
                      " / " + std::to_string (kStreamLineLen) + " 字符）";
                return false;
            }
            // 形状：位子上的空格与分隔符
            if (ln[0] != 'S' || ln[1] != ' ' || ln[8] != ' ' || ln[13] != ' ' || ln[16] != ' ' ||
                ln[21] != ' ' || ln[23] != ' ' || ln[25] != ' ' || ln[27] != ' ' || ln[36] != ' ')
            {
                why = "第 " + std::to_string (i) + " 行的形状不对（字段之间应当各一个空格）";
                return false;
            }

            const char nd = ln[22], hv = ln[24], rs = ln[26];
            if (nd < '0' || nd > '3' || hv < '0' || hv > '3' || rs < '0' || rs > '2')
            {
                why = "第 " + std::to_string (i) + " 行的档位/原因越界";
                return false;
            }

            std::uint64_t seq = 0, sa = 0, sid = 0, did = 0, sec = 0;
            if (!keys::parseHex (ln.substr (2, 6), seq) || ln.substr (2, 6).size () != 6)
            {
                why = "第 " + std::to_string (i) + " 行的序号不是 6 位十六进制";
                return false;
            }
            if (!keys::parseHex (ln.substr (9, 4), sa) || !keys::parseHex (ln.substr (14, 2), sid) ||
                !keys::parseHex (ln.substr (17, 4), did) || !keys::parseHex (ln.substr (28, 8), sec))
            {
                why = "第 " + std::to_string (i) + " 行的字段不是十六进制";
                return false;
            }
            // 序号必须连续：少一条 = 有人删了行
            if (seq != i)
            {
                why = "第 " + std::to_string (i) + " 条的序号是 " + std::to_string (seq) +
                      "（应为 " + std::to_string (i) + "）：中间缺了行，或者被重排过";
                return false;
            }

            // MAC：给了密钥才验（没给就只是"未验证"，同 M35 三态）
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

        L.verified_ = (key != nullptr);
        out = L;
        return true;
    }

    std::size_t size () const { return entries_.size (); }
    const std::vector<StreamEntry> &entries () const { return entries_; }
    // 每条一次挡回 → 合计就是行数，没有"丢弃"这回事（这是流式账最大的好处）。
    std::uint64_t totalHits () const { return entries_.size (); }
    // 尾部有没有一行没写完（0 / 1）
    std::size_t tailPartial () const { return tailPartial_; }
    bool verified () const { return verified_; }
    // 本文件第 1 条到第几条（连续才成立）
    std::size_t lastSeq () const { return entries_.size (); }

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

    // 第一秒与最后一秒：流式账保留了每条自己的秒，所以这里能给出真实区间
    //   （同一次运行内可比；跨运行不可比 —— M33 的老口径不变）。
    std::uint32_t firstSec () const { return entries_.empty () ? 0 : entries_.front ().sec; }
    std::uint32_t lastSec () const { return entries_.empty () ? 0 : entries_.back ().sec; }

private:
    std::vector<StreamEntry> entries_;
    std::size_t              tailPartial_ = 0;
    bool                     verified_    = false;
};

}   // namespace deny
}   // namespace doip

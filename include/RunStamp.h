#pragma once
// ============================================================================
// RunStamp.h —— 头行也得签个名（M69）
//
// 【M68 收尾时留下的那句话】
//   M68 让头行的数不再是一个来源：主 ≥ .1、逐级不增、时间序。
//   但它自己写了边界：
//     「DROPPED 不签名：能发现『主比 .1 小』，发现不了『两个都被改小、
//       而且仍然有序』」
//   改一个数会被抓；把主文件和 .1 的数一起往下改，三条判据全部成立。
//   对账把钥匙又交回给了能改文件的那个人。
//
// 【办法：给头行加一个 SIG，用同一把密钥】
//   DOIPRUNS 3 TZ=28800 DROPPED=7 SIG=<32 位十六进制>
//   SIG 永远在最后，签的是**它前面那一整句**（逐字节，不重排字段）。
//   要造一个假的「一共几次」，就得重算这个 SIG —— 而密钥不在改文件的人手里。
//
// 【域分离】
//   同一把 secret 在 M27 签路由激活票（"doip-ra|"）、M35 签越权账
//   （"doip-deny|v2|"）、M36 签流式账（"doip-deny|stream|"）。
//   这里用 "doip-runs|head|"。四处的值不会撞成一个 —— 否则一段账的签名
//   可以被搬到头行上来冒充。
//
// 【三态，和 M35 一个规矩】
//   头行没有 SIG=       → 没签（老文件，或写的时候没带密钥）—— 未验证 ≠ 坏
//   有 SIG 且验得过     → 签过了，这一句没人动过
//   有 SIG 但验不过     → 头行被改过，或者换了密钥
//
// 【没带密钥时滚动怎么办】
//   滚动必然改 DROPPED，签名必然对不上。这时**把 SIG 去掉**，让它退回
//   「没签」，而不是留一个注定验不过的签名天天喊「被改过」。
//   代价说得清：这一次滚动之后，这份历史的头行又变成「未验证」了 ——
//   下次带密钥跑，会重新签上。这不是静默降级，报告里会明说这一句。
//
// 【不升版本】
//   M56（TZ=）、M61（M=）、M67（DROPPED=）三次先例：行格式变了才升版本。
//   这里 R 行一个字节都没动，只是头行多一个后缀 —— 还是 DOIPRUNS 3。
// ============================================================================

#include <cstddef>
#include <string>

#include "ActivationAuth.h"

namespace doip {
namespace runstamp {

enum State
{
    kNoSig = 0,   // 没有 SIG=（未验证，不是坏）
    kOk    = 1,   // 验过了
    kBad   = 2    // 有 SIG 但不对（被改过 / 换了密钥）
};

inline constexpr const char *kMarker = " SIG=";
inline constexpr std::size_t kSigLen = 32;   // 16 字节 → 32 位十六进制

inline bool isHex (char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

inline std::string hexOf (const Sha256::Digest &d)
{
    static const char *digits = "0123456789abcdef";
    std::string        s (kSigLen, '0');
    for (std::size_t i = 0; i < 16; ++i)
    {
        s[i * 2]     = digits[(d[i] >> 4) & 0x0F];
        s[i * 2 + 1] = digits[d[i] & 0x0F];
    }
    return s;
}

// 头行里有没有 SIG=。有就拆成「前面那一句」和签名。
// 结构不对（长度不对 / 不是十六进制）算「有，但坏了」—— 由 verify 判 kBad。
inline bool hasSig (const std::string &head) { return head.find (kMarker) != std::string::npos; }

// 拆：core = SIG 之前那一段（原样，去尾部空格）；sig = SIG= 后面那串。
// 返回 false = 没有 SIG；*wellFormed 告诉调用方「有但形状不对」。
inline bool split (const std::string &head, std::string &core, std::string &sig, bool *wellFormed)
{
    const std::size_t p = head.rfind (kMarker);   // 按最末那一笔拆（重复由结构层判坏）
    if (p == std::string::npos) { if (wellFormed) *wellFormed = false; return false; }
    core = head.substr (0, p);
    while (!core.empty () && core.back () == ' ') core.pop_back ();
    sig = head.substr (p + std::string (kMarker).size ());

    bool ok = (sig.size () == kSigLen);
    if (ok)
        for (char c : sig)
            if (!isHex (c)) { ok = false; break; }
    if (wellFormed) *wellFormed = ok;
    return true;
}

// 签名 = HMAC-SHA256(key, "doip-runs|head|" + core) 的前 16 字节。
inline std::string signOf (const auth::Secret &key, const std::string &core)
{
    const std::string msg = "doip-runs|head|" + core;
    const Sha256::Digest d =
        auth::hmacSha256 (key.data (), key.size (), msg.data (), msg.size ());
    return hexOf (d);
}

// 固定时间比较：逐字符累异或，不提前 return。
inline bool equal (const std::string &a, const std::string &b)
{
    if (a.size () != b.size ()) return false;
    unsigned char acc = 0;
    for (std::size_t i = 0; i < a.size (); ++i) acc |= static_cast<unsigned char> (a[i] ^ b[i]);
    return acc == 0;
}

// 写：给了密钥就重签（先剥掉旧 SIG）；没给就**只剥不签**（见文件头那段）。
inline std::string withSig (const std::string &head, const auth::Secret *key)
{
    std::string core, sig;
    if (!split (head, core, sig, nullptr))    // 没签过：整句就是 core
    {
        core = head;
        while (!core.empty () && core.back () == ' ') core.pop_back ();
    }
    if (key == nullptr) return core;
    return core + kMarker + signOf (*key, core);
}

// 验：三态。
inline State verify (const std::string &head, const auth::Secret &key)
{
    // 出现两笔 SIG：不知道该信哪一笔 —— 直接判坏，不挑一个「看起来对」的。
    if (head.find (kMarker) != head.rfind (kMarker)) return kBad;
    std::string core, sig;
    bool        formed = false;
    if (!split (head, core, sig, &formed)) return kNoSig;
    if (!formed) return kBad;
    return equal (sig, signOf (key, core)) ? kOk : kBad;
}

// 报告里的话（只在「该说话」的时候用）
inline const char *stateWords (State s)
{
    switch (s)
    {
    case kNoSig: return "没签（未验证）";
    case kOk:    return "签过了";
    case kBad:   return "签名对不上";
    }
    return "?";
}

}   // namespace runstamp
}   // namespace doip

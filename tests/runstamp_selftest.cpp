// ============================================================================
// runstamp_selftest.cpp —— M69：头行也得签个名
//
// 这一套钉的是「签名怎么算、怎么拆、怎么判」—— 不碰文件，纯算术。
// 它错的时候不会崩：只会让「有人改过头行」这件事，要么漏报（该红的绿了），
// 要么假报（没改也天天喊）。两种都够糟，所以逐条钉死。
//
// 五组：A 拆 / B 签 / C 验 / D 域分离与固定时间比 / E 边角，共 20 项。
// ============================================================================
#include <cstdio>
#include <string>

#include "RunStamp.h"

namespace rs = doip::runstamp;
using doip::auth::Secret;

static int g_pass = 0;
static int g_fail = 0;

#define ck(cond, what)                                                                    \
    do {                                                                                  \
        if (cond) { ++g_pass; std::printf ("[ok ] %s\n", what); }                          \
        else { ++g_fail; std::printf ("[FAIL] %s\n", what); }                              \
    } while (0)

static doip::auth::Secret keyA ()
{
    doip::auth::Secret k{};
    for (std::size_t i = 0; i < k.size (); ++i) k[i] = static_cast<std::uint8_t> (i * 7 + 1);
    return k;
}

static doip::auth::Secret keyB ()
{
    doip::auth::Secret k{};
    for (std::size_t i = 0; i < k.size (); ++i) k[i] = static_cast<std::uint8_t> (i * 7 + 2);
    return k;
}

int main ()
{
    const std::string  core = "DOIPRUNS 3 TZ=28800 DROPPED=7";
    const Secret kA = keyA ();
    const Secret kB = keyB ();
    const std::string  head = rs::withSig (core, &kA);

    std::printf ("== A 拆 ==\n");
    {
        std::string c, s;
        bool        formed = false;
        ck (rs::split (head, c, s, &formed) && formed, "A1 签过的头行拆得开");
        ck (c == core, "A2 ★ 拆出来的那一段与签名前逐字节相同（不重排字段）");
        ck (s.size () == 32, "A3 签名是 32 位十六进制");
    }
    {
        std::string c, s;
        ck (!rs::split (core, c, s, nullptr), "A4 没签的头行 → 说没有，不返回空串当真");
    }

    std::printf ("== B 签 ==\n");
    {
        ck (head.compare (0, core.size (), core) == 0, "B1 签名追加在末尾，前面一个字不动");
        ck (head.size () == core.size () + 5 + 32, "B2 长度 = 原句 + 「 SIG=」 + 32");
    }
    {
        const std::string again = rs::withSig (head, &kA);
        ck (again == head, "B3 ★ 重签幂等：签过的再签一次，结果一模一样");
    }
    {
        const std::string noKey = rs::withSig (head, nullptr);
        ck (noKey == core, "B4 ★ 没给密钥 → 只剥不签（不留一个注定验不过的签名）");
    }
    {
        // 字段变了就得换签名
        const std::string moved = rs::withSig ("DOIPRUNS 3 TZ=28800 DROPPED=8", &kA);
        ck (moved != head, "B5 DROPPED 变了，签名跟着变");
    }

    std::printf ("== C 验 ==\n");
    {
        ck (rs::verify (head, kA) == rs::kOk, "C1 对的密钥 → 验得过");
        ck (rs::verify (head, kB) == rs::kBad, "C2 ★ 换一把密钥 → 验不过（不是「不知道」）");
    }
    {
        std::string tampered = head;
        tampered[tampered.find ("DROPPED=7") + 8] = '1';    // 7 → 1，只改一个字符
        ck (rs::verify (tampered, keyA ()) == rs::kBad, "C3 ★ 改一个字符（7 改成 1）→ 验不过");
    }
    {
        ck (rs::verify (core, keyA ()) == rs::kNoSig, "C4 没签 → kNoSig（未验证 ≠ 坏）");
    }
    {
        const std::string shortSig = core + " SIG=abcd";
        ck (rs::verify (shortSig, keyA ()) == rs::kBad, "C5 签名长度不对 → 判坏，不当成没签");
    }
    {
        std::string weird = core + " SIG=" + std::string (32, 'z');
        ck (rs::verify (weird, keyA ()) == rs::kBad, "C6 签名里有非十六进制字符 → 判坏");
    }

    std::printf ("== D 域分离 / 固定时间比 ==\n");
    {
        // 手工算一遍：签名必须是 HMAC(key, "doip-runs|head|" + core) 的头 16 字节
        const std::string msg = "doip-runs|head|" + core;
        const doip::Sha256::Digest d =
            doip::auth::hmacSha256 (kA.data (), kA.size (), msg.data (), msg.size ());
        std::string want;
        static const char *dg = "0123456789abcdef";
        for (std::size_t i = 0; i < 16; ++i)
        {
            want += dg[(d[i] >> 4) & 0x0F];
            want += dg[d[i] & 0x0F];
        }
        std::string c, s;
        rs::split (head, c, s, nullptr);
        ck (s == want, "D1 ★ 与手算的 HMAC(\"doip-runs|head|\"+core) 一致（口径没漂）");
    }
    {
        // 域分离：拿账那边的前缀算，结果必须不同
        const std::string msg = "doip-deny|v2|" + core;
        const doip::Sha256::Digest d =
            doip::auth::hmacSha256 (kA.data (), kA.size (), msg.data (), msg.size ());
        std::string other;
        static const char *dg = "0123456789abcdef";
        for (std::size_t i = 0; i < 16; ++i)
        {
            other += dg[(d[i] >> 4) & 0x0F];
            other += dg[d[i] & 0x0F];
        }
        std::string c, s;
        rs::split (head, c, s, nullptr);
        ck (s != other, "D2 ★ 换一个域前缀算出来不一样（域分离真的在起作用）");
    }
    {
        ck (rs::equal ("abc", "abc") && !rs::equal ("abc", "abd") && !rs::equal ("abc", "ab"),
            "D3 定长比较：相等 / 差一个 / 差长度都对");
    }

    std::printf ("== E 边角 ==\n");
    {
        const std::string h2 = rs::withSig ("DOIPRUNS 1", &kA);
        ck (rs::verify (h2, keyA ()) == rs::kOk, "E1 v1 的老格式也能签（不挑版本）");
    }
    {
        const std::string h = rs::withSig ("DOIPRUNS 3 TZ=28800 DROPPED=7  ", &kA);
        ck (h.find ("DROPPED=7  ") == std::string::npos, "E2 尾部空格被收掉，签名不签空格");
        ck (rs::verify (h, keyA ()) == rs::kOk, "E3 收完空格再签的，验得过");
    }
    {
        std::string twice = head + " SIG=" + std::string (32, 'a');
        std::string c, s;
        bool        formed = true;
        rs::split (twice, c, s, &formed);
        ck (s == std::string (32, 'a') && rs::verify (twice, kA) == rs::kBad,
            "E4 出现两笔 SIG → 按最末拆，但验的时候判坏（不挑一个看起来对的）");
    }
    {
        ck (rs::withSig ("", &kA).size () == 5 + 32, "E5 空头行也能签（不崩）");
    }

    std::printf ("\n通过 %d 项，失败 %d 项\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

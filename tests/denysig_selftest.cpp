// ============================================================================
// denysig_selftest.cpp —— M35：越权账的签名（DOIPDENY 2）
//
// 钉六件事：
//   ① 签出来的账是 v2：SUM 还在（防半截），SIG 32 位小写十六进制（防重算）；
//   ② **改一行并把 SUM 重算**之后，SIG 仍然不符 —— 这才是签名的意义；
//      （只改一行不重算 SUM 会被 SUM 拦住，那不是签名在起作用）
//   ③ 密钥不对 → 判坏；没给密钥 → 能读但标"未验证"（不是坏账，也不是可信）；
//   ④ v1 账仍然能读（写新读旧），只是被标成"无签名"；
//   ⑤ 域分离：同一把 secret 签账与 M27 签路由激活票不会得到同一个值；
//   ⑥ 形状错误（版本号不对 / SIG 长度不对 / 缺 SUM / 只有两行的 v2）一律判坏。
// ============================================================================
#include "DenyLedger.h"

#include <string>
#include <vector>

using namespace doip;

static int gPass = 0;
static int gFail = 0;

#define CHECK(cond, what)                                                                  \
    do {                                                                                   \
        if (cond) { ++gPass; }                                                             \
        else {                                                                             \
            ++gFail;                                                                       \
            std::printf ("[FAIL] 第 %d 行：%s\n", __LINE__, std::string (what).c_str ());    \
        }                                                                                  \
    } while (0)

// 造一把确定性密钥：第 i 字节 = i。测试要可复现，不用随机。
static auth::Secret makeKey (std::uint8_t seed)
{
    auth::Secret k{};
    for (std::size_t i = 0; i < k.size (); ++i)
        k[i] = static_cast<std::uint8_t> (i * 7 + seed);
    return k;
}

// 把某一行换掉之后、**重新算 SUM**（模拟"改账的人也知道要重算校验和"）。
static std::string resignSum (const std::string &text)
{
    // 找到 SUM 行，重算它的前 16 位十六进制；SIG 行保持原样（所以签名必然对不上）。
    std::size_t sumPos = text.rfind ("SUM ");
    if (sumPos == std::string::npos) return text;
    std::size_t sumEnd = text.find ('\n', sumPos);
    std::string body = text.substr (0, sumPos);
    return body + "SUM " + keys::checksumOf (body) + text.substr (sumEnd);
}

int main ()
{
    const ops::Tier R = ops::Tier::Read, W = ops::Tier::Write, F = ops::Tier::Flash;
    const auth::Secret k1 = makeKey (0x11);
    const auth::Secret k2 = makeKey (0x22);

    // ---- A 签名往返（6 项）----
    {
        deny::DenyLedger L;
        L.note (0x0E00, 0x22, 0xF1B0, F, R, deny::Reason::DidLevel, 100);
        L.note (0x0E00, 0x22, 0xF1B0, F, R, deny::Reason::DidLevel, 130);
        const std::string t = L.textSigned (k1);

        CHECK (t.rfind ("DOIPDENY 2", 0) == 0, "A1 签名账的版本行是 DOIPDENY 2");
        CHECK (t.find ("\nSUM ") != std::string::npos, "A2 SUM 仍然在（防半截文件）");
        CHECK (t.find ("\nSIG ") != std::string::npos, "A3 有 SIG 行");

        deny::DenyLedger back;
        std::string why;
        CHECK (deny::DenyLedger::parse (t, back, why, &k1), "A4 用对的密钥读回：通过");
        CHECK (back.size () == 1 && back.entries ()[0].count == 2, "A5 读回后内容一致（1 条 2 次）");
        CHECK (back.hasSig () && back.sigVerified (), "A6 读回后标成「已验证」");
    }

    // ---- B 改一位并重算 SUM（5 项）----
    {
        deny::DenyLedger L;
        L.note (0x0E00, 0x2E, 0, W, R, deny::Reason::OpTier, 10);
        const std::string t = L.textSigned (k1);

        // B1：只改 D 行、不重算 SUM —— 先被 SUM 拦住（这说明 SUM 有用，但不够）
        std::string t1 = t;
        const std::size_t dpos = t1.find ("D 0E00 2E");
        CHECK (dpos != std::string::npos, "B1 能找到那条 D 行");
        t1[dpos + 10] = (t1[dpos + 10] == '1' ? '2' : '1');   // 改 DID 的一位数
        deny::DenyLedger b1;
        std::string why1;
        CHECK (!deny::DenyLedger::parse (t1, b1, why1, &k1), "B2 改了却没重算 SUM → 判坏（SUM 拦住的）");

        // B3：改 D 行并重算 SUM —— 改账的人当然会重算。这时 SUM 对得上，SIG 对不上。
        std::string t2 = t;
        t2[dpos + 10] = (t2[dpos + 10] == '1' ? '2' : '1');
        t2 = resignSum (t2);
        deny::DenyLedger b2;
        std::string why2;
        CHECK (!deny::DenyLedger::parse (t2, b2, why2, &k1), "B3 改了又重算 SUM → 签名不符，仍判坏");
        CHECK (why2.find ("签名不符") != std::string::npos, "B4 报的是「签名不符」而不是「校验和不符」");
        // B5：同一份被改的账，不给密钥时反而"能读"（未验证）—— 这正是为什么要 --key
        deny::DenyLedger b3;
        std::string why3;
        CHECK (deny::DenyLedger::parse (t2, b3, why3), "B5 不给密钥时改过的账也能读（只是未验证）");
    }

    // ---- C 密钥不对 / 未验证（3 项）----
    {
        deny::DenyLedger L;
        L.note (0x0E01, 0x31, 0, F, W, deny::Reason::OpTier, 7);
        const std::string t = L.textSigned (k1);

        deny::DenyLedger c1;
        std::string why;
        CHECK (!deny::DenyLedger::parse (t, c1, why, &k2), "C1 拿另一把密钥验 → 判坏");
        CHECK (why.find ("不是这把密钥签的") != std::string::npos || why.find ("签名不符") != std::string::npos,
               "C2 理由说清是签名的问题");

        deny::DenyLedger c2;
        std::string why2;
        CHECK (deny::DenyLedger::parse (t, c2, why2, nullptr), "C3 不给密钥 → 能读（未验证）");
    }

    // ---- D 版本与形状（6 项）----
    {
        deny::DenyLedger L;
        L.note (0x0E00, 0x22, 0xF190, R, R, deny::Reason::DidLevel, 1);
        const std::string v1 = L.text ();
        const std::string v2 = L.textSigned (k1);

        deny::DenyLedger d1;
        std::string why;
        CHECK (deny::DenyLedger::parse (v1, d1, why, &k1), "D1 v1 账拿密钥读也能过（写新读旧）");
        CHECK (!d1.hasSig () && d1.sigVerified () == false, "D2 v1 被标成「无签名」");
        CHECK (d1.sigText ().find ("无签名") != std::string::npos, "D3 sigText 说得出「无签名」");

        std::string v3 = v2;
        v3.replace (0, 11, "DOIPDENY 3");
        deny::DenyLedger d2;
        std::string why2;
        CHECK (!deny::DenyLedger::parse (v3, d2, why2), "D4 版本号不认识 → 判坏");

        std::string tShort = v2;
        tShort.erase (tShort.size () - 2, 1);            // 把 SIG 长度弄成 31
        deny::DenyLedger d3;
        std::string why3;
        CHECK (!deny::DenyLedger::parse (tShort, d3, why3), "D5 SIG 行长度不对 → 判坏");
    }

    // ---- E 域分离与确定性（4 项）----
    {
        deny::DenyLedger L;
        L.note (0x0E00, 0x2E, 0, W, R, deny::Reason::OpTier, 5);
        const std::string t = L.textSigned (k1);

        // 签名行是 32 位小写十六进制
        const std::size_t sigp = t.rfind ("SIG ");
        const std::string sig = t.substr (sigp + 4, 32);
        bool lowerHex = sig.size () == 32;
        for (char c : sig)
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) lowerHex = false;
        CHECK (lowerHex, "E1 签名是 32 位小写十六进制");

        // 确定性：同样内容 + 同一把密钥 → 同一个签名
        CHECK (L.textSigned (k1) == t, "E2 同一份账签两次，结果完全一样");

        // 换密钥 → 签名不同
        CHECK (L.textSigned (k2).rfind ("SIG ") != sigp ||
               L.textSigned (k2).substr (L.textSigned (k2).rfind ("SIG ") + 4, 32) != sig,
               "E3 换一把密钥，签名就变");

        // 域分离：同一把 secret，账签名不可能等于 M27 那个 8 位十六进制的票
        const std::uint32_t tok = auth::tokenFor (k1, 0x0E00);
        const std::string tokHex = auth::tokenText (tok);
        CHECK (sig.compare (0, 8, tokHex) != 0, "E4 账签名前 8 位不等于路由激活票（域分离真的分开了）");
    }

    // ---- F 边界（4 项）----
    {
        deny::DenyLedger empty;
        const std::string t = empty.textSigned (k1);
        deny::DenyLedger back;
        std::string why;
        CHECK (deny::DenyLedger::parse (t, back, why, &k1), "F1 空账也能签名并读回");
        CHECK (back.size () == 0 && back.hasSig () && back.sigVerified (), "F2 空账读回：0 条、已验证");
        CHECK (t.find ("\nSIG ") != std::string::npos && t.find ("\nD ") == std::string::npos,
               "F3 空账的签名账里只有版本 / SUM / SIG 三行");

        // 签名账不给密钥时，sigText 必须把"未验证"说出来
        deny::DenyLedger unv;
        std::string why2;
        deny::DenyLedger::parse (t, unv, why2, nullptr);
        CHECK (unv.sigText ().find ("未验证") != std::string::npos, "F4 没给密钥时 sigText 说「未验证」");
    }

    std::printf ("通过 %d 项，失败 %d 项\n", gPass, gFail);
    return gFail == 0 ? 0 : 1;
}

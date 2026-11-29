// ============================================================================
// denyenvelope_selftest.cpp —— M38：账的信封（把「Z 被删」变成可判定）
//
// 钉五件事：
//   ① 信封定长 116、列位固定，总行数按十进制、秒按十六进制（两种进制各有理由）；
//   ② 信封是从**落盘字节**造出来的：总行数、末尾 MAC、全文摘要三项各管一件事；
//   ③ 信封自己也被 MAC 保护：改 total / 改末尾 MAC / 换 key 一律验不过；
//   ④ 与账比对的四种错各自报得出来：行数少、结尾换人、字节被改、连一行完整都没有；
//   ⑤ 最狠的那一条：**删了 Z 再补一条 H**（行数追平、序号连续），只有「末尾 MAC」
//      这一项能抓住它 —— 这就是信封存在的全部理由。
// ============================================================================
#include "DenyEnvelope.h"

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

static auth::Secret makeKey (std::uint8_t seed)
{
    auth::Secret k{};
    for (std::size_t i = 0; i < k.size (); ++i)
        k[i] = static_cast<std::uint8_t> (i * 7 + seed);
    return k;
}

static deny::StreamEntry mk (std::uint16_t sa, std::uint8_t sid, std::uint16_t did,
                             ops::Tier need, ops::Tier have, deny::Reason why, std::uint32_t sec)
{
    deny::StreamEntry e;
    e.sa = sa; e.sid = sid; e.did = did;
    e.need = need; e.have = have; e.why = why; e.sec = sec;
    return e;
}

// 造一份"正常收尾"的账：头行 + n 条挡回 + 1 条心跳 + 收尾 Z
static std::string makeStream (const auth::Secret &k, std::size_t n)
{
    std::string t = "DOIPSTREAM 1\n";
    std::size_t seq = 0;
    for (std::size_t i = 0; i < n; ++i)
        t += deny::streamLine (++seq, mk (0x0E00, 0x22, 0xF1B0, ops::Tier::Flash, ops::Tier::Read,
                                          deny::Reason::DidLevel, static_cast<std::uint32_t> (100 + i)),
                               k) + "\n";
    t += deny::beatLine (++seq, 12, k) + "\n";
    // ★ 与 M37 同一个坑，一步都不能省：closeLine (++seq, …, seq, …) 是"同一变量既改又读"，
    //   求值顺序未定义，-Wsequence-point 在 -Werror 下就是编译错误。分两行写。
    ++seq;
    t += deny::closeLine (seq, 12, seq, k) + "\n";
    return t;
}

// 把某一行（1 起，跳过头行）的第 col 个字符换掉
static std::string poke (const std::string &text, std::size_t lineNo, std::size_t col, char c)
{
    std::string t = text;
    std::size_t pos = 0;
    for (std::size_t i = 0; i < lineNo; ++i) pos = t.find ('\n', pos) + 1;
    t[pos + col] = c;
    return t;
}

// 删掉最后一行（含它的换行）
static std::string dropLastLine (const std::string &text)
{
    std::size_t end = text.size ();
    while (end > 0 && (text[end - 1] == '\n' || text[end - 1] == '\r')) --end;
    const std::size_t p = text.rfind ('\n', end - 1);
    if (p == std::string::npos) return std::string ();
    return text.substr (0, p + 1);
}

int main ()
{
    const auth::Secret k1 = makeKey (0x11);
    const auth::Secret k2 = makeKey (0x22);

    const std::string stream = makeStream (k1, 5);   // 头行 + 5 挡回 + 1 心跳 + 1 收尾 = 8 行
    deny::Envelope    env;
    std::string       why;
    CHECK (deny::envelopeFromText (stream, 12, env, why), "前置：正常账造得出信封");

    // ---- A 格式与往返（5 项）----
    {
        const std::string line = deny::envelopeLine (env, k1);
        CHECK (line.size () == deny::kLineE, "A1 信封正好 116 字符");
        CHECK (line[0] == 'E' && line[1] == ' ' && line[8] == ' ' && line[41] == ' ' &&
               line[74] == ' ' && line[83] == ' ',
               "A2 E 行列位对（1/8/41/74/83 都是空格）");

        deny::Envelope back;
        std::string    w;
        CHECK (deny::envelopeParse (line + "\n", back, w, &k1), "A3 带对的 key 读回");
        CHECK (back.total == env.total && back.tailMac == env.tailMac && back.digest == env.digest &&
               back.sec == env.sec,
               "A4 总行数 / 末尾 MAC / 摘要 / 秒 四项逐个对得上");
        CHECK (back.total == 8, "A5 总行数 8（头行 + 5 挡回 + 1 心跳 + 1 收尾）");
    }

    // ---- B 造信封（5 项）----
    {
        CHECK (env.total == 8, "B1 总行数按落盘行数算（含 Z）");
        // ★ 注意两种"总行数"不是一回事：
        //   信封的 total 数的是**文件行数（含头行）**—— 头行被删也要抓住；
        //   Z 行的 total 数的是**记录条数（不含头行）**，用于自校验收尾位置。
        //   所以这里是 closeLine (7, …, 7, …)：7 条记录、8 行文件。
        const std::string zl = deny::closeLine (7, 12, 7, k1);
        CHECK (env.tailMac == deny::tailMacOfLine (zl),
               "B2 末尾 MAC 就是 Z 行的 MAC");
        CHECK (env.digest == deny::streamDigestOf (stream), "B3 摘要 = 全文 sha256 前 32 hex");
        CHECK (env.digest.size () == 32, "B4 摘要是 32 位 hex（128 位）");

        deny::Envelope e2;
        std::string    w2;
        CHECK (!deny::envelopeFromText ("", 1, e2, w2) && !w2.empty (),
               "B5 空账造不出信封，并且说得清为什么");
    }

    // ---- C 信封自己的 MAC（4 项）----
    {
        const std::string line = deny::envelopeLine (env, k1);

        // C1：改 total 末位（第 7 字符 = total 的最后一位）
        deny::Envelope c1;
        std::string    w1;
        CHECK (!deny::envelopeParse (poke (line, 0, 7, '9'), c1, w1, &k1) &&
               w1.find ("MAC 不符") != std::string::npos,
               "C1 改 total 一位 → 判坏，报「MAC 不符」");

        // C2：改末尾 MAC 的一位（列 12 落在 9-40 的末尾 MAC 区里）
        deny::Envelope c2;
        std::string    w2;
        CHECK (!deny::envelopeParse (poke (line, 0, 12, 'f'), c2, w2, &k1), "C2 改末尾 MAC 一位 → 判坏");

        // C3：换一把密钥
        deny::Envelope c3;
        std::string    w3;
        CHECK (!deny::envelopeParse (line, c3, w3, &k2), "C3 换一把密钥 → 判坏");

        // C4：不给密钥 → 能读回（只是"没验证"）
        deny::Envelope c4;
        std::string    w4;
        CHECK (deny::envelopeParse (line, c4, w4, nullptr) && c4.total == 8,
               "C4 不给密钥 → 能读回（未验证，不是坏账）");
    }

    // ---- D 信封 vs 账（6 项）----
    {
        // D1：三项全对
        const deny::EnvelopeVerdict v1 = deny::envelopeCheck (env, stream);
        CHECK (v1.status == deny::EnvelopeVerdict::Match, "D1 同一份账 → Match");

        // D2：删掉 Z → 行数少 1 → TotalBad（这是 M38 的核心收益）
        const deny::EnvelopeVerdict v2 = deny::envelopeCheck (env, dropLastLine (stream));
        CHECK (v2.status == deny::EnvelopeVerdict::TotalBad &&
               v2.why.find ("少了 1 行") != std::string::npos,
               "D2 删掉 Z → 行数对不上，报「少了 1 行」");

        // D3：删 Z 再补一条心跳 —— 行数追平（8），序号也连续（补的是第 7 条）
        //     只有「末尾 MAC」这一项能抓住它
        {
            std::string t = dropLastLine (stream);
            t += deny::beatLine (7, 12, k1) + "\n";
            const deny::EnvelopeVerdict v3 = deny::envelopeCheck (env, t);
            CHECK (v3.status == deny::EnvelopeVerdict::TailBad &&
                   v3.why.find ("结尾被换过") != std::string::npos,
                   "D3 删 Z 再补一条 H（行数追平、序号连续）→ 只有末尾 MAC 抓得住");
        }

        // D4：改账里一个字节（行数与末尾 MAC 都不变）→ DigestBad
        {
            const std::string t = poke (stream, 2, 12, 'f');   // 第 2 条的 SA 里换一位
            const deny::EnvelopeVerdict v4 = deny::envelopeCheck (env, t);
            CHECK (v4.status == deny::EnvelopeVerdict::DigestBad, "D4 改账里一个字节 → 摘要对不上");
        }

        // D5：账文件空到取不出任何一行 → NoLastLine
        {
            const deny::EnvelopeVerdict v5 = deny::envelopeCheck (env, "");
            CHECK (v5.status == deny::EnvelopeVerdict::NoLastLine, "D5 空账 → 取不到末尾 MAC");
        }

        // D6：账被追加了一条（行数多 1）→ TotalBad
        {
            std::string t = stream;
            t += deny::beatLine (8, 13, k1) + "\n";
            const deny::EnvelopeVerdict v6 = deny::envelopeCheck (env, t);
            CHECK (v6.status == deny::EnvelopeVerdict::TotalBad, "D6 账被追加一行 → 行数对不上");
        }
    }

    // ---- E 边界（3 项）----
    {
        const std::string line = deny::envelopeLine (env, k1);

        deny::Envelope e1;
        std::string    w1;
        CHECK (!deny::envelopeParse (line.substr (0, line.size () - 1), e1, w1),
               "E1 信封少 1 个字符 → 判坏（定长不容忍）");

        // E2：把第 8 位（该是空格）换成数字 —— 列位被打乱
        deny::Envelope e2;
        std::string    w2;
        CHECK (!deny::envelopeParse (poke (line, 0, 8, '1'), e2, w2), "E2 列位被改 → 判坏");

        // E3：total 写成字母（不是十进制）
        deny::Envelope e3;
        std::string    w3;
        CHECK (!deny::envelopeParse (poke (line, 0, 7, 'A'), e3, w3), "E3 total 写成字母 → 判坏");
    }

    // ---- F 多处锚（12 项，M39）----
    {
        // 造"另一个信封"：换一份账（少一条挡回）就得到一个不一样的 env
        const std::string stream2 = makeStream (k1, 4);
        deny::Envelope    env2;
        std::string       w2;
        CHECK (deny::envelopeFromText (stream2, 12, env2, w2), "F0 前置：第二份账造得出信封");

        // F1：两处都是同一份 → 都说对得上
        {
            const deny::ManyVerdict mv = deny::envelopeCheckMany ({env, env}, stream);
            CHECK (mv.status == deny::ManyVerdict::Agree && mv.matched == 2 && mv.total == 2,
                   "F1 两处锚都与账一致 → Agree（2/2）");
        }

        // F2：一个锚都没给
        {
            const deny::ManyVerdict mv = deny::envelopeCheckMany ({}, stream);
            CHECK (mv.status == deny::ManyVerdict::None && mv.total == 0,
                   "F2 一个锚都没给 → None（不是坏账，是没旁证）");
        }

        // F3：三处同一份
        {
            const deny::ManyVerdict mv = deny::envelopeCheckMany ({env, env, env}, stream);
            CHECK (mv.status == deny::ManyVerdict::Agree && mv.matched == 3,
                   "F3 三处锚都与账一致 → Agree（3/3）");
        }

        // F4：两处对、一处不对（那份是另一条账的信封）—— 最可疑的情形
        {
            const deny::ManyVerdict mv = deny::envelopeCheckMany ({env, env2, env}, stream);
            CHECK (mv.status == deny::ManyVerdict::Partial && mv.matched == 2 && mv.total == 3,
                   "F4 两处对、一处不对 → Partial（2/3）");
            CHECK (mv.why.find ("锚之间自己不一致") != std::string::npos,
                   "F5 Partial 要说清「锚之间自己不一致」（不是账自己坏）");
            CHECK (!mv.firstBad.empty (), "F6 Partial 带上第一处不符的具体原因");
        }

        // F7：全都不对（账被改过，两份信封都说不是它）
        {
            const deny::ManyVerdict mv = deny::envelopeCheckMany ({env2, env2}, stream);
            CHECK (mv.status == deny::ManyVerdict::Disagree && mv.matched == 0,
                   "F7 每一处都对不上 → Disagree（账被改了）");
            CHECK (mv.why.find ("每一处锚都对不上账") != std::string::npos,
                   "F8 Disagree 的措辞要和 Partial 分得开");
        }

        // F9：顺序无关 —— 好的放前面、坏的放后面，结论不能变
        {
            const deny::ManyVerdict a = deny::envelopeCheckMany ({env, env2}, stream);
            const deny::ManyVerdict b = deny::envelopeCheckMany ({env2, env}, stream);
            CHECK (a.status == b.status && a.matched == b.matched,
                   "F9 锚的顺序不影响结论（1/2 两种排法一致）");
        }

        // F10：单个锚、对得上 → 退化成 M38 的 Agree
        {
            const deny::ManyVerdict mv = deny::envelopeCheckMany ({env}, stream);
            CHECK (mv.status == deny::ManyVerdict::Agree && mv.total == 1,
                   "F10 单个锚对得上 → Agree（1/1，M38 行为不变）");
        }

        // F11：空账 + 两份信封 → 都取不到末尾 → Disagree，而不是崩在空文本上
        {
            const deny::ManyVerdict mv = deny::envelopeCheckMany ({env, env}, "");
            CHECK (mv.status == deny::ManyVerdict::Disagree && mv.matched == 0,
                   "F11 空账 + 两处锚 → Disagree（不崩、不误判 Match）");
        }

        // F12：两处信封各不相同、账符合其中一份 —— 这就是「每处各写一次」的噪声，
        //      M39 的写法（同一份 Envelope 写多份）就是为了不让它发生
        {
            deny::Envelope env3 = env;
            env3.sec += 1;
            const deny::ManyVerdict mv = deny::envelopeCheckMany ({env, env3}, stream);
            CHECK (mv.status == deny::ManyVerdict::Agree,
                   "F12 秒不同但三项一致 → 仍算 Agree（秒不进比对）");
        }
    }

    std::printf ("通过 %d 项，失败 %d 项\n", gPass, gFail);
    return gFail == 0 ? 0 : 1;
}

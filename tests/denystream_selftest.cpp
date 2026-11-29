// ============================================================================
// denystream_selftest.cpp —— M36：流式越权账（DOIPSTREAM 1）
//
// 钉六件事：
//   ① 一条挡回一行、定长 69、序号 1,2,3… 连续；
//   ② **删掉中间任意一行都会被抓住**（空档是删不掉证据的）——这条比签名更狠，
//      因为签名只证明"这一行没被改"，序号缺格才证明"没有行被拿走"；
//   ③ 每一行自带 MAC：改任何一个字符都验不过；换密钥也验不过；
//   ④ 不给密钥 → 能读但标"未验证"（不是坏账，也不是可信，同 M35 三态）；
//   ⑤ **只有最后一行**允许不完整（进程死在写它的那一刻）：忽略它、说一声、不算坏账；
//      中间出现半行 = 判坏；
//   ⑥ 上界与形状：头行必须 DOIPSTREAM 1，空文件 / 头行缺失 / 档位越界一律判坏。
// ============================================================================
#include "DenyStream.h"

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

// 确定性密钥（第 i 字节 = i*7+seed），测试要能重跑出同一个 MAC。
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

// 造一段流：头行 + 若干条挡回（序号自动 1,2,3…）
static std::string makeStream (const auth::Secret &k, const std::vector<deny::StreamEntry> &es)
{
    std::string t = "DOIPSTREAM 1\n";
    for (std::size_t i = 0; i < es.size (); ++i)
        t += deny::streamLine (i + 1, es[i], k) + "\n";
    return t;
}

// M37：造一份"挡回 + 心跳 + 收尾"的完整账。序号三种行共用一套，所以 seq 一路累加。
static std::string makeFull (const auth::Secret &k, const std::vector<deny::StreamEntry> &es,
                             const std::vector<std::uint32_t> &beats, std::uint32_t zSec,
                             bool withZ = true)
{
    std::string  t = "DOIPSTREAM 1\n";
    std::size_t  seq = 0;
    for (const auto &e : es) t += deny::streamLine (++seq, e, k) + "\n";
    for (auto b : beats) t += deny::beatLine (++seq, b, k) + "\n";
    //   ★ 这里必须分开写：closeLine (++seq, zSec, seq, …) 是"同一变量在同一个表达式里
    //     既改又读"，求值顺序未定义 —— gcc 的 -Wsequence-point 会直接当错误（-Werror 下）。
    if (withZ) { ++seq; t += deny::closeLine (seq, zSec, seq, k) + "\n"; }
    return t;
}

// 把第 n 条（1 起）的第 col 个字符换掉。列号按整行 0 基算。
static std::string poke (const std::string &text, std::size_t lineNo, std::size_t col, char c)
{
    std::string t = text;
    std::size_t pos = 0;
    for (std::size_t i = 0; i < lineNo; ++i) pos = t.find ('\n', pos) + 1;   // 跳过前 lineNo 行（含头行）
    t[pos + col] = c;
    return t;
}

int main ()
{
    const ops::Tier R = ops::Tier::Read, W = ops::Tier::Write, F = ops::Tier::Flash;
    const auth::Secret k1 = makeKey (0x11);
    const auth::Secret k2 = makeKey (0x22);

    std::vector<deny::StreamEntry> es;
    es.push_back (mk (0x0E00, 0x22, 0xF1B0, F, R, deny::Reason::DidLevel, 100));
    es.push_back (mk (0x0E00, 0x22, 0xF1B0, F, R, deny::Reason::DidLevel, 103));
    es.push_back (mk (0x0E01, 0x2E, 0, W, R, deny::Reason::OpTier, 130));
    const std::string t = makeStream (k1, es);

    // ---- A 格式与往返（7 项）----
    {
        CHECK (t.rfind ("DOIPSTREAM 1", 0) == 0, "A1 头行是 DOIPSTREAM 1");

        // 每条整行 69 字符（含 MAC 32 位）
        std::size_t lineLen = 0;
        {
            std::size_t p = t.find ('\n') + 1;
            lineLen = t.find ('\n', p) - p;
        }
        CHECK (lineLen == deny::kLineS, "A2 一条正好 69 字符");
        CHECK (lineLen == deny::streamLine (1, es[0], k1).size (), "A3 写出来的行与常量一致");

        deny::StreamLedger L;
        std::string why;
        CHECK (deny::StreamLedger::parse (t, L, why, &k1), "A4 带对的密钥读回：通过");
        CHECK (L.size () == 3, "A5 读回 3 条（一条一行，没有聚合）");

        const deny::StreamEntry &e0 = L.entries ()[0];
        CHECK (e0.sa == 0x0E00 && e0.sid == 0x22 && e0.did == 0xF1B0 && e0.sec == 100 &&
               e0.need == F && e0.have == R && e0.why == deny::Reason::DidLevel,
               "A6 第 1 条字段逐个对得上");
        CHECK (L.verified (), "A7 标记为已验证");
    }

    // ---- B 序号（6 项）----
    {
        deny::StreamLedger L;
        std::string why;
        CHECK (t.find ("S 000001 ") != std::string::npos, "B1 第一条序号是 000001");
        CHECK (deny::StreamLedger::parse (t, L, why, &k1) && L.totalLines () == 3, "B2 序号 1–3 连续");

        // B3：删掉中间那行（第 2 条）→ 序号 1,3 → 缺格
        std::string t2 = t;
        {
            std::size_t p1 = t2.find ('\n') + 1;              // 第 1 条行首
            std::size_t e1 = t2.find ('\n', p1) + 1;          // 第 2 条行首
            std::size_t e2 = t2.find ('\n', e1) + 1;          // 第 3 条行首
            t2.erase (e1, e2 - e1);
        }
        deny::StreamLedger b3;
        std::string w3;
        CHECK (!deny::StreamLedger::parse (t2, b3, w3, &k1) && w3.find ("缺了行") != std::string::npos,
               "B3 删掉中间一行 → 判坏，报「缺了行」");

        // B4：把两条调换顺序（序号 2 在前）→ 序号不等于行号
        std::string t4 = t;
        {
            std::size_t p1 = t4.find ('\n') + 1;
            std::size_t e1 = t4.find ('\n', p1) + 1;
            std::size_t e2 = t4.find ('\n', e1) + 1;
            const std::string l2 = t4.substr (p1, e1 - p1);   // 第 1 条
            const std::string l3 = t4.substr (e1, e2 - e1);   // 第 2 条
            t4.replace (p1, e1 - p1, l3);
            t4.replace (e1, e2 - e1, l2);
        }
        deny::StreamLedger b4;
        std::string w4;
        CHECK (!deny::StreamLedger::parse (t4, b4, w4, &k1), "B4 调换两行顺序 → 判坏");

        // B5：删掉第一行 → 从 2 开始
        std::string t5 = t;
        {
            std::size_t p1 = t5.find ('\n') + 1;
            std::size_t e1 = t5.find ('\n', p1) + 1;
            t5.erase (p1, e1 - p1);
        }
        deny::StreamLedger b5;
        std::string w5;
        CHECK (!deny::StreamLedger::parse (t5, b5, w5, &k1), "B5 删掉第一条（序号从 2 起）→ 判坏");

        // B6：把第一条粘两遍 → 序号 1,1,2,3 → 重复
        std::string t6 = t;
        {
            std::size_t p1 = t6.find ('\n') + 1;
            std::size_t e1 = t6.find ('\n', p1) + 1;
            t6.insert (e1, t6.substr (p1, e1 - p1));
        }
        deny::StreamLedger b6;
        std::string w6;
        CHECK (!deny::StreamLedger::parse (t6, b6, w6, &k1), "B6 复制一条（序号重复）→ 判坏");
    }

    // ---- C 每行 MAC（5 项）----
    {
        // C1：改 SA 的一位（第 1 条，列 9 = SA 首字符）
        std::string c1 = poke (t, 1, 9, '1');
        deny::StreamLedger L1;
        std::string w1;
        CHECK (!deny::StreamLedger::parse (c1, L1, w1, &k1) && w1.find ("MAC 不符") != std::string::npos,
               "C1 改 SA 一位 → 判坏，报「MAC 不符」");

        // C2：改秒的一位（第 3 条，列 35 = 秒末字符）
        std::string c2 = poke (t, 3, 35, '5');
        deny::StreamLedger L2;
        std::string w2;
        CHECK (!deny::StreamLedger::parse (c2, L2, w2, &k1), "C2 改秒一位 → 判坏");

        // C3：换一把密钥
        deny::StreamLedger L3;
        std::string w3;
        CHECK (!deny::StreamLedger::parse (t, L3, w3, &k2), "C3 换一把密钥 → 判坏");

        // C4：不给密钥 → 能读，但标未验证
        deny::StreamLedger L4;
        std::string w4;
        CHECK (deny::StreamLedger::parse (t, L4, w4, nullptr) && !L4.verified (),
               "C4 不给密钥 → 能读但不标已验证");
        CHECK (L4.size () == 3, "C5 不给密钥也读得出 3 条");
    }

    // ---- D 半行（4 项）----
    {
        // D1：最后一行截断（砍掉 MAC 的后半截 + 换行）
        std::string d1 = t.substr (0, t.size () - 20);
        deny::StreamLedger L1;
        std::string w1;
        CHECK (deny::StreamLedger::parse (d1, L1, w1, &k1), "D1 最后一行半截 → 不算坏账（能读）");
        CHECK (L1.tailPartial () == 1, "D2 并报出「尾部有 1 行没写完」");
        CHECK (L1.size () == 2, "D3 半截那行被忽略，只算前 2 条");

        // D4：中间一行半截 → 判坏
        std::string d4 = t;
        {
            std::size_t p2 = d4.find ('\n') + 1;                    // 第 1 条行首
            p2 = d4.find ('\n', p2) + 1;                            // 第 2 条行首
            const std::size_t e2 = d4.find ('\n', p2);               // 第 2 条行尾
            d4.erase (e2 - 3, 3);                                    // 把第 2 条砍掉 3 个字符（仍是 66 字符）
        }
        deny::StreamLedger L4;
        std::string w4;
        CHECK (!deny::StreamLedger::parse (d4, L4, w4, &k1), "D4 中间一行半截 → 判坏（只有最后一行能半截）");
    }

    // ---- E 头行与空（3 项）----
    {
        std::string e1 = t;
        e1.replace (0, 12, "DOIPSTREAM 2");
        deny::StreamLedger L1;
        std::string w1;
        CHECK (!deny::StreamLedger::parse (e1, L1, w1), "E1 头行不是 DOIPSTREAM 1 → 判坏");

        std::string e2 = t;
        e2.erase (0, 13);   // 去掉头行
        deny::StreamLedger L2;
        std::string w2;
        CHECK (!deny::StreamLedger::parse (e2, L2, w2), "E2 没有头行（第一行就是 S 行）→ 判坏");

        deny::StreamLedger L3;
        std::string w3;
        CHECK (!deny::StreamLedger::parse ("", L3, w3), "E3 空文件 → 判坏");
    }

    // ---- F 边界（4 项）----
    {
        // F1：只有头行 = 0 条，合法（"这一趟一次都没挡"）
        deny::StreamLedger L1;
        std::string w1;
        CHECK (deny::StreamLedger::parse ("DOIPSTREAM 1\n", L1, w1, &k1) && L1.size () == 0,
               "F1 只有头行 → 0 条，合法");

        // F2：sec = 0 合法
        std::vector<deny::StreamEntry> one;
        one.push_back (mk (0x0E00, 0x22, 0xF1B0, F, R, deny::Reason::DidLevel, 0));
        deny::StreamLedger L2;
        std::string w2;
        CHECK (deny::StreamLedger::parse (makeStream (k1, one), L2, w2, &k1) && L2.entries ()[0].sec == 0,
               "F2 秒 = 0 合法（第 0 秒发生的挡回）");

        // F3：档位越界（need 位改成 '4'，列 22）
        deny::StreamLedger L3;
        std::string w3;
        CHECK (!deny::StreamLedger::parse (poke (t, 1, 22, '4'), L3, w3, &k1),
               "F3 need 写成 4（越界）→ 判坏");

        // F4：原因越界（why 位改成 '3'，列 26）
        deny::StreamLedger L4;
        std::string w4;
        CHECK (!deny::StreamLedger::parse (poke (t, 1, 26, '3'), L4, w4, &k1),
               "F4 why 写成 3（越界）→ 判坏");
    }

    // ---- G 序号要撑过 10（4 项）----
    //   ★ 这一组是 M37 抓出来的真 bug 的钉子：M36 写出十进制 seq、读回却用 parseHex。
    //     前 9 条两种进制同形，第 10 条起 10 会被读成 16 —— 样本不到 10 条就永远看不见。
    {
        std::vector<deny::StreamEntry> many;
        for (int i = 0; i < 12; ++i)
            many.push_back (mk (0x0E00, 0x22, 0xF1B0, F, R, deny::Reason::DidLevel,
                                static_cast<std::uint32_t> (100 + i)));
        const std::string t12 = makeStream (k1, many);

        deny::StreamLedger L1;
        std::string w1;
        CHECK (deny::StreamLedger::parse (t12, L1, w1, &k1) && L1.size () == 12 && L1.totalLines () == 12,
               "G1 12 条读回：12 条，序号 1–12 连续（撑过 10 这一步）");
        CHECK (t12.find ("S 000010 ") != std::string::npos, "G2 第 10 条的序号写成十进制 000010");
        CHECK (deny::dec6 (10) == "000010", "G3 dec6(10) 是 000010（不是 00000A）");

        // G4：把第 10 条的序号手改成十六进制写法 00000A → 必须被抓（"10 不是 16"）
        std::string g4 = t12;
        {
            const std::size_t p = g4.find ("S 000010 ");
            g4[p + 7] = 'A';   // 第 10 条 seq 的末位:0 → A（得到 00001A = 26，读不回 10）
        }
        deny::StreamLedger L4;
        std::string w4;
        CHECK (!deny::StreamLedger::parse (g4, L4, w4, &k1) && w4.find ("十进制") != std::string::npos,
               "G4 序号写成 00000A → 判坏，报「不是 6 位十进制」");
    }

    // ---- H 收尾行 Z（7 项）----
    {
        const std::string full = makeFull (k1, es, {4, 8}, 16);
        deny::StreamLedger L1;
        std::string w1;
        CHECK (deny::StreamLedger::parse (full, L1, w1, &k1) && L1.closed (),
               "H1 有合法的 Z 行 → closed()（这是「账完整」的唯一凭证）");
        CHECK (L1.totalLines () == 6, "H2 总行数 6 = 3 条挡回 + 2 条心跳 + 1 条收尾");

        // H3：删掉 Z → 能读，但不 closed（只能当片段）
        std::string h3 = makeFull (k1, es, {4, 8}, 16, false);
        deny::StreamLedger L3;
        std::string w3;
        CHECK (deny::StreamLedger::parse (h3, L3, w3, &k1) && !L3.closed (),
               "H3 没有 Z → 能读，但报「未正常收尾」（不是坏账，只是片段）");
        CHECK (L3.totalLines () == 5, "H4 没有 Z 时总行数 5");

        // H5：Z 说的总行数与实际不符（7 vs 6）—— 这是"拿密钥删了行又重签收尾"的样子，
        //     所以 MAC 必须是好的：直接手造一条 total 错的 Z，而不是改字符（改字符只会撞上 MAC）。
        {
            const std::string h5 =
                makeFull (k1, es, {4, 8}, 16, false) + deny::closeLine (6, 16, 7, k1) + "\n";
            deny::StreamLedger L5;
            std::string w5;
            CHECK (!deny::StreamLedger::parse (h5, L5, w5, &k1) && w5.find ("被删了") != std::string::npos,
                   "H5 Z 的总行数被改成 7（实际 6，MAC 仍是好的）→ 判坏，报「中间有行被删了」");
        }

        // H6：Z 后面再塞一条 → 收尾之后不该再有记录
        {
            std::string h6 = full;
            h6 += deny::beatLine (7, 20, k1) + "\n";
            deny::StreamLedger L6;
            std::string w6;
            CHECK (!deny::StreamLedger::parse (h6, L6, w6, &k1) && w6.find ("收尾之后") != std::string::npos,
                   "H6 Z 不是最后一行 → 判坏，报「收尾之后不该再有记录」");
        }

        // H7：改 Z 行的字符（MAC 不符）
        {
            std::string h7 = poke (full, 6, 20, '9');   // 第 6 行 = Z，列 20 = total 部
            deny::StreamLedger L7;
            std::string w7;
            CHECK (!deny::StreamLedger::parse (h7, L7, w7, &k1) && w7.find ("MAC 不符") != std::string::npos,
                   "H7 改 Z 行一位 → 判坏，报「MAC 不符」");
        }
    }

    // ---- I 心跳行 H（7 项）----
    {
        const std::string full = makeFull (k1, es, {4, 8}, 16);
        deny::StreamLedger L1;
        std::string w1;
        CHECK (deny::StreamLedger::parse (full, L1, w1, &k1) && L1.heartbeats () == 2,
               "I1 两条心跳读回 heartbeats() == 2");
        CHECK (deny::beatLine (4, 4, k1).size () == deny::kLineH, "I2 心跳行正好 50 字符");
        CHECK (deny::closeLine (6, 16, 6, k1).size () == deny::kLineZ, "I3 收尾行正好 57 字符");

        // I4：心跳与收尾之间的间隔也要算进"最大间隔"（H@8 → Z@16 = 8 秒）
        CHECK (L1.maxBeatGap () == 8 && L1.gapFromSec () == 8 && L1.gapToSec () == 16,
               "I4 最大心跳间隔 8 秒（第 8 秒 → 第 16 秒）");

        // I5：删掉中间一条心跳 → 序号断 → 判坏
        {
            std::string i5 = makeFull (k1, es, {4, 8}, 16);
            const std::size_t hp = i5.find ("\nH ");
            const std::size_t he = i5.find ('\n', hp + 1) + 1;
            i5.erase (hp + 1, he - hp - 1);
            deny::StreamLedger L5;
            std::string w5;
            CHECK (!deny::StreamLedger::parse (i5, L5, w5, &k1), "I5 删掉一条心跳 → 序号留空档 → 判坏");
        }

        // I6：改心跳的秒 → MAC 不符
        {
            std::string i6 = poke (full, 5, 15, 'A');   // 第 5 行 = 第 2 条心跳，列 15 = 秒部
            deny::StreamLedger L6;
            std::string w6;
            CHECK (!deny::StreamLedger::parse (i6, L6, w6, &k1) && w6.find ("MAC 不符") != std::string::npos,
                   "I6 改心跳的秒一位 → 判坏，报「MAC 不符」");
        }

        // I7：只有心跳、一次都没挡回 —— 合法（"这一趟在跑，但没人撞墙"）
        {
            const std::string beatsOnly = makeFull (k1, {}, {2, 4}, 6);
            deny::StreamLedger L7;
            std::string w7;
            CHECK (deny::StreamLedger::parse (beatsOnly, L7, w7, &k1) && L7.size () == 0 &&
                   L7.heartbeats () == 2 && L7.closed (),
                   "I7 只有心跳 + 收尾、0 条挡回 → 合法（这是「在跑但没人撞墙」）");
        }
    }

    std::printf ("通过 %d 项，失败 %d 项\n", gPass, gFail);
    return gFail == 0 ? 0 : 1;
}

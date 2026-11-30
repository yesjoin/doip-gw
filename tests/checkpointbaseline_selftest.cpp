// ============================================================================
// checkpointbaseline_selftest.cpp —— M41：巡检基线（便条）的自测
//
// 这个文件只验"便条"本身的三件事：
//   1) 写出去再读回来，数字一模一样（格式往返）；
//   2) 被手滑改过 / 半截，SUM 能抓住（防坏盘，不防人）；
//   3) 对比只报变化、无变化就闭嘴（不替人判断）。
// ============================================================================
#include <cstdio>
#include <string>
#include <vector>
#include "CheckpointBaseline.h"

using namespace doip;

static int g_pass = 0;
static int g_fail = 0;

static void check (bool ok, const std::string &what)
{
    if (ok)
    {
        ++g_pass;
        std::printf ("[PASS] %s\n", what.c_str ());
    }
    else
    {
        ++g_fail;
        std::printf ("[FAIL] %s\n", what.c_str ());
    }
}

// 造一个"典型"快照：三层都通过，数字各不同，用来测错位。
static audit::Snapshot make ()
{
    audit::Snapshot s;
    s.sec           = 4242;
    s.ledgerState   = 0;
    s.streamState   = 1;
    s.envState      = 2;
    s.ledgerRecords = 7;
    s.ledgerHits    = 412;
    s.streamLines   = 63;
    s.streamHits    = 41;
    s.beats         = 21;
    s.anchors       = 2;
    return s;
}

// 把某一行里的某个字符换掉（用来伪造"被手滑改过"）
static std::string poke (const std::string &text, int lineNo, std::size_t col, char c)
{
    std::string        t = text;
    std::size_t        p = 0;
    for (int i = 0; i < lineNo; ++i)
    {
        p = t.find ('\n', p);
        if (p == std::string::npos) return t;
        ++p;
    }
    if (p + col < t.size ()) t[p + col] = c;
    return t;
}

int main ()
{
    // ---- A 组：格式往返 ----
    {
        const audit::Snapshot s = make ();
        const std::string     t = audit::snapshotText (s);
        // 三行、末行 SUM
        check (t.rfind ("CHECKPOINT 1\n", 0) == 0, "A1 首行是 CHECKPOINT 1");
        check (t.find ("\nSUM ") != std::string::npos, "A2 末行有 SUM");
        int nl = 0;
        for (char c : t) if (c == '\n') ++nl;
        check (nl == 3, "A3 正好三行（版本 + C + SUM）");

        audit::Snapshot  back;
        std::string      why;
        check (audit::snapshotParse (t, back, why), "A4 写出去能读回来");
        check (back.sec == s.sec && back.ledgerState == s.ledgerState &&
                   back.streamState == s.streamState && back.envState == s.envState,
               "A5 秒与三层状态原样回来");
        check (back.ledgerRecords == 7 && back.ledgerHits == 412, "A6 越权账条数/次数不错位");
        check (back.streamLines == 63 && back.streamHits == 41 && back.beats == 21,
               "A7 流式账三数不错位");
        check (back.anchors == 2, "A8 锚数不错位（第 8 段）");
    }

    // ---- B 组：SUM 防手滑 ----
    {
        const std::string t = audit::snapshotText (make ());
        audit::Snapshot   s;
        std::string       why;

        // 改一个数字（同一行内），SUM 必须报
        const std::string bad1 = poke (t, 1, 20, '9');
        check (bad1 != t, "B1 确实改到了 C 行里的一个数字");
        check (!audit::snapshotParse (bad1, s, why), "B2 改 C 行数字会被 SUM 抓住");
        check (why.find ("SUM") != std::string::npos, "B3 抓到时说清是 SUM 对不上");

        // 只留前两行（写到一半掉电）
        std::string half = t.substr (0, t.find ("SUM "));
        check (!audit::snapshotParse (half, s, why), "B4 半截文件（没有 SUM 行）读不出来");

        // 版本行被改
        std::string bad2 = t;
        bad2[10]         = '2';
        check (!audit::snapshotParse (bad2, s, why), "B5 版本行改成 CHECKPOINT 2 就不认");

        // 完全不相关的文件
        check (!audit::snapshotParse ("hello\nworld\n", s, why), "B6 随便一个文本读不出来");
    }

    // ---- C 组：parse 严格 ----
    {
        const std::string t = audit::snapshotText (make ());
        audit::Snapshot   s;
        std::string       why;

        // 少一段：把最后一个空格段（锚）删掉 —— SUM 会先报，所以这里重新算 SUM 再喂进去
        std::string body = "CHECKPOINT 1\nC 00004242 012 0007 00000412 000063 000041 000021\n";
        std::string text = body + "SUM " + Sha256::hex (Sha256::ofText (body)).substr (0, 16) + "\n";
        check (!audit::snapshotParse (text, s, why), "C1 C 行少一段（7 段）不认");
        check (why.find ("8 段") != std::string::npos, "C2 报错里说清要 8 段");

        // 状态位不是 3 个字符
        body = "CHECKPOINT 1\nC 00004242 01 0007 00000412 000063 000041 000021 02\n";
        text = body + "SUM " + Sha256::hex (Sha256::ofText (body)).substr (0, 16) + "\n";
        check (!audit::snapshotParse (text, s, why), "C3 状态位不是 3 个字符不认");

        // 数字里混进字母
        body = "CHECKPOINT 1\nC 0000424x 012 0007 00000412 000063 000041 000021 02\n";
        text = body + "SUM " + Sha256::hex (Sha256::ofText (body)).substr (0, 16) + "\n";
        check (!audit::snapshotParse (text, s, why), "C4 数字里混字母不认");
        check (why.find ("十进制") != std::string::npos, "C5 报错里说清是十进制的问题");

        // 第二行不是 C 开头（版本对了、SUM 也对）
        body = "CHECKPOINT 1\nD 00004242 012 0007 00000412 000063 000041 000021 02\n";
        text = body + "SUM " + Sha256::hex (Sha256::ofText (body)).substr (0, 16) + "\n";
        check (!audit::snapshotParse (text, s, why), "C6 第二行不是 C 开头不认");
    }

    // ---- D 组：describeChanges（对比只报变化） ----
    {
        const audit::Snapshot a = make ();
        check (audit::describeChanges (a, a).empty (), "D1 一模一样 → 什么都不说");

        audit::Snapshot b = a;
        b.ledgerHits += 375;   // 412 → 787
        std::vector<std::string> ch = audit::describeChanges (a, b);
        check (ch.size () == 1, "D2 只改一个数字 → 只出一条");
        check (ch.size () == 1 && ch[0].find ("412 → 787") != std::string::npos,
               "D3 变化写成「旧 → 新」");
        check (ch.size () == 1 && ch[0].find ("多了 375") != std::string::npos,
               "D4 还写了「多了 N」");

        audit::Snapshot c = a;
        c.streamHits -= 10;    // 41 → 31
        ch = audit::describeChanges (a, c);
        check (ch.size () == 1 && ch[0].find ("少了 10") != std::string::npos,
               "D5 变少写「少了 N」");

        audit::Snapshot d = a;
        d.ledgerState     = 2;
        d.envState        = 3;
        ch = audit::describeChanges (a, d);
        check (ch.size () == 2, "D6 两层状态变了 → 两条");
        check (ch.size () == 2 && ch[0].find ("越权账 从「通过」变成「不通过」") != std::string::npos,
               "D7 状态变化用人话（通过 → 不通过）");
        check (ch.size () == 2 && ch[1].find ("未提供") != std::string::npos,
               "D8 「未提供」这个词也在（不是「通过」）");

        // 关键的一条：涨了也**不**说"变坏"
        audit::Snapshot e = a;
        e.streamHits += 1000;
        ch = audit::describeChanges (a, e);
        bool badWord = false;
        for (const std::string &l : ch)
            if (l.find ("变坏") != std::string::npos || l.find ("变好") != std::string::npos ||
                l.find ("异常") != std::string::npos || l.find ("正常") != std::string::npos)
                badWord = true;
        check (!badWord, "D9 对比行里没有「变好/变坏/异常/正常」这类评语");
    }

    // ---- E 组：状态位边界 ----
    {
        check (audit::stateDigit (3) == '3' && audit::digitState ('3') == 3,
               "E1 「未提供」在 0..3 里能往返");
        check (audit::digitState ('9') == 3, "E2 非法状态字符读成「未提供」（不猜成通过）");
        // 默认构造就是"三层都没提供"，直接写出再读回应当一样
        audit::Snapshot s0;
        audit::Snapshot s1;
        std::string      why;
        check (audit::snapshotParse (audit::snapshotText (s0), s1, why) &&
                   s1.ledgerState == 3 && s1.streamState == 3 && s1.envState == 3,
               "E3 全新快照（三层未提供）写出读回仍是未提供");
    }

    std::printf ("通过 %d 项，失败 %d 项\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

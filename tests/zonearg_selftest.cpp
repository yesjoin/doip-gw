// ============================================================================
// zonearg_selftest.cpp —— M57：人在异地打开一份老历史，能不能把话说清
//
// 两件事：
//   · --tz 的写法不模糊：带符号是小时，不带符号是秒；看不懂就报错，不猜
//   · 报告里那句解释要分来源说：头行说的 / 人给的 / 谁也没说
//
// 分四组，共 24 项。
// ============================================================================
#include <cstdio>
#include <string>
#include "LocalZone.h"

static int g_pass = 0;
static int g_fail = 0;

static void ck (bool ok, const std::string &what)
{
    if (ok) { ++g_pass; std::printf ("[ok ] %s\n", what.c_str ()); }
    else { ++g_fail; std::printf ("[FAIL] %s\n", what.c_str ()); }
}
static void ckEqI (long want, long got, const std::string &what)
{
    if (want == got) ck (true, what);
    else ck (false, what + "（期望 " + std::to_string (want) + "，实到 " + std::to_string (got) +
                        "）");
}

// 解析一条，成不成功 + 得到的秒
static long parseOf (const std::string &arg, bool &ok)
{
    int         off = 0;
    std::string why;
    ok = zone::parseTzArg (arg, off, why);
    return ok ? off : 0;
}

int main ()
{
    // ---- A 小时写法（6 项）----
    {
        bool ok = false;
        ckEqI (8 * 3600, parseOf ("+8", ok), "A1 +8 = 东八区 28800 秒");
        ck (ok, "A2 +8 认得");
        ckEqI (-5 * 3600, parseOf ("-5", ok), "A3 -5 = 西五区");
        ckEqI (5 * 3600 + 30 * 60, parseOf ("+5:30", ok), "A4 +5:30 分钟算进去（19800）");
        ckEqI (-(3 * 3600 + 30 * 60), parseOf ("-3:30", ok), "A5 负的半点也对");
        ckEqI (0, parseOf ("+0", ok), "A6 +0 就是 UTC，合法");
    }

    // ---- B 秒写法（4 项）----
    {
        bool ok = false;
        ckEqI (28800, parseOf ("28800", ok), "B1 纯数字是秒");
        ck (ok, "B2 28800 认得");
        ckEqI (0, parseOf ("0", ok), "B3 0 秒 = UTC，且「给了」和「没给」分得开");
        ckEqI (19800, parseOf ("19800", ok), "B4 半点时区的秒数照收");
    }

    // ---- C 看不懂就拒（8 项）----
    {
        bool ok = true;
        (void) parseOf ("8", ok);
        ck (!ok, "C1 「8」不当 8 小时 —— 不带符号是秒，8 秒不像时区，拒");
        (void) parseOf ("", ok);
        ck (!ok, "C2 空值拒");
        (void) parseOf ("+", ok);
        ck (!ok, "C3 只有一个加号拒");
        (void) parseOf ("+15", ok);
        ck (!ok, "C4 +15 超过现实时区上限（UTC+14），拒");
        (void) parseOf ("+5:75", ok);
        ck (!ok, "C5 分钟 75 不存在，拒");
        (void) parseOf ("+abc", ok);
        ck (!ok, "C6 字母拒");
        (void) parseOf ("5:30", ok);
        ck (!ok, "C7 不带符号却带冒号，拒（规则只有两条，不能有第三种）");
        (void) parseOf ("-18000", ok);
        ck (!ok, "C8 「-18000」会被当 −18000 小时 —— 拒，让人写 -5");
    }

    // ---- D 报告里那句解释（6 项）----
    {
        // 头行说的，跟本机一样 → 不出声
        const std::string a = zone::zoneReadLine (8 * 3600, 0, true, 8 * 3600, true, 8 * 3600);
        ck (a.empty (), "D1 头行说的与本机一致 → 不出声（抬头那句已经说明白了）");

        // 头行说的，跟本机不同 → M56 那句
        const std::string b = zone::zoneReadLine (8 * 3600, 0, true, 8 * 3600, true, 0);
        ck (b.find ("两边时区不同") != std::string::npos && b.find ("仍按 UTC+8 解释") !=
                std::string::npos,
            "D2 头行说的与本机不同 → 说清两边不一样、按哪个解释（M59 起不说「改过时区」）");

        // 人给的，老文件没记 → 一定要出声
        const std::string c = zone::zoneReadLine (-5 * 3600, 1, false, 0, true, 8 * 3600);
        ck (c.find ("没记时区") != std::string::npos && c.find ("UTC-5") != std::string::npos,
            "D3 人给的 + 老文件没记 → 明说「按你给的 UTC-5 读」");

        // 人给的，与头行一致
        const std::string d = zone::zoneReadLine (0, 1, true, 0, true, 0);
        ck (d.find ("一致") != std::string::npos, "D4 人给的与头行一致 → 说「一致」（让人放心）");

        // 人给的，与头行不一致 → 冲突摆在明面上，按人给的读
        const std::string e = zone::zoneReadLine (0, 1, true, 8 * 3600, true, 8 * 3600);
        ck (e.find ("UTC+0") != std::string::npos && e.find ("UTC+8") != std::string::npos &&
                e.find ("按你给的读") != std::string::npos,
            "D5 人给的与头行冲突 → 两边都点出来，明说按人给的读");

        // 谁也没说 → 不出声
        ck (zone::zoneReadLine (8 * 3600, 2, false, 0, true, 8 * 3600).empty (),
            "D6 谁也没说 → 不出声（按本机就是默认）");
    }

    std::printf ("\n通过 %d 项，失败 %d 项\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

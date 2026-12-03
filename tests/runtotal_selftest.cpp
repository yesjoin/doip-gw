// ============================================================================
// runtotal_selftest.cpp —— M67：滚出去多少还数得回来
//
// 这一套测的是「头行那个后缀」的两件小事：读得出来、写得回去。
// 它错的时候不会崩 —— 只会让报告里的「一共几次」安静地算少一截，
// 而少算的那一截正是最想知道的「更早的时候」。
//
// 四组：A 读 / B 写 / C 一共 / D 边角，共 19 项。
// ============================================================================
#include <cstdio>

#include "RunTotal.h"

namespace rt = doip::runtotal;

static int g_pass = 0;
static int g_fail = 0;

#define ck(cond, what)                                                                    \
    do {                                                                                  \
        if (cond) { ++g_pass; std::printf ("[ok ] %s\n", what); }                          \
        else { ++g_fail; std::printf ("[FAIL] %s\n", what); }                              \
    } while (0)

int main ()
{
    std::printf ("== A 读 ==\n");
    {
        std::size_t n = 0;
        ck (rt::readTag ("DOIPRUNS 3 TZ=28800 DROPPED=12", n) && n == 12,
            "A1 正常的 DROPPED= 读得出 12");
    }
    {
        std::size_t n = 0;
        ck (!rt::readTag ("DOIPRUNS 3 TZ=28800", n), "A2 ★ 没有这个字段 → 说没有，不返回 0");
    }
    {
        std::size_t n = 0;
        ck (!rt::readTag ("DOIPRUNS 3 XDROPPED=9", n), "A3 只认独立字段，XDROPPED= 不算");
    }
    {
        std::size_t n = 0;
        ck (!rt::readTag ("DOIPRUNS 3 DROPPED=abc", n), "A4 不是十进制 → 不认");
    }

    std::printf ("== B 写 ==\n");
    {
        ck (rt::withTag ("DOIPRUNS 3 TZ=28800", 7) == "DOIPRUNS 3 TZ=28800 DROPPED=7",
            "B1 没有就追加在末尾");
    }
    {
        ck (rt::withTag ("DOIPRUNS 3 TZ=28800 DROPPED=7", 9) == "DOIPRUNS 3 TZ=28800 DROPPED=9",
            "B2 ★ 有就换掉，不会长出第二个 DROPPED");
    }
    {
        ck (rt::withTag ("DOIPRUNS 3", 0) == "DOIPRUNS 3 DROPPED=0",
            "B3 写 0 也是写（0 和「没记」不是一回事）");
    }
    {
        const std::string s = rt::withTag ("DOIPRUNS 2 TZ=28800 M=11112222", 3);
        ck (s == "DOIPRUNS 2 TZ=28800 M=11112222 DROPPED=3",
            "B4 ★ 别的字段一个字不动（TZ= 和 M= 谁写的谁负责）");
    }
    {
        std::size_t n = 0;
        ck (rt::readTag (rt::withTag ("DOIPRUNS 3 TZ=28800 DROPPED=41", 42), n) && n == 42,
            "B5 写完再读回来对得上");
    }

    std::printf ("== C 一共 ==\n");
    {
        ck (rt::grand (30, 120) == 150, "C1 链上 30 + 滚出去 120 = 150");
        ck (rt::grand (10, 0) == 10, "C2 没滚出去过 → 链上就是全部");
        ck (rt::grand (0, 0) == 0, "C3 都空 → 0");
    }

    std::printf ("== D 边角 ==\n");
    {
        std::size_t n = 0;
        ck (!rt::parseCount ("", n), "D1 空串不是数字");
    }
    {
        std::size_t n = 0;
        ck (!rt::parseCount ("-3", n), "D2 不认负号");
    }
    {
        std::size_t n = 0;
        ck (!rt::parseCount ("+3", n), "D3 不认正号");
    }
    {
        std::size_t n = 0;
        ck (rt::parseCount ("100000000", n) && n == 100000000, "D4 上限本身算合法");
        ck (!rt::parseCount ("100000001", n), "D5 过一亿就拒（那只能是文件坏了）");
    }
    {
        ck (rt::withTag ("", 5) == "DROPPED=5", "D6 空头行也能写（不崩）");
        std::size_t n = 0;
        ck (rt::readTag ("  DOIPRUNS 3  DROPPED=8  ", n) && n == 8,
            "D7 多空格 / 首尾空格都不影响");
    }

    std::printf ("\n通过 %d 项，失败 %d 项\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

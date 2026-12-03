// ============================================================================
// runrotate_selftest.cpp —— M66：滚不滚、从第几行留
//
// 这一套只测那条算术：阈值、切点、边角。
// 它错的时候不会崩 —— 只会让主文件越滚越小（或者永远滚不动），
// 而「连续几次」在两边都还看得像对的。
//
// 五组：A 不归档 / B 没满 / C 满了滚一半 / D 极端 / E 命名，共 17 项。
// ============================================================================
#include <cstdio>
#include <cstring>

#include "RunRotate.h"

namespace rr = doip::runrotate;

static int g_pass = 0;
static int g_fail = 0;

#define ck(cond, what)                                                                    \
    do {                                                                                  \
        if (cond) { ++g_pass; std::printf ("[ok ] %s\n", what); }                          \
        else { ++g_fail; std::printf ("[FAIL] %s\n", what); }                              \
    } while (0)

int main ()
{
    std::printf ("== A 说了不归档 ==\n");
    {
        const rr::Cut c = rr::decide (100000, 0);
        ck (!c.rotate, "A1 keep=0 → 一行都不滚（有人就是想要只增不减的文件）");
        ck (c.drop == 0 && c.keepFrom == 0, "A2 切点也别乱指");
    }

    std::printf ("== B 还没满 ==\n");
    {
        const rr::Cut c = rr::decide (10, 500);
        ck (!c.rotate, "B1 10 条、上限 500 → 不动");
    }
    {
        const rr::Cut c = rr::decide (500, 500);
        ck (!c.rotate, "B2 ★ 正好等于上限也不动（不是「>= 就滚」）");
    }
    {
        ck (!rr::decide (0, 500).rotate, "B3 空文件不动");
    }

    std::printf ("== C 满了：滚一半 ==\n");
    {
        const rr::Cut c = rr::decide (501, 500);
        ck (c.rotate, "C1 501 > 500 → 滚");
        ck (c.keepFrom == 251, "C2 ★ 留最近 250 条，前 251 条挪走");
        ck (c.drop == c.keepFrom, "C3 挪走的就是切点之前那些");
    }
    {
        const rr::Cut c = rr::decide (4000, 1000);
        ck (c.rotate && c.keepFrom == 3500, "C4 4000 条、上限 1000 → 挪 3500、留 500");
    }
    {
        // 滚完主文件一定不超上限
        const rr::Cut c = rr::decide (501, 500);
        ck (501 - c.keepFrom <= 500, "C5 ★ 滚完主文件不超过上限（滚一半的意义）");
    }

    std::printf ("== D 极端 ==\n");
    {
        const rr::Cut c = rr::decide (5, 1);
        ck (c.rotate && c.keepFrom == 4, "D1 keep=1 → 留 1 条（keep/2 会算成 0，要兜住）");
    }
    {
        const rr::Cut c = rr::decide (3, 2);
        ck (c.rotate && c.keepFrom == 2, "D2 keep=2 → 留 1 条");
    }
    {
        const rr::Cut c = rr::decide (2, 1);
        ck (c.rotate && c.drop == 1, "D3 只多一条也得挪得动");
    }
    {
        const rr::Cut c = rr::decide (1000000, 2);
        ck (c.rotate && (1000000 - c.keepFrom) == 1, "D4 一百万条对 keep=2 也只留 1 条");
    }

    std::printf ("== E 归档文件叫什么 ==\n");
    {
        ck (rr::archivePath ("/x/runs.txt", 1) == "/x/runs.txt.1", "E1 第一级是 <runs>.1");
        ck (rr::archivePath ("/x/runs.txt", 3) == "/x/runs.txt.3", "E2 越旧数字越大");
        ck (std::strcmp (rr::archivePath ("r", 0).c_str (), "r.0") == 0, "E3 命名是机械的，不猜");
    }

    std::printf ("\n通过 %d 项，失败 %d 项\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

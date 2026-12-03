// ============================================================================
// rundup_selftest.cpp —— M65：历史序号的三件事，别糊成一件
//
// 三种病：缺号（真少了）/ 重号（多了、抢过）/ 回退（乱了）。
// 这一套测的不是「读文件」，是那条分开判的线 —— 它错的时候不会崩，
// 只会让人拿着「有人删过行」去翻一个根本没被删的地方。
//
// 五组：A 整齐 / B 缺号 / C 重号 / D 回退 / E 混合与边角，共 22 项。
// ============================================================================
#include <cstdio>
#include <cstring>

#include "RunDup.h"

namespace rd = doip::rundup;

static int g_pass = 0;
static int g_fail = 0;

#define ck(cond, what)                                                                    \
    do {                                                                                  \
        if (cond) { ++g_pass; std::printf ("[ok ] %s\n", what); }                          \
        else { ++g_fail; std::printf ("[FAIL] %s\n", what); }                              \
    } while (0)

static rd::Report scanOf (const std::vector<std::uint32_t> &s) { return rd::scan (s); }

int main ()
{
    std::printf ("== A 整齐的 ==\n");
    {
        const rd::Report r = scanOf ({1, 2, 3, 4});
        ck (!r.any (), "A1 1,2,3,4 → 一件事都没有");
        ck (r.seqTrust () && r.rowsTrust (), "A2 序号可信、行数也可信");
    }
    {
        ck (!scanOf ({}).any (), "A3 空历史不算错");
        ck (!scanOf ({7}).any (), "A4 只有一条，没得比");
    }

    std::printf ("== B 缺号（真少了）==\n");
    {
        const rd::Report r = scanOf ({1, 2, 4, 5});
        ck (r.gaps == 1 && r.dups == 0 && r.backs == 0, "B1 1,2,4,5 → 一处缺号，别的不算");
        ck (r.firstGap.at == 3 && r.firstGap.prev == 2 && r.firstGap.seq == 4,
            "B2 ★ 指到第 3 条：从 2 跳到 4");
        ck (r.seqTrust (), "B3 缺号不影响「按序号指位置」—— 那一条真的没了");
    }
    {
        const rd::Report r = scanOf ({1, 2, 3, 9});
        ck (r.gaps == 1 && r.firstGap.seq == 9, "B4 跳多远都只算一处，但话说得出来（3 → 9）");
    }

    std::printf ("== C 重号（同一趟被写了两遍）==\n");
    {
        const rd::Report r = scanOf ({1, 2, 2, 3});
        ck (r.dups == 1 && r.gaps == 0 && r.backs == 0, "C1 1,2,2,3 → 一处重号，不是缺号");
        ck (!r.seqTrust (), "C2 ★ 重号让序号不再是「位置」—— 第 2 条有两条");
        ck (r.firstDup.at == 3 && r.firstDup.prev == 2, "C3 指到第 3 条：跟第 2 条撞了号");
        ck (r.rowsTrust (), "C4 ★ 行数仍然可信 —— 「连续几次」照数行，不用改");
    }
    {
        const rd::Report r = scanOf ({5, 5, 6, 6, 7});
        ck (r.dups == 2, "C5 两处重号都数得出来");
    }

    std::printf ("== D 回退（比重复更乱）==\n");
    {
        const rd::Report r = scanOf ({1, 2, 3, 2});
        ck (r.backs == 1 && r.dups == 0 && r.gaps == 0, "D1 3 之后回到 2 → 回退，不算缺号也不算重号");
        ck (!r.seqTrust (), "D2 ★ 回退同样让序号失去意义");
        ck (r.firstBack.at == 4 && r.firstBack.prev == 3 && r.firstBack.seq == 2,
            "D3 指到第 4 条：从 3 退到 2");
    }
    {
        ck (scanOf ({9, 1}).backs == 1, "D4 大跨步往回也算一处回退");
    }

    std::printf ("== E 混合与边角 ==\n");
    {
        // 1 → 2 正常；2 → 2 重号；2 → 5 缺号；5 → 4 回退；4 → 5 正常
        const rd::Report r = scanOf ({1, 2, 2, 5, 4, 5});
        ck (r.dups == 1 && r.gaps == 1 && r.backs == 1, "E1 三种同时出现，各数各的");
        ck (!r.seqTrust () && r.rowsTrust (), "E2 三种都有：序号不可信，行数仍可信");
    }
    {
        ck (std::strcmp (rd::kindName (rd::Kind::dup), "重号") == 0 &&
            std::strcmp (rd::kindName (rd::Kind::gap), "缺号") == 0 &&
            std::strcmp (rd::kindName (rd::Kind::back), "回退") == 0,
            "E3 三个名字各自说清（不能都叫「缺号」）");
    }
    {
        // 接近上界时不许因为 prev+1 回绕而误报
        const std::uint32_t top = 4294967295u;
        const rd::Report r = scanOf ({top - 1, top});
        ck (!r.any (), "E4 ★ 序号到 uint32 上限也不误报（不写 prev+1 的回绕）");
    }
    {
        const rd::Report r = scanOf ({1, 2, 3});
        ck (std::strcmp (rd::kindName (rd::Kind::none), "没问题") == 0 && !r.any (),
            "E5 没出事就说「没问题」，别留空话");
    }

    std::printf ("\n通过 %d 项，失败 %d 项\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

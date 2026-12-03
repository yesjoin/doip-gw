// ============================================================================
// recset_selftest.cpp —— M64：一趟写两份记录时到底写哪几份
//
// 这一套测的不是「锁能不能拿」（那是 M63 的 doip-runlock），
// 而是拿到锁之后那句判据：**该写两份就两份都写，一份拿不到就两份都不写。**
//
// 为什么这条判据必须单独测：它错的时候不会崩、不会报错，
// 只会让「便条」和「历史」慢慢指不上同一趟，然后 M48 报假矛盾。
// 这种错只有把四种组合一个个摆出来才看得见。
//
// 四组：A 不要 / B 只要一份 / C 两份都要 / D 少了哪一份 / E 边角
// 共 20 项。
// ============================================================================
#include <cstdio>
#include <cstring>

#include "RecSet.h"

namespace rs = doip::recset;

static int g_pass = 0;
static int g_fail = 0;

#define ck(cond, what)                                                                    \
    do {                                                                                  \
        if (cond) { ++g_pass; std::printf ("[ok ] %s\n", what); }                          \
        else { ++g_fail; std::printf ("[FAIL] %s\n", what); }                              \
    } while (0)

int main ()
{
    std::printf ("== A 什么都不用写 ==\n");
    {
        const rs::Plan p = rs::plan (false, false, false, false);
        ck (!p.wanted, "A1 两份都不要 → wanted == false");
        ck (p.all && !p.writeRuns && !p.writeSave, "A2 没东西要写，谈不上「没写全」（all 仍为真）");
    }

    std::printf ("== B 只要一份 ==\n");
    {
        const rs::Plan p = rs::plan (true, true, false, false);
        ck (p.writeRuns && !p.writeSave && p.all, "B1 只要历史、锁拿到了 → 写历史");

        const rs::Plan q = rs::plan (true, false, false, false);
        ck (!q.writeRuns && !q.all, "B2 只要历史、锁没拿到 → 不写，并且算「没写全」");
        ck (q.missing == rs::Missing::runs, "B3 报的是「少了历史」—— 不能顺口说「便条也不写」（根本没要便条）");
    }
    {
        const rs::Plan p = rs::plan (false, false, true, true);
        ck (p.writeSave && !p.writeRuns && p.all, "B4 只要便条、锁拿到了 → 写便条");

        const rs::Plan q = rs::plan (false, false, true, false);
        ck (!q.writeSave && !q.all && q.missing == rs::Missing::save,
            "B5 只要便条、锁没拿到 → 不写，并点名便条");
    }

    std::printf ("== C 两份都要（这一步的核心）==\n");
    {
        const rs::Plan p = rs::plan (true, true, true, true);
        ck (p.writeRuns && p.writeSave && p.all, "C1 两把锁都拿到 → 两份都写");
        ck (p.missing == rs::Missing::none, "C2 都写了，就没什么「少了」");
    }
    {
        const rs::Plan p = rs::plan (true, false, true, true);
        ck (!p.writeRuns && !p.writeSave, "C3 ★ 历史锁没拿到 → ★ 便条也不写（不许只写一半）");
        ck (p.missing == rs::Missing::runs, "C4 并且说清少的是历史");
    }
    {
        const rs::Plan p = rs::plan (true, true, true, false);
        ck (!p.writeRuns && !p.writeSave, "C5 ★ 便条锁没拿到 → ★ 历史也不写（对称）");
        ck (p.missing == rs::Missing::save, "C6 并且说清少的是便条");
    }
    {
        const rs::Plan p = rs::plan (true, false, true, false);
        ck (!p.writeRuns && !p.writeSave && p.missing == rs::Missing::both,
            "C7 两把都没拿到 → 两份都不写，报「两个都少」");
    }

    std::printf ("== D 少了哪一份，说得出来 ==\n");
    {
        ck (std::strcmp (rs::missingName (rs::Missing::none), "没少") == 0, "D1 none 的名字");
        ck (std::strcmp (rs::missingName (rs::Missing::runs), "历史") == 0, "D2 runs 的名字");
        ck (std::strcmp (rs::missingName (rs::Missing::save), "便条") == 0, "D3 save 的名字");
        ck (std::strcmp (rs::missingName (rs::Missing::both), "历史与便条") == 0,
            "D4 both 的名字要点到两份（说成一份会让人以为只等一个文件就行）");
    }

    std::printf ("== E 边角 ==\n");
    {
        // 没给的东西不该因为「锁拿到了」就被写出去。
        const rs::Plan p = rs::plan (false, true, false, true);
        ck (!p.writeRuns && !p.writeSave, "E1 没给 --runs/--save，锁拿到了也不写（不替人做主）");

        const rs::Plan q = rs::plan (true, true, true, true);
        ck (q.wanted && q.all && q.missing == rs::Missing::none, "E2 要写、也写成了 → wanted 真、all 真、没少");
    }

    std::printf ("\n通过 %d 项，失败 %d 项\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

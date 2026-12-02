// ============================================================================
// machinetag_selftest.cpp —— M61：这份历史是哪台机器记的
//
// 为什么单独一套：机器指纹管的是**一条判据的前提**，不是判据本身。
//   M60 的「开机基准不可能倒过来」只在同一台机器上成立；
//   这一套要保证的就是「是不是同一台」这句判断本身靠得住。
//
// 四组：A 指纹本身 / B 认不认得出指纹 / C 头行各种组合 / D 写文件时带不带
// 共 24 项。
// ============================================================================
#include <cstdio>
#include <string>
#include "CheckRuns.h"
#include "MachineTag.h"

using namespace doip::audit;
namespace mg = doip::machine;

static int g_pass = 0;
static int g_fail = 0;

#define ck(cond, what)                                                                    \
    do {                                                                                  \
        if (cond) { ++g_pass; std::printf ("[ok ] %s\n", what); }                          \
        else { ++g_fail; std::printf ("[FAIL] %s\n", what); }                              \
    } while (0)

int main ()
{
    std::printf ("== A 本机指纹：形状和稳定性 ==\n");
    {
        const std::string t1 = mg::tag ();
        const std::string t2 = mg::tag ();
        ck (t1.empty () || mg::looksLikeTag (t1), "A1 要么空，要么 8 位小写十六进制（不编、不糊）");
        ck (t1 == t2, "A2 同一台机器、同一个进程里问两次，答案一样");
    }

    std::printf ("== B 认不认得出一个指纹 ==\n");
    {
        ck (mg::looksLikeTag ("1a2b3c4d"), "B1 8 位小写十六进制 → 认");
        ck (mg::looksLikeTag ("00000000"), "B2 全零也算一个合法写法（格式对就认，不去猜含义）");
        ck (!mg::looksLikeTag ("1a2b3c4"), "B3 7 位 → 不认");
        ck (!mg::looksLikeTag ("1a2b3c4d5"), "B4 9 位 → 不认");
        ck (!mg::looksLikeTag ("1A2B3C4D"), "B5 大写 → 不认（头行只写小写，不留两套写法）");
        ck (!mg::looksLikeTag ("1a2b3c4g"), "B6 含 g → 不认");
        ck (!mg::looksLikeTag (""), "B7 空串 → 不认");
    }

    std::printf ("== C 头行：TZ 和 M 的四种组合 ==\n");
    {
        Head h;
        std::string why;

        ck (parseHeadFull ("DOIPRUNS 1", h, why) && !h.v2 && !h.zoneKnown && !h.machineKnown,
            "C1 DOIPRUNS 1：v1、没时区、没机器");

        ck (parseHeadFull ("DOIPRUNS 2", h, why) && h.v2 && !h.machineKnown,
            "C2 DOIPRUNS 2：v2、没机器（老文件就是这样）");

        ck (parseHeadFull ("DOIPRUNS 2 TZ=28800", h, why) && h.zoneKnown && h.zoneSec == 28800 &&
                !h.machineKnown,
            "C3 只有 TZ：M56 的老写法照样认");

        ck (parseHeadFull ("DOIPRUNS 2 M=1a2b3c4d", h, why) && h.machineKnown &&
                h.machineTag == "1a2b3c4d" && !h.zoneKnown,
            "C4 只有 M：没有时区也认（两样都是可选的）");

        ck (parseHeadFull ("DOIPRUNS 2 TZ=28800 M=1a2b3c4d", h, why) && h.zoneKnown &&
                h.machineKnown && h.machineTag == "1a2b3c4d",
            "C5 TZ 在前、M 在后 → 两样都认");

        ck (parseHeadFull ("DOIPRUNS 2 M=1a2b3c4d TZ=-18000", h, why) && h.zoneSec == -18000 &&
                h.machineKnown,
            "C6 M 在前、TZ 在后 → 顺序不影响（头行不是按位置读的）");

        ck (!parseHeadFull ("DOIPRUNS 2 M=1A2B3C4D", h, why), "C7 大写指纹 → 整份不认");
        ck (!parseHeadFull ("DOIPRUNS 2 M=1a2b3c4", h, why), "C8 7 位指纹 → 整份不认");
        ck (!parseHeadFull ("DOIPRUNS 2 M=1a2b3c4d M=2b3c4d5e", h, why), "C9 指纹写两遍 → 不认");
        ck (!parseHeadFull ("DOIPRUNS 2 TZ=0 TZ=0", h, why), "C10 时区写两遍 → 不认");
        ck (!parseHeadFull ("DOIPRUNS 2 X=1", h, why), "C11 不认识的键 → 不认（不猜它是干什么的）");
        ck (!parseHeadFull ("DOIPRUNS 1 TZ=0", h, why), "C12 v1 带时区 → 不认（v1 根本没这一列）");
        ck (!parseHeadFull ("DOIPRUNS 1 M=1a2b3c4d", h, why), "C13 v1 带机器 → 不认");
    }

    std::printf ("== D 写文件：新建才写头行，已有不动 ==\n");
    {
        const std::string path = "/tmp/doip_m61_selftest_runs.txt";
        std::remove (path.c_str ());

        RunEntry e;
        e.seq  = 1;
        e.sec  = 100;
        e.wall = 1796000100ull;
        RunCell c;
        c.name  = "车A";
        c.state = "000";   // 三层的类别（M40 编号）：全通过
        e.cells.push_back (c);

        std::string why;
        bool        exists = false;
        ck (runAppend (path, e, false, why, true, 28800, "1a2b3c4d"), "D1 新建文件写得进去");

        RunLog      log;
        std::string rwhy;
        const bool  ok = runLoad (path, log, exists, rwhy);
        ck (ok && log.machineKnown && log.machineTag == "1a2b3c4d",
            "D2 读回来：头行带着机器指纹，读出来了");
        ck (ok && log.zoneKnown && log.zoneSec == 28800, "D3 时区也还在（没被 M 挤掉）");
        ck (ok && log.entries.size () == 1, "D4 那条 R 行也读出来了");

        // 换一台机器的指纹继续追加：头行不能动
        RunEntry e2 = e;
        e2.seq      = 2;
        e2.sec      = 200;
        ck (runAppend (path, e2, true, why, true, 28800, "9f8e7d6c"), "D5 已有文件追加写得进去");

        RunLog log2;
        ck (runLoad (path, log2, exists, rwhy) && log2.machineTag == "1a2b3c4d",
            "D6 ★ 追加时给的指纹跟头行不同，头行一个字不动（这份文件是谁建的就记谁）");
        ck (log2.entries.size () == 2, "D7 两行都在");

        // 指纹算不出来的机器：不带 M
        const std::string path2 = "/tmp/doip_m61_selftest_runs2.txt";
        std::remove (path2.c_str ());
        ck (runAppend (path2, e, false, why, true, 28800, std::string ()), "D8 没有指纹也写得进去");
        RunLog log3;
        ck (runLoad (path2, log3, exists, rwhy) && !log3.machineKnown,
            "D9 不带 M → 读回来就是「没记是哪台机器」（不编一个）");

        std::remove (path.c_str ());
        std::remove (path2.c_str ());
    }

    std::printf ("\n通过 %d 项，失败 %d 项\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

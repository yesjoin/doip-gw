// ============================================================================
// runv3_selftest.cpp —— M62：每一条都记「是哪台机器记的」
//
// 为什么升 v3：M61 只记了「整份是谁建的」，中途换了机器继续追加就看不出来。
// 要逐条记就得在行里多一列 —— 行格式真变了，这才该升版本。
//
// 这一套盯四件事：
//   1 行多了一列之后，写出来的和读回来的是不是同一件事（含坏写法全拒）
//   2 头行 v3 认不认、带 M= 认不认（不认 —— 每行都有，头行再写就有两个真相）
//   3 三种版本的文件都能读（v1/v2 不能被 v3 带坏）
//   4 扫描：几台机器 / 从第几条换的 / 最后一段是哪几条
//
// 六组，共 37 项。
// ============================================================================
#include <cstdio>
#include <string>
#include "CheckRuns.h"

using namespace doip::audit;

static int g_pass = 0;
static int g_fail = 0;

#define ck(cond, what)                                                                    \
    do {                                                                                  \
        if (cond) { ++g_pass; std::printf ("[ok ] %s\n", what); }                          \
        else { ++g_fail; std::printf ("[FAIL] %s\n", what); }                              \
    } while (0)

static RunEntry row (std::uint32_t seq, std::uint32_t sec, std::uint64_t wall,
                     const std::string &tag, const std::string &car = "车A")
{
    RunEntry e;
    e.seq        = seq;
    e.sec        = sec;
    e.wall       = wall;
    e.machineTag = tag;
    RunCell c;
    c.name  = car;
    c.state = "000";
    e.cells.push_back (c);
    return e;
}

// 把若干行拼成一份历史
static std::string doc (const std::string &head, const std::vector<std::string> &rows)
{
    std::string s = head + "\n";
    for (const std::string &r : rows) s += r;
    return s;
}

// 手工拼一行：校验正确，内容由调用者给（用来单独测某一列写坏）
static std::string raw (const std::string &body)
{
    return body + " " + doip::Sha256::hex (doip::Sha256::ofText (body)).substr (0, 8) + "\n";
}

int main ()
{
    std::printf ("== A 一行：多一列之后写出来 / 读回来 ==\n");
    {
        const std::string body = runLineBodyVer (row (1, 123, 1796000100ull, "1a2b3c4d"), 3);
        ck (body == "R 0001 00000123 1796000100 1a2b3c4d 车A:000",
            "A1 v3 行是 R 序号 秒 墙钟 机器 车:状态");
        ck (runLineBodyVer (row (1, 123, 1796000100ull, ""), 3) ==
                "R 0001 00000123 1796000100 - 车A:000",
            "A2 没记机器就写 -（有这一列但不知道，跟「没有这一列」不同）");

        RunEntry        back;
        std::string     why;
        const std::string line = runLineTextVer (row (1, 123, 1796000100ull, "1a2b3c4d"), 3);
        const bool       ok    = runParseLineVer (line, back, why, 3);
        ck (ok && back.seq == 1 && back.sec == 123 && back.wall == 1796000100ull,
            "A3 写出去再读回来，序号 / 秒 / 墙钟都对得上");
        ck (ok && back.machineTag == "1a2b3c4d", "A4 机器指纹读回来了");
        ck (ok && back.cells.size () == 1 && back.cells[0].name == "车A", "A5 车也在");

        // 少一列（v2 的行塞进 v3 文件）
        ck (!runParseLineVer (runLineTextVer (row (2, 200, 1796000200ull, ""), 2), back, why, 3),
            "A6 拿 v2 的行当 v3 读 → 不认（少一列）");

        // 指纹写坏（校验是对的，坏的就只有那一列）
        ck (!runParseLineVer (raw ("R 0001 00000123 1796000100 1a2b3c4 车A:000"), back, why, 3),
            "A7 指纹 7 位 → 不认");
        ck (!runParseLineVer (raw ("R 0001 00000123 1796000100 1A2B3C4D 车A:000"), back, why, 3),
            "A8 指纹大写 → 不认");

        // 改一个字节 → 校验抓得住
        std::string bad = line;
        bad[bad.size () - 9] = (bad[bad.size () - 9] == '1') ? '2' : '1';
        ck (!runParseLineVer (bad, back, why, 3), "A9 改一位 → 校验对不上，不认");
    }

    std::printf ("== B 头行：v3 认不认、能不能再写 M= ==\n");
    {
        Head        h;
        std::string why;

        ck (parseHeadFull ("DOIPRUNS 3", h, why) && h.ver == 3 && h.v2,
            "B1 DOIPRUNS 3 → ver=3，且带墙钟（v2 意义上）");
        ck (parseHeadFull ("DOIPRUNS 3 TZ=28800", h, why) && h.zoneKnown && h.zoneSec == 28800,
            "B2 v3 也认 TZ=");
        ck (!parseHeadFull ("DOIPRUNS 3 M=1a2b3c4d", h, why),
            "B3 ★ v3 头行写 M= → 不认（每行都有，头行再写就有两个真相）");
        ck (!parseHeadFull ("DOIPRUNS 3 TZ=0 M=1a2b3c4d", h, why), "B4 同上，带 TZ 也不行");
        ck (parseHeadFull ("DOIPRUNS 4", h, why) && h.ver == 4 && h.v2,
            "B5 版本 4 认了（M77）：ver=4，带墙钟");
        ck (!parseHeadFull ("DOIPRUNS 5", h, why), "B5b 版本 5 还没影 → 不认（不猜）");

        ck (parseHeadFull ("DOIPRUNS 2 TZ=28800 M=1a2b3c4d", h, why) && h.ver == 2 &&
                h.machineKnown,
            "B6 v2 头行写 M= 照样认（M61 的老写法不能因为 v3 就作废）");
    }

    std::printf ("== C 三种版本的文件都能读 ==\n");
    {
        RunLog      log;
        std::string why;

        const std::string v1 = doc ("DOIPRUNS 1", {runLineTextVer (row (1, 100, 0, ""), 1)});
        ck (runParse (v1, log, why) && log.ver == 1 && log.entries.size () == 1,
            "C1 v1 文件读得出来（ver=1）");

        const std::string v2 =
            doc ("DOIPRUNS 2 TZ=28800",
                 {runLineTextVer (row (1, 100, 1796000000ull, ""), 2)});
        ck (runParse (v2, log, why) && log.ver == 2 && log.zoneKnown &&
                log.entries[0].machineTag.empty (),
            "C2 v2 文件读得出来（ver=2、有时区、没有指纹）");

        const std::string v3 =
            doc ("DOIPRUNS 3 TZ=28800",
                 {runLineTextVer (row (1, 100, 1796000000ull, "1a2b3c4d"), 3),
                  runLineTextVer (row (2, 200, 1796000100ull, "1a2b3c4d"), 3)});
        ck (runParse (v3, log, why) && log.ver == 3 && log.entries.size () == 2 &&
                log.entries[1].machineTag == "1a2b3c4d",
            "C3 v3 文件读得出来（ver=3、两条都带指纹）");

        // v3 文件里混一行 v2 的行：只丢那一行，其余照用
        const std::string mixed =
            doc ("DOIPRUNS 3",
                 {runLineTextVer (row (1, 100, 1796000000ull, "1a2b3c4d"), 3),
                  runLineTextVer (row (2, 200, 1796000100ull, ""), 2),
                  runLineTextVer (row (3, 300, 1796000200ull, "1a2b3c4d"), 3)});
        const bool mixedOk = runParse (mixed, log, why);
        ck (mixedOk && log.entries.size () == 2 && log.badLines == 1,
            "C4 中间混进一行老格式 → 只丢那一行，其余照用（追加式流水的老规矩）");
    }

    std::printf ("== D 这份历史被几台机器记过 ==\n");
    {
        RunLog log;
        std::string why;

        const std::string one =
            doc ("DOIPRUNS 3",
                 {runLineTextVer (row (1, 100, 1796000000ull, "aaaaaaaa"), 3),
                  runLineTextVer (row (2, 200, 1796000100ull, "aaaaaaaa"), 3),
                  runLineTextVer (row (3, 300, 1796000200ull, "aaaaaaaa"), 3)});
        runParse (one, log, why);
        const Machines m1 = scanMachines (log);
        ck (m1.count == 1 && !m1.changed && m1.first == "aaaaaaaa",
            "D1 都是同一台 → 一台、没换过、记下是哪台");

        const std::string two =
            doc ("DOIPRUNS 3",
                 {runLineTextVer (row (1, 100, 1796000000ull, "aaaaaaaa"), 3),
                  runLineTextVer (row (2, 200, 1796000100ull, "aaaaaaaa"), 3),
                  runLineTextVer (row (3, 300, 1796000200ull, "bbbbbbbb"), 3),
                  runLineTextVer (row (4, 400, 1796000300ull, "bbbbbbbb"), 3)});
        runParse (two, log, why);
        const Machines m2 = scanMachines (log);
        ck (m2.count == 2 && m2.changed && m2.at == 2, "D2 ★ 中途换了 → 两台、指到第 3 条");
        ck (m2.from == "aaaaaaaa" && m2.to == "bbbbbbbb", "D3 说清从哪台换成了哪台");

        const std::string aba =
            doc ("DOIPRUNS 3",
                 {runLineTextVer (row (1, 100, 1796000000ull, "aaaaaaaa"), 3),
                  runLineTextVer (row (2, 200, 1796000100ull, "bbbbbbbb"), 3),
                  runLineTextVer (row (3, 300, 1796000200ull, "aaaaaaaa"), 3)});
        runParse (aba, log, why);
        const Machines m3 = scanMachines (log);
        ck (m3.count == 2 && m3.at == 1,
            "D4 a → b → a：还是两台，指第一次换（第 2 条），不数成三台");

        const std::string none =
            doc ("DOIPRUNS 2", {runLineTextVer (row (1, 100, 1796000000ull, ""), 2)});
        runParse (none, log, why);
        ck (scanMachines (log).count == 0, "D5 老文件没有一条记了指纹 → 一台都数不出来（不编）");
    }

    std::printf ("== E 只拿最后一段比（换了机器以后）==\n");
    {
        RunLog log;
        std::string why;

        const std::string two =
            doc ("DOIPRUNS 3",
                 {runLineTextVer (row (1, 100, 1796000000ull, "aaaaaaaa"), 3),
                  runLineTextVer (row (2, 200, 1796000100ull, "aaaaaaaa"), 3),
                  runLineTextVer (row (3, 300, 1796000200ull, "bbbbbbbb"), 3),
                  runLineTextVer (row (4, 400, 1796000300ull, "bbbbbbbb"), 3)});
        runParse (two, log, why);
        const RunLog seg = lastMachineSegment (log);
        ck (seg.entries.size () == 2, "E1 a,a,b,b → 最后一段是 2 条");
        ck (seg.entries[0].machineTag == "bbbbbbbb" && seg.entries[0].seq == 3,
            "E2 段里全是最后那台（从第 3 条起）");

        const std::string one =
            doc ("DOIPRUNS 3",
                 {runLineTextVer (row (1, 100, 1796000000ull, "aaaaaaaa"), 3),
                  runLineTextVer (row (2, 200, 1796000100ull, "aaaaaaaa"), 3)});
        runParse (one, log, why);
        ck (lastMachineSegment (log).entries.size () == 2, "E3 全是同一台 → 整份都是这一段");

        const std::string none =
            doc ("DOIPRUNS 2", {runLineTextVer (row (1, 100, 1796000000ull, ""), 2)});
        runParse (none, log, why);
        ck (lastMachineSegment (log).entries.size () == 1,
            "E4 老文件没有指纹 → 原样还回来（老行为不变）");
    }

    std::printf ("== F 写文件：新建是 v3，老文件不动 ==\n");
    {
        const std::string path = "/tmp/doip_m62_selftest_runs.txt";
        std::remove (path.c_str ());

        std::string why;
        bool        exists = false;
        ck (runAppend (path, row (1, 100, 1796000000ull, ""), false, why, true, 28800,
                       "1a2b3c4d", 3),
            "F1 新建 v3 写得进去");

        RunLog      log;
        std::string rwhy;
        const bool  ok = runLoad (path, log, exists, rwhy);
        ck (ok && log.ver == 3, "F2 读回来 ver=3");
        ck (ok && log.entries.size () == 1 && log.entries[0].machineTag == "1a2b3c4d",
            "F3 ★ 指纹落在这一行里（不是头行）");

        std::string head;
        {
            std::FILE *f = std::fopen (path.c_str (), "rb");
            char       b[256] = {0};
            if (f)
            {
                if (std::fgets (b, sizeof b, f) == nullptr) b[0] = '\0';
                std::fclose (f);
            }
            head = b;
        }
        ck (head.rfind ("DOIPRUNS 3", 0) == 0 && head.find ("M=") == std::string::npos,
            "F4 ★ 头行是 DOIPRUNS 3，且不带 M=（每行都有，头行不再写一份）");

        ck (runAppend (path, row (2, 200, 1796000100ull, ""), true, why, true, 28800,
                       "bbbbbbbb", 3),
            "F5 已有 v3 文件追加写得进去");
        RunLog log2;
        runLoad (path, log2, exists, rwhy);
        ck (log2.entries.size () == 2 && log2.entries[1].machineTag == "bbbbbbbb",
            "F6 ★ 每行记自己那台（第 2 条是 b，不会被头行改掉）");
        ck (scanMachines (log2).changed, "F7 于是这份历史就是「中途换过机器」");

        // 没有指纹也要能写（行里是 -）
        const std::string path2 = "/tmp/doip_m62_selftest_runs2.txt";
        std::remove (path2.c_str ());
        ck (runAppend (path2, row (1, 100, 1796000000ull, ""), false, why, true, 28800,
                       std::string (), 3),
            "F8 算不出指纹也写得进去");
        RunLog log3;
        runLoad (path2, log3, exists, rwhy);
        ck (log3.ver == 3 && log3.entries.size () == 1 && log3.entries[0].machineTag.empty (),
            "F9 那一列写 -，读回来就是「有这一列但不知道」");

        std::remove (path.c_str ());
        std::remove (path2.c_str ());
    }

    std::printf ("\n通过 %d 项，失败 %d 项\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

// ============================================================================
// fleetbaseline_selftest.cpp —— M44：车队便条（哪台车比上次脏了）
//
// 分七组：
//   A 便条往返（4）
//   B 便条坏了都认得出来（10）
//   C 逐台比：谁变了（8）
//   D 新车 / 消失的车（6）
//   E 三档判据（6）
//   F 退出码不受便条影响（3）
//   G 与清单的接口（3）
// ============================================================================
#include <cstdio>
#include <string>
#include <vector>
#include "CheckpointBaseline.h"
#include "FleetBaseline.h"
#include "FleetReport.h"

using namespace doip::audit;

static int g_pass = 0;
static int g_fail = 0;

static void ck (bool ok, const std::string &what)
{
    if (ok) { ++g_pass; std::printf ("[ok ] %s\n", what.c_str ()); }
    else { ++g_fail; std::printf ("[FAIL] %s\n", what.c_str ()); }
}
static void ckEq (const std::string &want, const std::string &got, const std::string &what)
{
    if (want == got) ck (true, what);
    else ck (false, what + "（期望「" + want + "」，实到「" + got + "」）");
}
static void ckEqI (long want, long got, const std::string &what)
{
    if (want == got) ck (true, what);
    else ck (false, what + "（期望 " + std::to_string (want) + "，实到 " + std::to_string (got) + "）");
}

// 造一台车：sec, 三层状态, 账条/账次, 流行/流挡, 心跳, 锚
static Snapshot car (std::uint32_t sec, int l, int s, int e, std::uint32_t lr, std::uint32_t lh,
                     std::uint32_t sl, std::uint32_t sh, std::uint32_t bt, std::uint32_t an)
{
    Snapshot n;
    n.sec           = sec;
    n.ledgerState   = l;
    n.streamState   = s;
    n.envState      = e;
    n.ledgerRecords = lr;
    n.ledgerHits    = lh;
    n.streamLines   = sl;
    n.streamHits    = sh;
    n.beats         = bt;
    n.anchors       = an;
    return n;
}

static FleetCheckpoint fleet (std::vector<std::pair<std::string, Snapshot>> cars)
{
    FleetCheckpoint c;
    for (auto &p : cars)
    {
        FleetLine l;
        l.name = p.first;
        l.snap = p.second;
        c.cars.push_back (l);
    }
    return c;
}

int main ()
{
    const Snapshot goodA = car (1000, 0, 0, 0, 1, 6, 10, 3, 4, 1);
    const Snapshot goodB = car (1001, 0, 1, 0, 1, 6, 10, 3, 4, 1);   // 流 资料不全

    // ---------------------------------------------------------------- A
    std::printf ("== A 便条往返 ==\n");
    {
        const FleetCheckpoint c = fleet ({{"车A", goodA}, {"车B", goodB}});
        const std::string     t = fleetCheckText (c);
        ck (t.rfind ("FLEETCHECK 1\n", 0) == 0, "A1 头一行是 FLEETCHECK 1");
        ck (t.find ("\nSUM ") != std::string::npos, "A2 末尾有 SUM");
        ck (t.find ("C 车A 00001000 000") != std::string::npos, "A3 C 行是「名字 + 8 个定宽数字」");

        FleetCheckpoint back;
        std::string     why;
        ck (fleetCheckParse (t, back, why), "A4 写得出来就读得回去：" + why);
    }
    {
        FleetCheckpoint back;
        std::string     why;
        fleetCheckParse (fleetCheckText (fleet ({{"车A", goodA}, {"车B", goodB}})), back, why);
        ckEqI (2, static_cast<long> (back.cars.size ()), "A5 两台车都回来了");
        ckEq ("车A", back.cars[0].name, "A6 名字没被压掉");
        ckEqI (3, back.cars[0].snap.streamHits, "A7 数字原样回来（流挡 3）");
        ckEqI (1, back.cars[1].snap.streamState, "A8 层状态原样回来（车B 流 资料不全）");
    }

    // ---------------------------------------------------------------- B
    std::printf ("== B 便条坏了都认得出来 ==\n");
    {
        FleetCheckpoint c;
        std::string     why;
        ck (!fleetCheckParse ("", c, why), "B1 空便条读不出来");
        ck (!fleetCheckParse ("FLEETCHECK 1\n", c, why), "B2 只有头没有 SUM 读不出来");
        ck (!fleetCheckParse ("FLEETCHECK 2\nSUM 0000000000000000\n", c, why), "B3 版本号不对读不出来");
        ck (!fleetCheckParse ("FLEETCHECK 1\nC 车A 00001000 000 0001 00000006 000010 000003 "
                              "000004 01\nSUM 0123456789abcdef\n",
                              c, why),
            "B4 SUM 对不上读不出来（被改过）");

        const std::string ok = fleetCheckText (fleet ({{"车A", goodA}}));
        // 改一个数字但不改 SUM
        std::string tampered = ok;
        tampered.replace (tampered.find ("00001000"), 8, "00001001");
        ck (!fleetCheckParse (tampered, c, why), "B5 改了数字没改 SUM → 读不出来");

        // 少一列
        const std::string shortRow = "FLEETCHECK 1\nC 车A 00001000 000 0001 00000006\nSUM ";
        std::string       s2       = shortRow + "0000000000000000\n";
        ck (!fleetCheckParse (s2, c, why), "B6 C 行少列读不出来");

        // 状态位不是 3 个字符
        std::string bad3 = "FLEETCHECK 1\nC 车A 00001000 00 0001 00000006 000010 000003 000004 01\nSUM ";
        std::string b3   = bad3 + "0000000000000000\n";
        ck (!fleetCheckParse (b3, c, why), "B7 状态位不是 3 个字符读不出来");

        // 非数字
        std::string badN = "FLEETCHECK 1\nC 车A 00001000 000 0001 00000x06 000010 000003 000004 01\nSUM ";
        std::string bn   = badN + "0000000000000000\n";
        ck (!fleetCheckParse (bn, c, why), "B8 数字里混进字母读不出来");

        // 车名重复
        const std::string dup = fleetCheckText (fleet ({{"车A", goodA}, {"车A", goodB}}));
        ck (!fleetCheckParse (dup, c, why), "B9 车名重复读不出来（分不清哪行是哪台）");

        // 空便条（有头有 SUM 但零台车）
        std::string hdr = "FLEETCHECK 1\n";
        const std::string esum =
            std::string ("SUM ") + doip::Sha256::hex (doip::Sha256::ofText (hdr)).substr (0, 16) + "\n";
        ck (!fleetCheckParse (hdr + esum, c, why), "B10 零台车的便条读不出来（空便条说不出事）");

        // 坏便条必须给理由
        std::string why2;
        fleetCheckParse ("junk", c, why2);
        ck (!why2.empty (), "B11 每条拒绝都带一句人话（不留白）");
    }
    {
        // 存 / 读 走真文件
        const std::string     path = "/tmp/m44_selftest_base.txt";
        const FleetCheckpoint c    = fleet ({{"车A", goodA}, {"车B", goodB}});
        std::string           why;
        ck (fleetCheckSave (path, c, why), "B12 存得下去：" + why);
        FleetCheckpoint back;
        ck (fleetCheckLoad (path, back, why), "B13 读得回来：" + why);
        ckEqI (2, static_cast<long> (back.cars.size ()), "B14 文件往返两台车");
        ck (!fleetCheckLoad ("/tmp/m44_no_such.txt", back, why), "B15 文件不存在读不出来");
        std::remove (path.c_str ());
        ck (!fleetCheckLoad (path, back, why), "B16 删掉之后再也读不出来");
    }

    // ---------------------------------------------------------------- C
    std::printf ("== C 逐台比：谁变了 ==\n");
    {
        const FleetCheckpoint b = fleet ({{"车A", goodA}, {"车B", goodB}});
        const FleetDelta      d = fleetDiff (b, b);
        ck (d.empty (), "C1 一模一样 → 没有任何变化");
    }
    {
        const FleetCheckpoint b = fleet ({{"车A", goodA}, {"车B", goodB}});
        FleetCheckpoint       n = b;
        n.cars[0].snap.ledgerHits = 9;   // 车A 账次数多了
        const FleetDelta d = fleetDiff (b, n);
        ckEqI (1, static_cast<long> (d.cars.size ()), "C2 只有车A 变了 → 只报一台");
        ckEq ("车A", d.cars[0].name, "C3 报的正是车A");
        ck (!d.cars[0].laneMoved, "C4 只动数字 → 不算层状态变");
        ck (d.numbersOnly (), "C5 ★ 认得出「只有数字变了」（可以只报摘要）");
        ck (d.cars[0].lines[0].find ("越权账") != std::string::npos ||
                d.cars[0].lines[0].find ("多了") != std::string::npos,
            "C6 人话里带了「哪一项、多了还是少了」");
    }
    {
        const FleetCheckpoint b = fleet ({{"车A", goodA}, {"车B", goodB}});
        FleetCheckpoint       n = b;
        n.cars[1].snap.streamState = 2;   // 车B 流 从不全变不通过
        const FleetDelta d = fleetDiff (b, n);
        ck (d.laneMoved (), "C7 ★ 层状态变了 → laneMoved（比数字变要紧）");
        ck (!d.numbersOnly (), "C8 层状态变时不许降级成摘要");
    }

    // ---------------------------------------------------------------- D
    std::printf ("== D 新车 / 消失的车 ==\n");
    {
        const FleetCheckpoint b = fleet ({{"车A", goodA}, {"车B", goodB}});
        FleetCheckpoint       n = b;
        n.cars.push_back ({"车C", goodA});
        const FleetDelta d = fleetDiff (b, n);
        ckEqI (1, static_cast<long> (d.cars.size ()), "D1 多一台车 → 一条变化");
        ck (d.cars[0].appeared, "D2 认得出是「新车」");
        ckEq ("车C", d.cars[0].name, "D3 名字对");
        ckEqI (1, static_cast<long> (d.appearedCount ()), "D4 appearedCount 数得到");
        ck (!d.numbersOnly (), "D5 新车出现不是「只有数字变了」");
    }
    {
        const FleetCheckpoint b = fleet ({{"车A", goodA}, {"车B", goodB}});
        FleetCheckpoint       n;
        n.cars.push_back ({"车A", goodA});   // 车B 不见了
        const FleetDelta d = fleetDiff (b, n);
        ckEqI (1, static_cast<long> (d.cars.size ()), "D6 少一台车 → 一条变化");
        ck (d.cars[0].vanished, "D7 认得出是「这次清单里没有了」");
        ckEq ("车B", d.cars[0].name, "D8 名字对");
        ckEqI (1, static_cast<long> (d.vanishedCount ()), "D9 vanishedCount 数得到");
        ck (!d.numbersOnly (), "D10 车消失不是「只有数字变了」");
    }
    {
        // 换了一台：一台消失 + 一台新来
        const FleetCheckpoint b = fleet ({{"车A", goodA}});
        const FleetCheckpoint n = fleet ({{"车Z", goodA}});
        const FleetDelta      d = fleetDiff (b, n);
        ckEqI (2, static_cast<long> (d.cars.size ()), "D11 换车 → 两条变化（走一台、来一台）");
        ckEqI (1, static_cast<long> (d.appearedCount ()), "D12 其中一条是新车");
        ckEqI (1, static_cast<long> (d.vanishedCount ()), "D13 另一条是消失");
        ck (d.cars[0].name < d.cars[1].name, "D14 两条按名字排序（结果可复现）");
    }

    // ---------------------------------------------------------------- E
    std::printf ("== E 三档判据 ==\n");
    {
        const FleetDelta none;
        const FleetSay   s1 = fleetDecideSpeak (false, false, none, true);
        ck (s1.speak == Speak::Full, "E1 第一次跑 → 全说（没有可比的东西）");

        const FleetSay s2 = fleetDecideSpeak (true, false, none, true);
        ck (s2.speak == Speak::Full, "E2 便条坏了 → 全说（说不出「谁没变」）");

        const FleetSay s3 = fleetDecideSpeak (true, true, none, true);
        ck (s3.speak == Speak::Silence, "E3 一台都没变 → 沉默");

        const FleetSay s4 = fleetDecideSpeak (true, true, none, false);
        ck (s4.speak == Speak::Full, "E4 ★ 便条没写出去 → 必须出声（沉默就没有心跳了）");

        const FleetCheckpoint b = fleet ({{"车A", goodA}});
        FleetCheckpoint       n = b;
        n.cars[0].snap.beats = 8;
        const FleetSay s5 = fleetDecideSpeak (true, true, fleetDiff (b, n), true);
        ck (s5.speak == Speak::Summary, "E5 只有数字变 → 摘要");

        n.cars[0].snap.envState = 2;
        const FleetSay s6 = fleetDecideSpeak (true, true, fleetDiff (b, n), true);
        ck (s6.speak == Speak::Full, "E6 结论变 → 全说");
    }
    {
        FleetCheckpoint n = fleet ({{"车A", goodA}});
        n.cars.push_back ({"车C", goodA});
        const FleetSay s = fleetDecideSpeak (true, true, fleetDiff (fleet ({{"车A", goodA}}), n), true);
        ck (s.speak == Speak::Full, "E7 ★ 新车出现 → 全说（可能是一台没人配过的车）");

        FleetCheckpoint m;
        m.cars.push_back ({"车A", goodA});
        const FleetSay s2 = fleetDecideSpeak (true, true, fleetDiff (fleet ({{"车A", goodA}, {"车B", goodB}}), m), true);
        ck (s2.speak == Speak::Full, "E8 ★ 车从清单里消失 → 全说（可能是被漏掉了）");

        ck (!s.why.empty () && !s2.why.empty (), "E9 每一档都说清凭什么");
    }

    // ---------------------------------------------------------------- F
    std::printf ("== F 退出码不受便条影响 ==\n");
    {
        // 便条坏 → 仍然照跑，退出码只看这次的车队
        FleetCheckpoint bad;
        std::string     why;
        const bool      okParsed = fleetCheckParse ("garbage", bad, why);
        ck (!okParsed, "F1 坏便条确实读不出来");
        ckEqI (2, exitOfSnapshot (car (100, 3, 3, 3, 0, 0, 0, 0, 0, 0)),
               "F2 三层都未提供 → 退出码 2（不是便条的锅，是这次没资料）");
        ckEqI (0, exitOfSnapshot (goodA), "F3 全通过 → 0（便条好坏不参与）");
    }
    {
        // 便条里的车名与这次清单不同 → 逐台退出码各算各的
        const FleetCheckpoint b = fleet ({{"旧车", goodA}});
        const FleetCheckpoint n = fleet ({{"新车", goodB}});
        const FleetDelta      d = fleetDiff (b, n);
        ck (d.appearedCount () == 1 && d.vanishedCount () == 1, "F4 换名 = 一走一来（不靠猜）");
        ckEqI (1, exitOfSnapshot (n.cars[0].snap), "F5 这次那台的退出码自己算（流资料不全 → 1）");
    }

    // ---------------------------------------------------------------- G
    std::printf ("== G 与清单的接口 ==\n");
    {
        std::vector<FleetRow> rows;
        std::string           why;
        ck (!fleetParse ("FLEET 1\nT 车 A|/x|-|-\nSUM 0000000000000000\n", rows, why),
            "G1 ★ 车名带空格 → 清单就退（便条用空格分段，源头禁掉）");
        ck (fleetParse ("FLEET 1\nT 车A|/x|-|-\nSUM " +
                            doip::Sha256::hex (doip::Sha256::ofText ("FLEET 1\nT 车A|/x|-|-\n"))
                                .substr (0, 16) + "\n",
                        rows, why),
            "G2 名字不含空格的清单照收");

        // 一条完整的闭路：清单名字 → 便条 C 行 → 读回
        rows.clear ();
        fleetParse ("FLEET 1\nT 甲车|/l|-|-\nT 乙车|/l|-|-\nSUM " +
                        doip::Sha256::hex (
                            doip::Sha256::ofText ("FLEET 1\nT 甲车|/l|-|-\nT 乙车|/l|-|-\n"))
                            .substr (0, 16) + "\n",
                    rows, why);
        FleetCheckpoint c;
        for (const FleetRow &r : rows)
            c.cars.push_back ({r.name, goodA});
        FleetCheckpoint back;
        ck (fleetCheckParse (fleetCheckText (c), back, why), "G3 清单名字能一路走到便条再读回");
        ckEq ("乙车", back.cars.size () > 1 ? back.cars[1].name : std::string (), "G4 第二台名字也没丢");
    }

    std::printf ("\n通过 %d 项，失败 %d 项\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

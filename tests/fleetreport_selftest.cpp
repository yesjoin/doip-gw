// ============================================================================
// fleetreport_selftest.cpp —— M43：车队清单与汇总（纯逻辑）
//
// 重点在三处：
//   1 清单严：版本行 / SUM / 4 段 / 名字不重复 / 空清单不算"全好"
//   2 汇总排序：最脏的必须排第一（这是车队巡检唯一的产出价值）
//   3 一台坏不拖累其他台：坏的那台只是"更脏"，不是"其他台不看了"
// ============================================================================
#include <cstdio>
#include <string>
#include <vector>
#include "FleetReport.h"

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

// 造一份合法清单（SUM 现算）
static std::string mkFleet (const std::vector<std::string> &rows)
{
    std::string canon = "FLEET 1\n";
    for (const std::string &r : rows) canon += "T " + r + "\n";
    return canon + "SUM " + Sha256::hex (Sha256::ofText (canon)).substr (0, 16) + "\n";
}

// 造一台车的结果
static audit::FleetEntry car (const std::string &name, audit::LayerState a, audit::LayerState b,
                              audit::LayerState c)
{
    audit::FleetEntry e;
    e.name = name;
    e.rep.add ("越权账", a, "x");
    e.rep.add ("流式账", b, "x");
    e.rep.add ("信封", c, "x");
    return e;
}

int main ()
{
    // ---- A 组：清单解析 ----
    {
        std::vector<audit::FleetRow> rows;
        std::string                  why;
        const std::string good =
            mkFleet ({"车A|/a/l|/a/s|/a/e", "车B|/b/l|/b/s|-"});
        check (audit::fleetParse (good, rows, why), "A1 合法清单能解析");
        check (rows.size () == 2, "A2 两台车");
        check (rows.size () == 2 && rows[0].name == "车A" && rows[0].ledger == "/a/l" &&
                   rows[0].stream == "/a/s" && rows[0].envelope == "/a/e",
               "A3 四段都落对位置");
        check (rows.size () == 2 && rows[1].envelope.empty (),
               "A4 横杠表示这台车没给信封（空串，不是「-」）");
    }

    // ---- B 组：清单要是坏的，一句都不许猜 ----
    {
        std::vector<audit::FleetRow> rows;
        std::string                  why;

        check (!audit::fleetParse ("FLEET 2\n" + mkFleet ({"a|b|c|d"}).substr (9), rows, why),
               "B1 版本行不是 FLEET 1 → 不认");

        // 少 SUM
        const std::string noSum = "FLEET 1\nT 车A|/a|/b|/c\n";
        check (!audit::fleetParse (noSum, rows, why), "B2 缺 SUM 行 → 不认");

        // 改一行但不改 SUM
        const std::string t   = mkFleet ({"车A|/a/l|/a/s|/a/e"});
        std::string       bad = t;
        const std::size_t at = bad.find ("车A");
        bad[at + 1]          = 'Z';
        check (!audit::fleetParse (bad, rows, why), "B3 改了 T 行却没改 SUM → 不认");
        check (why.find ("SUM") != std::string::npos, "B4 并说清是 SUM 对不上");

        // 只有三段
        check (!audit::fleetParse (mkFleet ({"车A|/a/l|/a/s"}), rows, why),
               "B5 T 行只有 3 段 → 不认");
        check (why.find ("4 段") != std::string::npos, "B6 并说清要 4 段");

        // 空名
        check (!audit::fleetParse (mkFleet ({"|/a|/b|/c"}), rows, why),
               "B7 车名是空的 → 不认（报告里会分不清谁是谁）");

        // 名字重复
        check (!audit::fleetParse (mkFleet ({"车A|/a|/b|/c", "车A|/d|/e|/f"}), rows, why),
               "B8 车名重复 → 不认");
        check (why.find ("重复") != std::string::npos, "B9 并说清是名字重复");

        // 空清单
        check (!audit::fleetParse (mkFleet ({}), rows, why),
               "B10 一台车都没有 → 不认（空清单不是「车队全好」）");

        // 不是 T 开头
        std::string mixed = "FLEET 1\nT 车A|/a|/b|/c\nX 乱写\n";
        mixed += "SUM " + Sha256::hex (Sha256::ofText (mixed.substr (0, mixed.size ()))).substr (0, 16) +
                 "\n";
        check (!audit::fleetParse (mixed, rows, why) || rows.size () == 1,
               "B11 混进一行不是 T 开头 → 要么不认，要么至少不把它当车");
    }

    // ---- C 组：汇总与排序（最脏的排第一） ----
    {
        std::vector<audit::FleetEntry> in;
        in.push_back (car ("好车", audit::LayerState::Ok, audit::LayerState::Ok,
                           audit::LayerState::Ok));
        in.push_back (car ("坏车", audit::LayerState::Ok, audit::LayerState::Warn,
                           audit::LayerState::Bad));
        in.push_back (car ("半坏车", audit::LayerState::Ok, audit::LayerState::Ok,
                           audit::LayerState::Warn));

        const audit::FleetSummary s = audit::fleetSummarize (in);
        check (s.entries.size () == 3, "C1 三台车都在");
        check (s.entries[0].name == "坏车", "C2 ★ 最脏的排第一（不通过的那台）");
        check (s.entries[1].name == "半坏车", "C3 其次是资料不全的那台");
        check (s.entries[2].name == "好车", "C4 最后才是好车");
        check (s.badCars == 1 && s.warnCars == 1 && s.okCars == 1, "C5 三类各数一台");
        check (s.exitCode () == 1, "C6 有坏车 → 退 1");
        check (s.headline ().find ("1 台不通过") != std::string::npos, "C7 结论说清几台不通过");
        check (s.headline ().find ("坏车") != std::string::npos, "C8 ★ 结论直接点名先看哪台");

        const audit::FleetEntry *d = s.dirtiest ();
        check (d != nullptr && d->name == "坏车", "C9 dirtiest() 与排序一致");
    }

    // ---- D 组：同脏度按名字（结果可复现） ----
    {
        std::vector<audit::FleetEntry> in;
        in.push_back (car ("丙", audit::LayerState::Ok, audit::LayerState::Ok,
                           audit::LayerState::Ok));
        in.push_back (car ("甲", audit::LayerState::Ok, audit::LayerState::Ok,
                           audit::LayerState::Ok));
        in.push_back (car ("乙", audit::LayerState::Ok, audit::LayerState::Ok,
                           audit::LayerState::Ok));
        const audit::FleetSummary s = audit::fleetSummarize (in);
        check (s.entries[0].name == "丙" && s.entries[1].name == "乙" && s.entries[2].name == "甲",
               "D1 同脏度按字节序排（UTF-8：丙 < 乙 < 甲），输入顺序不影响结果");
        check (s.exitCode () == 0, "D2 全好 → 退 0");
        check (s.headline ().find ("全都对得上") != std::string::npos, "D3 结论说「全都对得上」");
    }

    // ---- E 组：一台坏不拖累其他台 ----
    {
        // 一台三层全 Bad，另外两台全 Ok：三台都要出现在结果里
        std::vector<audit::FleetEntry> in;
        in.push_back (car ("全坏", audit::LayerState::Bad, audit::LayerState::Bad,
                           audit::LayerState::Bad));
        in.push_back (car ("甲", audit::LayerState::Ok, audit::LayerState::Ok,
                           audit::LayerState::Ok));
        in.push_back (car ("乙", audit::LayerState::Ok, audit::LayerState::Ok,
                           audit::LayerState::Ok));
        const audit::FleetSummary s = audit::fleetSummarize (in);
        check (s.entries.size () == 3, "E1 ★ 一台坏，另外两台照样出现在结果里（不早退）");
        check (s.okCars == 2, "E2 而且好车仍然算「通过」（信息没丢）");
        check (s.entries[0].name == "全坏", "E3 全坏的那台排第一");
        check (s.headline ().find ("另有") == std::string::npos, "E4 没有资料不全时不必说「另有」");
    }

    // ---- F 组：headline 的三种语气 + 边界 ----
    {
        std::vector<audit::FleetEntry> warnOnly;
        warnOnly.push_back (car ("甲", audit::LayerState::Ok, audit::LayerState::Warn,
                                 audit::LayerState::Ok));
        const audit::FleetSummary w = audit::fleetSummarize (warnOnly);
        check (w.exitCode () == 1, "F1 只有资料不全 → 也退 1");
        check (w.headline ().find ("不能当成「没问题」") != std::string::npos,
               "F2 ★ 只有资料不全时明说不能当成没问题");

        const audit::FleetSummary empty = audit::fleetSummarize ({});
        check (empty.exitCode () == 2, "F3 空车队 → 退 2（跟「车队全好」分开）");
        check (empty.headline ().find ("不是「车队全好」") != std::string::npos,
               "F4 空车队的结论里也要把这句话说出来");

        // 三层都"未提供"的车：不算坏，但它**什么都没证明** —— 不能算「通过」
        std::vector<audit::FleetEntry> skip;
        skip.push_back (car ("空车", audit::LayerState::Skipped, audit::LayerState::Skipped,
                             audit::LayerState::Skipped));
        skip.push_back (car ("好车", audit::LayerState::Ok, audit::LayerState::Ok,
                             audit::LayerState::Ok));
        const audit::FleetSummary sk = audit::fleetSummarize (skip);
        check (sk.skippedCars == 1 && sk.okCars == 1,
               "F5 ★ 三层都没给的车不算「通过」，单独记「一台都没查成」");
        check (sk.exitCode () == 1,
               "F6 那种车让车队结论退 1（不能把「没给」说成「没问题」）");
        check (sk.headline ().find ("一台都没查成") != std::string::npos,
               "F7 结论里单独把这台点出来");
        check (sk.entries[0].name == "空车",
               "F8 什么都没证明的车排在真好车前面（更要紧）");
    }

    // ---- G 组：一行看三层 ----
    {
        const audit::FleetEntry e = car ("甲", audit::LayerState::Ok, audit::LayerState::Warn,
                                        audit::LayerState::Bad);
        const std::string      s = audit::fleetLanes (e);
        check (s.find ("账 通过") != std::string::npos, "G1 第一个是账");
        check (s.find ("流 资料不全") != std::string::npos, "G2 第二个是流");
        check (s.find ("信封 不通过") != std::string::npos, "G3 第三个是信封");
        check (s.find ('|') == std::string::npos, "G4 没有竖线混进报告（清单里的分隔符不外泄）");
    }

    std::printf ("通过 %d 项，失败 %d 项\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

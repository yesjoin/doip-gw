// ============================================================================
// auditreport_selftest.cpp —— M40：巡检结论（纯逻辑）自测
//
// 这一层不碰文件、不碰密钥，只回答一个问题：
//   把若干层的"通过 / 资料不全 / 不通过 / 未提供"收起来，结论和退出码对不对？
// 所以它的断言全部是"给一组状态 → 要一个结论"，没有一个字节的 IO。
// ============================================================================
#include <cstdio>
#include <string>
#include "AuditReport.h"

using namespace doip;

static int gPass = 0;
static int gFail = 0;

static void CHECK (bool cond, const char *what)
{
    if (cond) { ++gPass; std::printf ("[ok ] %s\n", what); }
    else      { ++gFail; std::printf ("[FAIL] %s\n", what); }
}

static audit::Report make (std::initializer_list<audit::LayerState> states)
{
    audit::Report r;
    int i = 0;
    for (audit::LayerState s : states)
        r.add ("层" + std::to_string (++i), s, "detail");
    return r;
}

int main ()
{
    // ---- A 计数（4 项）----
    {
        const audit::Report r = make ({audit::LayerState::Ok, audit::LayerState::Ok,
                                       audit::LayerState::Warn, audit::LayerState::Bad,
                                       audit::LayerState::Skipped});
        CHECK (r.layers.size () == 5, "A1 层按加入顺序保留（5 层）");
        CHECK (r.okCount () == 2 && r.warnCount () == 1 && r.badCount () == 1 &&
               r.skippedCount () == 1,
               "A2 四种状态各数各的（2/1/1/1）");
        CHECK (r.layers[0].name == "层1" && r.layers[4].name == "层5", "A3 名字与顺序都对得上");
        CHECK (std::string (audit::stateName (audit::LayerState::Warn)) == "资料不全",
               "A4 「资料不全」有自己的名字（不和「不通过」混）");
    }

    // ---- B 退出码（5 项）----
    {
        CHECK (make ({}).exitCode () == 2, "B1 一层都没给 → 2（没东西可巡，不等于查过没问题）");
        CHECK (make ({audit::LayerState::Ok, audit::LayerState::Ok}).exitCode () == 0,
               "B2 全通过 → 0");
        CHECK (make ({audit::LayerState::Ok, audit::LayerState::Bad}).exitCode () == 1,
               "B3 有一层不通过 → 1");
        CHECK (make ({audit::LayerState::Ok, audit::LayerState::Warn}).exitCode () == 1,
               "B4 有一层资料不全 → 也是 1（但文案不同）");
        CHECK (make ({audit::LayerState::Skipped, audit::LayerState::Skipped}).exitCode () == 2,
               "B5 全都未提供 → 2（跟 B1 同一条规矩：没查就不算通过）");
    }

    // ---- C 结论文案（4 项）----
    {
        const std::string ok = make ({audit::LayerState::Ok, audit::LayerState::Ok}).headline ();
        CHECK (ok.find ("2 层都对得上") != std::string::npos &&
               ok.find ("没发现问题") != std::string::npos,
               "C1 全通过时说得出口「几层都对得上」");

        const std::string bad = make ({audit::LayerState::Bad, audit::LayerState::Ok}).headline ();
        CHECK (bad.find ("1 层不通过") != std::string::npos, "C2 有不通过时说清几层");

        const std::string warn = make ({audit::LayerState::Warn}).headline ();
        CHECK (warn.find ("资料不全") != std::string::npos &&
               warn.find ("不知道") != std::string::npos &&
               warn.find ("没发现问题") == std::string::npos,
               "C3 只有资料不全时**不许**说「没问题」（只能说不知道）");

        const std::string partly = make ({audit::LayerState::Ok, audit::LayerState::Skipped})
                                       .headline ();
        CHECK (partly.find ("另有 1 层这次没提供") != std::string::npos,
               "C4 通过 + 未提供：把「没提供」也数出来，别让人以为三层都查了");
    }

    // ---- D 优先级（3 项）----
    {
        const std::string both = make ({audit::LayerState::Bad, audit::LayerState::Warn})
                                     .headline ();
        CHECK (both.find ("不通过") != std::string::npos &&
               both.find ("资料不全") == std::string::npos,
               "D1 「不通过」压过「资料不全」（先说最要紧的）");

        const audit::Report empty;
        CHECK (empty.headline ().find ("没有可查的东西") != std::string::npos,
               "D2 空报告别说「没问题」（说明白是没给东西）");
        CHECK (empty.exitCode () == 2 && empty.layers.empty (), "D3 空报告：2 且 0 层");
    }

    // ---- E 边界（2 项）----
    {
        audit::Report r = make ({audit::LayerState::Ok});
        r.add ("层1", audit::LayerState::Ok, "重名也无所谓");
        CHECK (r.layers.size () == 2 && r.okCount () == 2,
               "E1 同一名字加两次：不去重（层本来就该由调用方编号）");
        CHECK (make ({audit::LayerState::Ok, audit::LayerState::Skipped}).exitCode () == 0,
               "E2 通过 + 未提供 → 0（没给的那层不算坏）");
    }

    std::printf ("通过 %d 项，失败 %d 项\n", gPass, gFail);
    return gFail == 0 ? 0 : 1;
}

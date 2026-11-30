// ============================================================================
// watchdecision_selftest.cpp —— M42：这一趟要不要出声（纯逻辑）
//
// 三档判据是这一步最容易写歪的地方：先后顺序一换，就会变成
// 「便条写不出去但数字没变 → 沉默」（守护进程悄无声息地死掉）。
// 所以每一条规则都要有一项，且**优先级**要有专门的项来钉。
// ============================================================================
#include <cstdint>
#include <cstdio>
#include <string>
#include "WatchDecision.h"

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

// 三层都通过、数字给定的一趟
static audit::Snapshot ok (std::uint32_t hits = 12)
{
    audit::Snapshot s;
    s.sec           = 1000;
    s.ledgerState   = 0;
    s.streamState   = 0;
    s.envState      = 0;
    s.ledgerRecords = 3;
    s.ledgerHits    = hits;
    s.streamLines   = 20;
    s.streamHits    = 8;
    s.beats         = 11;
    s.anchors       = 1;
    return s;
}

int main ()
{
    // ---- A 组：三档本身 ----
    {
        const audit::Snapshot a = ok ();

        audit::Decision d = audit::decideSpeak (true, true, a, a, 0, true);
        check (d.speak == audit::Speak::Silence, "A1 数字与结论都没变 → 沉默");
        check (!d.why.empty (), "A2 沉默也要有一句理由（回答「今天怎么没报警」）");

        audit::Snapshot b = a;
        b.ledgerHits += 5;
        d = audit::decideSpeak (true, true, a, b, 0, true);
        check (d.speak == audit::Speak::Summary, "A3 只有数字变了 → 摘要");

        audit::Snapshot c = a;
        c.ledgerState     = 2;
        d = audit::decideSpeak (true, true, a, c, 1, true);
        check (d.speak == audit::Speak::Full, "A4 有一层状态变了 → 全说");
    }

    // ---- B 组：四条"必须喊"的理由 ----
    {
        const audit::Snapshot a = ok ();

        audit::Decision d = audit::decideSpeak (false, false, a, a, 0, true);
        check (d.speak == audit::Speak::Full, "B1 第一次跑（没有上次）→ 全说");
        check (d.why.find ("第一次") != std::string::npos, "B2 理由点明是第一次");
        check (audit::decideSpeak (false, false, a, a, 0, false).speak == audit::Speak::Full,
               "B3 第一次跑 + 便条写不出去 → 仍全说（并没说成沉默）");

        d = audit::decideSpeak (true, false, a, a, 0, true);
        check (d.speak == audit::Speak::Full, "B4 上次的便条读不出来 → 全说");
        check (d.why.find ("读不出来") != std::string::npos, "B5 理由点明便条读不出来");

        d = audit::decideSpeak (true, true, a, a, 0, false);
        check (d.speak == audit::Speak::Full, "B6 便条没写出去 → 全说（否则沉默没有心跳）");
        check (d.why.find ("心跳") != std::string::npos, "B7 理由点明是心跳断了");

        audit::Snapshot c = a;
        c.envState        = 1;
        d = audit::decideSpeak (true, true, a, c, 1, true);
        check (d.speak == audit::Speak::Full, "B8 通过 → 资料不全（退出码 0→1）→ 全说");
        check (d.why.find ("结论变了") != std::string::npos, "B9 理由点明结论变了");
    }

    // ---- C 组：退出码没变但严重程度变了 ----
    {
        audit::Snapshot warn = ok ();
        warn.streamState     = 1;   // 资料不全 → 退出码 1
        audit::Snapshot bad  = warn;
        bad.streamState      = 2;   // 不通过 → 退出码**也**是 1

        check (audit::exitOfSnapshot (warn) == 1 && audit::exitOfSnapshot (bad) == 1,
               "C1 「资料不全」和「不通过」退出码都是 1（这就是必须看层状态的理由）");
        const audit::Decision d = audit::decideSpeak (true, true, warn, bad, 1, true);
        check (d.speak == audit::Speak::Full, "C2 退出码没变但严重程度变了 → 仍然全说");
        check (d.why.find ("一层") != std::string::npos, "C3 理由点明是层状态变了");
    }

    // ---- D 组：从快照反推退出码 ----
    {
        check (audit::exitOfSnapshot (ok ()) == 0, "D1 三层都通过 → 0");

        audit::Snapshot allSkipped;
        check (audit::exitOfSnapshot (allSkipped) == 2, "D2 三层都未提供（全 3）→ 2（跟「查过没问题」分开）");

        audit::Snapshot oneOk;
        oneOk.ledgerState = 0;
        check (audit::exitOfSnapshot (oneOk) == 0, "D3 只查了一层且通过 → 0（另两层未提供不算坏）");

        audit::Snapshot oneBad;
        oneBad.envState = 2;
        check (audit::exitOfSnapshot (oneBad) == 1, "D4 一层不通过 → 1");

        audit::Snapshot skippedAndOk;
        skippedAndOk.ledgerState = 3;
        skippedAndOk.streamState = 3;
        skippedAndOk.envState    = 0;
        check (audit::exitOfSnapshot (skippedAndOk) == 0, "D5 一通过 + 两未提供 → 0");
    }

    // ---- E 组：六个数字与三层状态逐项都要能感知 ----
    {
        const audit::Snapshot base = ok ();
        bool allCaught              = true;

        audit::Snapshot t = base;
        t.ledgerRecords += 1;
        allCaught = allCaught && audit::anyNumberChanged (base, t);
        t         = base;
        t.ledgerHits += 1;
        allCaught = allCaught && audit::anyNumberChanged (base, t);
        t         = base;
        t.streamLines += 1;
        allCaught = allCaught && audit::anyNumberChanged (base, t);
        t         = base;
        t.streamHits += 1;
        allCaught = allCaught && audit::anyNumberChanged (base, t);
        t         = base;
        t.beats += 1;
        allCaught = allCaught && audit::anyNumberChanged (base, t);
        t         = base;
        t.anchors += 1;
        allCaught = allCaught && audit::anyNumberChanged (base, t);
        check (allCaught, "E1 六个数字任意一个变都能被看见（没有哪个是死字段）");
        check (!audit::anyNumberChanged (base, base), "E2 一模一样 → 没变化");

        bool lanesCaught = true;
        audit::Snapshot u = base;
        u.ledgerState     = 1;
        lanesCaught = lanesCaught && audit::anyLayerChanged (base, u);
        u           = base;
        u.streamState = 2;
        lanesCaught = lanesCaught && audit::anyLayerChanged (base, u);
        u           = base;
        u.envState = 3;
        lanesCaught = lanesCaught && audit::anyLayerChanged (base, u);
        check (lanesCaught, "E3 三层状态任意一层变都能被看见");
        check (!audit::anyLayerChanged (base, base), "E4 一模一样 → 层状态没变化");
    }

    // ---- F 组：优先级（顺序反了就会静默死掉） ----
    {
        const audit::Snapshot a = ok ();
        // 数字没变 + 便条写不出去：必须"全说"，不能"沉默"
        const audit::Decision d = audit::decideSpeak (true, true, a, a, 0, false);
        check (d.speak == audit::Speak::Full,
               "F1 优先级：便条写不出去 压过 数字没变（否则沉默没有心跳）");

        // 只有数字变了，但便条坏了：必须"全说"，不能"摘要"
        audit::Snapshot b = a;
        b.beats += 1;
        check (audit::decideSpeak (true, false, a, b, 0, true).speak == audit::Speak::Full,
               "F2 优先级：便条读不出来 压过 只有数字变了");
        check (audit::decideSpeak (true, true, a, b, 0, false).speak == audit::Speak::Full,
               "F3 优先级：便条写不出去 压过 只有数字变了");
        // 数字变了 + 层状态也变了：全说
        audit::Snapshot c = b;
        c.envState        = 2;
        check (audit::decideSpeak (true, true, a, c, 1, true).speak == audit::Speak::Full,
               "F4 优先级：结论变了（退出码 0→1）压过 数字变了");
    }

    std::printf ("通过 %d 项，失败 %d 项\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

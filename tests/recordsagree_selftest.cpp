// ============================================================================
// recordsagree_selftest.cpp —— M48：两份记录对得上吗
//
// 分五组，共 28 项：
//   A 一致（5）
//   B 状态冲突（6）
//   C 覆盖不同（7）
//   D 边界（6）
//   E 排序（4）
// ============================================================================
#include <cstdio>
#include <string>
#include <vector>
#include "CheckRuns.h"
#include "CheckpointBaseline.h"
#include "FleetBaseline.h"
#include "RecordsAgree.h"

using namespace doip::audit;

static int g_pass = 0;
static int g_fail = 0;

static void ck (bool ok, const std::string &what)
{
    if (ok) { ++g_pass; std::printf ("[ok ] %s\n", what.c_str ()); }
    else { ++g_fail; std::printf ("[FAIL] %s\n", what.c_str ()); }
}
static void ckEqI (long want, long got, const std::string &what)
{
    if (want == got) ck (true, what);
    else ck (false, what + "（期望 " + std::to_string (want) + "，实到 " + std::to_string (got) + "）");
}
static void ckEqS (const std::string &want, const std::string &got, const std::string &what)
{
    if (want == got) ck (true, what);
    else ck (false, what + "（期望 " + want + "，实到 " + got + "）");
}

static Snapshot snap (int l, int s, int e)
{
    Snapshot x;
    x.sec         = 100;   // M49：秒是「哪一趟」的凭据，两边得一样才比
    x.ledgerState = l;
    x.streamState = s;
    x.envState    = e;
    return x;
}

static void addCar (FleetCheckpoint &c, const std::string &name, int l, int s, int e)
{
    FleetLine fl;
    fl.name = name;
    fl.snap = snap (l, s, e);
    c.cars.push_back (fl);
}

// 一次巡检：{"名字","三位状态"} × N
static RunEntry entryOf (std::uint32_t seq, const std::vector<std::pair<std::string, std::string>> &cells)
{
    RunEntry e;
    e.seq = seq;
    e.sec = 100;
    for (const auto &p : cells)
    {
        RunCell c;
        c.name  = p.first;
        c.state = p.second;
        e.cells.push_back (c);
    }
    return e;
}

int main ()
{
    // ---------------------------------------------------------------- A
    std::printf ("== A 一致 ==\n");
    {
        FleetCheckpoint c;
        addCar (c, "车A", 0, 0, 0);
        addCar (c, "车B", 1, 2, 0);

        RunLog log;
        log.entries.push_back (entryOf (1, {{"车A", "000"}, {"车B", "120"}}));

        const RecordAgree r = checkRecords (c, log);
        ck (r.ok (), "A1 两份一样 → 没有缺口");
        ckEqI (0, static_cast<long> (r.items.size ()), "A2 items 空");
        ckEqI (2, r.compared, "A3 两台都对上了");
    }
    {
        FleetCheckpoint c;
        addCar (c, "车A", 3, 3, 3);   // 未提供也是状态，照样比
        RunLog log;
        log.entries.push_back (entryOf (1, {{"车A", "333"}}));
        ck (checkRecords (c, log).ok (), "A4 三位都是「未提供」也照样对得上");
    }

    // ---------------------------------------------------------------- B
    std::printf ("== B 状态冲突 ==\n");
    {
        FleetCheckpoint c;
        addCar (c, "车A", 0, 1, 0);   // 010
        RunLog log;
        log.entries.push_back (entryOf (1, {{"车A", "200"}}));   // 200

        const RecordAgree r = checkRecords (c, log);
        ckEqI (1, static_cast<long> (r.items.size ()), "B1 ★ 三个字符不同 → 记一条");
        ckEqI (0, r.items[0].kind, "B2 kind 0（状态冲突）");
        ckEqS ("010", r.items[0].inCheck, "B3 便条那三位原样留着");
        ckEqS ("200", r.items[0].inRuns, "B4 历史那三位也原样留着");
        ckEqS ("车A", r.items[0].name, "B5 点名");
        ckEqI (0, r.compared, "B6 冲突的不算「对上了」");
    }
    {
        // 只差一位也要报
        FleetCheckpoint c;
        addCar (c, "车A", 0, 0, 0);
        RunLog log;
        log.entries.push_back (entryOf (1, {{"车A", "001"}}));
        ck (!checkRecords (c, log).ok (), "B7 ★ 只差最后一位也算不一致");
    }

    // ---------------------------------------------------------------- C
    std::printf ("== C 覆盖不同 ==\n");
    {
        FleetCheckpoint c;
        addCar (c, "车A", 0, 0, 0);
        addCar (c, "车B", 0, 0, 0);   // 便条里有，历史没有
        RunLog log;
        log.entries.push_back (entryOf (1, {{"车A", "000"}}));

        const RecordAgree r = checkRecords (c, log);
        ckEqI (1, static_cast<long> (r.items.size ()), "C1 便条多一台 → 一条");
        ckEqI (1, r.items[0].kind, "C2 kind 1（便条有历史没）");
        ckEqS ("车B", r.items[0].name, "C3 报的是车B");
        ckEqS ("000", r.items[0].inCheck, "C4 便条那三位带出来");
        ckEqS ("", r.items[0].inRuns, "C5 历史那边是空的（不是 000）");
    }
    {
        FleetCheckpoint c;
        addCar (c, "车A", 0, 0, 0);
        RunLog log;
        log.entries.push_back (entryOf (1, {{"车A", "000"}, {"车C", "222"}}));

        const RecordAgree r = checkRecords (c, log);
        ckEqI (1, static_cast<long> (r.items.size ()), "C6 历史多一台 → 一条");
        ckEqI (2, r.items[0].kind, "C7 kind 2（历史有便条没）");
        ckEqS ("222", r.items[0].inRuns, "C8 历史那三位带出来");
    }

    // ---------------------------------------------------------------- D
    std::printf ("== D 边界 ==\n");
    {
        FleetCheckpoint c;
        addCar (c, "车A", 0, 0, 0);
        ck (checkRecords (c, RunLog ()).ok (), "D1 没有历史 → 不说（无从比）");
        ckEqI (0, checkRecords (c, RunLog ()).compared, "D2 也没有「对上了」的台数");
    }
    {
        RunLog log;
        log.entries.push_back (entryOf (1, {{"车A", "000"}}));
        // M49 起：便条里没车就没有秒，判断不了「是不是同一趟」，所以不比
        ck (checkRecords (FleetCheckpoint (), log).ok (), "D3 便条是空的 → 没有秒可比，不比");
    }
    {
        // ★ 只跟最后一行比：前面几行不一样不算
        FleetCheckpoint c;
        addCar (c, "车A", 0, 0, 0);
        RunLog log;
        log.entries.push_back (entryOf (1, {{"车A", "222"}}));
        log.entries.push_back (entryOf (2, {{"车A", "000"}}));
        ck (checkRecords (c, log).ok (), "D4 ★ 只比最后一行（更早的行不参与）");
    }
    {
        FleetCheckpoint c;
        addCar (c, "车A", 0, 0, 0);
        RunLog log;
        log.entries.push_back (entryOf (1, {{"车A", "000"}}));
        log.entries.back ().cells.clear ();   // 最后一行有，但没有这台
        const RecordAgree r = checkRecords (c, log);
        ckEqI (1, static_cast<long> (r.items.size ()), "D5 最后一行存在但没这台 → kind 1");
        ckEqI (1, r.items[0].kind, "D6 不是「一致」，是「记漏了」");
    }

    // ---------------------------------------------------------------- E
    std::printf ("== E 排序 ==\n");
    {
        FleetCheckpoint c;
        addCar (c, "甲", 0, 0, 0);   // 状态冲突
        addCar (c, "丙", 0, 0, 0);   // 便条有历史没
        addCar (c, "乙", 0, 0, 0);   // 状态冲突
        RunLog log;
        log.entries.push_back (entryOf (1, {{"甲", "222"}, {"乙", "222"}}));

        const RecordAgree r = checkRecords (c, log);
        ckEqI (3, static_cast<long> (r.items.size ()), "E1 三条");
        ckEqI (0, r.items[0].kind, "E2 ★ 状态冲突排前面");
        ckEqI (0, r.items[1].kind, "E3 第二条也是冲突");
        ckEqI (1, r.items[2].kind, "E4 覆盖不同排最后");
    }
    {
        FleetCheckpoint c;
        addCar (c, "乙", 0, 0, 0);
        addCar (c, "丙", 0, 0, 0);
        RunLog log;
        log.entries.push_back (entryOf (1, {{"乙", "111"}, {"丙", "111"}}));
        const RecordAgree r = checkRecords (c, log);
        ckEqS ("丙", r.items[0].name, "E5 同类按 UTF-8 字节序（丙 < 乙）");
        ckEqS ("乙", r.items[1].name, "E6 顺序可复现");
    }

    // ---------------------------------------------------------------- F
    std::printf ("== F 不是同一趟就不比（M49）==\n");
    {
        FleetCheckpoint c;
        addCar (c, "车A", 0, 0, 0);   // 便条的秒是 100
        RunLog log;
        log.entries.push_back (entryOf (1, {{"车A", "222"}}));
        log.entries.back ().sec = 200;   // 历史记的是别的趟
        const RecordAgree r = checkRecords (c, log);
        ck (r.ok (), "F1 ★ 秒不同 → 不比（不是「一致」，是「不是同一趟」）");
        ckEqI (0, r.compared, "F2 也不算「对上了」");
    }
    {
        FleetCheckpoint c;
        addCar (c, "车A", 0, 0, 0);
        RunLog log;
        log.entries.push_back (entryOf (1, {{"车A", "222"}}));   // 同为 100
        const RecordAgree r = checkRecords (c, log);
        ckEqI (1, static_cast<long> (r.items.size ()), "F3 秒相同 → 照常比（这里是冲突）");
    }
    {
        FleetCheckpoint c;   // 便条里没车 → 没有秒
        RunLog log;
        log.entries.push_back (entryOf (1, {{"车A", "222"}}));
        ck (checkRecords (c, log).ok (), "F4 便条空 → 没有秒可比，不比");
    }

    std::printf ("\n通过 %d 项，失败 %d 项\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

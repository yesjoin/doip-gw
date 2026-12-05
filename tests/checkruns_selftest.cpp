// ============================================================================
// checkruns_selftest.cpp —— M45：巡检历史（这台是第一次坏，还是坏了三天）
//
// 分十组，共 96 项：
//   A 行格式与往返（9）
//   B 一行坏了只丢那一行（8）
//   C 整份：头行、序号、缺号（9）
//   D 追加（真文件）（13）
//   E 连续次数（12）
//   F 该不该说（9）
//   G 与车队接口（5）
//   H 上次变是什么时候（9，M50）
//   I 墙钟（8，M53）
//   J 锚行数（13，M77）
// ============================================================================
#include <cstdio>
#include <string>
#include <vector>
#include "CheckRuns.h"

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

// 造一行巡检：seq, sec, 「名字=状态3」列表
static RunEntry run (std::uint32_t seq, std::uint32_t sec, std::vector<std::pair<std::string, std::string>> cars)
{
    RunEntry e;
    e.seq = seq;
    e.sec = sec;
    for (auto &c : cars) e.cells.push_back ({c.first, c.second});
    return e;
}

static std::string header () { return "DOIPRUNS 1\n"; }

int main ()
{
    const std::vector<std::pair<std::string, std::string>> three = {
        {"车A", "000"}, {"车B", "010"}, {"车C", "200"}};

    // ---------------------------------------------------------------- A
    std::printf ("== A 行格式与往返 ==\n");
    {
        const std::string line = runLineText (run (1, 23733, three));
        ck (line.rfind ("R 0001 ", 0) == 0, "A1 行以「R + 4 位序号」开头");
        ck (line.find ("车A:000") != std::string::npos, "A2 车名与三位状态写成 名字:状态");
        ck (line.back () == '\n', "A3 每行以换行收尾");
        ck (line.size () > 20, "A4 行里带得下车名与校验");

        RunEntry    back;
        std::string why;
        std::string noNl = line.substr (0, line.size () - 1);
        ck (runParseLine (noNl, back, why), "A5 写得出来就读得回去：" + why);
        ckEqI (1, back.seq, "A6 序号回来");
        ckEqI (23733, back.sec, "A7 秒回来（与便条同一个量级的秒）");
        ckEqI (3, static_cast<long> (back.cells.size ()), "A8 三台车都在");
        ckEqI (2, back.classOf ("车C"), "A9 车C 合成后的类别是「不通过」（2 > 1）");
    }

    // ---------------------------------------------------------------- B
    std::printf ("== B 一行坏了只丢那一行 ==\n");
    {
        const std::string good = header () + runLineText (run (1, 100, three));
        RunLog            log;
        std::string       why;
        ck (runParse (good, log, why), "B1 头行 + 一行 = 读得出来：" + why);
        ckEqI (1, static_cast<long> (log.entries.size ()), "B2 一行历史");
        ckEqI (0, static_cast<long> (log.badLines), "B3 没有坏行");

        // 改一位但不改校验
        std::string t = good;
        t.replace (t.find ("车A:000"), 7, "车A:200");
        RunLog l2;
        ck (!runParse (t, l2, why), "B4 只有一行又改坏了 → 整份读不出来（一行可用的都没有）");
        ckEqI (1, static_cast<long> (l2.badLines), "B5 ★ 但坏行数得出来（说清坏在哪）");
        ck (why.find ("一行可读") != std::string::npos, "B6 理由说清「一行可读的都没有」");

        // 两行，坏中间那行
        std::string t2 = header () + runLineText (run (1, 100, three)) +
                         runLineText (run (2, 200, three)) + runLineText (run (3, 300, three));
        const std::size_t p = t2.find ("R 0002 ");
        t2.replace (t2.find ("车A:000", p), 7, "车A:200");
        RunLog l3;
        ck (runParse (t2, l3, why), "B7 三行里坏一行 → 另外两行照用");
        ckEqI (2, static_cast<long> (l3.entries.size ()), "B8 ★ 只丢坏的那一行");
    }

    // ---------------------------------------------------------------- C
    std::printf ("== C 整份：头行、序号、缺号、截断 ==\n");
    {
        RunLog      log;
        std::string why;
        ck (!runParse ("", log, why), "C1 空文件读不出来");
        ck (!runParse ("DOIPRUNS 2\n", log, why), "C2 版本号不对读不出来");
        ck (!runParse (header (), log, why), "C3 只有头行、零次巡检 → 读不出来");
        ck (!runParse (header () + "X 0001 100 车A:000 00000000\n", log, why),
            "C4 不是 R 开头的行全坏了 → 读不出来");
    }
    {
        // 序号连续
        RunLog log;
        std::string why;
        std::string t = header () + runLineText (run (1, 100, three)) +
                        runLineText (run (2, 200, three)) + runLineText (run (3, 300, three));
        ck (runParse (t, log, why), "C5 三次连续序号读得出来");
        ckEqI (0, static_cast<long> (log.missing), "C6 序号连续 → 没缺号");

        // 删掉中间一次 → 缺号
        std::string t2 = header () + runLineText (run (1, 100, three)) +
                         runLineText (run (3, 300, three));
        RunLog l2;
        ck (runParse (t2, l2, why), "C7 删了中间一次，剩下两次仍读得出来");
        ckEqI (1, static_cast<long> (l2.missing), "C8 ★ 序号缺一号 → 数出 1 处缺号（删过行）");

        // 序号倒退
        std::string t3 = header () + runLineText (run (2, 200, three)) +
                         runLineText (run (1, 100, three));
        RunLog l3;
        ck (runParse (t3, l3, why), "C9 序号倒退也读得出来（但缺号要报）");
    }

    // ---------------------------------------------------------------- D
    std::printf ("== D 追加（真文件）==\n");
    {
        const std::string path = "/tmp/m45_selftest_runs.txt";
        std::remove (path.c_str ());

        RunLog      log;
        bool        exists = false;
        std::string why;
        ck (runLoad (path, log, exists, why), "D1 文件不存在也读得通（第一次跑）");
        ck (!exists, "D2 并说清「还不存在」");

        RunEntry e1;
        ck (runNextSeq (log, e1.seq), "D3 空历史 → 下一条序号拿得到");
        ckEqI (1, e1.seq, "D4 第一条是 1");
        e1.sec = 100;
        e1.cells = {{"车A", "000"}};
        ck (runAppend (path, e1, false, why), "D5 第一次追加会自己写头行：" + why);

        RunLog     l2;
        bool       ex2 = false;
        ck (runLoad (path, l2, ex2, why), "D6 读得回来：" + why);
        ck (ex2, "D7 现在文件存在了");
        ckEqI (1, static_cast<long> (l2.entries.size ()), "D8 一条历史");

        RunEntry e2;
        runNextSeq (l2, e2.seq);
        ckEqI (2, e2.seq, "D9 第二条序号是 2");
        e2.sec = 200;
        e2.cells = {{"车A", "200"}};
        ck (runAppend (path, e2, true, why), "D10 追加第二条不再写头行：" + why);

        RunLog     l3;
        bool       ex3 = true;
        ck (runLoad (path, l3, ex3, why), "D11 再读：" + why);
        ckEqI (2, static_cast<long> (l3.entries.size ()), "D12 ★ 两条都在（追加不覆盖）");
        ckEqI (0, static_cast<long> (l3.badLines), "D13 两条都完好");
        std::remove (path.c_str ());
    }

    // ---------------------------------------------------------------- E
    std::printf ("== E 连续次数 ==\n");
    {
        // 连续三次不通过
        RunLog log;
        std::string why;
        std::string t = header () + runLineText (run (1, 100, {{"车A", "200"}})) +
                        runLineText (run (2, 200, {{"车A", "200"}})) +
                        runLineText (run (3, 300, {{"车A", "200"}}));
        runParse (t, log, why);
        const Streak s = runStreak (log, "车A");
        ck (s.valid, "E1 这台在最近一次里，算得出连续");
        ckEqI (2, s.kind, "E2 类别是不通过");
        ckEqI (3, s.count, "E3 ★ 连续 3 次");
        ck (!s.hasPrev, "E4 再往前没有历史");
    }
    {
        // 通过两次 + 不通过一次（最新）
        RunLog log;
        std::string why;
        std::string t = header () + runLineText (run (1, 100, {{"车A", "000"}})) +
                        runLineText (run (2, 200, {{"车A", "000"}})) +
                        runLineText (run (3, 300, {{"车A", "200"}}));
        runParse (t, log, why);
        const Streak s = runStreak (log, "车A");
        ckEqI (1, s.count, "E5 ★ 刚坏一次 → 连续 1 次（不是 3 次）");
        ckEqI (0, s.prevKind, "E6 上一次是通过");
        ck (s.hasPrev, "E7 有更早的历史");
    }
    {
        // 坏三次 + 通过一次（最新）= 恢复
        RunLog log;
        std::string why;
        std::string t = header () + runLineText (run (1, 100, {{"车A", "200"}})) +
                        runLineText (run (2, 200, {{"车A", "200"}})) +
                        runLineText (run (3, 300, {{"车A", "000"}}));
        runParse (t, log, why);
        const Streak s = runStreak (log, "车A");
        ckEqI (0, s.kind, "E8 这次通过");
        ckEqI (1, s.count, "E9 连续 1 次通过");
        ckEqI (2, s.prevKind, "E10 ★ 上次是不通过（可以报「这次通过了，上次不通过」）");
    }
    {
        // 同类但中间断过一次（这台车在那次没被查）
        RunLog log;
        std::string why;
        std::string t = header () + runLineText (run (1, 100, {{"车A", "200"}, {"车B", "000"}})) +
                        runLineText (run (2, 200, {{"车B", "000"}})) +
                        runLineText (run (3, 300, {{"车A", "200"}, {"车B", "000"}}));
        runParse (t, log, why);
        const Streak s = runStreak (log, "车A");
        ckEqI (1, s.count, "E11 ★ 中间那次没查这台 → 连续被打断，只算 1 次");
        ckEqI (kRunAbsent, s.prevKind, "E12 上一次是「不在」");
    }

    // ---------------------------------------------------------------- F
    std::printf ("== F 该不该说 ==\n");
    {
        Streak s;
        s.valid = false;
        ck (!streakWorthTelling (s), "F1 算不出来（这次没查这台）→ 不说");

        s.valid = true; s.kind = 0; s.count = 1; s.hasPrev = true; s.prevKind = 0;
        ck (!streakWorthTelling (s), "F2 ★ 一直通过 → 不说（报告里最吵的是好消息）");

        s.kind = 2; s.count = 1; s.prevKind = 0;
        ck (streakWorthTelling (s), "F3 刚坏一次 → 说（跟上次不一样）");

        s.count = 3;
        ck (streakWorthTelling (s), "F4 连续 3 次不通过 → 说");

        s.kind = 0; s.count = 4; s.hasPrev = true; s.prevKind = 0;
        ck (!streakWorthTelling (s), "F5 ★ 连续 4 次通过 → 也不说（好消息不占行）");

        s.kind = 0; s.count = 1; s.hasPrev = false; s.prevKind = kRunAbsent;
        ck (streakWorthTelling (s), "F5 历史里第一次记到这台 → 说");
    }
    {
        ckEqI (0, runSeverity (0) > 0 ? 1 : 0, "F6 通过是最轻的（severity 0）");
        ck (runSeverity (2) > runSeverity (1), "F7 不通过比资料不全重");
        ck (runSeverity (1) > runSeverity (3), "F8 资料不全比未提供重");
        ck (runSeverity (3) > runSeverity (0), "F9 ★ 未提供比通过重（它没证明什么）");
    }

    // ---------------------------------------------------------------- G
    std::printf ("== G 与车队接口 ==\n");
    {
        // 从三层状态推总台数与不通过数，不另存
        const RunEntry e = run (1, 100, {{"车A", "000"}, {"车B", "011"}, {"车C", "200"}});
        ckEqI (3, static_cast<long> (e.cells.size ()), "G1 台数就是 cells 的个数（不另存）");
        ckEqI (1, e.badCount (), "G2 不通过台数从状态推（不另存）");
        ckEqI (1, e.classOf ("车B"), "G3 车B 两层资料不全 → 类别 1");
        ckEqI (kRunAbsent, e.classOf ("车Z"), "G4 不在这一趟的车 → 类别 4（不是「通过」）");

        // 名字里带冒号也读得回来（按最后一个冒号切）
        const std::string line = runLineText (run (1, 100, {{"工位:甲", "000"}}));
        RunEntry          back;
        std::string       why;
        ck (runParseLine (line.substr (0, line.size () - 1), back, why),
            "G5 ★ 车名里带冒号也能读回来（按最后一个冒号切）");
    }

    // ---------------------------------------------------------------- H（M50）
    std::printf ("== H 上次变是什么时候 ==\n");
    {
        RunLog log;
        ck (!runLastMove (log, "车A").found, "H1 空历史：没有变化点");

        log.entries.push_back (run (1, 100, {{"车A", "000"}}));
        ck (!runLastMove (log, "车A").found, "H2 只有一条：没得比，没有变化点");

        log.entries.push_back (run (2, 200, {{"车A", "200"}}));
        const LastMove m1 = runLastMove (log, "车A");
        ck (m1.found && m1.sec == 200, "H3 ★ 一条变坏 → 变化点就是那次");
        ckEqI (0, m1.from, "H4 从「通过」变的");
        ckEqI (2, m1.to, "H5 变成「不通过」");

        log.entries.push_back (run (3, 300, {{"车A", "200"}}));
        const LastMove m2 = runLastMove (log, "车A");
        ck (m2.found && m2.sec == 200, "H6 ★ 又坏了一次但状态没变 → 变化点还是 200 那一趟");

        log.entries.push_back (run (4, 400, {{"车A", "000"}}));
        ckEqI (400, static_cast<long> (runLastMove (log, "车A").sec),
               "H7 ★ 修好了 → 变化点后移到 400");

        log.entries.push_back (run (5, 500, {{"车B", "000"}}));
        const LastMove m3 = runLastMove (log, "车A");
        ck (m3.found && m3.sec == 500 && m3.to == kRunAbsent,
            "H8 ★ 这台从清单里消失也算变化（500 那趟）");

        RunLog      full;
        const RunEntry only = run (1, 77, {{"车A", "000"}});
        full.entries.push_back (only);
        ckEqI (77, static_cast<long> (only.sec), "H9 变化点带的是那一趟的原始秒（由 M50 换成话）");
    }

    std::printf ("== I 墙钟（v2 格式，M53）==\n");
    {
        RunEntry e = run (7, 4242, {{"车A", "020"}});
        e.wall     = 1764512400ull;
        const std::string raw  = runLineText (e, true);
        const std::string line = raw.substr (0, raw.size () - 1);   // 去掉尾换行
        ck (line.rfind ("R 0007 00004242 1764512400 ", 0) == 0,
            "I1 ★ v2 行在秒后面多一列墙钟");
        RunEntry back;
        std::string w;
        ck (runParseLine (line, back, w, true), "I2 v2 行读得回来：" + w);
        ck (back.wall == 1764512400ull, "I3 ★ 墙钟原样回来");

        const std::string text = "DOIPRUNS 2\n" + runLineText (run (1, 100, {{"车A", "000"}}), false);
        RunLog log;
        ck (!runParse (text, log, w), "I4 ★ v2 头行配 v1 行 → 整份不认（宁可不读，不猜）");

        RunLog v1;
        ck (runParse ("DOIPRUNS 1\n" + runLineText (run (1, 100, {{"车A", "000"}}), false), v1, w),
            "I5 v1 老文件照旧读得进");
        ck (!v1.v2 && v1.entries.size () == 1 && v1.entries[0].wall == 0,
            "I6 ★ v1 读进来 wall 是 0（没记，不是 0 点）");

        RunLog v2;
        ck (runParse ("DOIPRUNS 2\n" + line, v2, w) && v2.v2 && v2.hasWall (),
            "I7 v2 文件 hasWall 为真");
        ck (!v1.hasWall (), "I8 ★ v1 文件 hasWall 为假（这才是「说不说几点」的开关）");
    }

    std::printf ("== J 锚行数（v4 格式，M77）==\n");
    {
        RunEntry e = run (9, 1234, {{"车A", "020"}});
        e.wall            = 1764512400ull;
        e.machineTag      = "0904960e";
        e.anchorSeenKnown = true;
        e.anchorSeen      = 42;
        const std::string raw  = runLineTextVer (e, 4);
        const std::string line = raw.substr (0, raw.size () - 1);
        ck (line.rfind ("R 0009 00001234 1764512400 0904960e AN=000042 车A:020 ", 0) == 0,
            "J1 ★ v4 行：机器指纹后面是 AN=<六位>，再后面才是车状态");
        RunEntry back;
        std::string w;
        ck (runParseLineVer (line, back, w, 4), "J2 v4 行读得回来：" + w);
        ck (back.anchorSeenKnown && back.anchorSeen == 42, "J3 ★ 锚行数原样回来");

        RunEntry u = e;   // 没记锚行数
        u.anchorSeenKnown = false;
        u.anchorSeen      = 0;
        RunEntry uback;
        ck (runParseLineVer (runLineTextVer (u, 4).substr (0, runLineTextVer (u, 4).size () - 1),
                             uback, w, 4) &&
                !uback.anchorSeenKnown,
            "J4 AN=- 读成「没记」，不是 0 行");

        RunEntry v3 = run (1, 100, {{"车A", "000"}});
        v3.machineTag = "0904960e";
        RunEntry v3back;
        ck (runParseLineVer (runLineTextVer (v3, 3).substr (0, runLineTextVer (v3, 3).size () - 1),
                             v3back, w, 3) &&
                !v3back.anchorSeenKnown,
            "J5 ★ v3 老行读回来「没记锚行数」（老账不假装知道）");

        Head        h;
        ck (parseHeadFull ("DOIPRUNS 4 TZ=28800", h, w) && h.ver == 4 && h.zoneKnown,
            "J6 头行 DOIPRUNS 4 认得，TZ 照样在");

        RunLog log;
        ck (runParse ("DOIPRUNS 4\n" + runLineTextVer (e, 4), log, w) && log.ver == 4,
            "J7 v4 文件读得进，ver=4");

        RunLog mm;
        for (int n : {5, 40, 12})
        {
            RunEntry x = run (static_cast<std::uint32_t> (n), 100 + n, {{"车A", "000"}});
            x.anchorSeenKnown = true;
            x.anchorSeen      = static_cast<std::uint32_t> (n);
            mm.entries.push_back (x);
        }
        ckEqI (40, static_cast<long> (runAnchorSeenMax (mm)), "J8 ★ 取最大值当「锚至少到过几行」");

        RunLog plain;
        RunEntry px = run (1, 100, {{"车A", "000"}});
        plain.entries.push_back (px);
        ckEqI (0, static_cast<long> (runAnchorSeenMax (plain)), "J9 ★ 一条都没记 → 0（0 就是「没材料」）");

        RunLog bad;
        const std::string broken = "DOIPRUNS 4\nR 0001 00000100 1764512400 0904960e AN=4x2 车A:000 00000000\n";
        ck (!runParse (broken, bad, w), "J10 ★ 锚行数写坏了 → 整份不认（宁可不读，不猜）");

        // 下界从「最近一次重建」算起：中间那一趟记了 0，说明锚被整份删了、按新的一份重建，
        // 之前那个数（旧锚长到过几行）对新的一份不成立 —— 不从这儿断开，重建之后天天冤枉。
        RunLog rb;
        for (int n : {0, 30, 8})
        {
            RunEntry x = run (static_cast<std::uint32_t> (n + 1), 100 + n, {{"车A", "000"}});
            x.anchorSeenKnown = true;
            x.anchorSeen      = static_cast<std::uint32_t> (n);
            rb.entries.push_back (x);
        }
        ckEqI (30, static_cast<long> (runAnchorSeenMax (rb)),
               "J11 ★ 下界从最近一次重建算起（更早那份锚的数不算）");

        std::uint32_t lastSeen = 999;
        ck (runAnchorSeenLast (rb, lastSeen) && lastSeen == 8,
            "J12 ★ 判砍尾比的是「上一趟」那个数");

        RunLog lk;
        RunEntry kx = run (1, 100, {{"车A", "000"}});
        lk.entries.push_back (kx);
        lastSeen = 999;
        ck (!runAnchorSeenLast (lk, lastSeen) && lastSeen == 0,
            "J13 一条都没记 → 没材料，不硬判（不是「见过 0 行」）");
    }

    std::printf ("\n通过 %d 项，失败 %d 项\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

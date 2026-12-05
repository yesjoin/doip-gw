// ============================================================================
// doip-checkup.cpp —— M40：一次巡检，一个结论
//
// 前面每个里程碑都会判"这一份材料坏不坏"：越权账（M33/M35）、流式账（M36/M37）、
// 信封与多处锚（M38/M39）。但它们各说各的，没人回答现场真正要问的那句话：
//
//   **这一趟下来，这台车有没有可疑？手里这些材料能不能拿来下结论？**
//
// 这个工具不新增任何判据 —— 它只是把已有的判据按"层"摆好，跑完一遍再汇总。
// 加新机制是里程碑的事，把机制用好是这一层的事。
//
// （名字不叫 audit：M29 的 doip-audit 已经在做"位子账 + ECU 流水对账"，
//   那是"还原是谁"，这里是"判断这批材料可不可信"，两件事。）
//
// 用法：
//   doip-checkup [--deny-ledger 路径] [--stream 路径] [--envelope 路径]... [--key 64hex]
//
// 退出码：
//   0 至少查了一层，且全部通过（"未提供"不算坏）
//   1 有"不通过"或"资料不全"
//   2 一层都没给
// ============================================================================
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <algorithm>
#include <string>
#include <map>
#include <utility>
#include <vector>
#include "ActivationAuth.h"
#include "AuditReport.h"
#include "CheckpointBaseline.h"
#include "WatchDecision.h"
#include "DenyEnvelope.h"
#include "DenyLedger.h"
#include "DenyStream.h"
#include "FleetReport.h"
#include "FleetBaseline.h"
#include "CheckRuns.h"
#include "FlapWatch.h"
#include "TrendStrip.h"
#include "RecordsAgree.h"
#include "RunChange.h"
#include "TimeWords.h"
#include "RestartMark.h"
#include "SegmentTime.h"
#include "WallClock.h"
#include "ClockJump.h"
#include "LocalZone.h"
#include "ZoneDrift.h"
#include "MachineTag.h"
#include "RunLock.h"
#include "RecSet.h"
#include "RunStamp.h"
#include "RunAnchor.h"

using namespace doip;

namespace
{

void usage (const char *me)
{
    std::fprintf (
        stderr,
        "用法：%s [--deny-ledger 路径] [--stream 路径] [--envelope 路径]... [--key 64位十六进制]\n"
        "      一层都不给 → 退 2（没东西可巡，不等于查过没问题）\n"
        "      --deny-ledger：越权账（聚合，M33/M35）——查格式、SUM、SIG\n"
        "      --stream    ：流式账（M36/M37）——查每行 MAC、序号、收尾 Z\n"
        "      --envelope  ：信封（M38/M39，可重复给）——查账是不是被截过、几处锚是否一致\n"
        "      --key       ：验签密钥；不给就只报「未验证」，不判坏\n"
        "      --baseline  ：上次的快照（M41）。给了就对比「变了什么」——\n"
        "                    只报变化，不报变好变坏；基线坏了也不影响退出码（它是便条，不是证据）\n"
        "      --save      ：把这次的结果写成快照，下次用 --baseline 读\n"
        "      --quiet     ：按判据决定说多少（M42）。没变化就一行不打；只有数字变了\n"
        "                    只说「哪多了哪少了」；结论变了 / 第一次跑 / 便条坏了才全说。\n"
        "                    退出码不受影响（沉默也是 0）。给 cron 用：\n"
        "                      doip-checkup ... --baseline f --save f --quiet 2>>/var/log/checkup.log\n"
        "      --watch N   ：自己每 N 秒跑一遍（隐含 --quiet，M42），Ctrl-C / SIGTERM 干净退出。\n"
        "                    给了 --baseline 没给 --save 时，自动回写同一个文件（不滚动就永远跟最早的自己比）。\n"
        "                    沉默不代表没跑：基线的秒一直在往前滚，那就是心跳。\n"
        "      --fleet     ：车队清单（M43）——一行一台车，跑完按「脏度」倒序排。\n"
        "                    格式：FLEET 1 / T 名字|账|流|信封 / SUM 16hex；某层不给写 -\n"
        "      --fleet + --baseline / --save（M44）：车队便条，回答「哪台车比上次脏了」。\n"
        "                    一台车一行：FLEETCHECK 1 / C 名字 秒8 状态3 账条4 账次8 流行6 流挡6 心跳6 锚2 / SUM 16hex\n"
        "                    ★ 逐台比，只报变了的车；新车出现、车从清单里消失单独报。\n"
        "                    ★ 不给 --baseline 就是第一次跑（全说）；便条坏了照样全说（它是便条，不是证据）。\n"
        "                    ★ 与 --quiet / --watch 可以一起用：整队都没变 → 整体沉默；\n"
        "                      只有数字变 → 只报哪台哪项多了少了；结论变 / 有车进出 → 全说。\n"
        "      --fleet + --runs（M45）：巡检历史，回答「这台是第一次坏，还是已经坏了三天」。\n"
        "                    一次巡检追加一行：R 序号4 秒10 名字:状态3 ... 8hex（每行自带校验）\n"
        "                    ★ 只追加、不覆盖：整份 SUM 每写一次都要重写全文，那不叫历史。\n"
        "                    ★ 行坏了只丢那一行；序号缺号（删过行）、重号（同一趟记了两遍）、\n"
        "                    回退（文件被覆盖/拼接）分开报。用 --runs 才记。\n"
        "                    ★ 循环模式（--watch）下改成「变了才记」：三层状态与历史\n"
        "                      最后一条一样就不写（便条照滚，那是心跳）。单趟照旧每次一条。\n"
        "                    ★ M68：头行的 DROPPED 会和归档对一遍（主 ≥ .1、逐级不增、\n"
        "                      行的时间不倒流）。对不上单独点名，不装作没看见。\n"
        "      --fleet + --runs 还会打印「稳不稳」（M46）：时好时坏的车单独列一段。\n"
        "                    ★ 判据是「坏成 ≥ 2 段」不是「切换次数」：净 脏 脏 净 是一段\n"
        "                      故障修好了，不算来回；脏 净 脏 才报。\n"
        "                    ★ 「不在」的那些次跳过（不算干净也不算脏），窗口固定最近 10 次。\n"
        "      --fleet + --runs + --tz（M56/M57）：这份历史是哪个时区记的。\n"
        "                    ★ 正常不用给：新文件头行自带 TZ=，老文件按本机这个时区解释。\n"
        "                    ★ 只在「老文件、又在别的时区打开」时才需要人说话：\n"
        "                      带符号是小时（+8 / -5 / +5:30），不带符号是秒（28800）。\n"
        "                      给了就以你为准，并且明说它和历史头行一致不一致。\n"
        "      --lock-wait 毫秒（M63 叫 --runs-wait）：加锁等多久。默认 2000。\n"
        "      --runs-keep 条数：历史主文件留多少条，超了就把前一半挪到 <--runs>.1。\n"
        "                    默认 500；0 = 不归档（只增不减）。读的时候按 .N … .1 → 主文件接起来。\n"
        "                    滚出去（最旧那一级被删）的次数记在头行 DROPPED= 里，\n"
        "                    报告会说「一共几次」；没有这个字段就只能说「手上还有几次」。\n"
        "      --anchor 文件（M70）：账在另一个文件里也记一份（每趟一行，只增不减）。\n"
        "                    锚里的最大值是下界：账变得比它还小就是被改过 —— 签名抹掉了、\n"
        "                    改完又重签一遍，都躲不过。★ 必须放到「改账的人碰不到的地方」\n"
        "                    （另一个目录 / 另一台机器 / 只读介质）；放在同一个目录等于没锚。\n"
        "                    没带 --key 就不写锚：没有 MAC 的锚谁都能改，写了只是给人安全感。\n"
        "                    ★ 为什么要锁：追加一行是「读最后一条 → 算序号 → 写」，\n"
        "                      两个人同时跑会写出同一个序号。锁是 <文件>.lock。\n"
        "                    ★ M64：--save 便条也锁。一趟要写两份记录时，两把锁\n"
        "                      **一起拿**：有一份拿不到，两份都不写 —— 只写一半会让\n"
        "                      便条和历史指不上同一趟，M48 会报一个我们自己造的假矛盾。\n"
        "                    ★ 等不到就**不记**，报告照出，并且明说这次为什么没记。\n"
        "                      0 = 不等，只试一次（脚本里要立刻给结论就用这个）。\n",
        me);
}

// 越权账这一层：能读 → 通过（有签名没验 → 资料不全）；读不出来 → 不通过。
void auditLedger (const std::string &path, const auth::Secret *key, audit::Report &rep,
                  audit::Snapshot &snap)
{
    deny::DenyLedger L;
    std::string      why;
    snap.ledgerState = 2;
    if (!deny::DenyLedger::load (path, L, why, key))
    {
        rep.add ("越权账", audit::LayerState::Bad, why);
        return;
    }
    snap.ledgerRecords = static_cast<std::uint32_t> (L.size ());
    snap.ledgerHits    = static_cast<std::uint32_t> (L.totalHits ());
    std::string d = std::to_string (L.size ()) + " 条记录，合计 " +
                    std::to_string (L.totalHits ()) + " 次挡回";
    if (L.hasSig () && !L.sigVerified ())
    {
        // 能读、能算，但"可信"这一条悬着 —— 结论只能说不知道，不能说没问题。
        d += "；有签名但没给 --key，签名未验证";
        snap.ledgerState = 1;
        rep.add ("越权账", audit::LayerState::Warn, d);
        return;
    }
    d += L.hasSig () ? "；签名已验证" : "；无签名（v1 账，只能证明没坏，证明不了没改）";
    snap.ledgerState = 0;
    rep.add ("越权账", audit::LayerState::Ok, d);
}

// 流式账这一层：能读且正常收尾 → 通过；能读但没收尾 → 资料不全；读不出来 → 不通过。
void auditStream (const std::string &path, const auth::Secret *key, audit::Report &rep,
                  audit::Snapshot &snap)
{
    deny::StreamLedger S;
    std::string        why;
    snap.streamState = 2;
    if (!deny::StreamLedger::load (path, S, why, key))
    {
        rep.add ("流式账", audit::LayerState::Bad, why);
        return;
    }
    snap.streamLines = static_cast<std::uint32_t> (S.totalLines ());
    snap.streamHits  = static_cast<std::uint32_t> (S.size ());
    snap.beats       = static_cast<std::uint32_t> (S.heartbeats ());
    std::string d = "共 " + std::to_string (S.totalLines ()) + " 行（挡回 " +
                    std::to_string (S.size ()) + " + 心跳 " + std::to_string (S.heartbeats ()) +
                    (S.closed () ? " + 收尾 1" : "") + "）";
    if (!S.closed ())
    {
        d += "；没有收尾行 Z，只是一段片段（kill -9 / 掉电都长这样）";
        snap.streamState = 1;
        rep.add ("流式账", audit::LayerState::Warn, d);
        return;
    }
    if (!S.verified ())
    {
        d += "；没给 --key，每行 MAC 未验证";
        snap.streamState = 1;
        rep.add ("流式账", audit::LayerState::Warn, d);
        return;
    }
    d += "；每行 MAC 全部对得上";
    snap.streamState = 0;
    rep.add ("流式账", audit::LayerState::Ok, d);
}

// 信封这一层：几处锚都说一致 → 通过；不一致 / 读不出来 → 不通过。
void auditEnvelopes (const std::vector<std::string> &paths, const auth::Secret *key,
                     const std::string &streamPath, audit::Report &rep, audit::Snapshot &snap)
{
    const std::string name = "信封（" + std::to_string (paths.size ()) + " 处）";
    snap.envState = 2;
    snap.anchors  = static_cast<std::uint32_t> (paths.size ());

    // 信封是"账的旁证"，没有账就无从核起 —— 这本身是参数用法错误，不是账坏。
    if (streamPath.empty ())
    {
        rep.add (name, audit::LayerState::Bad,
                 "给了信封却没给 --stream：信封描述的是「那份账应该长什么样」，没有账无法核对");
        return;
    }

    std::vector<deny::Envelope> envs;
    for (const std::string &p : paths)
    {
        deny::Envelope e;
        std::string    why;
        if (!deny::envelopeLoad (p, e, why, key))
        {
            rep.add (name, audit::LayerState::Bad, "读不出来（" + p + "）：" + why);
            return;
        }
        envs.push_back (e);
    }

    std::string text, why;
    if (!deny::readWholeFile (streamPath, text, why))
    {
        rep.add (name, audit::LayerState::Bad, "账读不回来：" + why);
        return;
    }

    if (envs.size () == 1)
    {
        const deny::EnvelopeVerdict v = deny::envelopeCheck (envs[0], text);
        if (v.status == deny::EnvelopeVerdict::Match)
        {
            snap.envState = 0;
            rep.add (name, audit::LayerState::Ok,
                     "对上了（记 " + std::to_string (envs[0].total) + " 行含头行）");
        }
        else
            rep.add (name, audit::LayerState::Bad, v.why);
        return;
    }

    const deny::ManyVerdict mv = deny::envelopeCheckMany (envs, text);
    switch (mv.status)
    {
    case deny::ManyVerdict::Agree:
        snap.envState = 0;
        rep.add (name, audit::LayerState::Ok, mv.why);
        break;
    case deny::ManyVerdict::Partial:
        // 最值得查的一种：见证者自己打架了。
        rep.add (name, audit::LayerState::Bad, "锚之间不一致 —— " + mv.why);
        break;
    default:
        rep.add (name, audit::LayerState::Bad, mv.why);
        break;
    }
}

struct Ctx
{
    std::string              ledgerPath;
    std::string              streamPath;
    std::vector<std::string> envelopePaths;
    const auth::Secret      *key = nullptr;
};

struct Outcome
{
    audit::Report   rep;
    audit::Snapshot snap;   // M41：这一趟的可比较数字
};

// 跑一趟：三层核完、组好快照。**只算不打** ——
// 因为 M42 要先知道"便条写出去没有"才能决定说多少，打印必须挪到后面。
Outcome runOnce (const Ctx &c)
{
    Outcome o;
    // ★ 逐层不早退：第一层坏了，也要把后面两层核完 ——
    //   巡检要一次看清全貌，不然下一次重跑还是只看到第一层。
    if (!c.ledgerPath.empty ()) auditLedger (c.ledgerPath, c.key, o.rep, o.snap);
    else o.rep.add ("越权账", audit::LayerState::Skipped, "这次没给 --deny-ledger");
    if (!c.streamPath.empty ()) auditStream (c.streamPath, c.key, o.rep, o.snap);
    else o.rep.add ("流式账", audit::LayerState::Skipped, "这次没给 --stream");
    if (!c.envelopePaths.empty ())
        auditEnvelopes (c.envelopePaths, c.key, c.streamPath, o.rep, o.snap);
    else o.rep.add ("信封", audit::LayerState::Skipped, "这次没给 --envelope");
    o.snap.sec = deny::nowSec ();

    // 层状态写进快照：与 report 用的是同一份判定（不另算一遍，免得两处打架）。
    for (const audit::Layer &l : o.rep.layers)
    {
        if (l.name == "越权账") o.snap.ledgerState = static_cast<int> (l.state);
        else if (l.name == "流式账") o.snap.streamState = static_cast<int> (l.state);
        else if (l.name.compare (0, 6, "信封") == 0) o.snap.envState = static_cast<int> (l.state);
    }
    return o;
}

// 对比那一段（M41 的格式，一个字不改）
void printCompare (const std::string &baselinePath, const audit::Snapshot &before,
                   const audit::Snapshot &now)
{
    std::printf ("--- 对比上次（%s，第 %u 秒那次）---\n", baselinePath.c_str (),
                 static_cast<unsigned> (before.sec));
    const std::vector<std::string> ch = audit::describeChanges (before, now);
    if (ch.empty ())
        std::printf ("和上次比没有变化（数字一模一样——真没变，还是只换了账没换场景？）\n");
    else
        for (const std::string &line : ch)
            std::printf ("  · %s\n", line.c_str ());
    std::printf ("  （只报变化，不替人判断「这是变好还是变坏」）\n");
}

struct PrintOpts
{
    std::string baselinePath;   // 空 = 不比对
    std::string savePath;       // 空 = 不写
    bool        savedOk  = true;
    std::string saveWhy;
    bool        hasBefore = false;
    audit::Snapshot before;
    bool        beforeOk = true;
    std::string beforeWhy;
    // M64：这一趟没记上，所以连基线都没读 —— 不能说成「没有上次的基线」
    // （那样人以为自己第一次跑，其实只是撞上了另一趟巡检）。
    bool        beforeSkipped = false;
    std::string skipWhy;
};

// 按 speak 决定打多少。Full 分支必须与 M41 的输出**逐字相同** —— 老脚本与老断言都靠它。
void printOutcome (const Outcome &o, const PrintOpts &p, audit::Speak speak)
{
    const int rc = o.rep.exitCode ();

    if (speak == audit::Speak::Silence) return;

    if (speak == audit::Speak::Summary)
    {
        // 只有数字变了：不重播三层清单，只给人"哪多了哪少了"+ 一句结论没变。
        std::printf ("=== doip-checkup：只有数字变了 ===\n");
        if (p.hasBefore && p.beforeOk)
            printCompare (p.baselinePath, p.before, o.snap);
        std::printf ("--- 结论（未变）---\n%s\n", o.rep.headline ().c_str ());
        return;
    }

    std::printf ("=== doip-checkup：%zu 层巡检 ===\n", o.rep.layers.size ());
    for (std::size_t i = 0; i < o.rep.layers.size (); ++i)
    {
        const audit::Layer &l = o.rep.layers[i];
        std::printf ("[%zu/%zu] %-14s %-8s %s\n", i + 1, o.rep.layers.size (), l.name.c_str (),
                     audit::stateName (l.state), l.detail.c_str ());
    }

    // ★ M41：基线对比。基线是**便条**不是证据 ——
    //   读不出来（文件不在 / 被改坏）只报一句，**不影响退出码**：
    //   退出码回答的是"这批材料能不能下结论"，跟"上次记了什么"是两个问题。
    if (!p.baselinePath.empty ())
    {
        if (p.beforeSkipped && !p.hasBefore)
            std::printf ("--- 对比上次 ---\n这一趟没跟上次比：%s\n"
                         "  （没记上的趟不读基线 —— 读到别人正在写的那份，只能拿它瞎比。"
                         "这次只说现在什么状态）\n",
                         p.skipWhy.c_str ());
        else if (!p.hasBefore || !p.beforeOk)
            std::printf ("--- 对比上次 ---\n基线读不出来（%s）：%s\n"
                         "  （基线只是便条，坏了不影响这次巡检的结论）\n",
                         p.baselinePath.c_str (),
                         p.hasBefore ? p.beforeWhy.c_str () : "没有上次的基线");
        else
            printCompare (p.baselinePath, p.before, o.snap);
    }

    std::printf ("--- 结论 ---\n%s\n", o.rep.headline ().c_str ());

    if (rc == 1 && o.rep.warnCount () > 0 && o.rep.badCount () == 0)
        std::printf ("（退 1 的原因只是「资料不全」：再去拿一份完整的材料，别当成发现篡改）\n");

    if (!p.savePath.empty ())
    {
        if (p.savedOk)
            std::printf ("快照：已写 %s（下次用 --baseline %s 对比）\n", p.savePath.c_str (),
                         p.savePath.c_str ());
        else
            std::printf ("快照：写失败 —— %s（不影响本次结论）\n", p.saveWhy.c_str ());
    }
}

// ---- M42：可被信号打断的等待 ----
volatile std::sig_atomic_t g_stop = 0;
// M69：头行签名验不过。不改报告的结构，只在退出码上补一刀 ——
// 「车有没有问题」和「文件有没有被动过」是两件事，但后者更硬，不能退 0 了事。
bool g_headSigBad = false;
// M70：外锚对不上（账比锚见过的还小）—— 同一条道理，账不可信就不能退 0。
bool g_anchorBad = false;

extern "C" void onStop (int)
{
    g_stop = 1;
}

void sleepShort (long ms)
{
    struct timespec ts;
    ts.tv_sec  = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    nanosleep (&ts, nullptr);
}

// 分片睡：每 100ms 看一眼 flag，这样 Ctrl-C / systemctl stop 最多 0.1 秒就停
void sleepInterruptible (long ms)
{
    for (long left = ms; left > 0 && !g_stop; left -= 100) sleepShort (left < 100 ? left : 100);
}

// M70：把一份文本整个读进来。exists=false 不是错（第一次用锚）。
bool readTextFile (const std::string &path, std::string &out, bool &exists, std::string &why)
{
    std::FILE *f = std::fopen (path.c_str (), "rb");
    if (f == nullptr)
    {
        if (errno == ENOENT) { exists = false; return true; }
        why = std::string ("打不开 ") + path + "（" + std::strerror (errno) + "）";
        return false;
    }
    exists = true;
    char        buf[4096];
    std::size_t n = 0;
    while ((n = std::fread (buf, 1, sizeof buf, f)) > 0) out.append (buf, n);
    const bool ok = std::ferror (f) == 0;
    std::fclose (f);
    if (!ok) why = "读不动 " + path;
    return ok;
}

// M70：锚是追加写的。fresh=true 时先写头行 —— 顺序反了，整份锚都读不出来。
// M78：写账之前先探一次「锚到底能不能追加」。
//   为什么要提前探：账是先落盘的（锚行要记账写完之后的样子：链指纹、窗口、桶），
//   等写完账再知道「锚写不进去」，账里那一行已经替锚记了「这趟又长了一行」——
//   下一趟一读就少一行，程序自己判「锚被砍了尾巴」，冤枉。
//   探不到就不记那 +1，也不假装写过。
//   探的是「能不能写」，不是「写了一定成功」：磁盘满在 write 那一刻才报，那是残余（见报告 §10）。
bool probeAnchorAppendable (const std::string &path, bool exists, std::string &why)
{
    if (exists)
    {
        std::FILE *f = std::fopen (path.c_str (), "ab");
        if (f == nullptr)
        {
            why = std::string ("锚写不进去（打不开 ") + path + "：" + std::strerror (errno) + "）";
            return false;
        }
        std::fclose (f);
        return true;
    }
    // 锚还不存在：看它所在的目录能不能新建
    const std::string probe = path + ".probe";
    std::FILE        *f     = std::fopen (probe.c_str (), "wb");
    if (f == nullptr)
    {
        why = std::string ("锚写不进去（建不了 ") + probe + "：" + std::strerror (errno) + "）";
        return false;
    }
    std::fclose (f);
    std::remove (probe.c_str ());
    return true;
}

bool appendAnchor (const std::string &path, const runanchor::Line &l, const auth::Secret &key,
                   bool fresh, std::string &why)
{
    std::FILE *f = std::fopen (path.c_str (), fresh ? "wb" : "ab");
    if (f == nullptr)
    {
        why = std::string ("锚写不进去（打不开 ") + path + "：" + std::strerror (errno) + "）";
        return false;
    }
    std::string out;
    if (fresh) out = std::string (runanchor::kHeader) + "\n";
    out += runanchor::lineOf (l, key);
    const bool ok = std::fwrite (out.data (), 1, out.size (), f) == out.size () &&
                    std::fflush (f) == 0;
    std::fclose (f);
    if (!ok) why = "锚写失败（" + path + "）";
    return ok;
}

// M71：把 .3 / .2 / .1 / 主文件 按「从旧到新」读成一串数据行（跳过各文件第一行的头），
// 滚成一个指纹。只在两处用：写锚时记下来，下一趟巡检时重算一遍跟它对。
//
// 顺序按 .3 → .2 → .1 → 主文件：滚动是「主文件 → .1 → .2 → .3」，
// 越靠后的号越旧。顺序本身不影响判真假（两边用同一把尺），但写清楚了才好对日志。
std::string chainOfRuns (const std::string &runsPath)
{
    std::vector<std::string> lines;
    const std::string        files[4] = {runsPath + ".3", runsPath + ".2", runsPath + ".1",
                                  runsPath};
    for (const std::string &f : files)
    {
        std::string text;
        std::string why;
        bool        exists = false;
        if (!readTextFile (f, text, exists, why) || !exists) continue;
        std::istringstream in (text);
        std::string        line;
        bool               first = true;
        while (std::getline (in, line))
        {
            if (first) { first = false; continue; }   // 头行不参与：它记的是 DROPPED/时区
            if (line.empty ()) continue;
            lines.push_back (line);
        }
    }
    return runanchor::chainDigest (lines);
}

// M73：只收「序号落在 [hi-width+1, hi] 这一小段」的数据行，报两样：
//   位图 —— 这 32 个位置里哪些序号还在（条数怎么变都比）
//   指纹 —— 这些行按序号滚出来的摘要（位图一样时才比这个）
// 窗口的右端是**锚自己记下的那个序号**，所以下一趟追加进来的新行撑不走它。
void windowOfRuns (const std::string &runsPath, std::uint32_t hi, std::size_t width,
                   std::uint32_t &bits, std::string &digest)
{
    bits = 0;
    digest.clear ();
    const std::uint32_t lo = (hi + 1 > width) ? static_cast<std::uint32_t> (hi + 1 - width) : 1;
    std::vector<std::pair<unsigned long, std::string>> got;
    const std::string files[4] = {runsPath + ".3", runsPath + ".2", runsPath + ".1", runsPath};
    for (const std::string &f : files)
    {
        std::string text;
        std::string why;
        bool        exists = false;
        if (!readTextFile (f, text, exists, why) || !exists) continue;
        std::istringstream in (text);
        std::string        line;
        bool               first = true;
        while (std::getline (in, line))
        {
            if (first) { first = false; continue; }   // 头行
            if (line.empty ()) continue;
            // 第二段就是序号（十进制）；读不出来就跳过这一行，不猜
            const std::size_t p = line.find (' ');
            if (p == std::string::npos) continue;
            const std::size_t q = line.find (' ', p + 1);
            if (q == std::string::npos) continue;
            const std::string num = line.substr (p + 1, q - p - 1);
            bool              ok  = !num.empty ();
            for (char c : num)
                if (c < '0' || c > '9') { ok = false; break; }
            if (!ok) continue;
            const unsigned long seq = std::strtoul (num.c_str (), nullptr, 10);
            if (seq >= lo && seq <= hi) got.emplace_back (seq, line);
        }
    }
    std::sort (got.begin (), got.end (),
               [] (const auto &a, const auto &b) { return a.first < b.first; });
    std::vector<std::string> lines;
    for (const auto &kv : got)
    {
        bits |= (1u << static_cast<std::uint32_t> (kv.first - lo));
        lines.push_back (kv.second);
    }
    if (!lines.empty ()) digest = runanchor::chainDigest (lines);
}

// M74：按序号分桶重算 —— 桶 b 装序号 (b-1)*32+1 … b*32，桶满了就该一动不动。
// 从第 1 桶往上数：满一桶就把它的摘要推进桶链；遇到不满的桶就停手（记下是第几桶）。
// 最底下那几桶不满 = 被 keep 滚出去了，不算改（rolled）；中间不满 = 少了行（firstShort）。
void bucketsOfRuns (const std::string &runsPath, std::uint32_t upto, runanchor::BucketProbe &out)
{
    out = runanchor::BucketProbe ();
    if (upto == 0) return;
    const std::uint32_t top = upto * runanchor::kBucket;
    std::map<unsigned long, std::string> by;   // 只收桶里的序号，别的不管
    const std::string files[4] = {runsPath + ".3", runsPath + ".2", runsPath + ".1", runsPath};
    for (const std::string &f : files)
    {
        std::string text;
        std::string why;
        bool        exists = false;
        if (!readTextFile (f, text, exists, why) || !exists) continue;
        std::istringstream in (text);
        std::string        line;
        bool               first = true;
        while (std::getline (in, line))
        {
            if (first) { first = false; continue; }
            if (line.empty ()) continue;
            const std::size_t p = line.find (' ');
            if (p == std::string::npos) continue;
            const std::size_t q = line.find (' ', p + 1);
            if (q == std::string::npos) continue;
            const std::string num = line.substr (p + 1, q - p - 1);
            bool              ok  = !num.empty ();
            for (char c : num)
                if (c < '0' || c > '9') { ok = false; break; }
            if (!ok) continue;
            const unsigned long seq = std::strtoul (num.c_str (), nullptr, 10);
            if (seq >= 1 && seq <= top) by[seq] = line;
        }
    }
    std::vector<std::string> parts;
    for (std::uint32_t b = 1; b <= upto; ++b)
    {
        const unsigned long lo = static_cast<unsigned long> (b - 1) * runanchor::kBucket + 1;
        const unsigned long hi = lo + runanchor::kBucket - 1;
        std::vector<std::string> rowsIn;
        std::vector<unsigned long> missing;
        for (unsigned long s = lo; s <= hi; ++s)
        {
            const auto it = by.find (s);
            if (it == by.end ()) missing.push_back (s);
            else rowsIn.push_back (it->second);
        }
        if (missing.empty ())
        {
            parts.push_back ("B" + std::to_string (b) + " " + runanchor::chainDigest (rowsIn));
            out.done = b;
            continue;
        }
        // 缺的全是最低那一段（连续）→ 是从头上滚出去的，不是被删的
        bool prefix = true;
        for (std::size_t i = 0; i < missing.size (); ++i)
            if (missing[i] != lo + i) { prefix = false; break; }
        if (prefix && out.done == 0)
        {
            ++out.rolled;
            continue;
        }
        out.firstShort   = b;
        out.firstMissing = static_cast<std::uint32_t> (missing.front ());
        break;
    }
    if (!parts.empty ()) out.digest = runanchor::chainDigest (parts);
}

}   // namespace

int main (int argc, char **argv)
{
    std::string ledgerPath, streamPath, keyHex, baselinePath, savePath, fleetPath, runsPath, anchorPath;
    std::vector<std::string> envelopePaths;
    bool quiet     = false;
    long watchSec  = 0;
    // M57：人手指定「这份历史是在哪个时区记的」。没给就是 kZoneUnset。
    int  tzArgSec  = audit::kZoneUnset;
    // M63：写历史前先拿锁，等这么久（毫秒）。默认 2 秒 ——
    // 撞上的通常只是另一趟巡检正在写，等一下就过去了。
    // M64：同一把等的尺度也用在便条上，所以通用名是 --lock-wait，
    //      --runs-wait 继续有效（M63 的写法不用改）。
    int  lockWaitMs = 2000;
    bool lockWaitGiven = false;
    // M66：主文件留多少条（超了滚一半到 <runs>.1）。0 = 不归档。
    std::size_t runsKeep      = 500;
    bool        runsKeepGiven = false;
    // M61：本机指纹。算不出来就是空串 —— 那就什么都不带、什么都不比。
    const std::string myTag = doip::machine::tag ();

    // M63/M64：拿一把锁，话术顺手放进 lk.why。
    // hard 只有 Got::failed（打不开/权限/路径是目录）才为真 ——
    // 那和「写不进去」是同一类事（要人去看），busy 才是「等一会儿」。
    auto takeLock = [&] (doip::runlock::Lock &lk, const std::string &path, bool &hard) -> bool
    {
        const doip::runlock::Got g = doip::runlock::acquire (lk, path + ".lock", lockWaitMs, lk.why);
        hard = (g == doip::runlock::Got::failed);
        if (g != doip::runlock::Got::ok)
            lk.why = doip::runlock::lockWords (g, path + ".lock", lockWaitMs);
        return g == doip::runlock::Got::ok;
    };

    for (int i = 1; i < argc; ++i)
    {
        const char *a = argv[i];
        if (std::strcmp (a, "--deny-ledger") == 0 && i + 1 < argc) ledgerPath = argv[++i];
        else if (std::strcmp (a, "--stream") == 0 && i + 1 < argc) streamPath = argv[++i];
        else if (std::strcmp (a, "--envelope") == 0 && i + 1 < argc)
            envelopePaths.push_back (argv[++i]);
        else if (std::strcmp (a, "--key") == 0 && i + 1 < argc) keyHex = argv[++i];
        else if (std::strcmp (a, "--baseline") == 0 && i + 1 < argc) baselinePath = argv[++i];
        else if (std::strcmp (a, "--save") == 0 && i + 1 < argc) savePath = argv[++i];
        else if (std::strcmp (a, "--fleet") == 0 && i + 1 < argc) fleetPath = argv[++i];
        else if (std::strcmp (a, "--runs") == 0 && i + 1 < argc) runsPath = argv[++i];
        else if (std::strcmp (a, "--quiet") == 0) quiet = true;
        else if (std::strcmp (a, "--tz") == 0 && i + 1 < argc)
        {
            // M57：--tz 只说「这份历史是哪个时区记的」，不改本机时区、不动系统设置
            std::string why;
            if (!zone::parseTzArg (argv[++i], tzArgSec, why))
            {
                std::fprintf (stderr, "%s\n", why.c_str ());
                return 2;
            }
        }
        else if (std::strcmp (a, "--runs-wait") == 0 || std::strcmp (a, "--lock-wait") == 0)
        {
            // M63：等锁的上限。0 是合法值（只试一次），负数不是。
            // 上限 60 秒：再长就是在替人做「要不要一直等」的决定，那是 cron 该管的事。
            // M64：两个名字同一个东西 —— --runs-wait 是 M63 的叫法（当时只锁历史），
            //       现在便条也锁，所以通用名叫 --lock-wait；老的写法继续有效。
            char      *end = nullptr;
            const long v   = std::strtol (argv[++i], &end, 10);
            if (end == argv[i] || *end != '\0' || v < 0 || v > 60000)
            {
                std::fprintf (stderr, "--lock-wait（同 --runs-wait）要一个 0..60000 的毫秒数（0 = 不等）\n");
                return 2;
            }
            lockWaitMs = static_cast<int> (v);
            lockWaitGiven = true;
        }
        else if (std::strcmp (a, "--runs-keep") == 0 && i + 1 < argc)
        {
            // M66：主文件留多少条。超过就滚一半到 <runs>.1。
            // 0 = 不归档（有人就想让文件只增不减）；上限 100000 免得一次滚出天量 IO。
            char      *end = nullptr;
            const long v   = std::strtol (argv[++i], &end, 10);
            if (end == argv[i] || *end != '\0' || v < 0 || v > 100000)
            {
                std::fprintf (stderr, "--runs-keep 要一个 0..100000 的条数（0 = 不归档）\n");
                return 2;
            }
            runsKeep      = static_cast<std::size_t> (v);
            runsKeepGiven = true;
        }
        else if (std::strcmp (a, "--anchor") == 0 && i + 1 < argc)
        {
            // M70：外锚 —— 同一个账，在另一个文件里也记一份。
            // 只有放到「改账的人碰不到的地方」才有用，所以必须人明确指路径。
            anchorPath = argv[++i];
        }
        else if (std::strcmp (a, "--watch") == 0 && i + 1 < argc)
        {
            char         *end = nullptr;
            const long    v   = std::strtol (argv[++i], &end, 10);
            if (end == argv[i] || *end != '\0' || v <= 0 || v > 604800)
            {
                std::fprintf (stderr, "--watch 要一个 1..604800 的秒数（最多一周）\n");
                return 2;
            }
            watchSec = v;
            quiet    = true;   // --watch 就是"自己循环的 --quiet"
        }
        else if (std::strcmp (a, "-h") == 0 || std::strcmp (a, "--help") == 0)
        {
            usage (argv[0]);
            return 0;
        }
        else
        {
            std::fprintf (stderr, "不认识的参数：%s\n", a);
            usage (argv[0]);
            return 2;
        }
    }

    // 密钥：给了就必须是 64 位十六进制。错的密钥比没有密钥更糟 ——
    // 它会让"验不过"变成一句空话（什么都能验不过，等于什么都没验）。
    auth::Secret        secret{};
    const auth::Secret *key = nullptr;
    if (!keyHex.empty ())
    {
        if (!auth::parseSecret (keyHex, secret))
        {
            std::fprintf (stderr, "--key 要是 64 位十六进制（32 字节 HMAC 密钥）\n");
            return 2;
        }
        key = &secret;
    }

    // --runs 只跟车队一起用：历史记的是「一次车队巡检一条」
    if (!runsPath.empty () && fleetPath.empty ())
    {
        std::fprintf (stderr,
                      "--runs 只跟 --fleet 一起用：历史记的是「一次车队巡检一条」，\n"
                      "  单台巡检的「连续几次」是另一件事，现在不掺在一起。\n");
        return 2;
    }

    // --tz 说的是「这份历史是哪个时区记的」，没有历史就无处可用
    if (tzArgSec != audit::kZoneUnset && runsPath.empty ())
    {
        std::fprintf (stderr,
                      "--tz 只跟 --runs 一起用：它回答的是「这份历史是哪个时区记的」，\n"
                      "  没有历史就没有时刻要解释。\n");
        return 2;
    }

    // M63：--runs-wait 也一样 —— 它是「等锁多久」，没有要写的文件就没锁可等。
    // M64：能等的文件从「只有历史」变成「历史或便条」，所以两个都没给才拒。
    // 静默接受一个什么都没做的参数，比拒绝更坏：人以为它生效了。
    if (lockWaitGiven && runsPath.empty () && savePath.empty ())
    {
        std::fprintf (stderr,
                      "--lock-wait（同 --runs-wait）只跟 --runs / --save 一起用：\n"
                      "  它说的是「写文件前等锁多久」，没有要写的文件就没有锁要等。\n");
        return 2;
    }

    // M66：--runs-keep 说的是「历史这份文件留多长」，没给 --runs 就没有文件可滚。
    if (runsKeepGiven && runsPath.empty ())
    {
        std::fprintf (stderr,
                      "--runs-keep 只跟 --runs 一起用：它说的是「历史文件留多少条」，\n"
                      "  没有历史文件就没有东西要滚。\n");
        return 2;
    }

    // M70：--anchor 记的是「这次巡检看到的历史」，没有历史就没什么可锚的。
    if (!anchorPath.empty () && runsPath.empty ())
    {
        std::fprintf (stderr,
                      "--anchor 只跟 --runs 一起用：它记的是「这次巡检看到的那份历史」，\n"
                      "  没有 --runs 就没有账可锚。\n");
        return 2;
    }

    // ---- 车队模式（M43 汇总 / M44 车队基线 / M45 历史）----
    if (!fleetPath.empty ())
    {
        // 单台参数与车队模式混用是无意义的：清单里每台车的路径都在清单里。
        // 与其猜"你给的这个 --deny-ledger 是想给哪台车"，不如直接说清。
        if (!ledgerPath.empty () || !streamPath.empty () || !envelopePaths.empty ())
        {
            std::fprintf (stderr,
                          "--fleet 用的是清单里的路径，不能再给 --deny-ledger / --stream / --envelope\n"
                          "  （想只巡一台车，就别用 --fleet）\n");
            return 2;
        }

        std::string text, why;
        if (!deny::readWholeFile (fleetPath, text, why))
        {
            std::fprintf (stderr, "读不到车队清单 %s：%s\n", fleetPath.c_str (), why.c_str ());
            return 2;
        }
        std::vector<audit::FleetRow> rows;
        if (!audit::fleetParse (text, rows, why))
        {
            std::fprintf (stderr, "车队清单有问题（%s）：%s\n", fleetPath.c_str (), why.c_str ());
            return 2;
        }

        // --watch 时若给了 --baseline 没给 --save，就回写同一个文件（与单台模式同一规矩）
        if (watchSec > 0 && savePath.empty () && !baselinePath.empty ()) savePath = baselinePath;
        if (watchSec > 0 && savePath.empty ())
        {
            std::fprintf (stderr,
                          "--fleet --watch 要给 --baseline（它同时当滚动文件）：\n"
                          "  不给基准的循环只能跟自己的上一趟比，进程一重启就全忘，\n"
                          "  而且没有「基线在滚 = 我还活着」这条心跳。\n");
            return 2;
        }

        // 上次的车队便条：M64 起改成锁内读（见循环开头）
        audit::FleetCheckpoint before;
        bool                    hasBefore = false, beforeOk = false;
        bool                    beforeSkipped = false;   // M64：这一趟没比（没锁到，不读）
        std::string             beforeWhy;

        std::signal (SIGINT, onStop);
        std::signal (SIGTERM, onStop);
        if (watchSec > 0)
            std::fprintf (stderr,
                          "[watch] 每 %ld 秒跑一次车队，有变化才说话；车队便条 %s\n"
                          "        沉默不代表没跑：便条里的秒会一直往前滚，那是它的心跳。\n",
                          watchSec, savePath.c_str ());

        for (long round = 1; !g_stop; ++round)
        {
            // ---- M64：一趟要落两份（便条 + 历史），两把锁一起拿 ----
            // 锁必须盖住「读便条 → 算变化 → 写便条 → 写历史」整段：
            //   只锁写的话，两个人会读到同一份旧便条，然后把同一件坏消息各报一遍
            //   （第二个人还会把它再写一遍，于是中间那一趟永远消失）。
            // 顺序固定「先历史、后便条」：所有进程都这个顺序，就不会互相等死。
            doip::runlock::Lock runsLock, saveLock;
            bool                gotRuns = true, gotSave = true, runsHard = false, saveHard = false;
            if (!runsPath.empty ()) gotRuns = takeLock (runsLock, runsPath, runsHard);
            if (!savePath.empty ()) gotSave = takeLock (saveLock, savePath, saveHard);
            const doip::recset::Plan rec =
                doip::recset::plan (!runsPath.empty (), gotRuns, !savePath.empty (), gotSave);

            // 没记上时该怎么说：先说是哪一份没拿到（锁的原因），再说代价。
            // 少一份就说「两份都不记」只有在**确实要写两份**时才成立 ——
            // 只给 --runs 的时候说「便条也不写」，是一句假话。
            auto recWords = [&] () -> std::string
            {
                std::string w;
                if (rec.missing == doip::recset::Missing::both)
                    w = runsLock.why + "；" + saveLock.why;
                else if (rec.missing == doip::recset::Missing::runs)
                    w = runsLock.why;
                else
                    w = saveLock.why;
                if (!runsPath.empty () && !savePath.empty ())
                    w += "。这一趟两份都不记 —— 写一份会让便条和历史指不上同一趟";
                else
                    w += "。这一趟没记上";
                return w;
            };

            // 没锁到就不读便条：读到的是别人正在写的那一份，只能拿它瞎比。
            // 这一趟老实说「没比」，比「拿半份去猜」诚实。
            if (!hasBefore && !baselinePath.empty ())
            {
                if (!rec.all)
                    beforeSkipped = true;
                else
                {
                    hasBefore = audit::fleetCheckLoad (baselinePath, before, beforeWhy);
                    beforeOk  = hasBefore;
                }
            }

            // 逐台跑：一台读不出来不拖累其他台（跟"逐层不早退"是同一个道理）
            std::vector<audit::FleetEntry> entries;
            audit::FleetCheckpoint        now;
            // ★ 这一趟统一一个秒（M49）：便条与历史行必须记同一个「第几秒」，
            //   否则 M48 拿秒判断「两份是不是指同一趟」时会因为跨秒边界而偶发失灵。
            const std::uint32_t roundSec = static_cast<std::uint32_t> (deny::nowSec ());
            for (const audit::FleetRow &r : rows)
            {
                Ctx fc;
                fc.ledgerPath = r.ledger;
                fc.streamPath = r.stream;
                if (!r.envelope.empty ()) fc.envelopePaths.push_back (r.envelope);
                fc.key = key;

                Outcome           o = runOnce (fc);
                o.snap.sec = roundSec;
                audit::FleetEntry fe;
                fe.name = r.name;
                fe.rep  = o.rep;
                fe.snap = o.snap;
                entries.push_back (fe);

                audit::FleetLine fl;
                fl.name = r.name;
                fl.snap = o.snap;
                now.cars.push_back (fl);
            }

            const audit::FleetSummary fs = audit::fleetSummarize (entries);

            // ★ 先写便条，再决定说多少（"便条没写出去"本身就是必须出声的理由）
            // M64：写不写由 rec 决定 —— 只拿到一半锁时两份都不写（见 RecSet.h）。
            bool        savedOk = true;
            std::string saveWhy;
            if (!savePath.empty ())
            {
                if (!rec.writeSave)
                {
                    savedOk = false;
                    saveWhy = recWords ();
                }
                else
                    savedOk = audit::fleetCheckSave (savePath, now, saveWhy);
            }

            // ---- 历史（M45）：一次巡检追加一行 ----
            // 历史写不进去也强制全说，理由跟便条一样：这次没记上，趋势从此算不准。
            bool          runsOk    = true;
            bool          runsExist = false;
            bool          runsRecorded = true;   // M49：这次有没有真记一条
            // M63/M64：锁已经在上面对拿过了，这里只问「是不是轮到写历史」。
            const bool    runsLocked = rec.writeRuns;
            std::string   runsWhy;
            // M66：归档的结果。失败不影响这次记录（已经写进去了），但要说 ——
            // 不说的话，人只会看到文件一直在长，不知道为什么「说好的归档」没发生。
            std::string   runsRotateWhy;
            std::size_t   rotateCount = 0;
            std::size_t   rolledGone  = 0;   // M67：这一趟有几条从文件里退出去了
            std::size_t   archRead    = 0;   // M66：读链时接上了几份归档
            audit::RunLog runsLog;
            // M68：每一级的账（头行说的数 / 有几条 / 首尾那一刻）——
            // 读的时候顺手记下来，后面跟主文件头行对一遍。
            std::vector<runledger::Level> runLevels;
            bool                                ledgerChecked = false;
            std::size_t                         sigSeen = 0;   // M69：有几级头行带签名
            std::size_t                         sigBadN = 0;   // M69：其中几级验不过
            // M70：外锚。anchorWrote 说的是「这一趟有没有真写下去」——
            // 没带密钥就不写（无 MAC 的锚谁都能改，写它只是制造安全感）。
            bool                 anchorFresh = false;   // 这次才第一次用锚（或者锚被删了）
            bool                 anchorWrote = false;
            std::string          anchorWhy;
            std::string          anchorReadWhy;
            runanchor::Watch     anchorWatch;
            runanchor::Verdict   anchorVerdict;
            // M75：锚自己的链 —— 第几条对不上前一行（0 = 连得上）；还有没有老格式的行
            std::size_t          anchorLinkAt  = 0;
            bool                 anchorLinkOld = false;
            std::size_t          anchorLinkN   = 0;   // 锚一共几条 A 行（报告里点名字用）
            std::string          anchorText;         // M75：写下一行时要接在它后面
            std::string          anchorMachine;      // M76：这份账是哪台机器记的（写锚时记下来）
            // M77：账里记过的「读到时锚有多少行」的最大值（锚长度的下界）；
            //      anchorShrunk = 手上的锚比这个下界还短 —— 尾巴被删 / 换成了旧的一份
            std::uint32_t        anchorSeenMax = 0;   // 历史最大（下界；写进账用）
            std::uint32_t        anchorSeenLast = 0;  // 上一趟记下的数（判砍尾用）
            bool                 anchorSeenLastKnown = false;
            bool                 anchorShrunk  = false;
            bool                 anchorWritable = false;   // M78：写账之前探到的「锚能不能追加」
            std::string          anchorWritableWhy;
            runledger::Verdict           ledgerVerdict;
            audit::RecordAgree recCheck;   // M48：两份记录的自洽校验（没有第二份就保持空）
            // M56：这份历史的「几点」该按哪个时区说 —— 头行记了就按它，没记就按本机现在这个。
            // M57：人给了 --tz 就按人给的（人知道这份文件是从哪儿拷来的）。
            int        curOff      = 0;
            const bool curOffKnown = zone::localOffset (curOff);
            int        histZone    = curOffKnown ? curOff : 0;
            int        zoneSrc     = 2;   // 0=头行 1=--tz 2=本机现在
            if (!runsPath.empty ())
            {
                // ★ failed 和 busy 不是一类事：
                //   busy        = 有人在写，等一会儿再跑就好
                //   failed      = 这个路径根本用不了（目录不存在 / 权限不对）
                //                 —— 那和「历史写不进去」是同一个问题，归到那条去说，
                //                 让「等一会儿就好了」别把它糊过去。
                //   unsupported = 盘不支持锁，写还是能写，只是可能重号 → 只提醒，不改退出码。
                if (runsHard)
                {
                    runsOk  = false;
                    runsWhy = runsLock.why;
                }

                // M66：读的是「归档链」—— .N … .1 再接主文件，行序就是时间序。
                if (!audit::runLoadChain (runsPath, runsLog, runsExist, runsWhy, &archRead, 8,
                                          &runLevels))
                {
                    runsOk = false;   // 读不出来就不追加：往坏文件后面接，只会让它更烂
                }
                else
                {
                    // M56：头行记了时区就按它解释这份历史（人在别的时区打开也说得对）
                    // M57：人给了 --tz 就以人为准 —— 但谁说的都记着，报告里说清
                    // M68：对账要在「刚读到的样子」上算 —— 这一趟可能还会滚、
                    // 还会写，那之后的文件已经不是对账要说的那份文件了。
                    if (runLevels.size () > 1)
                    {
                        ledgerVerdict = runledger::checkAll (runLevels);
                        ledgerChecked = true;
                    }

                    // M69：头行的签名 —— 逐级验。没有密钥就只标「未验证」，
                    // 不拿「没带密钥」当「被改过」（M35 的老规矩）。
                    for (runledger::Level &l : runLevels)
                    {
                        if (!runstamp::hasSig (l.head)) continue;
                        ++sigSeen;
                        if (key != nullptr &&
                            runstamp::verify (l.head, *key) == runstamp::kBad)
                            ++sigBadN;
                    }
                    if (sigBadN > 0) g_headSigBad = true;

                    // M76：这份账是哪台机器记的 —— 就是「这一趟是谁在巡检」，用本机指纹。
                    // ★ 不能拿账里最后一条 R 行的指纹：账是走过几台机器就混着几种指纹的，
                    //   每趟巡检又都会把自己那一条追加进去 —— 那样锚和账永远差一台，天天喊 foreign。
                    //   锚上记的是上一趟那台机器；这一趟是本机 —— 两者不一样才是「换手了」。
                    // ★ 这件事与「有没有锚」无关：第一趟建锚也要记上，
                    //   否则第一行永远空着 M=，下一次还得靠猜。
                    anchorMachine = myTag;

                    // M77：账里记过的「锚至少长到过几行」。只增不减 —— 这是下界。
                    //   判砍尾比的是「上一趟写下的那个数」：上一趟见过 N 行，这一趟不到 N 就是被砍了。
                    anchorSeenMax = audit::runAnchorSeenMax (runsLog);
                    anchorSeenLastKnown = audit::runAnchorSeenLast (runsLog, anchorSeenLast);

                    // M70：外锚 —— 账在别处也记了一份。
                    // 锚只增不减（DROPPED、链上条数、最大序号都只会变大），
                    // 所以「锚里出现过的最大值」是一个下界：账变得比它还小，就是被人动过 ——
                    // 这条不依赖签名，所以「重算签名」「把签名抹掉」都躲不过。
                    // ★ 必须在 append 之前比：这一趟写下去之后，账和锚都变新了。
                    if (!anchorPath.empty ())
                    {
                        std::string aText;
                        bool        aExists = false;
                        if (!readTextFile (anchorPath, aText, aExists, anchorWhy))
                            anchorReadWhy = anchorWhy;
                        else if (!aExists)
                        {
                            anchorFresh    = true;
                            anchorWritable = probeAnchorAppendable (anchorPath, false,
                                                                    anchorWritableWhy);
                        }
                        else
                        {
                            anchorWatch = runanchor::watchOf (aText, key);
                            anchorText  = aText;   // M75：写下一行时按它的最后一行接链
                            // M78：先探一下能不能写 —— 后面填 AN= 要用这个结果
                            anchorWritable = probeAnchorAppendable (anchorPath, true,
                                                                    anchorWritableWhy);
                            // M75：锚自己是不是一条连得上的链。
                            // 只验「每一行记的 P= 等不等于上一整行的摘要」—— 与账无关，
                            // 所以哪怕账一条没动，锚中间少了一行也照样说得出来。
                            anchorLinkAt  = runanchor::checkAnchorLinks (aText, anchorLinkOld);
                            anchorLinkN   = anchorWatch.lines;
                            if (anchorLinkAt > 0) g_anchorBad = true;
                            // M77：锚的尾巴也不能删。账里记着「读到时锚有多少行」，
                            // 取最大值就是下界（锚只增不减）—— 手上的锚比它还短，
                            // 只能是尾巴被删掉，或者被换成了更早的一份。
                            if (anchorSeenLastKnown && anchorWatch.lines < anchorSeenLast)
                            {
                                anchorShrunk = true;
                                g_anchorBad  = true;
                            }
                            std::uint64_t rowsNow = 0;
                            for (const runledger::Level &l : runLevels) rowsNow += l.rows;
                            std::uint64_t wallNow = runsLog.entries.empty ()
                                                        ? 0
                                                        : runsLog.entries.back ().wall;
                            std::uint32_t maxSeqNow = 0;
                            for (const audit::RunEntry &e : runsLog.entries)
                                if (e.seq > maxSeqNow) maxSeqNow = e.seq;
                            // M72：按序号把「锚记过的那一行」认回来。
                            // 只认序号、不看条数 —— 条数一变 M71 就不比了，这一条照样问。
                            runanchor::RowProbe probe;
                            if (anchorWatch.rowSeen && !runsLog.entries.empty ())
                            {
                                const std::uint32_t oldest = runsLog.entries.front ().seq;
                                const std::uint32_t newest = runsLog.entries.back ().seq;
                                probe.inWindow = (anchorWatch.rowSeq >= oldest &&
                                                  anchorWatch.rowSeq <= newest);
                                if (probe.inWindow)
                                    for (const audit::RunEntry &e : runsLog.entries)
                                        if (e.seq == anchorWatch.rowSeq)
                                        {
                                            probe.found = true;
                                            probe.sha   = Sha256::hex (Sha256::ofText (
                                                            audit::runLineBodyVer (e, runsLog.ver)))
                                                              .substr (0, 8);
                                            break;
                                        }
                            }
                            // M73：按锚记下的那个序号窗口重算一遍（不跟着账往前走）
                            runanchor::WindowProbe winProbe;
                            if (anchorWatch.winSeen)
                                windowOfRuns (runsPath, anchorWatch.winK, runanchor::kWindow,
                                              winProbe.bits, winProbe.digest);
                            // M76：这一趟是谁在巡检（上面就算好了：本机指纹；空就是拿不到）
                            const std::string histMachine = anchorMachine;
                            // M74：再按锚记下的「到第几桶」把那些桶重算一遍
                            runanchor::BucketProbe bucketProbe;
                            if (anchorWatch.bucketSeen)
                                bucketsOfRuns (runsPath, anchorWatch.bucketN, bucketProbe);
                            // M76：这份账是哪台机器记的（取最后一段，与「按最后那段比」同口径）
                            anchorVerdict = runanchor::audit (anchorWatch, runsLog.droppedKnown,
                                                              runsLog.dropped, rowsNow, maxSeqNow,
                                                              wallNow, chainOfRuns (runsPath),
                                                              probe, winProbe, bucketProbe,
                                                              histMachine);
                            // 锚自己坏了（缺号/重号/回退）改的是「锚还能不能信」，
                            // 不是「账有没有问题」—— 出声，但不动退出码（M65 的老口径）。
                            if (anchorVerdict.code == runanchor::kDroppedLost ||
                                anchorVerdict.code == runanchor::kRowsLost ||
                                anchorVerdict.code == runanchor::kSeqLost ||
                                anchorVerdict.code == runanchor::kTimeBack ||
                                anchorVerdict.code == runanchor::kTampered ||
                                anchorVerdict.code == runanchor::kChainChanged ||
                                anchorVerdict.code == runanchor::kRowChanged ||
                                anchorVerdict.code == runanchor::kRowGone ||
                                anchorVerdict.code == runanchor::kWindowChanged ||
                                anchorVerdict.code == runanchor::kWindowSet ||
                                anchorVerdict.code == runanchor::kBucketChanged ||
                                anchorVerdict.code == runanchor::kBucketSet)
                                g_anchorBad = true;
                        }
                    }
                    if (runsLog.zoneKnown) histZone = runsLog.zoneSec;
                    zoneSrc = runsLog.zoneKnown ? 0 : 2;
                    if (tzArgSec != audit::kZoneUnset)
                    {
                        histZone = tzArgSec;
                        zoneSrc  = 1;
                    }

                    // ---- 两份记录对得上吗（M48）：必须在 append 之前比 ----
                    // 此刻 runsLog 的最后一行还是「上一趟」，与便条指的是同一趟；
                    // append 之后再比就成了「这次 vs 上次」，永远不等。
                    if (hasBefore && beforeOk)
                        recCheck = audit::checkRecords (before, runsLog);

                    audit::RunEntry re;
                    audit::runNextSeq (runsLog, re.seq);
                    re.sec = roundSec;   // 与便条同一个秒（M49）：两份记录才指得准同一趟
                    // M53：新文件写 v2（带墙钟）；老文件沿用它的版本，不偷偷升级格式
                    // M62：新文件写 v3（每行再带机器指纹）；已有的 v1/v2 继续按原样追加
                    // M77：新文件写 v4（每行再带「这一趟读锚时锚有多少行」）；
                    //      已有的 v3 继续按 v3 追加 —— 与 M62 同一个规矩，不偷偷升格式。
                    const int writeVer = (!runsExist || runsLog.ver >= 4)
                                             ? 4
                                             : (runsLog.ver >= 3 ? 3 : (runsLog.v2 ? 2 : 1));
                    const bool writeV2 = writeVer >= 2;
                    if (writeV2) re.wall = static_cast<std::uint64_t> (std::time (nullptr));
                    if (writeVer >= 3) re.machineTag = myTag;
                    // M77：把「这一刻手上这份锚有多少行」记进账 —— 下趟拿它当锚长度的下界。
                    //   没带锚 / 锚读不出来就记 -（有这一列但不知道），不记 0。
                    if (writeVer >= 4 && !anchorPath.empty () && anchorReadWhy.empty () &&
                        !(anchorFresh && !anchorWritable))
                    {
                        // M78：锚整份不见了、这次又写不进去 —— 那不是「按新的一份建」，
                        //   是「什么也没建成」。记 0 会被当成「重建点」，把下界一起清掉：
                        //   真锚回来（比如目录又挂上了）一百行，也就没人报了。记「不知道」。
                        re.anchorSeenKnown = true;
                        // ★ 这一趟读到的行数不直接写下去：
                        //   锚被砍过时写「读到的」，等于把下界一起降下来，下趟就查不出来了。
                        //   所以写 max(历史最大, 本趟行数)；只有「锚整份不在了、这次重建」
                        //   才记 0 —— 那是新的一份锚，行数重新数。
                        //   本趟还会往锚里追加一行，所以「这趟过后锚至少几行」= 读到的 + 1。
                        //   记「读到的」会少算一行：锚 2 行、砍成 1 行时，上一趟记的正好也是 1，
                        //   一比就相等，砍尾漏过去（M77 自己踩过这一下）。
                        //   M78：只有「确实写得进去」才算这一趟会多一行 —— 写不进去就记读到的。
                        const std::uint32_t seenAfter =
                            static_cast<std::uint32_t> (anchorWatch.lines) +
                            (anchorWritable ? 1u : 0u);
                        re.anchorSeen = anchorFresh ? 0 : std::max (anchorSeenMax, seenAfter);
                    }
                    for (const audit::FleetLine &l : now.cars)
                    {
                        audit::RunCell cell;
                        cell.name = l.name;
                        // ★ 三个 char 直接相加是「整数加法」，不是拼字符串
                        //   （'0'+'0'+'0' = 144，赋给 string 会得到一个非法字节）。
                        //   所以一个一个 append。
                        cell.state.assign (1, audit::stateDigit (l.snap.ledgerState));
                        cell.state += audit::stateDigit (l.snap.streamState);
                        cell.state += audit::stateDigit (l.snap.envState);
                        re.cells.push_back (cell);
                    }

                    // ★ 变了才记（M49）：只在循环模式下启用。
                    //   单趟跑一次就该留一条 —— 人想看的正是「我今天跑了几趟」；
                    //   循环是一直在跑的，每 N 秒一条只会把窗口灌满同一个状态。
                    //   判据是「与历史最后一行不同」，不是「与上一趟不同」：
                    //   变过又变回去，不该记两条（那不是新事件）。
                    const bool      inLoop  = watchSec > 0;
                    const bool      changed = audit::worthRecording (runsLog, re);
                    if (!inLoop || changed)
                    {
                        // M63：没拿到锁就不写。序号是根据「我读到的那份」算的，
                        // 而那份可能已经被别人改过了 —— 这时候写下去就是重号。
                        if (!runsLocked)
                        {
                            runsRecorded = false;
                        }
                        else
                        {
                            // M56：新建文件时把头行的时区写上（老文件不改头 —— 追加式，不重写）
                            const int headZone = curOffKnown ? curOff : audit::kZoneUnset;
                            if (audit::runAppend (runsPath, re, runsExist, runsWhy, writeV2,
                                                  headZone, myTag, writeVer, key))
                            {
                                runsLog.entries.push_back (re);   // 内存里补上，好算连续
                                // M66：写成功了才谈归档 —— 文件满了就滚一半。
                                // 必须在这里做（还holding 历史那把锁）：归档是重写文件，不是追加。
                                if (runsKeep > 0)
                                {
                                    std::string rw;
                                    bool        rolled = false;
                                    std::size_t droppedTotal = 0;
                                    if (!audit::runRotate (runsPath, runsKeep, 3, rw, rolled,
                                                           &rolledGone, &droppedTotal, key))
                                        runsRotateWhy = rw;
                                    else if (rolled)
                                    {
                                        ++rotateCount;
                                        // M67：滚完之后，「滚出去多少」和「链上还有多少」
                                        // 都变了 —— 报告要按新的说，不能按读的时候说。
                                        runsLog.droppedKnown = true;
                                        runsLog.dropped      = droppedTotal;
                                    }
                                }

                                // M70：账写完了，锚追加一行 —— 记的是「现在这份账的样子」。
                                // 没带密钥就不写：没有 MAC 的锚谁都能改，写它只会给人虚假的安全感。
                                if (!anchorPath.empty () && key != nullptr)
                                {
                                    runanchor::Line al;
                                    al.seq          = anchorWatch.lastLineSeq + 1;
                                    al.sec          = re.sec;
                                    al.wall         = re.wall;
                                    al.droppedKnown = runsLog.droppedKnown;
                                    al.dropped      = runsLog.dropped;
                                    al.maxSeq       = re.seq;
                                    // 链上条数按磁盘上的样子数：内存里的 entries 只留最近 64 条
                                    al.rows = audit::runCountDataLines (runsPath);
                                    for (int k = 1; k <= 3; ++k)
                                        al.rows += audit::runCountDataLines (runsPath + "." +
                                                                            std::to_string (k));
                                    // M71：顺手记下「这一刻整条链的指纹」。
                                    // 必须等滚动做完再算 —— 滚动会重写文件，先算就记了个旧样子。
                                    al.chainKnown = true;
                                    al.chain      = chainOfRuns (runsPath);
                                    // M72：再记「最后那一行是谁」—— 序号在 al.maxSeq 里，这里记它的行尾 sha。
                                    al.rowKnown = true;
                                    al.row      = Sha256::hex (Sha256::ofText (
                                                     audit::runLineBodyVer (re, writeVer)))
                                                 .substr (0, 8);
                                    // M73：再记「序号窗口的指纹」—— 右端就是这一行的序号，
                                    // 下一次比的还是这一批序号，不会被新追加的行撑走。
                                    {
                                        std::uint32_t wb = 0;
                                        std::string   wd;
                                        windowOfRuns (runsPath, re.seq, runanchor::kWindow, wb,
                                                      wd);
                                        if (wb != 0 && !wd.empty ())
                                        {
                                            al.winKnown = true;
                                            al.winBits  = wb;
                                            al.winSha   = wd;
                                        }
                                    }
                                    // M74：再记「窗口外的老行」—— 账里最大序号越过了几桶，
                                    // 就把那几桶的摘要滚在一起记住。
                                    {
                                        const std::uint32_t upto = re.seq / runanchor::kBucket;
                                        runanchor::BucketProbe bp;
                                        if (upto > 0) bucketsOfRuns (runsPath, upto, bp);
                                        if (bp.done > 0 && !bp.digest.empty ())
                                        {
                                            al.bucketKnown = true;
                                            al.bucketN     = bp.done;
                                            al.bucketSha   = bp.digest;
                                        }
                                    }
                                    // M75：接在上一行后面 —— 记下「上一整行的摘要」。
                                    // 中间被人删掉一行，下一行的 P= 就对不上了。
                                    // M76：记下「这份锚对着哪份账」—— 换台机器巡检时才不用靠猜
                                    if (!anchorMachine.empty ())
                                    {
                                        al.machineKnown = true;
                                        al.machine      = anchorMachine;
                                    }
                                    al.prevKnown = true;
                                    al.prev      = runanchor::prevForAppend (anchorText, anchorFresh);
                                    // M78：写不进去就不试 —— 试也只会留半行，还不如干净地不动。
                                    if (anchorWritable)
                                        anchorWrote = appendAnchor (anchorPath, al, *key,
                                                                    anchorFresh, anchorWhy);
                                    else
                                        anchorWhy = anchorWritableWhy;
                                }
                            }
                            else
                                runsOk = false;
                        }
                    }
                    else
                    {
                        runsRecorded = false;
                    }
                }
            }

            const audit::FleetDelta delta = hasBefore && beforeOk
                                                ? audit::fleetDiff (before, now)
                                                : audit::FleetDelta ();
            audit::FleetSay say;
            say.speak = audit::Speak::Full;
            if (quiet)
                say = audit::fleetDecideSpeak (hasBefore, beforeOk, delta, savedOk);
            if (!runsOk)
            {
                say.speak = audit::Speak::Full;
                say.why   = "历史没写进去 —— 这次没记上，趋势从此算不准";
            }
            else if (!runsLocked && !runsPath.empty ())
            {
                // M63：没记上的另一种原因 —— 不是写不进去，是根本不归我写。
                // 这也要出声：人第二天看不到这一趟，得知道是「撞车了」还是「程序坏了」。
                // M64：也可能是为了跟便条对齐才没写历史（便条那把锁没拿到），
                //       所以原因交给 recWords —— 它说清了「哪一份没拿到」和代价。
                say.speak = audit::Speak::Full;
                say.why   = "历史这次没记 —— " + recWords ();
            }

            if (watchSec > 0 || quiet)
            {
                // M49：记没记要写在运行日志里 —— 沉默档不打报告，
                // 「历史为什么没长」只有这一行说得出来。
                // M63：三种「没记」要说三句不同的话，混成一句等于没说。
                const char *recWord = runsPath.empty () ? ""
                                      : runsRecorded    ? ""
                                      : runsLocked      ? "（历史没记：跟最后一条一样）"
                                                        : "（历史没记：这一趟没记上）";
                if (watchSec > 0)
                    std::fprintf (stderr, "[watch] 第 %ld 趟：%s —— %s%s\n", round,
                                  audit::speakName (say.speak), say.why.c_str (), recWord);
                else
                    std::fprintf (stderr, "[quiet] %s：%s%s\n", audit::speakName (say.speak),
                                  say.why.c_str (), recWord);
            }

            if (say.speak != audit::Speak::Silence)
            {
                // Summary 不重播逐台清单（人只想知道哪台哪项变了）
                if (say.speak == audit::Speak::Full)
                {
                    std::printf ("=== 车队巡检：%zu 台车 ===\n", fs.entries.size ());

                    // M55：这份报告里每个时刻都是本地时间 —— 标一次，标在开头管全篇。
                    // 只在真有时刻可说时才标（没 --runs 或历史还没记过墙钟，标了也是噪音）。
                    // 取不到偏移就明说没取到，不假装 UTC（差 25 小时的话比不标更坏）。
                    // M56：历史头行记的时区跟本机现在不一样 → 明说，并说清按哪个解释。
                    if (!runsPath.empty () && runsLog.v2 && !runsLog.empty ())
                    {
                        std::printf ("  %s\n", zone::headLine (curOff, curOffKnown).c_str ());
                        // M57：来源不同说法不同 —— 人给的必须让人看见「起作用了没有」
                        const std::string zr = zone::zoneReadLine (
                            histZone, zoneSrc, runsLog.zoneKnown, runsLog.zoneSec, curOffKnown,
                            curOff);
                        if (!zr.empty ()) std::printf ("  %s\n", zr.c_str ());
                    }
                    for (std::size_t i = 0; i < fs.entries.size (); ++i)
                    {
                        const audit::FleetEntry &e    = fs.entries[i];
                        const char              *mark = e.rep.badCount () > 0   ? "不通过"
                                                        : e.rep.okCount () == 0  ? "没查成"
                                                        : e.rep.warnCount () > 0 ? "资料不全"
                                                                                : "通过";
                        std::printf ("[%zu/%zu] %-12s %-8s %s\n", i + 1, fs.entries.size (),
                                     e.name.c_str (), mark, audit::fleetLanes (e).c_str ());
                    }
                }
                else
                {
                    std::printf ("=== 车队巡检：只有数字变了 ===\n");
                }

                if (!baselinePath.empty ())
                {
                    if (beforeSkipped && !hasBefore)
                        // M64：这一趟没记上，所以连便条都没读。
                        // 不能说成「没有上次的便条」—— 那样会让人以为是自己第一次跑。
                        std::printf ("--- 对比上次 ---\n这一趟没跟上次比：%s\n"
                                     "  （没记上的趟不读便条 —— 读到别人正在写的那份，只能拿它瞎比。"
                                     "这次只说各台车现在什么状态）\n",
                                     recWords ().c_str ());
                    else if (!hasBefore || !beforeOk)
                        std::printf ("--- 对比上次 ---\n车队便条读不出来（%s）：%s\n"
                                     "  （便条只是便条，坏了不影响这次巡检的结论）\n",
                                     baselinePath.c_str (),
                                     hasBefore ? beforeWhy.c_str () : "没有上次的车队便条");
                    else if (delta.empty ())
                        std::printf ("--- 对比上次（%s）---\n每台车都没变\n"
                                     "  （只报变化，不替人判断「这是变好还是变坏」）\n",
                                     baselinePath.c_str ());
                    else
                    {
                        std::printf ("--- 对比上次（%s：%zu 台 → %zu 台）---\n",
                                     baselinePath.c_str (), before.cars.size (), now.cars.size ());
                        for (const audit::CarChange &c : delta.cars)
                        {
                            std::printf ("  · %s：%s\n", c.name.c_str (), c.lines[0].c_str ());
                            for (std::size_t k = 1; k < c.lines.size (); ++k)
                                std::printf ("      · %s\n", c.lines[k].c_str ());
                        }
                        std::printf ("  （只报变化，不替人判断「这是变好还是变坏」）\n");
                    }
                }

                // ---- 两份记录（M48）：便条 vs 历史最后一行 ----
                // 放在所有解读之前：底子对不上，后面「连续几次」「分几段」都不可信。
                // 只有矛盾时出声 —— 一致是默认，说它只是噪音（M42 起的口径）。
                if (say.speak == audit::Speak::Full && !recCheck.ok ())
                {
                    std::printf ("--- 两份记录（便条 vs 历史最后一行）---\n");
                    for (const audit::RecordGap &g : recCheck.items)
                    {
                        if (g.kind == 0)
                            std::printf ("  · %s：便条写 %s，历史写 %s —— 同一趟的两个样子\n",
                                         g.name.c_str (), g.inCheck.c_str (), g.inRuns.c_str ());
                        else if (g.kind == 1)
                            std::printf ("  · %s：便条里有（%s），历史最后一次没记这台\n",
                                         g.name.c_str (), g.inCheck.c_str ());
                        else
                            std::printf ("  · %s：历史最后一次有（%s），便条里没有这台\n",
                                         g.name.c_str (), g.inRuns.c_str ());
                    }
                    std::printf ("  （便条和历史本该记同一趟；对不上说明有一次没写进去，或被手改过。"
                                 "这次照常出结论）\n");
                }

                // ---- 连着看（M45）：只在全说时打 ----
                // Summary 的定义是「结论照旧」；这时每台车的层状态都没变，
                // 连续次数也就没变，摆出来只是把老消息再说一遍。
                if (!runsPath.empty () && say.speak == audit::Speak::Full)
                {
                    if (!runsOk)
                    {
                        std::printf ("--- 连着看 ---\n历史没写进去：%s\n"
                                     "  （这次照样出结论；但趋势少了一次，下次算出来会偏）\n",
                                     runsWhy.c_str ());
                    }
                    else if (!runsLocked)
                    {
                        // M63：没写进去 ≠ 这次不记。必须分开说 ——
                        // 「写不进去」要人去修盘，「别人在写」下次跑就好了。
                        // M64：原因可能出在便条那把锁上（那样两份都不写），
                        //       所以交给 recWords 说，它讲清是哪一份、以及代价。
                        std::printf ("--- 连着看 ---\n这次没记：%s\n"
                                     "  （下面比的是「上一次成功记下的那一趟」，不含这次）\n",
                                     recWords ().c_str ());
                    }
                    else if (runsLog.entries.size () <= 1)
                    {
                        std::printf ("--- 连着看 ---\n历史里只有这一次巡检（%s）\n"
                                     "  （这次记上了；下次跑才知道「是不是跟上次一样」）\n",
                                     runsPath.c_str ());
                        if (!runsRecorded)
                            std::printf ("  （这次没记：三层状态跟历史最后一条一样。"
                                         "便条照滚过，那是心跳）\n");
                    }
                    else
                    {
                        // M51：先说清楚这份历史跨了几次开机 —— 时间是分段的
                        const audit::Timeline tl = audit::scanRestarts (runsLog);
                        if (!tl.restarts.empty ())
                        {
                            std::printf ("--- 这份历史（%zu 次巡检，跨 %zu 次重启）---\n",
                                         runsLog.entries.size (), tl.restarts.size ());
                            std::size_t shown = 0;
                            for (const audit::Restart &r : tl.restarts)
                            {
                                if (shown == 3) { std::printf ("  · …（后面还有 %zu 处）\n",
                                                               tl.restarts.size () - shown); break; }
                                std::printf ("  · 第 %zu 条之前断过（%08u → %08u）\n",
                                             r.at + 1, r.before, r.after);
                                ++shown;
                            }
                            std::printf ("  （开机秒归零了：断崖两边不能直接相减。"
                                         "下面说「重启前」都是那一次开机里的事）\n");
                        }

                        // M60：整份历史都偏一个时区的情况 —— 没有跳变，M54 看不见。
                        // 判据是硬的：同一次开机里 wall - sec 恒定（= 那次开机的 epoch 基准）；
                        // 历史最后一次开机的基准若比这一次的还晚，时间就不可能这样。
                        // 反过来（历史偏早）和「关机很久」分不开，不猜、不吭声。
                        //
                        // ★ M61：这条判据有个前提 —— **得是同一台机器**。
                        //   两台机器各有各的开机基准，谁前谁后本来就没有约束。
                        // ★ M62：v3 每一条都带指纹，所以「中途换过机器」终于看得见。
                        //   混了多台 → 只拿最后一段比，并说清从第几条起换的；
                        //   整份都是另一台 → 不判；同一台 → 照判。
                        audit::Machines mach;
                        if (runsLog.ver >= 3) mach = audit::scanMachines (runsLog);

                        const bool headDiff = runsLog.ver < 3 && runsLog.machineKnown &&
                                              !myTag.empty () && runsLog.machineTag != myTag;
                        const bool onlyOther = runsLog.ver >= 3 && !mach.changed && mach.count == 1 &&
                                               !myTag.empty () && mach.first != myTag;
                        const bool machineDiff = headDiff || onlyOther;

                        if (mach.changed)
                        {
                            std::printf ("--- 这份历史是哪台机器记的 ---\n");
                            std::printf ("  · 混了 %d 台机器记的：第 %zu 条起从 %s 换成了 %s\n",
                                         mach.count, mach.at + 1, mach.from.c_str (),
                                         mach.to.c_str ());
                            std::printf ("    （v3 每一条都带指纹；下面比时间只拿最后那段比 ——"
                                         " 两台机器的开机基准本来就没有可比性）\n");
                        }
                        else if (machineDiff)
                        {
                            const std::string &other = (runsLog.ver >= 3) ? mach.first
                                                                          : runsLog.machineTag;
                            std::printf ("--- 这份历史是哪台机器记的 ---\n");
                            std::printf ("  · 是另一台机器记的（它 %s，本机 %s）\n",
                                         other.c_str (), myTag.c_str ());
                            std::printf ("    （换机器读，时间只能按它自己的表看；跨机器的先后"
                                         "没法互相比，所以这里不判「对不对得上」）\n");
                        }

                        if (!machineDiff)
                        {
                            // v3 混了机器时只比最后那一段；v1/v2 原样比整份
                            const audit::RunLog seg = (runsLog.ver >= 3)
                                                          ? audit::lastMachineSegment (runsLog)
                                                          : runsLog;
                            const audit::Drift dr = audit::scanZoneDrift (
                                seg,
                                runsLog.hasWall () ? static_cast<std::uint64_t> (std::time (nullptr))
                                                   : wallclock::kWallUnknown,
                                roundSec);
                            if (dr.known && dr.impossible)
                            {
                                std::printf ("--- 时间对不对得上（这份历史 vs 这台机器）---\n");
                                std::printf ("  · 历史最后一次开机比这台机器这一次开机还晚 %s —— 不可能\n",
                                             audit::driftText (dr.skew).c_str ());
                                if (dr.looksLikeZone)
                                    std::printf ("    （正好一个整时区：更像记录时把本地表盘当成了 UTC。"
                                                 "下面「几天前」那类话都偏这么多）\n");
                                else
                                    std::printf ("    （不是整时区，先查这份历史是不是这台机器记的）\n");
                                // M61：前提没验过的时候要说出来，不能假装这条判据是铁的
                                if (runsLog.ver < 3 && !runsLog.machineKnown)
                                    std::printf ("    （这份历史没记是哪台机器记的 —— "
                                                 "这条只在同一台机器上才硬）\n");
                                else if (myTag.empty ())
                                    std::printf ("    （本机算不出自己的指纹，没法确认是不是同一台）\n");
                            }
                        }

                        // M54：时钟跳过没有 —— 直接影响「3 天前变的」这类话的信誉。
                        // 没有墙钟（v1 历史）就说判不了，不说「没问题」。
                        if (!runsLog.v2)
                        {
                            if (runsLog.entries.size () >= 2)
                                std::printf ("--- 时钟（这份历史是老格式，没记墙钟）---\n"
                                             "  （判不了时钟跳没跳：老格式没有墙钟。"
                                             "换个新文件开始记，下一份就有了）\n");
                        }
                        else
                        {
                            const audit::ClockScan cs = audit::scanClockJumps (runsLog);
                            if (cs.enough && !cs.jumps.empty ())
                            {
                                std::printf ("--- 时钟（%d 条里 %d 条记了墙钟，跳过 %zu 次）---\n",
                                             cs.total, cs.known, cs.jumps.size ());
                                std::size_t shown = 0;
                                for (const audit::ClockJump &j : cs.jumps)
                                {
                                    if (shown == 3) { std::printf ("  · …（后面还有 %zu 处）\n",
                                                                   cs.jumps.size () - shown); break; }
                                    std::printf ("  · 第 %zu 条之前：%s → %s，%s",
                                                 j.at + 1,
                                                 wallclock::clockTextIn (j.before, j.after, histZone)
                                                     .c_str (),
                                                 wallclock::clockTextIn (j.after, j.after, histZone)
                                                     .c_str (),
                                                 audit::jumpWords (j).c_str ());
                                    if (j.acrossRestart) std::printf ("（这一跳跨在重启上）");
                                    // M58：量正好等于一个整时区 → 在**这一跳自己的行上**说，
                                    // 不让人回抬头去比对。
                                    // M59：改口径 —— 改时区不动 epoch，所以这一跳不是「改时区」
                                    // 的痕迹，而是「表盘 / UTC 被搞混」的痕迹；方向能说是哪一头。
                                    if (zoneSrc != 2 && curOffKnown &&
                                        audit::jumpLooksLikeZone (j, histZone, curOff))
                                    {
                                        const int zd =
                                            histZone > curOff ? histZone - curOff : curOff - histZone;
                                        std::printf ("（这一跳%s正好 %s，等于一个整时区：%s）",
                                                     j.delta > 0 ? "往前" : "往回",
                                                     audit::spanText (zd).c_str (),
                                                     audit::zoneMixWords (j).c_str ());
                                    }
                                    std::printf ("\n");
                                    ++shown;
                                }
                                std::printf ("  （时钟跳过的地方，「几天前」那类话就差这么多。"
                                             "开机秒不受影响，判重启照旧）\n");
                            }
                        }

                        // M67：一共看过几次 —— 滚出去的那部分靠头行记着。
                        // 三态分开说，不把「不知道」写成 0。
                        // onChain = 读时链上 + 这次写的 - 这次滚出去的
                        //（滚出去的那几条已经不在了，别算两遍）
                        const std::size_t onChain = runsLog.fileCount +
                                                    (runsRecorded ? 1u : 0u) - rolledGone;
                        if (runsLog.droppedKnown && runsLog.dropped > 0)
                        {
                            std::printf ("--- 连着看（历史一共 %zu 次巡检；"
                                         "其中 %zu 次已经滚出去，不在文件里）---\n",
                                         doip::runtotal::grand (onChain, runsLog.dropped),
                                         runsLog.dropped);
                            if (runsLog.entries.size () < onChain)
                                std::printf ("  （下面看最近 %zu 次）\n", runsLog.entries.size ());
                        }
                        else if (!runsLog.droppedKnown && archRead > 0)
                        {
                            // 滚过，但这份历史没记丢了多少 —— 只能说「手上还有多少」
                            std::printf ("--- 连着看（手上 %zu 次巡检；"
                                         "更早滚出去多少，这份历史没记）---\n",
                                         onChain);
                            if (runsLog.entries.size () < onChain)
                                std::printf ("  （下面看最近 %zu 次）\n", runsLog.entries.size ());
                        }
                        else if (runsLog.truncated)
                            std::printf ("--- 连着看（文件里 %zu 次，这里看最近 %zu 次）---\n",
                                         runsLog.fileCount, runsLog.entries.size ());
                        else
                            std::printf ("--- 连着看（历史 %zu 次巡检）---\n",
                                         runsLog.entries.size ());

                        // M66：这份历史是几份文件接起来的 —— 说清楚，
                        // 免得人以为「怎么多出个 .1 文件」或者「连续 40 次」是骗人的。
                        if (archRead > 0)
                            std::printf ("  （这份历史由 %zu 份归档 + 主文件接起来；"
                                         "行序和序号都是连续的）\n",
                                         archRead);

                        // M68：头行的账，用归档对一遍。
                        // 只在「对不上」时出声 —— 一致是默认（M42 起的口径）；
                        // 没记 DROPPED / 没归档也不在这里提，上面那句
                        // 「更早滚出去多少，这份历史没记」已经把话说完了。
                        if (ledgerChecked && (ledgerVerdict.code == runledger::kMainBelow ||
                                              ledgerVerdict.code == runledger::kNotMonotone ||
                                              ledgerVerdict.code == runledger::kTimeBackwards))
                        {
                            std::printf ("--- 对账（头行的账 vs 归档）---\n");
                            std::printf ("  · %s\n", runledger::why (ledgerVerdict).c_str ());
                            // 只有「主比 .1 小」这一种，两头算出来的总数才不一样；
                            // 差额就是头行少记的那几次。别的两种（调位 / 时间倒退）
                            // 总数是平的，再摆一遍数字只会让人多看两行。
                            if (ledgerVerdict.code == runledger::kMainBelow)
                                std::printf ("  · 两头算：头行说一共 %zu 次；"
                                             "从 .1 那份账倒推是 %zu 次 —— 头行少了 %zu 次\n",
                                             ledgerVerdict.a, ledgerVerdict.b,
                                             ledgerVerdict.b - ledgerVerdict.a);
                            std::printf ("  （这是从磁盘上读到的样子。对不上说明有人改过，"
                                         "或者文件被换过 —— 这次照常出结论，"
                                         "但这份历史的账别当准）\n");
                        }

                        // M69：签名对不上 —— 这一条比「账对不上」更硬：
                        // 账对不上可能是文件坏了；签名对不上是「有人拿着写权限改过」。
                        if (sigBadN > 0)
                        {
                            std::printf ("--- 头行的签名 ---\n");
                            std::printf ("  · %zu 级头行的签名对不上（这次一共验了 %zu 级）"
                                         "—— 头行被改过，或者换了密钥\n",
                                         sigBadN, sigSeen);
                            std::printf ("  （DROPPED 是头行自己写的数，不是程序算出来的。"
                                         "签名对不上，这份历史的数一个都别信；"
                                         "改动落在哪一级，看上面那段对账）\n");
                        }
                        if (rotateCount > 0)
                            std::printf ("  （这一趟顺手把前面几条挪进了 %s.1：主文件到上限了。"
                                         "「连续几次」照数，不受影响）\n",
                                         runsPath.c_str ());
                        // M70：外锚。只在「第一次用」「对不上」「写没成」时出声 ——
                        // 一致是默认（M42 起的口径）。
                        if (!anchorPath.empty ())
                        {
                            if (!anchorReadWhy.empty ())
                                std::printf ("--- 外锚 ---\n  ★ 锚读不了：%s（这次没比 —— 不是「对得上」）\n",
                                             anchorReadWhy.c_str ());
                            else if (anchorFresh)
                            {
                                if (anchorWrote && anchorSeenMax > 0)
                                    std::printf ("--- 外锚 ---\n"
                                                 "  ★ 锚整份都不在了，但**这不是第一次**："
                                                 "账里记着见过第 %u 行，手上 0 行\n"
                                                 "  （账说它见过，盘上一行没有 —— 是被删了，还是挪走了，"
                                                 "从盘上分不出来。这次按新的一份建：%s）\n"
                                                 "  （锚要和账分开放。放在同一个目录、同一个手能改的地方，等于没锚；"
                                                 "  M70 口径：这件事不判账，退 0）\n",
                                                 anchorSeenMax, anchorPath.c_str ());
                                else if (anchorWrote)
                                    std::printf ("--- 外锚 ---\n"
                                                 "  · 第一次用锚（或者锚被删了 —— 这两件事从磁盘上分不出来），"
                                                 "这次建了一份：%s\n"
                                                 "  （锚要和账分开放。放在同一个目录、同一个手能改的地方，等于没锚）\n",
                                                 anchorPath.c_str ());
                                else if (key == nullptr)
                                    std::printf ("--- 外锚 ---\n"
                                                 "  · 没有锚，这次也没建：没带密钥。没有 MAC 的锚谁都能改，"
                                                 "写了只会让人更放心\n");
                                else
                                    std::printf ("--- 外锚 ---\n  ★ 锚没建成：%s\n", anchorWhy.c_str ());
                            }
                            else if (anchorShrunk)
                            {
                                std::printf ("--- 外锚（账在别处也记了一份）---\n");
                                std::printf ("  · 锚比账里记的短：账里记着见过第 %u 行，手上这份只有 %zu 行\n",
                                             anchorSeenMax, anchorWatch.lines);
                                std::printf ("  （锚只增不减：一行没写成，下一趟也还是这么多行。"
                                             "比这还少，只能是**尾巴被删掉**，或者被换成了更早的一份。"
                                             " 把 --anchor 指到一个新位置也会这样 —— "
                                             "那种情况确认过就重开一份账）\n");
                            }
                            else if (anchorVerdict.code == runanchor::kAnchorForeign)
                            {
                                std::printf ("--- 外锚（账在别处也记了一份）---\n");
                                std::printf ("  · %s：%s\n",
                                             runanchor::codeWords (runanchor::kAnchorForeign),
                                             anchorVerdict.why.c_str ());
                                std::printf ("  （换台机器巡检、或者把别处的锚拷过来，都会这样。"
                                             "锚和账不是一对，比下去只会冤枉账 —— 这一趟没比。"
                                             "这一趟新写的锚行记的是这份账的机器指纹）\n");
                            }
                            else if (anchorLinkAt > 0 && anchorWatch.badMac == 0)
                            {
                                std::printf ("--- 外锚（账在别处也记了一份）---\n");
                                std::printf ("  · %s：第 %zu 行记的「上一行」对不上 —— "
                                             "它前面那一段被删掉过\n",
                                             runanchor::codeWords (runanchor::kAnchorLink),
                                             anchorLinkAt);
                                std::printf ("  （锚行一条一条都 MAC 过，改一行会被抓；可整行删掉一行，"
                                             "剩下的行各自还是好的。所以每行再记一个「上一整行是谁」——"
                                             " 锚就连成一条链，中间缺一段就接不上。锚里现在 %zu 条）\n",
                                             anchorLinkN);
                            }
                            else if (anchorVerdict.code != runanchor::kAgree)
                            {
                                std::printf ("--- 外锚（账在别处也记了一份）---\n");
                                std::printf ("  · %s：%s\n", runanchor::codeWords (anchorVerdict.code),
                                             anchorVerdict.why.c_str ());
                                if (anchorVerdict.code == runanchor::kChainChanged)
                                    std::printf ("  （条数、序号、DROPPED 都没变，换的是内容 ——"
                                                 " 删一行补一行、或者原地改一行，M70 那三个数看不见。"
                                                 " 这一条只在条数没变时才比：追加和滚动都会让条数变，比了就误报）\n");
                                else if (anchorVerdict.code == runanchor::kRowChanged ||
                                         anchorVerdict.code == runanchor::kRowGone)
                                    std::printf ("  （这一条按序号认人，不看条数：删几行、再补几行，"
                                                 "条数一变 M71 就不比了，锚记过的那一行却还认得出来。"
                                                 " 被滚出去的不算 —— 滚是从头上滚，序号比窗口还老就不问了）\n");
                                else if (anchorVerdict.code == runanchor::kWindowChanged ||
                                         anchorVerdict.code == runanchor::kWindowSet)
                                    std::printf ("  （这一条比的是「同一批序号上的那几条」："
                                                 "条数怎么变都比，删中间几行、末尾再补几行也躲不过。"
                                                 " 窗口里的行被滚出去了就说条数对不上、不比 —— 不冤枉滚动）\n");
                                else if (anchorVerdict.code == runanchor::kBucketChanged ||
                                         anchorVerdict.code == runanchor::kBucketSet)
                                    std::printf ("  （这一条管窗口之外的老行：一桶 32 条，桶满了就固化。"
                                                 "窗口只有 32 个位置，比它老的行原本谁也管不着 —— "
                                                 "删一条老的、末尾再补一条新的，条数还接得上。"
                                                 " 最底下几桶被 keep 滚出去了就不比，不冤枉滚动）\n");
                                else
                                    std::printf ("  （锚只增不减，它记过的最大值就是下界。账变得比它小 ——"
                                                 " 不管是签名被抹掉了，还是改完又重签了一遍，都躲不过这一条）\n");
                            }
                            // 按锚头自己说的版本说话（M76 起的口径）。
                            // 别拿「哪个字段在」去猜格式：小账本来就省段（没满桶就没有桶段），
                            // 拿字段猜会把一份 v7 的小账说成「还是 M73 的格式」。
                            else if (anchorWatch.lines > 0 && anchorWatch.ver < 2)
                                std::printf ("  （这份锚还是 M70 的格式，没记链指纹：删一行补一行这类改法，"
                                             "这一趟还看不出来。这一趟起按新格式记 —— "
                                             "头行的版本号不改，锚是追加写的，不为改版本号重写整份文件）\n");
                            else if (anchorWatch.lines > 0 && anchorWatch.ver < 3)
                                std::printf ("  （这份锚还是 M71 的格式，没记「最后那一行是谁」："
                                             "删几行再补几行、条数一变，这一趟还看不出来。"
                                             "这一趟起按新格式记）\n");
                            else if (anchorWatch.lines > 0 && anchorWatch.ver < 4)
                                std::printf ("  （这份锚还是 M72 的格式，没记「序号窗口的指纹」："
                                             "删中间几行、末尾再补几行这类改法，这一趟还看不出来。"
                                             "这一趟起按新格式记）\n");
                            else if (anchorWatch.lines > 0 && anchorWatch.ver < 5)
                                std::printf ("  （这份锚还是 M73 的格式，没记「窗口之外那几桶」："
                                             "比窗口还老的行被删被改，这一趟还看不出来。"
                                             "这一趟起按新格式记）\n");
                            else if (anchorWatch.lines > 0 &&
                                     (anchorWatch.ver < 6 || anchorLinkOld))
                                std::printf ("  （这份锚前面的行还是 M74 的格式，没记「上一行是谁」："
                                             "锚文件中间被删掉一行，这一趟还看不出来。"
                                             "这一趟起按新格式记 —— 头行版本号不改，锚是追加写的）\n");
                            else if (anchorWatch.lines > 0 && anchorWatch.ver < 7)
                                std::printf ("  （这份锚还是 M75 的格式，没记「是哪台机器记的那份账」："
                                             "换台机器巡检时，这一趟只能照旧比 —— 比出来的话可能冤枉账。"
                                             "这一趟起按新格式记）\n");
                            else if (anchorWatch.lines > 0 && !anchorWatch.machineSeen)
                                std::printf ("  （这份锚里还没有一行记着「是哪台机器记的那份账」"
                                             "（账里没指纹，就记不下来）：换台机器巡检时只能照旧比。"
                                             "等账里记了指纹，这一趟起就记上）\n");
                            else if (anchorSeenMax == 0)
                                std::printf ("  （这份账还没记「锚写到第几行」（v3 及更老的账）："
                                             "锚的尾巴被删掉这一趟还看不出来。"
                                             "新建的账从 v4 起每行都记 —— 老账不偷偷升格式）\n");
                            else if (!anchorWrote && key == nullptr)
                                std::printf ("  （这次没带密钥，锚没写 —— 锚行要 MAC，没 MAC 的锚谁都能改）\n");
                            else if (!anchorWrote)
                                std::printf ("  ★ 锚没写进去：%s\n"
                                             "  （账这一趟写成了，但账里没替锚多记一行 —— "
                                             "按「读到几行」记的。下一趟照常接上，不会判成「锚被砍了尾巴」）\n",
                                             anchorWhy.c_str ());
                        }
                        if (rotateCount > 0 && key == nullptr && sigSeen > 0)
                            std::printf ("  （这次没带密钥，头行的签名撤掉了 —— "
                                         "滚动必然改 DROPPED，旧签名对不上。"
                                         "头行是追加写的，补签名要等下次滚动 —— 不为了补一笔签名去重写整份文件）\n");
                        if (rolledGone > 0)
                            std::printf ("  （最旧的那一级满了，%zu 条退出文件 —— "
                                         "次数记在头行里，「一共几次」不会因此变少）\n",
                                         rolledGone);
                        if (!runsRotateWhy.empty ())
                            std::printf ("  ★ 归档没做成：%s（这次记录已经在文件里了；"
                                         "文件会继续变长，不影响结论）\n",
                                         runsRotateWhy.c_str ());

                        // 按名字排，结果可复现（跟 M43 排序同一个理由）
                        std::vector<std::string> names;
                        for (const audit::FleetLine &l : now.cars) names.push_back (l.name);
                        std::sort (names.begin (), names.end ());

                        std::size_t told = 0;
                        for (const std::string &n : names)
                        {
                            const audit::Streak s = audit::runStreak (runsLog, n);
                            if (!audit::streakWorthTelling (s)) continue;
                            ++told;
                            // M50/M51：这句话缺一个时间 —— 「连续坏 4 次」是刚坏的，还是三天前？
                            const audit::LastMove mv = audit::runLastMove (runsLog, n);
                            const audit::When     wt = audit::whenChanged (
                                runsLog, mv, roundSec,
                                runsLog.hasWall () ? static_cast<std::uint64_t> (std::time (nullptr))
                                                   : wallclock::kWallUnknown,
                                histZone);
                            std::string when;
                            if (wt.known)
                            {
                                when = " —— " + wt.text;
                                if (!wt.note.empty ()) when += "（" + wt.note + "）";
                            }
                            if (s.count >= 2)
                                std::printf ("  · %s：连续 %d 次%s%s\n", n.c_str (), s.count,
                                             audit::runClassName (s.kind), when.c_str ());
                            else if (!s.hasPrev)
                                std::printf ("  · %s：这次%s（历史里第一次记到这台）\n", n.c_str (),
                                             audit::runClassName (s.kind));
                            else
                                std::printf ("  · %s：这次%s（上次%s）%s\n", n.c_str (),
                                             audit::runClassName (s.kind),
                                             audit::runClassName (s.prevKind), when.c_str ());
                        }
                        if (told == 0 && runsRecorded)
                            std::printf ("  （没有哪台车跟上次不一样，也没有连续 2 次以上的老问题）\n");
                        if (!runsRecorded)
                            std::printf ("  （这次没记：三层状态跟历史最后一条一样。"
                                         "下面这几段都按历史算，不含这次；便条照滚过）\n");
                        if (runsLog.backSeq > 0)
                            std::printf ("  ★ 历史里有 %zu 处序号往回走了 —— 这份文件的序号被"
                                         "覆盖或拼接（比重复更乱：第几条已经说不准了）。"
                                         "「连续几次」按行数算，不受影响\n",
                                         runsLog.backSeq);
                        if (runsLog.dupSeq > 0)
                            std::printf ("  ★ 历史里有 %zu 处序号重了 —— 同一趟被记了两遍"
                                         "（写的时候没有锁：要么是 M63 之前写的，要么写在不"
                                         "支持文件锁的盘上）。按序号指「第几条」会指错；"
                                         "「连续几次」是数行，不受影响\n",
                                         runsLog.dupSeq);
                        if (runsLog.missing > 0)
                            std::printf ("  ★ 历史里有 %zu 处序号缺号 —— 有人删过行，"
                                         "「连续几次」可能因此少算\n",
                                         runsLog.missing);
                        if (runsLog.badLines > 0)
                            std::printf ("  ★ 历史里有 %zu 行读不出来（已跳过）；"
                                         "其余行照用\n",
                                         runsLog.badLines);

                        // ---- 稳不稳（M46）：时好时坏 ----
                        // 「连续坏」归上面那一段；这一段只认「来回」。
                        // M52：补上这段时间的起止（「从什么时候开始抖」）
                        const audit::Timeline tl2 = audit::scanRestarts (runsLog);
                        const std::vector<audit::Flap> flaps =
                            audit::flapCars (runsLog, names);
                        if (!flaps.empty ())
                        {
                            std::printf ("--- 稳不稳（只看最近 %zu 次）---\n",
                                         audit::kFlapWindow);
                            for (const audit::Flap &f : flaps)
                            {
                                std::printf ("  · %s：时好时坏 —— 最近 %d 次里坏了 %d 次，"
                                             "分成 %d 段",
                                             f.name.c_str (), f.seen, f.dirty, f.bouts);
                                if (f.firstDirtySec != 0)
                                    std::printf ("（第一次在 %s，最近一次在 %s）",
                                                 audit::momentWords (tl2, runsLog, roundSec,
                                                                     f.firstDirtySec).c_str (),
                                                 audit::momentWords (tl2, runsLog, roundSec,
                                                                     f.lastDirtySec).c_str ());
                                std::printf ("\n");
                            }
                            std::printf ("  （一段 = 一次连续的不干净；分成多段 = 中间好过。"
                                         "连着坏一段归上面「连着看」）\n");
                        }

                        // ---- 这几天（M47）：换个画法，看走势 ----
                        // 前两段是词，这一段是图。只画不评，刻度写在自己那行里。
                        // M52：图是等格的，时间间隔并不等 —— 所以只报整段的起止。
                        const std::vector<audit::Trend> strips =
                            audit::trendCars (runsLog, names);
                        if (!strips.empty ())
                        {
                            std::printf ("--- 这几天（最近 %zu 次，一格一次，"
                                         "从左到右由旧到新）---\n",
                                         audit::kTrendWindow);
                            for (const audit::Trend &t : strips)
                            {
                                std::printf ("  · %s  ", t.name.c_str ());
                                for (int c : t.cells)
                                    std::printf ("%s", audit::trendGlyph (c));
                                std::printf ("\n");
                            }
                            const std::size_t nw =
                                std::min (audit::kTrendWindow, runsLog.entries.size ());
                            const audit::SpanWords sw =
                                audit::spanWords (tl2, runsLog, roundSec,
                                                  audit::Span{true,
                                                              runsLog.entries[runsLog.entries.size () - nw].sec,
                                                              runsLog.entries.back ().sec});
                            std::printf ("  （▁ 通过　▃ 未提供　▅ 资料不全　█ 不通过"
                                         "　· 那次没查它%s）\n",
                                         sw.known ? ("；" + sw.text).c_str () : "");
                        }
                    }
                }

                std::printf ("--- 结论 ---\n%s\n", fs.headline ().c_str ());

                if (!savePath.empty ())
                {
                    if (savedOk)
                        std::printf ("车队便条：已写 %s\n", savePath.c_str ());
                    else
                        std::printf ("车队便条：写失败 —— %s（不影响本次结论）\n", saveWhy.c_str ());
                }
                std::fflush (stdout);
            }

            // 滚动到内存里
            before    = now;
            hasBefore = true;
            beforeOk  = true;

            if (watchSec <= 0) { const int rc = fs.exitCode (); return rc != 0 ? rc : ((g_headSigBad || g_anchorBad) ? 1 : 0); }
            if (g_stop) break;
            sleepInterruptible (watchSec * 1000L);
        }

        std::fprintf (stderr, "[watch] 收到停止信号，干净退出。\n");
        return 0;
    }

    if (ledgerPath.empty () && streamPath.empty () && envelopePaths.empty ())
    {
        std::fprintf (stderr, "一层都没给：至少给 --deny-ledger / --stream / --envelope 之一\n");
        usage (argv[0]);
        return 2;
    }

    // --watch 时若给了 --baseline 没给 --save，就回写同一个文件：
    // 不滚动，第二趟就会永远跟"最早的自己"比，静默判据立刻失真。
    if (watchSec > 0 && savePath.empty () && !baselinePath.empty ()) savePath = baselinePath;

    Ctx c;
    c.ledgerPath    = ledgerPath;
    c.streamPath    = streamPath;
    c.envelopePaths = envelopePaths;
    c.key           = key;

    // 上次的基线只读一次（--watch 之后靠内存滚动，不再回读文件）
    PrintOpts p;
    p.baselinePath = baselinePath;
    p.savePath     = savePath;

    // ---- M64：单台这条线也要拿锁 ----
    // 一次巡检写的是「快照」这一个文件（--save），它既是这次的记录、
    // 又是下次的基线。两个人同时跑，会各自读到同一份旧快照、各写一份新的，
    // 后写的赢 —— 中间那趟就没了。所以锁要盖住「读基线 → 跑 → 写快照」。
    // 没拿到锁就不读基线（同车队那条道理：读到别人正在写的那份只能瞎比）。
    // 单台这条线只锁一份（快照）。
    // ★ failed（目录不存在 / 权限 / 路径是目录）不当「没拿到锁」：
    //   那不是「有人在写」，跳过读基线等于把「上次」抹掉，报告会变成
    //   「第一次跑」——一句假话。而且真去写也一定失败、snapshotSave 自己
    //   会说清「写失败」。所以 failed 只记原因、照常往下走（写必失败，无害）。
    auto lockSave = [] (doip::runlock::Lock &lk, const std::string &path, int wait,
                        std::string &why) -> bool
    {
        const doip::runlock::Got g = doip::runlock::acquire (lk, path + ".lock", wait, why);
        if (g == doip::runlock::Got::ok) return true;
        why = doip::runlock::lockWords (g, path + ".lock", wait);
        return g == doip::runlock::Got::failed;
    };

    if (watchSec <= 0)
    {
        // ---- 单次模式（M41 的老行为；--quiet 时按判据决定说多少）----
        doip::runlock::Lock saveLock;
        bool                gotSave = true;
        std::string         saveLockWhy;
        if (!savePath.empty ()) gotSave = lockSave (saveLock, savePath, lockWaitMs, saveLockWhy);

        if (!baselinePath.empty ())
        {
            if (!gotSave)
            {
                p.beforeSkipped = true;
                p.skipWhy       = saveLockWhy;
            }
            else
            {
                p.hasBefore = audit::snapshotLoad (baselinePath, p.before, p.beforeWhy);
                p.beforeOk  = p.hasBefore;
            }
        }

        const Outcome o = runOnce (c);
        if (!savePath.empty ())
        {
            if (!gotSave)
            {
                p.savedOk = false;
                p.saveWhy = saveLockWhy;
            }
            else
                p.savedOk = audit::snapshotSave (savePath, o.snap, p.saveWhy);
        }

        audit::Speak speak = audit::Speak::Full;
        if (quiet)
        {
            const audit::Decision d = audit::decideSpeak (
                p.hasBefore, p.beforeOk, p.before, o.snap, o.rep.exitCode (), p.savedOk);
            speak = d.speak;
            // 每一档都往 stderr 记一句（包括"全说"）——
            // 日志要能回答的不是"今天怎么没报警"，而是"今天凭什么报了/没报"。
            std::fprintf (stderr, "[quiet] %s：%s\n", audit::speakName (speak), d.why.c_str ());
        }
        printOutcome (o, p, speak);
        {
            const int rc = o.rep.exitCode ();
            return rc != 0 ? rc : ((g_headSigBad || g_anchorBad) ? 1 : 0);
        }
    }

    // ---- 循环模式（M42）----
    std::signal (SIGINT, onStop);
    std::signal (SIGTERM, onStop);

    // 启动行走 stderr：stdout 要留给"有变化"的内容，好直接管道给告警脚本。
    // 这一行也是"装对了没"的证据 —— 沉默的守护进程最怕的是以为自己装着。
    std::fprintf (stderr,
                  "[watch] 每 %ld 秒跑一次，有变化才说话；基线 %s\n"
                  "        沉默不代表没跑：基线文件的秒会一直往前滚，那是它的心跳。\n",
                  watchSec, savePath.empty () ? "（不落盘，只与上一趟比）" : savePath.c_str ());

    for (long round = 1; !g_stop; ++round)
    {
        // M64：每趟拿一次、写完就放 —— 不能整个进程占着，
        // 不然 --watch 跑几小时，别人一整天都记不上。
        doip::runlock::Lock saveLock;
        bool                gotSave = true;
        std::string         saveLockWhy;
        if (!savePath.empty ()) gotSave = lockSave (saveLock, savePath, lockWaitMs, saveLockWhy);

        if (!baselinePath.empty () && !p.hasBefore)
        {
            if (!gotSave)
            {
                p.beforeSkipped = true;
                p.skipWhy       = saveLockWhy;
            }
            else
            {
                p.hasBefore     = audit::snapshotLoad (baselinePath, p.before, p.beforeWhy);
                p.beforeOk      = p.hasBefore;
                p.beforeSkipped = false;
            }
        }

        const Outcome o = runOnce (c);

        // ★ 先写便条，再决定说多少：因为"便条没写出去"本身就是必须出声的理由。
        bool savedOk = true;
        if (!savePath.empty ())
        {
            if (!gotSave)
            {
                savedOk   = false;
                p.saveWhy = saveLockWhy;
            }
            else
                savedOk = audit::snapshotSave (savePath, o.snap, p.saveWhy);
        }

        PrintOpts q = p;
        q.savedOk   = savedOk;
        const audit::Decision d = audit::decideSpeak (
            p.hasBefore, p.beforeOk, p.before, o.snap, o.rep.exitCode (), savedOk);

        if (d.speak == audit::Speak::Silence)
            std::fprintf (stderr, "[watch] 第 %ld 趟：%s（基线已滚动，这就是心跳）\n", round,
                          d.why.c_str ());
        else
            std::fprintf (stderr, "[watch] 第 %ld 趟：%s —— %s\n", round,
                          audit::speakName (d.speak), d.why.c_str ());

        printOutcome (o, q, d.speak);
        std::fflush (stdout);

        // 滚动到内存里，下一趟就跟这一趟比
        p.before    = o.snap;
        p.hasBefore = true;
        p.beforeOk  = true;

        if (g_stop) break;
        sleepInterruptible (watchSec * 1000L);
    }

    std::fprintf (stderr, "[watch] 收到停止信号，干净退出。\n");
    return 0;
}

// ============================================================================
// doip_deny.cpp —— M33/M34：读网关的越权账，回答"谁在试探什么"
//
// M30 / M31 挡回只打在 stdout，进程一停就没了；这个工具是"事后能查"的那一半。
//   doip-deny --ledger /tmp/deny.txt [--top 5]          一份账
//   doip-deny --merge a.txt b.txt c.txt [--top 5]       多份账 ← M34
//
// 单份账按三个方向汇总：
//   合计     —— 一共挡了多少次（含被丢弃的；丢弃单独报，因为一条记录可能带很多次）
//   按 SA    —— "哪台诊断仪一直在撞墙"（追人）
//   按 DID   —— "哪个数据被反复试探"（追对象：钥匙表、VIN…）
//   明细     —— 每条：谁 / 想什么 / 要哪档 / 有哪档 / 为什么 / 次数 / 时间窗
//
// 合并多份（M34）的区别只有一个，但很关键：
//   **只并计数、不并秒**。每份账的秒是那个进程自己的单调秒，跨运行不可比。
//   所以合并明细报的是"每份各几次"（5/3/0）而不是时间窗 ——
//   分布比总和更能看出"一直在撞"还是"只来过一次"。
//
// ★ 口径三处必须说清：
//   1) 账是**本次运行**的：单份时间秒不可跨进程比，合并账干脆不带秒。
//   2) 被丢弃的命中没有"是谁"：只进合计，不进按人/按物的汇总。
//   3) 一份坏就整次不合并：半份总账比没有账更危险。
//
// 退出码：0 = 读通（含空账：这次一次都没挡，也是正常结论）
//         1 = 文件打不开 / 格式坏 / 校验和不符（坏账绝不"差不多就行"）
//         2 = 用法不对
// ============================================================================
#include "DenyLedger.h"
#include "DenyMerge.h"
#include "DenyStream.h"
#include "DenyEnvelope.h"
#include "DidPolicy.h"
#include "OpPermission.h"

#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

using namespace doip;

static void usage (const char *me)
{
    std::fprintf (stderr,
                  "用法：%s --ledger <网关的越权账文件> [--key <64hex>] [--top N]\n"
                  "      %s --merge <账1> <账2> ... [--key <64hex>] [--top N]\n"
                  "      %s --stream <网关的流式账文件> [--key <64hex>] [--top N] [--heartbeat-interval N]\n"
                  "      --ledger：单份聚合账（一次运行，带秒区间）\n"
                  "      --merge ：多份聚合账合并（只看计数分布，时间秒不可跨运行比）\n"
                  "      --stream：流式账（一条一行，逐行带 MAC；验缺行、验收尾、看心跳刻度）\n"
                  "      --key   ：签名密钥（64 位十六进制）。给了就验：\n"
                  "                聚合账验 SIG（M35）、流式账验每行 MAC（M36）\n"
                  "      --top   ：明细里最多列前 N 条（按次数降序），默认全部\n"
                  "      --heartbeat-interval：账里心跳行的周期（默认 2 秒）；只影响「间隔是否异常长」的判断\n"
                  "      --envelope：信封文件（只与 --stream 同用）。给了就核「账有没有被截过」：\n"
                  "                行数 / 末尾 MAC / 全文摘要 三项逐一对；对不上退 1\n"
                  "                **可以重复给**（多处锚）：一处对、另一处不对 = 「锚之间不一致」，\n"
                  "                比全都不对更可疑 —— 说明账或某一处锚被单独动过\n",
                  me, me, me);
}

// 签名这一行要说清三态，别让人把"没验"当成"验过了"。
static void printSigLine (const deny::DenyLedger &L)
{
    if (!L.hasSig ())
        std::printf ("签名：无（v1 账 —— SUM 只能证明文件没坏，证明不了没人改过）\n");
    else if (L.sigVerified ())
        std::printf ("签名：通过（DOIPDENY 2，HMAC-SHA256 前 16 字节对得上：账没被改过）\n");
    else
        std::printf ("签名：有，但没验（未验证 —— 加 --key 才能判；现在读得通，但「没被改过」这条悬着）\n");
}

// 单份账的正文（M33）。
static int printOne (const std::string &path, deny::DenyLedger &L, long top)
{
    std::printf ("越权账：%s\n", path.c_str ());
    printSigLine (L);
    if (L.size () == 0)
    {
        std::printf ("  本次运行没有挡回任何请求（这是结论，不是文件坏了）\n");
        return 0;
    }

    std::printf ("合计：%llu 次挡回，%zu 条记录", static_cast<unsigned long long> (L.totalHits ()),
                 L.size ());
    if (L.droppedEntries () > 0)
        std::printf ("；账满丢了 %zu 条（连带 %zu 次命中，已计入合计但不计入下面按人/按物）",
                     L.droppedEntries (), L.droppedHits ());
    std::printf ("\n");

    std::printf ("按 SA（谁在撞墙）：\n");
    {
        std::vector<std::uint16_t> sas;
        for (const auto &e : L.entries ())
        {
            bool seen = false;
            for (std::uint16_t s : sas) if (s == e.sa) seen = true;
            if (!seen) sas.push_back (e.sa);
        }
        for (std::size_t i = 0; i + 1 < sas.size (); ++i)
            for (std::size_t j = 0; j + 1 < sas.size () - i; ++j)
                if (L.hitsOfSa (sas[j]) < L.hitsOfSa (sas[j + 1]))
                {
                    const std::uint16_t t = sas[j];
                    sas[j] = sas[j + 1];
                    sas[j + 1] = t;
                }
        for (std::uint16_t s : sas)
            std::printf ("  0x%04X：%llu 次\n", static_cast<unsigned> (s),
                         static_cast<unsigned long long> (L.hitsOfSa (s)));
    }

    std::printf ("按对象（被试探的是谁）：\n");
    {
        std::vector<std::uint16_t> dids;
        for (const auto &e : L.entries ())
        {
            bool seen = false;
            for (std::uint16_t d : dids) if (d == e.did) seen = true;
            if (!seen) dids.push_back (e.did);
        }
        for (std::size_t i = 0; i + 1 < dids.size (); ++i)
            for (std::size_t j = 0; j + 1 < dids.size () - i; ++j)
                if (L.hitsOfDid (dids[j]) < L.hitsOfDid (dids[j + 1]))
                {
                    const std::uint16_t t = dids[j];
                    dids[j] = dids[j + 1];
                    dids[j + 1] = t;
                }
        for (std::uint16_t d : dids)
        {
            const std::string label =
                d != 0 ? "DID " + dids::hex4 (d) + "（" + dids::didName (d) + "）"
                       : "非 DID 请求（0x2E/0x34/0x31…）";
            std::printf ("  %s：%llu 次\n", label.c_str (),
                         static_cast<unsigned long long> (L.hitsOfDid (d)));
        }
    }

    std::printf ("明细（按次数从多到少）：\n");
    {
        std::vector<deny::Entry> rows = L.entries ();
        for (std::size_t i = 0; i + 1 < rows.size (); ++i)
            for (std::size_t j = 0; j + 1 < rows.size () - i; ++j)
                if (rows[j].count < rows[j + 1].count)
                {
                    const deny::Entry t = rows[j];
                    rows[j] = rows[j + 1];
                    rows[j + 1] = t;
                }
        const std::size_t n = (top >= 0 && static_cast<std::size_t> (top) < rows.size ())
                                  ? static_cast<std::size_t> (top)
                                  : rows.size ();
        for (std::size_t i = 0; i < n; ++i)
        {
            const deny::Entry &e = rows[i];
            const std::string obj = e.did != 0 ? "DID " + dids::hex4 (e.did) + "（" + dids::didName (e.did) + "）"
                                               : "—";
            std::printf ("  0x%04X 想 0x%02X  %s  %s ×%llu  （本次运行第 %u–%u 秒）\n",
                         static_cast<unsigned> (e.sa), static_cast<unsigned> (e.sid), obj.c_str (),
                         deny::reasonName (e.why), static_cast<unsigned long long> (e.count),
                         static_cast<unsigned> (e.firstSec), static_cast<unsigned> (e.lastSec));
        }
        if (n < rows.size ())
            std::printf ("  …另有 %zu 条未列出（--top 只截明细，上面的汇总仍是全量）\n",
                         rows.size () - n);
    }
    return 0;
}

// 多份合并的正文（M34；M35 加可选验签）。
static int printMerge (const std::vector<std::string> &paths, long top, const auth::Secret *key)
{
    deny::MergedLedger M;
    std::vector<std::size_t> bad;
    std::string why;
    if (!deny::MergedLedger::loadAll (paths, M, bad, why, key))
    {
        // 一份坏就不合并：半份总账比没有账更危险（会让人以为"就这些"）。
        std::fprintf (stderr, "越权账合并失败：%s\n", why.c_str ());
        std::fprintf (stderr, "  %zu 份里有 %zu 份读不出来；坏账不参与合并，整份结果也不给\n",
                      paths.size (), bad.size ());
        return 1;
    }

    std::printf ("越权账合并：%zu 份\n", M.sources ());
    // M35：签名的三种情况分开报（全无签名 / 全验过 / 有没验的）。
    if (M.sigSources () == 0)
        std::printf ("签名：这 %zu 份都是 v1（没有签名，SUM 只能防半截）\n", M.sources ());
    else if (M.sigVerifiedSources () == M.sigSources ())
        std::printf ("签名：%zu/%zu 份带签名且全部验过（改一行就签不回去）\n", M.sigSources (),
                     M.sources ());
    else
        std::printf ("签名：%zu/%zu 份带签名，其中 %zu 份没验（没给 --key；不是坏账，也不是可信）\n",
                     M.sigSources (), M.sources (), M.sigSources () - M.sigVerifiedSources ());
    if (M.size () == 0)
    {
        std::printf ("  这 %zu 份账里都没有挡回记录（这是结论，不是文件坏了）\n", M.sources ());
        return 0;
    }

    std::printf ("合计：%llu 次挡回，%zu 组记录（合并账不套单账 %zu 组上限）\n",
                 static_cast<unsigned long long> (M.totalHits ()), M.size (),
                 deny::DenyLedger::kMaxEntries);
    if (M.droppedEntries () > 0)
        std::printf ("  其中 %zu/%zu 份账有丢弃，共丢 %zu 组 / %zu 次命中（只进合计，不进按人/按物）\n",
                     M.sourcesWithDrop (), M.sources (), M.droppedEntries (), M.droppedHits ());
    // 这句是 M34 最重要的口径：合并只并计数，不并秒。
    std::printf ("  时间：只并计数、不并秒 —— 各份的秒是各自进程的单调秒，跨运行不是同一时刻\n");

    std::printf ("按 SA（谁在撞墙）：\n");
    {
        std::vector<std::uint16_t> sas;
        for (const auto &e : M.entries ())
        {
            bool seen = false;
            for (std::uint16_t s : sas) if (s == e.sa) seen = true;
            if (!seen) sas.push_back (e.sa);
        }
        for (std::size_t i = 0; i + 1 < sas.size (); ++i)
            for (std::size_t j = 0; j + 1 < sas.size () - i; ++j)
                if (M.hitsOfSa (sas[j]) < M.hitsOfSa (sas[j + 1]))
                {
                    const std::uint16_t t = sas[j];
                    sas[j] = sas[j + 1];
                    sas[j + 1] = t;
                }
        for (std::uint16_t s : sas)
            std::printf ("  0x%04X：%llu 次（出现于 %zu/%zu 份）\n", static_cast<unsigned> (s),
                         static_cast<unsigned long long> (M.hitsOfSa (s)), M.runsOfSa (s),
                         M.sources ());
    }

    std::printf ("按对象（被试探的是谁）：\n");
    {
        std::vector<std::uint16_t> dids;
        for (const auto &e : M.entries ())
        {
            bool seen = false;
            for (std::uint16_t d : dids) if (d == e.did) seen = true;
            if (!seen) dids.push_back (e.did);
        }
        for (std::size_t i = 0; i + 1 < dids.size (); ++i)
            for (std::size_t j = 0; j + 1 < dids.size () - i; ++j)
                if (M.hitsOfDid (dids[j]) < M.hitsOfDid (dids[j + 1]))
                {
                    const std::uint16_t t = dids[j];
                    dids[j] = dids[j + 1];
                    dids[j + 1] = t;
                }
        for (std::uint16_t d : dids)
        {
            const std::string label =
                d != 0 ? "DID " + dids::hex4 (d) + "（" + dids::didName (d) + "）"
                       : "非 DID 请求（0x2E/0x34/0x31…）";
            std::printf ("  %s：%llu 次（出现于 %zu/%zu 份）\n", label.c_str (),
                         static_cast<unsigned long long> (M.hitsOfDid (d)), M.runsOfDid (d),
                         M.sources ());
        }
    }

    std::printf ("明细（按次数从多到少；括号里是每份各几次）：\n");
    {
        std::vector<deny::MergedEntry> rows = M.entries ();
        for (std::size_t i = 0; i + 1 < rows.size (); ++i)
            for (std::size_t j = 0; j + 1 < rows.size () - i; ++j)
                if (rows[j].count < rows[j + 1].count)
                {
                    const deny::MergedEntry t = rows[j];
                    rows[j] = rows[j + 1];
                    rows[j + 1] = t;
                }
        const std::size_t n = (top >= 0 && static_cast<std::size_t> (top) < rows.size ())
                                  ? static_cast<std::size_t> (top)
                                  : rows.size ();
        for (std::size_t i = 0; i < n; ++i)
        {
            const deny::MergedEntry &e = rows[i];
            const std::string obj = e.did != 0 ? "DID " + dids::hex4 (e.did) + "（" + dids::didName (e.did) + "）"
                                               : "—";
            std::string dist;
            for (std::size_t k = 0; k < e.perRun.size (); ++k)
                dist += (k == 0 ? "" : "/") + std::to_string (e.perRun[k]);
            std::printf ("  0x%04X 想 0x%02X  %s  %s ×%llu  （每份：%s）\n",
                         static_cast<unsigned> (e.sa), static_cast<unsigned> (e.sid), obj.c_str (),
                         deny::reasonName (e.why), static_cast<unsigned long long> (e.count),
                         dist.c_str ());
        }
        if (n < rows.size ())
            std::printf ("  …另有 %zu 条未列出（--top 只截明细，上面的汇总仍是全量）\n",
                         rows.size () - n);
    }
    return 0;
}

// 流式账的正文（M36 / M37）。与聚合账的区别一句话：**一条一行，不聚合、不丢、每行自带秒**。
//   M37 之后这份账能回答两个新问题：
//     ① "到第几秒为止是完整的"（心跳行 H 给的刻度）；
//     ② "这份账是完整的，还是只是个片段"（收尾行 Z 给的凭证）。
static int printStream (const std::string &path, long top, const auth::Secret *key,
                        std::uint32_t hbInterval, const std::vector<std::string> &envelopePaths)
{
    deny::StreamLedger S;
    std::string why;
    if (!deny::StreamLedger::load (path, S, why, key))
    {
        std::fprintf (stderr, "流式账读不出来：%s\n", why.c_str ());
        if (key != nullptr)
            std::fprintf (stderr, "  （已经用 --key 验过：要么某行被改过，要么缺了行，要么不是这把密钥）\n");
        return 1;
    }

    std::printf ("流式账：%s\n", path.c_str ());
    const std::size_t sRows = S.size ();
    const std::size_t zRows = S.closed () ? 1 : 0;
    std::printf ("完整性：共 %zu 行（挡回 %zu + 心跳 %zu%s），序号 1–%zu 连续（没有缺行，也没有重排）\n",
                 S.totalLines (), sRows, S.heartbeats (), zRows ? " + 收尾 1" : "",
                 S.totalLines ());

    // ★ 收尾：这份账"完整"的唯一凭证。
    //   没有 Z ≠ 坏账，只是只能当片段 —— 区别必须在输出里说死，否则现场会当成全的用。
    if (S.closed ())
        std::printf ("收尾：正常（最后一行是 Z，说一共 %zu 行，与实际相符 —— 这份账是完整的）\n",
                     S.totalLines ());
    else
        std::printf ("收尾：未正常收尾（没有 Z 行）—— 这份账只能当「到第 %u 秒的片段」"
                     "（被 kill / 掉电 / 收尾写失败，都长这样）\n",
                     static_cast<unsigned> (S.lastSec ()));

    // ★ M38：信封 —— 另存一处的「应有的样子」。
    //   为什么它必须放在「收尾」之后：收尾回答「这份账自己说它完整吗」，
    //   信封回答「拿着另一处的记录去核，这张说法可不可信」。两问分开问，才不会被一句"完整"糊过去。
    //   判坏时退 1：信封对不上，说明账被截/被改，不能拿它做任何结论。
    //
    //   M39：可以给多处（--envelope 重复给）。多锚要回答的问题变了：
    //   不是「有没有旁证」，而是「几处旁证、它们说的是不是同一个故事」。
    //   一处对上、另一处对不上 —— 这比"全都不对"更可疑：说明有人在账与其中一处之间动过手。
    if (!envelopePaths.empty ())
    {
        std::vector<deny::Envelope> envs;
        envs.reserve (envelopePaths.size ());
        for (const std::string &ep : envelopePaths)
        {
            deny::Envelope env;
            std::string    ew;
            if (!deny::envelopeLoad (ep, env, ew, key))
            {
                std::fprintf (stderr, "信封读不出来（%s）：%s\n", ep.c_str (), ew.c_str ());
                if (key != nullptr)
                    std::fprintf (stderr,
                                  "  （已经用 --key 验过：信封被改过，或者不是这把密钥签的）\n");
                return 1;
            }
            envs.push_back (env);
        }
        std::string text, rw;
        if (!deny::readWholeFile (path, text, rw))
        {
            std::fprintf (stderr, "账读不回来：%s\n", rw.c_str ());
            return 1;
        }

        if (envs.size () == 1)
        {
            const deny::EnvelopeVerdict v = deny::envelopeCheck (envs[0], text);
            if (v.status == deny::EnvelopeVerdict::Match)
                std::printf ("信封：对上了（信封记 %u 行含头行 / 末尾 %s… / 摘要 %s…，账里逐项一致）\n",
                             static_cast<unsigned> (envs[0].total),
                             envs[0].tailMac.substr (0, 8).c_str (),
                             envs[0].digest.substr (0, 8).c_str ());
            else
            {
                std::printf ("信封：**对不上** —— %s\n", v.why.c_str ());
                std::printf ("  这就是信封存在的理由：光看账自己，删掉 Z 只是「片段」；"
                             "有了另一处的记录，才知道它原本有收尾、被谁拿走了。\n");
                return 1;
            }
        }
        else
        {
            const deny::ManyVerdict mv = deny::envelopeCheckMany (envs, text);
            if (mv.status == deny::ManyVerdict::Agree)
            {
                std::printf ("信封：%s（%zu 处都对得上：记 %u 行含头行 / 末尾 %s… / 摘要 %s…）\n",
                             mv.why.c_str (), mv.total,
                             static_cast<unsigned> (envs[0].total),
                             envs[0].tailMac.substr (0, 8).c_str (),
                             envs[0].digest.substr (0, 8).c_str ());
            }
            else
            {
                std::printf ("信封：**多处锚不一致** —— %s\n", mv.why.c_str ());
                std::printf ("  两处旁证一旦说法不同，问题就不在账本身，而在「谁在什么时候"
                             "单独写过其中一处」。这比全都不对更值得查。\n");
                return 1;
            }
        }
    }
    else
    {
        std::printf ("信封：没给（加 --envelope <文件> 才能验「这份账是不是被截过」）\n");
    }

    // ★ 心跳：时间刻度。没有它，"第 30 秒到第 200 秒什么都没发生"和"这几秒进程根本没在跑"分不开。
    const std::size_t beats = S.heartbeats ();
    if (beats == 0)
    {
        if (hbInterval == 0)
            std::printf ("心跳：关（这一趟没写 H 行；时间连续性无从判断，只能靠 Z 看收没收尾）\n");
        else
            std::printf ("心跳：0 条（一趟短于 %u 秒，还没到第一次心跳 —— 时间连续性看不出问题）\n",
                         static_cast<unsigned> (hbInterval));
    }
    else
    {
        std::printf ("心跳：%zu 条（每 %u 秒一行，本次跑到第 %u 秒）\n", beats,
                     static_cast<unsigned> (hbInterval), static_cast<unsigned> (S.lastSec ()));
        // 间隔检查**只报不判坏**：SIGSTOP、编译抢 CPU 都会把间隔拉长，判坏会误伤。
        const std::uint32_t limit = hbInterval == 0 ? 0 : hbInterval * 3;
        if (S.maxBeatGap () > limit && limit > 0)
            std::printf ("心跳间隔：最大 %u 秒（第 %u 秒 → 第 %u 秒之间没有心跳）——"
                         "超过 %u×%u 秒，**只提示不判坏**（进程被 SIGSTOP 或机器过载都长这样）\n",
                         static_cast<unsigned> (S.maxBeatGap ()),
                         static_cast<unsigned> (S.gapFromSec ()),
                         static_cast<unsigned> (S.gapToSec ()), 3u,
                         static_cast<unsigned> (hbInterval));
        else if (limit > 0)
            std::printf ("心跳间隔：最大 %u 秒，都在 %u 秒以内（节奏正常）\n",
                         static_cast<unsigned> (S.maxBeatGap ()), limit);
    }

    if (S.verified ())
        std::printf ("签名：通过（每行 MAC 都对得上：%zu/%zu）\n", S.totalLines (), S.totalLines ());
    else
        std::printf ("签名：未验证（%zu 行都带 MAC，但没给 --key —— 读得通，「没被改过」这条悬着）\n",
                     S.totalLines ());
    if (S.tailPartial () > 0)
        std::printf ("尾部：有 1 行没写完（进程死在写它那一刻，已忽略 —— 不是坏账，但也别把它算进任何统计）\n");
    else
        std::printf ("尾部：没有未写完的行\n");

    std::printf ("合计：%llu 次挡回（一条一行，不聚合、不丢弃）\n",
                 static_cast<unsigned long long> (S.totalHits ()));
    std::printf ("时间：本次运行第 %u–%u 秒（同一次运行内可比；跨运行不可比 —— 这条口径从 M33 起没变）\n",
                 static_cast<unsigned> (S.firstSec ()), static_cast<unsigned> (S.lastSec ()));

    if (sRows == 0)
    {
        std::printf ("按 SA / 按对象：没有挡回，无内容\n");
        return 0;
    }
    std::printf ("按 SA（谁在撞墙）：\n");
    {
        std::vector<std::uint16_t> sas;
        for (const auto &e : S.entries ())
        {
            bool seen = false;
            for (std::uint16_t s : sas) if (s == e.sa) seen = true;
            if (!seen) sas.push_back (e.sa);
        }
        for (std::size_t i = 0; i + 1 < sas.size (); ++i)
            for (std::size_t j = 0; j + 1 < sas.size () - i; ++j)
                if (S.hitsOfSa (sas[j]) < S.hitsOfSa (sas[j + 1]))
                {
                    const std::uint16_t t = sas[j];
                    sas[j] = sas[j + 1];
                    sas[j + 1] = t;
                }
        for (std::uint16_t s : sas)
            std::printf ("  0x%04X：%llu 次\n", static_cast<unsigned> (s),
                         static_cast<unsigned long long> (S.hitsOfSa (s)));
    }

    std::printf ("按对象（被试探的是谁）：\n");
    {
        std::vector<std::uint16_t> didsList;
        for (const auto &e : S.entries ())
        {
            bool seen = false;
            for (std::uint16_t d : didsList) if (d == e.did) seen = true;
            if (!seen) didsList.push_back (e.did);
        }
        for (std::size_t i = 0; i + 1 < didsList.size (); ++i)
            for (std::size_t j = 0; j + 1 < didsList.size () - i; ++j)
                if (S.hitsOfDid (didsList[j]) < S.hitsOfDid (didsList[j + 1]))
                {
                    const std::uint16_t t = didsList[j];
                    didsList[j] = didsList[j + 1];
                    didsList[j + 1] = t;
                }
        for (std::uint16_t d : didsList)
        {
            const std::string label =
                d != 0 ? "DID " + dids::hex4 (d) + "（" + dids::didName (d) + "）"
                       : "非 DID 请求（0x2E/0x34/0x31…）";
            std::printf ("  %s：%llu 次\n", label.c_str (),
                         static_cast<unsigned long long> (S.hitsOfDid (d)));
        }
    }

    // 明细按**时间顺序**，不按次数 —— 流式账的价值是"事情按发生的顺序摆着"。
    std::printf ("明细（按发生顺序；括号里是第几条）：\n");
    {
        const std::size_t n = (top >= 0 && static_cast<std::size_t> (top) < S.size ())
                                  ? static_cast<std::size_t> (top)
                                  : S.size ();
        for (std::size_t i = 0; i < n; ++i)
        {
            const deny::StreamEntry &e = S.entries ()[i];
            const std::string obj = e.did != 0 ? "DID " + dids::hex4 (e.did) + "（" + dids::didName (e.did) + "）"
                                               : "—";
            std::printf ("  %zu. 0x%04X 想 0x%02X  %s  %s  第 %u 秒\n", i + 1,
                         static_cast<unsigned> (e.sa), static_cast<unsigned> (e.sid), obj.c_str (),
                         deny::reasonName (e.why), static_cast<unsigned> (e.sec));
        }
        if (n < S.size ())
            std::printf ("  …另有 %zu 条未列出（--top 只截明细，上面的汇总仍是全量）\n",
                         S.size () - n);
    }
    return 0;
}

int main (int argc, char **argv)
{
    std::string              path;
    std::vector<std::string> mergePaths;
    std::string              streamPath;
    std::vector<std::string> envelopePaths;  // M38/M39：信封（可重复给 = 多处锚；只与 --stream 同用）
    long                     top = -1;
    std::uint32_t            hbInterval = 2;   // M37：账里心跳行的周期（默认 2 秒，与网关一致）
    auth::Secret             key{};
    bool                     haveKey = false;

    for (int i = 1; i < argc; ++i)
    {
        const std::string a = argv[i];
        if (a == "--ledger" && i + 1 < argc)
            path = argv[++i];
        else if (a == "--stream" && i + 1 < argc)
            streamPath = argv[++i];
        // M38：信封。它不改变账的内容，只提供"另一处"的说法来核对。
        else if (a == "--envelope" && i + 1 < argc)
            envelopePaths.push_back (argv[++i]);
        else if (a == "--key" && i + 1 < argc)
        {
            if (!auth::parseSecret (argv[i + 1], key))
            {
                std::fprintf (stderr, "--key 要 64 位十六进制（32 字节），读到「%s」\n", argv[i + 1]);
                return 2;
            }
            haveKey = true;
            ++i;
        }
        else if (a == "--merge")
        {
            // --merge 后面到下一个 -- 开关之间全是路径（文件名以 - 开头极少，不处理）。
            while (i + 1 < argc && argv[i + 1][0] != '-') mergePaths.push_back (argv[++i]);
        }
        else if (a == "--top" && i + 1 < argc)
        {
            bool ok = true;
            long v = 0;
            for (const char *p = argv[i + 1]; *p != '\0'; ++p)
            {
                if (*p < '0' || *p > '9') { ok = false; break; }
                v = v * 10 + (*p - '0');
                if (v > 1000000) { ok = false; break; }
            }
            if (!ok || v <= 0) { usage (argv[0]); return 2; }
            top = v;
            ++i;
        }
        // M37：账里心跳行的周期（只用来判断"间隔是不是异常长"）。
        //   它不改变账的内容，改的是"怎么读"——所以给了也不影响验签与连续性。
        else if (a == "--heartbeat-interval" && i + 1 < argc)
        {
            bool ok = true;
            long v = 0;
            for (const char *p = argv[i + 1]; *p != '\0'; ++p)
            {
                if (*p < '0' || *p > '9') { ok = false; break; }
                v = v * 10 + (*p - '0');
                if (v > 3600) { ok = false; break; }
            }
            if (!ok) { usage (argv[0]); return 2; }
            hbInterval = static_cast<std::uint32_t> (v);
            ++i;
        }
        else { usage (argv[0]); return 2; }
    }

    const int nSel = (path.empty () ? 0 : 1) + (mergePaths.empty () ? 0 : 1) +
                     (streamPath.empty () ? 0 : 1);
    if (nSel == 0) { usage (argv[0]); return 2; }
    if (nSel > 1)
    {
        std::fprintf (stderr,
                      "--ledger / --merge / --stream 只能选一个（三种账的口径不同，混着看会误导）\n");
        usage (argv[0]);
        return 2;
    }

    const auth::Secret *k = haveKey ? &key : nullptr;
    if (!streamPath.empty ()) return printStream (streamPath, top, k, hbInterval, envelopePaths);
    if (!mergePaths.empty ()) return printMerge (mergePaths, top, k);

    deny::DenyLedger L;
    std::string why;
    if (!deny::DenyLedger::load (path, L, why, k))
    {
        // 坏账不猜：宁可让人去查文件，也不要拿一份"差不多"的账去追责。
        std::fprintf (stderr, "越权账读不出来：%s\n", why.c_str ());
        if (haveKey)
            std::fprintf (stderr, "  （已经用 --key 验过：要么账被改过，要么不是这把密钥签的）\n");
        return 1;
    }
    return printOne (path, L, top);
}

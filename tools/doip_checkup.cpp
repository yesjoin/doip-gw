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
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include "ActivationAuth.h"
#include "AuditReport.h"
#include "DenyEnvelope.h"
#include "DenyLedger.h"
#include "DenyStream.h"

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
        "      --key       ：验签密钥；不给就只报「未验证」，不判坏\n",
        me);
}

// 越权账这一层：能读 → 通过（有签名没验 → 资料不全）；读不出来 → 不通过。
void auditLedger (const std::string &path, const auth::Secret *key, audit::Report &rep)
{
    deny::DenyLedger L;
    std::string      why;
    if (!deny::DenyLedger::load (path, L, why, key))
    {
        rep.add ("越权账", audit::LayerState::Bad, why);
        return;
    }
    std::string d = std::to_string (L.size ()) + " 条记录，合计 " +
                    std::to_string (L.totalHits ()) + " 次挡回";
    if (L.hasSig () && !L.sigVerified ())
    {
        // 能读、能算，但"可信"这一条悬着 —— 结论只能说不知道，不能说没问题。
        d += "；有签名但没给 --key，签名未验证";
        rep.add ("越权账", audit::LayerState::Warn, d);
        return;
    }
    d += L.hasSig () ? "；签名已验证" : "；无签名（v1 账，只能证明没坏，证明不了没改）";
    rep.add ("越权账", audit::LayerState::Ok, d);
}

// 流式账这一层：能读且正常收尾 → 通过；能读但没收尾 → 资料不全；读不出来 → 不通过。
void auditStream (const std::string &path, const auth::Secret *key, audit::Report &rep)
{
    deny::StreamLedger S;
    std::string        why;
    if (!deny::StreamLedger::load (path, S, why, key))
    {
        rep.add ("流式账", audit::LayerState::Bad, why);
        return;
    }
    std::string d = "共 " + std::to_string (S.totalLines ()) + " 行（挡回 " +
                    std::to_string (S.size ()) + " + 心跳 " + std::to_string (S.heartbeats ()) +
                    (S.closed () ? " + 收尾 1" : "") + "）";
    if (!S.closed ())
    {
        d += "；没有收尾行 Z，只是一段片段（kill -9 / 掉电都长这样）";
        rep.add ("流式账", audit::LayerState::Warn, d);
        return;
    }
    if (!S.verified ())
    {
        d += "；没给 --key，每行 MAC 未验证";
        rep.add ("流式账", audit::LayerState::Warn, d);
        return;
    }
    d += "；每行 MAC 全部对得上";
    rep.add ("流式账", audit::LayerState::Ok, d);
}

// 信封这一层：几处锚都说一致 → 通过；不一致 / 读不出来 → 不通过。
void auditEnvelopes (const std::vector<std::string> &paths, const auth::Secret *key,
                     const std::string &streamPath, audit::Report &rep)
{
    const std::string name = "信封（" + std::to_string (paths.size ()) + " 处）";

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
            rep.add (name, audit::LayerState::Ok,
                     "对上了（记 " + std::to_string (envs[0].total) + " 行含头行）");
        else
            rep.add (name, audit::LayerState::Bad, v.why);
        return;
    }

    const deny::ManyVerdict mv = deny::envelopeCheckMany (envs, text);
    switch (mv.status)
    {
    case deny::ManyVerdict::Agree:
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

}   // namespace

int main (int argc, char **argv)
{
    std::string ledgerPath, streamPath, keyHex;
    std::vector<std::string> envelopePaths;

    for (int i = 1; i < argc; ++i)
    {
        const char *a = argv[i];
        if (std::strcmp (a, "--deny-ledger") == 0 && i + 1 < argc) ledgerPath = argv[++i];
        else if (std::strcmp (a, "--stream") == 0 && i + 1 < argc) streamPath = argv[++i];
        else if (std::strcmp (a, "--envelope") == 0 && i + 1 < argc)
            envelopePaths.push_back (argv[++i]);
        else if (std::strcmp (a, "--key") == 0 && i + 1 < argc) keyHex = argv[++i];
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

    if (ledgerPath.empty () && streamPath.empty () && envelopePaths.empty ())
    {
        std::fprintf (stderr, "一层都没给：至少给 --deny-ledger / --stream / --envelope 之一\n");
        usage (argv[0]);
        return 2;
    }

    audit::Report rep;
    // ★ 逐层不早退：第一层坏了，也要把后面两层核完 ——
    //   巡检要一次看清全貌，不然下一次重跑还是只看到第一层。
    if (!ledgerPath.empty ()) auditLedger (ledgerPath, key, rep);
    else rep.add ("越权账", audit::LayerState::Skipped, "这次没给 --deny-ledger");
    if (!streamPath.empty ()) auditStream (streamPath, key, rep);
    else rep.add ("流式账", audit::LayerState::Skipped, "这次没给 --stream");
    if (!envelopePaths.empty ()) auditEnvelopes (envelopePaths, key, streamPath, rep);
    else rep.add ("信封", audit::LayerState::Skipped, "这次没给 --envelope");

    std::printf ("=== doip-checkup：%zu 层巡检 ===\n", rep.layers.size ());
    for (std::size_t i = 0; i < rep.layers.size (); ++i)
    {
        const audit::Layer &l = rep.layers[i];
        std::printf ("[%zu/%zu] %-14s %-8s %s\n", i + 1, rep.layers.size (), l.name.c_str (),
                     audit::stateName (l.state), l.detail.c_str ());
    }
    std::printf ("--- 结论 ---\n%s\n", rep.headline ().c_str ());

    const int rc = rep.exitCode ();
    if (rc == 1 && rep.warnCount () > 0 && rep.badCount () == 0)
        std::printf ("（退 1 的原因只是「资料不全」：再去拿一份完整的材料，别当成发现篡改）\n");
    return rc;
}

// ============================================================================
// runanchor_selftest.cpp —— M70：账在别处也记一份
//
// 这一套钉的是「锚怎么写、怎么读、怎么判」—— 不碰磁盘，纯算术 + 字符串。
// 它错的时候不会崩：要么放过「账被改小」（该红的绿了），
// 要么把「第一次用锚」当成「账被动过」（没改也天天喊）。
//
// 五组：A 写 / B 读 / C 判 / D 锚自己坏了 / E 边角，共 28 项。
// ============================================================================
#include <cstdio>
#include <string>

#include "RunAnchor.h"

namespace ra = doip::runanchor;
using doip::auth::Secret;

static int g_pass = 0;
static int g_fail = 0;

#define ck(cond, what)                                                                    \
    do {                                                                                  \
        if (cond) { ++g_pass; std::printf ("[ok ] %s\n", what); }                          \
        else { ++g_fail; std::printf ("[FAIL] %s\n", what); }                              \
    } while (0)

static Secret keyA ()
{
    Secret k{};
    for (std::size_t i = 0; i < k.size (); ++i) k[i] = static_cast<std::uint8_t> (i * 7 + 1);
    return k;
}

static ra::Line mk (std::uint32_t seq, std::uint64_t sec, std::uint64_t wall, std::uint64_t dropped,
                    bool known, std::uint64_t rows, std::uint32_t maxSeq)
{
    ra::Line l;
    l.seq          = seq;
    l.sec          = sec;
    l.wall         = wall;
    l.dropped      = dropped;
    l.droppedKnown = known;
    l.rows         = rows;
    l.maxSeq       = maxSeq;
    return l;
}

int main ()
{
    const Secret kA = keyA ();
    const Secret kB = [] { Secret k{}; for (std::size_t i = 0; i < k.size (); ++i) k[i] = 9; return k; } ();

    const ra::Line l1 = mk (1, 1000, 1764000000, 0, true, 3, 3);

    std::printf ("== A 写 ==\n");
    const std::string line1 = ra::lineOf (l1, kA);
    ck (!line1.empty () && line1.back () == '\n', "A1 一行以换行结尾（追加写不粘行）");
    ck (line1.find ("A 000001 00001000 1764000000 0 3 00000003") == 0, "A2 六段格式对（零填充）");
    ck (line1.size () == ra::bodyOf (l1).size () + 5 + 32 + 1,
        "A3 长度 = 前面那段 + 「 MAC=」+ 32 + 换行（定长，能当场看出半截行）");
    {
        ra::Line l2 = mk (2, 1060, 1764000060, 0, false, 4, 4);
        const std::string s = ra::lineOf (l2, kA);
        ck (s.find ("A 000002 00001060 1764000060 ? 4 00000004") == 0,
            "A4 ★ 头行没记 DROPPED 时写 ?（不拿 0 冒充「没滚过」）");
    }
    ck (ra::lineOf (l1, kA) == line1, "A5 同一行签两次结果一样（可复现）");
    ck (ra::lineOf (l1, kB) != line1, "A6 ★ 换一把密钥，MAC 就不一样（域分离真在起作用）");

    std::printf ("== B 读 ==\n");
    {
        ra::Line l;
        std::string why;
        bool shaped = false;
        const bool isA = ra::parseLine (line1, l, why, shaped);
        ck (isA && why.empty () && shaped, "B1 写得规规矩矩的行读得回来");
        ck (l.seq == 1 && l.sec == 1000 && l.wall == 1764000000 && l.droppedKnown && l.dropped == 0 &&
                l.rows == 3 && l.maxSeq == 3,
            "B2 六个字段一个不差");
        ck (l.mac.size () == 32, "B3 MAC 是 32 位");
    }
    {
        ra::Line l;
        std::string why;
        bool shaped = false;
        ck (!ra::parseLine ("# 这是注释", l, why, shaped), "B4 不是 A 行 → 说不是，不硬塞");
    }
    {
        ra::Line l;
        std::string why;
        bool shaped = false;
        ck (ra::parseLine ("A 1 2", l, why, shaped) && !why.empty (), "B5 A 行少了几段 → 说写坏了");
    }

    std::printf ("== C 判 ==\n");
    {
        // 锚说见过 DROPPED=7、第 10 次；账现在只有 1
        const ra::Watch w = ra::watchOf (std::string (ra::kHeader) + "\n" + ra::lineOf (mk (1, 1, 100, 7, true, 5, 10), kA), &kA);
        const ra::Verdict v = ra::audit (w, true, 1, 5, 10, 100);
        ck (v.code == ra::kDroppedLost, "C1 ★ 账被改小 → 抓得住（哪怕签名重算过）");
        ck (v.why.find ("7") != std::string::npos, "C2 说清锚记的是几、现在读的是几");
    }
    {
        const ra::Watch w = ra::watchOf (std::string (ra::kHeader) + "\n" + ra::lineOf (mk (1, 1, 100, 0, true, 9, 10), kA), &kA);
        ck (ra::audit (w, true, 0, 6, 10, 100).code == ra::kRowsLost, "C3 ★ 链上条数变少 → 抓得住（行被删）");
        ck (ra::audit (w, true, 0, 9, 8, 100).code == ra::kSeqLost, "C4 ★ 最大序号退回去 → 抓得住");
        ck (ra::audit (w, true, 0, 9, 10, 50).code == ra::kTimeBack, "C5 ★ 最后一条墙钟比锚记的还早 → 抓得住");
    }
    {
        const ra::Watch w = ra::watchOf (std::string (ra::kHeader) + "\n" + ra::lineOf (mk (1, 1, 100, 0, true, 3, 3), kA), &kA);
        ck (ra::audit (w, true, 0, 4, 4, 200).code == ra::kAgree, "C6 ★ 一切正常 → 沉默（一致是默认）");
        ck (ra::audit (w, false, 0, 4, 4, 200).code == ra::kAgree,
            "C7 这次头行没记 DROPPED → 不比这一项（缺失不等于 0）");
    }

    std::printf ("== D 锚自己坏了 ==\n");
    {
        std::string bad = ra::lineOf (l1, kA);
        const std::size_t p = bad.find (" MAC=") + 6;
        bad[p] = (bad[p] == 'a') ? 'b' : 'a';
        const ra::Watch w = ra::watchOf (std::string (ra::kHeader) + "\n" + bad, &kA);
        ck (w.badMac == 1, "D1 ★ 锚被改一位 → MAC 对不上");
        ck (ra::audit (w, true, 0, 3, 3, 100).code == ra::kTampered, "D2 ★ 判「锚被改过」，不当成账的问题");
    }
    {
        const ra::Watch w = ra::watchOf (std::string (ra::kHeader) + "\n" + ra::lineOf (l1, kA), nullptr);
        ck (w.badMac == 0 && w.lines == 1, "D3 没带密钥 → 只验形状，不判真伪（未验证 ≠ 坏）");
    }
    {
        std::string t = std::string (ra::kHeader) + "\n";
        t += ra::lineOf (mk (1, 1, 100, 0, true, 3, 3), kA);
        t += ra::lineOf (mk (3, 2, 200, 0, true, 4, 4), kA);
        const ra::Watch w = ra::watchOf (t, &kA);
        ck (w.gap == 1, "D4 ★ 锚缺号 → 说锚自己被人删过行");
        ck (ra::audit (w, true, 0, 4, 4, 200).code == ra::kAnchorBroken, "D5 判「锚自己坏了」，不混进「账不对」");
    }
    {
        const ra::Watch w = ra::watchOf (std::string (ra::kHeader) + "\n" + "A 1 2 3\n", &kA);
        ck (w.badLines == 1 && w.lines == 0, "D6 半行只丢那一行，不整份作废");
    }

    std::printf ("== E 边角 ==\n");
    {
        const ra::Watch w = ra::watchOf (std::string (ra::kHeader) + "\n", &kA);
        ck (w.lines == 0 && w.badLines == 0, "E1 只有头行 → 空锚，不报错");
    }
    {
        const ra::Watch w = ra::watchOf ("DOIPANCHOR 9\n", &kA);
        ck (!w.why.empty (), "E2 版本不认识 → 说出来，不硬读");
    }
    {
        ra::Line l = mk (1, 1, 100, 0, true, 3, 3);
        const std::string s = ra::lineOf (l, kA) + "\r\n";
        ra::Line         back;
        std::string      why;
        bool             shaped = false;
        ck (ra::parseLine (s, back, why, shaped) && why.empty (), "E3 带 CRLF 也读得回来（Windows 来回拷过）");
    }
    {
        const ra::Watch w = ra::watchOf (std::string (ra::kHeader) + "\n" + ra::lineOf (l1, kA) + ra::lineOf (l1, kA), &kA);
        ck (w.dup == 1, "E4 同一行被复制一遍 → 重号（不是「两条一样的巡检」）");
    }
    {
        // 墙钟 0（老文件没有墙钟）不参与时间比较
        const ra::Watch w = ra::watchOf (std::string (ra::kHeader) + "\n" + ra::lineOf (mk (1, 1, 0, 0, true, 3, 3), kA), &kA);
        ck (ra::audit (w, true, 0, 3, 3, 0).code == ra::kAgree, "E5 没有墙钟就不比时间（不拿 0 当 1970 年）");
    }
    {
        const ra::Line  l = mk (2, 1, 100, 0, true, 3, 3);
        const std::string s = ra::lineOf (l, kA);
        ck (s.find (" MAC=") != std::string::npos, "E6 老锚行没有 MAC 字段也能读（读的时候不崩）");
    }

    std::printf ("== F 链指纹（M71）==\n");
    {
        const std::vector<std::string> a{"R 1", "R 2"};
        const std::vector<std::string> b{"R 1", "R 2"};
        const std::vector<std::string> c{"R 1", "R 3"};
        const std::vector<std::string> d{"R 2", "R 1"};
        ck (ra::chainDigest (a) == ra::chainDigest (b), "F1 同样的行 → 同一个指纹（可复现）");
        ck (ra::chainDigest (a) != ra::chainDigest (c), "F2 ★ 只改一行的内容 → 指纹就变");
        ck (ra::chainDigest (a) != ra::chainDigest (d), "F3 ★ 行换了顺序 → 指纹也变（顺序算数）");
        ck (ra::chainDigest ({}) .size () == 32, "F4 空链也有指纹（32 位），不是空串");
    }
    {
        ra::Line l = mk (1, 1, 100, 0, true, 3, 3);
        l.chainKnown = true;
        l.chain      = ra::chainDigest ({"R 1", "R 2"});
        const ra::Watch w = ra::watchOf (std::string (ra::kHeader) + "\n" + ra::lineOf (l, kA), &kA);
        ck (ra::audit (w, true, 0, 3, 3, 100, ra::chainDigest ({"R 1", "R 9"})).code ==
                ra::kChainChanged,
            "F5 ★ 条数一样、内容被换 → 抓得住（M70 三个数一个都没变）");
        ck (ra::audit (w, true, 0, 3, 3, 100, ra::chainDigest ({"R 1", "R 2"})).code == ra::kAgree,
            "F6 一模一样 → 沉默");
        ck (ra::audit (w, true, 0, 4, 4, 100, ra::chainDigest ({"R 1", "R 2", "R 3"})).code ==
                ra::kAgree,
            "F7 ★ 条数变了（多一行）→ 不比指纹，不误报追加");
        ck (ra::audit (w, true, 0, 3, 3, 100, std::string ()).code == ra::kAgree,
            "F8 这次算不出指纹就不比（缺失不等于坏）");
    }
    {
        const ra::Line l = mk (1, 1, 100, 0, true, 3, 3);   // 不带链指纹 = M70 的写法
        const ra::Watch w =
            ra::watchOf (std::string (ra::kHeaderV1) + "\n" + ra::lineOf (l, kA), &kA);
        ck (w.lines == 1 && !w.chainSeen, "F9 ★ M70 写的 v1 锚读得回来（升级当天不能等于「锚全坏了」）");
        ck (ra::audit (w, true, 0, 3, 3, 100, ra::chainDigest ({"X"})).code == ra::kAgree,
            "F10 老锚不比指纹（不拿「没记」当「对不上」）");
    }
    {
        ra::Line l1 = mk (1, 1, 100, 0, true, 3, 3);
        l1.chainKnown = true;
        l1.chain      = ra::chainDigest ({"A"});
        const ra::Line l2 = mk (2, 2, 200, 0, true, 3, 3);   // 后面这条没记
        const ra::Watch w = ra::watchOf (std::string (ra::kHeader) + "\n" + ra::lineOf (l1, kA) +
                                             ra::lineOf (l2, kA),
                                         &kA);
        ck (w.chainSeen && w.chain == ra::chainDigest ({"A"}) && w.chainRows == 3,
            "F11 后面的行没记指纹时，仍用前面最近那条记过的（连条数一起记住）");
    }

    std::printf ("== G 最后那一行是谁（M72）==\n");
    {
        ra::Line l = mk (3, 100, 1764000180, 0, true, 5, 6);
        l.chainKnown = true;
        l.chain      = ra::chainDigest ({"R 1"});
        l.rowKnown   = true;
        l.row        = "a1b2c3d4";
        const std::string s = ra::lineOf (l, kA);
        ck (s.find (" a1b2c3d4 MAC=") != std::string::npos,
            "G1 v3 行把「最后一行的指纹」写在链指纹后面、MAC 前面");
        ra::Line    back;
        std::string why;
        bool        shaped = false;
        ck (ra::parseLine (s, back, why, shaped) && back.rowKnown && back.row == "a1b2c3d4",
            "G2 八段的行读得回来");
    }
    {
        ra::Line l = mk (1, 1, 100, 0, true, 3, 3);
        l.chainKnown = true;
        l.chain      = ra::chainDigest ({"R 1"});
        l.rowKnown   = true;
        l.row        = "11112222";
        const ra::Watch w = ra::watchOf (std::string (ra::kHeader) + "\n" + ra::lineOf (l, kA), &kA);
        ck (w.rowSeen && w.rowSeq == 3 && w.rowSha == "11112222",
            "G3 锚记住了「第 3 行、指纹 11112222」（序号就是锚行里的 maxSeq）");
        ra::RowProbe p;
        p.inWindow = true;
        p.found    = true;
        p.sha      = "11112222";
        ck (ra::audit (w, true, 0, 4, 4, 100, "", p).code == ra::kAgree,
            "G4 同一个序号、还是原来那一行 → 沉默（条数变了也比）");
        p.sha = "99999999";
        ck (ra::audit (w, true, 0, 4, 4, 100, "", p).code == ra::kRowChanged,
            "G5 ★ 同序号换了内容 → 抓（M71 条数一变就不比，这一条照样比）");
        ra::RowProbe q;
        q.inWindow = true;
        q.found    = false;
        ck (ra::audit (w, true, 0, 4, 4, 100, "", q).code == ra::kRowGone,
            "G6 ★ 同序号在窗口里找不到了 → 抓");
        ra::RowProbe r;
        r.inWindow = false;
        ck (ra::audit (w, true, 0, 4, 4, 100, "", r).code == ra::kAgree,
            "G7 那个序号已经滚出窗口 → 不比，不冤枉滚动");
    }
    {
        ra::Line l = mk (1, 1, 100, 0, true, 3, 3);
        l.chainKnown = true;
        l.chain      = ra::chainDigest ({"R 1"});
        const ra::Watch w = ra::watchOf (std::string (ra::kHeaderV2) + "\n" + ra::lineOf (l, kA), &kA);
        ck (!w.rowSeen, "G8 M71 写的锚读得回来，但没有「最后那一行是谁」");
        ra::RowProbe p;
        p.inWindow = true;
        p.found    = true;
        p.sha      = "99999999";
        ck (ra::audit (w, true, 0, 4, 4, 100, "", p).code == ra::kAgree, "G9 老锚不比这一项");
    }
    {
        const ra::Line  l = mk (1, 1, 100, 0, true, 3, 3);
        const ra::Watch w = ra::watchOf (std::string (ra::kHeaderV1) + "\n" + ra::lineOf (l, kA), &kA);
        ck (w.lines == 1 && !w.chainSeen && !w.rowSeen, "G10 M70 的 v1 锚照样读（三个版本都认）");
    }

    std::printf ("== H 同一批序号上的内容（M73）==\n");
    {
        ra::Line l = mk (4, 100, 1764000300, 0, true, 6, 8);
        l.chainKnown = true;
        l.chain      = ra::chainDigest ({"R 1"});
        l.rowKnown   = true;
        l.row        = "a1b2c3d4";
        l.winKnown   = true;
        l.winBits    = 0xF0u;   // 第 5～8 行在（窗口右端是 8，位图的第 0 位 = 第 1 行）
        l.winSha     = ra::chainDigest ({"R 5", "R 6", "R 7", "R 8"});
        const std::string s = ra::lineOf (l, kA);
        ck (s.find (" 000000f0 " + l.winSha + " MAC=") != std::string::npos,
            "H1 v4 行把「窗口位图 + 窗口指纹」写在行指纹后面、MAC 前面");
        ra::Line    back;
        std::string why;
        bool        shaped = false;
        ck (ra::parseLine (s, back, why, shaped) && back.winKnown && back.winBits == 0xF0u &&
                back.winSha == l.winSha,
            "H2 十一段的行读得回来（位图按 8 位十六进制，一个字节都不许少）");
        const ra::Watch w = ra::watchOf (std::string (ra::kHeader) + "\n" + s, &kA);
        ck (w.winSeen && w.winK == 8 && w.winBits == 0xF0u,
            "H3 窗口的右端就是锚行里的 maxSeq（不跟着账往前走）");
        ra::WindowProbe p;
        p.bits   = 0xF0u;
        p.digest = l.winSha;
        ck (ra::audit (w, true, 0, 9, 9, 1764000400, "", ra::RowProbe (), p).code == ra::kAgree,
            "H4 同一批序号、内容也一样 → 沉默（条数从 6 变成 9 也比）");
        p.digest = ra::chainDigest ({"R 5", "R 9", "R 7", "R 8"});
        ck (ra::audit (w, true, 0, 9, 9, 1764000400, "", ra::RowProbe (), p).code ==
                ra::kWindowChanged,
            "H5 ★ 序号一个不多一个不少、内容被换 → 抓（M71 条数变了不比，M72 只看最后一行）");
        p.digest = l.winSha;
        p.bits   = 0xD0u;   // 中间少了第 6 行（位图的第 5 位）
        ck (ra::audit (w, true, 0, 9, 9, 1764000400, "", ra::RowProbe (), p).code == ra::kWindowSet,
            "H6 ★ 窗口中间少了一行（比它新的都还在）→ 抓，不是滚动");
        p.bits = 0xE0u;     // 最底下那行滚出去了
        ck (ra::audit (w, true, 0, 9, 9, 1764000400, "", ra::RowProbe (), p).code == ra::kAgree,
            "H7 缺的全在最底下 → 是滚出去，不比，不冤枉");
        p.bits = 0xF8u;     // 第 4 行冒出来了
        ck (ra::audit (w, true, 0, 9, 9, 1764000400, "", ra::RowProbe (), p).code == ra::kWindowSet,
            "H8 ★ 窗口里冒出锚没记过的一行（序号被重排）→ 抓");
    }
    {
        ra::Line l = mk (1, 1, 100, 0, true, 3, 3);
        l.chainKnown = true;
        l.chain      = ra::chainDigest ({"R 1"});
        l.rowKnown   = true;
        l.row        = "11112222";
        const ra::Watch w =
            ra::watchOf (std::string (ra::kHeaderV3) + "\n" + ra::lineOf (l, kA), &kA);
        ck (w.rowSeen && !w.winSeen, "H9 M72 写的 v3 锚读得回来，但没有「序号窗口」");
        ra::WindowProbe p;
        p.bits   = 0xFFu;
        p.digest = ra::chainDigest ({"R 9"});
        ck (ra::audit (w, true, 0, 4, 4, 100, "", ra::RowProbe (), p).code == ra::kAgree,
            "H10 老锚不比窗口（不拿「没记」当「对不上」）");
    }

    std::printf ("== I 窗口之外的老行（M74）==\n");
    {
        ra::Line l = mk (5, 100, 1764000400, 0, true, 40, 40);
        l.chainKnown = true;
        l.chain      = ra::chainDigest ({"R 1"});
        l.rowKnown   = true;
        l.row        = "a1b2c3d4";
        l.winKnown   = true;
        l.winBits    = 0xFFFFFFFFu;   // 窗口 9～40 全在
        l.winSha     = ra::chainDigest ({"R 9", "R 40"});
        l.bucketKnown = true;
        l.bucketN     = 1;            // 第 1 桶（1～32）满了
        l.bucketSha   = ra::chainDigest ({"B1 x"});
        const std::string s = ra::lineOf (l, kA);
        ck (s.find (" 1 " + l.bucketSha + " MAC=") != std::string::npos,
            "I1 v5 行把「到第几桶 + 桶链摘要」写在窗口之后、MAC 之前");
        ra::Line    back;
        std::string why;
        bool        shaped = false;
        ck (ra::parseLine (s, back, why, shaped) && back.bucketKnown && back.bucketN == 1 &&
                back.bucketSha == l.bucketSha,
            "I2 十三段的行读得回来");
        const ra::Watch w = ra::watchOf (std::string (ra::kHeader) + "\n" + s, &kA);
        ck (w.bucketSeen && w.bucketN == 1, "I3 锚记住了「到第 1 桶」");
        // 这几项要测的是「桶」，窗口得先对上 —— 不然先撞 M73 的窗口那一条。
        ra::WindowProbe wp;
        wp.bits   = 0xFFFFFFFFu;
        wp.digest = l.winSha;
        ra::BucketProbe p;
        p.done   = 1;
        p.digest = l.bucketSha;
        ck (ra::audit (w, true, 0, 43, 44, 1764000500, "", ra::RowProbe (), wp, p).code ==
                ra::kAgree,
            "I4 桶没动 → 沉默（账从 40 条长到 43 条也比）");
        p.digest = ra::chainDigest ({"B1 y"});
        ck (ra::audit (w, true, 0, 43, 44, 1764000500, "", ra::RowProbe (), wp, p).code ==
                ra::kBucketChanged,
            "I5 ★ 窗口之外的老行被换过 → 抓（条数还变多了、末尾也没动）");
        p.done        = 0;
        p.rolled      = 1;
        p.digest      = ra::chainDigest ({"B2 z"});
        ck (ra::audit (w, true, 0, 43, 44, 1764000500, "", ra::RowProbe (), wp, p).code ==
                ra::kAgree,
            "I6 第 1 桶整桶被 keep 滚掉了 → 不比，不冤枉滚动");
        ra::BucketProbe q;
        q.done       = 1;
        q.firstShort = 2;             // 第 2 桶少了行，而第 1 桶是满的
        q.digest     = l.bucketSha;
        ck (ra::audit (w, true, 0, 43, 64, 1764000500, "", ra::RowProbe (), wp, q).code ==
                ra::kBucketSet,
            "I7 ★ 满桶之后那一桶少了一条 → 抓（不是滚动，滚动只会缺在底下）");
    }
    {
        ra::Line l = mk (4, 100, 1764000300, 0, true, 42, 42);
        l.chainKnown = true;
        l.chain      = ra::chainDigest ({"R 1"});
        l.rowKnown   = true;
        l.row        = "a1b2c3d4";
        l.winKnown   = true;
        l.winBits    = 0xFFFFFFFFu;
        l.winSha     = ra::chainDigest ({"R 11", "R 42"});
        const ra::Watch w = ra::watchOf (std::string (ra::kHeaderV4) + "\n" + ra::lineOf (l, kA), &kA);
        ck (w.winSeen && !w.bucketSeen, "I8 M73 写的 v4 锚读得回来，但没有「窗口之外那几桶」");
        ra::BucketProbe p;
        p.done   = 2;
        p.digest = ra::chainDigest ({"B1 q"});
        ck (ra::audit (w, true, 0, 43, 44, 1764000400, "", ra::RowProbe (), ra::WindowProbe (), p)
                .code != ra::kBucketChanged,
            "I9 老锚不比这一项（不拿「没记」当「对不上」）");
        ra::Watch v1 = ra::watchOf (std::string (ra::kHeaderV1) + "\n" + ra::lineOf (mk (1, 1, 100, 0, true, 3, 3), kA), &kA);
        ck (v1.lines == 1 && !v1.bucketSeen, "I10 M70 的 v1 锚照样读（五个版本都认）");
    }

    std::printf ("== J 锚自己的链（M75）==\n");
    {
        ra::Line l = mk (1, 100, 1764000000, 0, true, 40, 40);
        l.chainKnown = true;
        l.chain      = ra::chainDigest ({"R 1"});
        l.rowKnown   = true;
        l.row        = "a1b2c3d4";
        l.winKnown   = true;
        l.winBits    = 0xFFFFFFFFu;
        l.winSha     = ra::chainDigest ({"R 9", "R 40"});
        l.bucketKnown = true;
        l.bucketN     = 1;
        l.bucketSha   = ra::chainDigest ({"B1 x"});
        l.prevKnown   = true;
        l.prev        = ra::genesisPrev ();
        const std::string s = ra::lineOf (l, kA);
        ck (s.find (" P=" + l.prev + " MAC=") != std::string::npos,
            "J1 v6 行把「上一行是谁」写在桶之后、MAC 之前（P= 压在最末）");
        ra::Line    back;
        std::string why;
        bool        shaped = false;
        ck (ra::parseLine (s, back, why, shaped) && back.prevKnown && back.prev == l.prev,
            "J2 十四段的行读得回来");
        // 第二行：接在第一行后面
        ra::Line l2 = mk (2, 110, 1764000100, 0, true, 41, 41);
        l2.chainKnown = true;
        l2.chain      = ra::chainDigest ({"R 1", "R 41"});
        l2.rowKnown   = true;
        l2.row        = "b2c3d4e5";
        l2.winKnown   = true;
        l2.winBits    = 0xFFFFFFFFu;
        l2.winSha     = ra::chainDigest ({"R 9", "R 40"});
        l2.bucketKnown = true;
        l2.bucketN     = 1;
        l2.bucketSha   = ra::chainDigest ({"B1 x"});
        l2.prevKnown  = true;
        l2.prev       = ra::lineDigest (std::string (s).substr (0, s.size () - 1));   // 去掉换行再摘要
        ra::Line l3 = l2;
        l3.seq  = 3;
        l3.prev = ra::lineDigest (ra::lineOf (l2, kA).substr (0, ra::lineOf (l2, kA).size () - 1));
        const std::string text = std::string (ra::kHeader) + "\n" + s + ra::lineOf (l2, kA) +
                                 ra::lineOf (l3, kA);
        bool anyOld = true;
        ck (ra::checkAnchorLinks (text, anyOld) == 0 && !anyOld,
            "J3 三行接得上 → 链完整");
        ra::Line      f2;
        (void) f2;
        bool          old2 = true;
        ck (ra::checkAnchorLinks (std::string (ra::kHeader) + "\n" + s, old2) == 0 && !old2,
            "J4 只有一行 → 对的是种子（第一行的前驱不是随便一个常量）");
        // 删掉中间那一行：第 3 行记的前驱就对不上第 1 行了
        std::size_t bad = ra::checkAnchorLinks (std::string (ra::kHeader) + "\n" + s +
                                                    ra::lineOf (l3, kA),
                                                anyOld);
        ck (bad == 2, "J5 ★ 删掉中间一行 → 第 2 行（原来的第 3 行）对不上，链断了");
        // 两行对调
        std::size_t badSwap = ra::checkAnchorLinks (std::string (ra::kHeader) + "\n" +
                                                        ra::lineOf (l3, kA) + s,
                                                    anyOld);
        ck (badSwap == 1, "J6 ★ 两行对调 → 第一行记的前驱就不再是种子");
        (void) f2;
        // 老格式（v5，没有 P=）还能读，且不算断
        ra::Line old = l;
        old.prevKnown = false;
        const std::string oldLine = ra::lineOf (old, kA);
        bool              oldMix  = false;
        const std::size_t mixed =
            ra::checkAnchorLinks (std::string (ra::kHeaderV5) + "\n" + oldLine, oldMix);
        ck (mixed == 0 && oldMix, "J7 M74 写的 v5 行没有前驱 → 不算断，只是说「老格式」");
        // 接着老行往后写：P= 对的是那一整行
        ra::Line l2b = l2;
        l2b.prev     = ra::lineDigest (oldLine.substr (0, oldLine.size () - 1));
        bool              mixOld = false;
        const std::size_t ok2    = ra::checkAnchorLinks (std::string (ra::kHeader) + "\n" + oldLine +
                                                             ra::lineOf (l2b, kA),
                                                         mixOld);
        ck (ok2 == 0, "J8 老行后面接新行 → 新行记的前驱就是那一整行，接得上");
        // 只有头行：等于空文件，第一行对种子
        ck (ra::prevForAppend (std::string (ra::kHeader) + "\n", false) == ra::genesisPrev (),
            "J9 锚里只有头行 → 下一行的前驱还是种子");
        // 写下一行时接的是磁盘上最后那一行（不是内存里记的那条）
        ck (ra::prevForAppend (text, false) ==
                ra::lineDigest (ra::lineOf (l3, kA).substr (0, ra::lineOf (l3, kA).size () - 1)),
            "J10 写完三行 → 下一行的前驱是最后那一行");
    }

    std::printf ("== K 锚对着哪份账（M76）==\n");
    {
        ra::Line l = mk (1, 100, 1764000000, 0, true, 6, 6);
        l.chainKnown = true;
        l.chain      = ra::chainDigest ({"R 1"});
        l.rowKnown   = true;
        l.row        = "11112222";
        l.prevKnown  = true;
        l.prev       = ra::genesisPrev ();
        l.machineKnown = true;
        l.machine      = "11112222";
        const std::string s = ra::lineOf (l, kA);
        ck (s.find (" P=" + l.prev + " M=11112222 MAC=") != std::string::npos,
            "K1 v7 行把机器指纹写在 P= 之后、MAC 之前");
        ra::Line    back;
        std::string why;
        bool        shaped = false;
        ck (ra::parseLine (s, back, why, shaped) && back.machineKnown && back.machine == "11112222",
            "K2 十五段的行读得回来");
        const ra::Watch w = ra::watchOf (std::string (ra::kHeader) + "\n" + s, &kA);
        ck (w.machineSeen && w.machine == "11112222", "K3 锚记住了「这是哪台机器记的那份账」");
        ck (ra::audit (w, true, 0, 6, 6, 1764000000, "", ra::RowProbe (), ra::WindowProbe (),
                       ra::BucketProbe (), "11112222")
                .code == ra::kAgree,
            "K4 同一台机器 → 照常比、沉默");
        // 换台机器：锚上的账和这次的账根本不是一份 —— 不许判「账里少了行」，那会冤枉账
        ra::Verdict fv = ra::audit (w, true, 0, 4, 4, 1764000000, "", ra::RowProbe (),
                                    ra::WindowProbe (), ra::BucketProbe (), "0904960e");
        ck (fv.code == ra::kAnchorForeign && fv.code != ra::kSeqLost,
            "K5 ★ 锚不是这份账的 → 只说这一句，不判「账里少了行」");
        // 老锚没有 M=：不拿「没记」当「对不上」
        ra::Line old = l;
        old.machineKnown = false;
        const ra::Watch ow =
            ra::watchOf (std::string (ra::kHeader) + "\n" + ra::lineOf (old, kA), &kA);
        ck (!ow.machineSeen &&
                ra::audit (ow, true, 0, 6, 6, 1764000000, "", ra::RowProbe (), ra::WindowProbe (),
                           ra::BucketProbe (), "0904960e")
                        .code == ra::kAgree,
            "K6 老锚没记机器指纹 → 照旧比，不硬判");
        // 账里没有指纹（老 v1/v2 文件）：无处可比，也不硬判
        ck (ra::audit (w, true, 0, 6, 6, 1764000000, "", ra::RowProbe (), ra::WindowProbe (),
                       ra::BucketProbe (), "")
                .code == ra::kAgree,
            "K7 账里没记机器指纹 → 这一项不比，不冤枉");
        // v6 锚（有 P= 没 M=）读得回来
        ra::Watch v6 = ra::watchOf (std::string (ra::kHeaderV6) + "\n" + ra::lineOf (old, kA), &kA);
        ck (v6.lines == 1 && !v6.machineSeen, "K8 M75 写的 v6 锚读得回来，但没有「对着哪份账」");
        // 一行锚里换过机器：取最后一条记过的（与「按最后那段比」同口径）
        ra::Line l2 = l;
        l2.seq       = 2;
        l2.machine   = "0904960e";
        l2.prev      = ra::lineDigest (s.substr (0, s.size () - 1));
        const ra::Watch mw = ra::watchOf (std::string (ra::kHeader) + "\n" + s +
                                              ra::lineOf (l2, kA),
                                          &kA);
        ck (mw.machineSeen && mw.machine == "0904960e", "K9 锚里换过机器 → 取最后那一行记的");
        ra::Watch v1 = ra::watchOf (std::string (ra::kHeaderV1) + "\n" +
                                        ra::lineOf (mk (1, 1, 100, 0, true, 3, 3), kA),
                                    &kA);
        ck (v1.lines == 1 && !v1.machineSeen, "K10 M70 的 v1 锚照样读（六个版本都认）");
    }

    std::printf ("\n通过 %d 项，失败 %d 项\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

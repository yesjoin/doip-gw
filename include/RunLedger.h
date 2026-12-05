#pragma once
// ============================================================================
// RunLedger.h —— 头行的账，用归档对一遍（M68）
//
// 【M67 留下的缺口】
//   M67 让头行记了 DROPPED=，于是「一共看过几次」说得出来了。
//   但那个数字只有**一个来源**：头行自己。
//   头行不是签名的 —— 谁都能把它改小。改小之后报告会一本正经地说
//   「一共 40 次」，而链上的 .1/.2/.3 里明明还躺着更多。
//
// 【对账：同一份历史，两个来源】
//   头行说「滚出去 N 次」，归档是另一头：它们各有多少条 R 行、各自头行
//   冻结的 DROPPED 是多少 —— 这些都是**行和别的头行**，改一处就会露馅。
//
//   主文件头行：DOIPRUNS 3 TZ=… DROPPED=5      ← 5 = 已经滚出去的次数
//   .1 的头行  ：DOIPRUNS 3 TZ=… DROPPED=3      ← .1 搬走那一刻的账（冻结）
//
// 【能判的只有三条 —— 说清楚边界，比多判一条重要】
//   一、主 ≥ .1（下界不破）
//       滚动只会把 DROPPED 加上去，不会减。所以主文件头行的数**不可能**
//       比 .1 小。小了只有两种解释：头行被改小，或者文件被换过。
//   二、逐级不增（链没被调位）
//       .1 ≥ .2 ≥ .3 —— 越老的那一级，冻结得越早，账只会更小。
//       某一级比它更新的一级还大 = 归档被换过位置，或者混进了别处的文件。
//   三、时间序（第二个独立来源）
//       主文件第一条的时间必须晚于 .1 最后一条。DROPPED 可以被改得很像，
//       行的墙钟要一起改对就难得多 —— 这是唯一不依赖头行的证据。
//
// 【为什么「两条算法互校」不能取等号】
//   A = 主.DROPPED + 链上条数
//   B = .1.DROPPED + (.1…n 条数) + 主条数
//   两式相减，条数整项抵消：A − B = 主.DROPPED − .1.DROPPED = 上次滚动时
//   被删掉的那一级有多少条（gone）。滚动删过 .maxArch，这一项就不是 0。
//   所以 A = B 只在「一次都没删到最旧那一级」时成立；真滚过的历史取值必然
//   A > B，而且差额恰好是那次删掉的条数 —— 这不是坏账，是账的正常形态。
//   把「应等于」写死，等于让每一份滚过 .3 的历史都报错。
//   这里只判 A ≥ B（下界），并把差额 gone 说出来。
//
// 【缺失不等于 0（M67 的规矩，照办）】
//   主文件头行没有 DROPPED=  → 账无从对起，只能说「手上还有几次」，
//                              不许说「对得上」，也不许说「对不上」。
//   没有归档                → 没滚过，链上就是全部，没什么可对的。
//   .1 头行没有 DROPPED=    → 那一份是 M67 之前的，比不了，跳过这一环。
//
// 【这一层查不出来什么】
//   整份归档目录被清空：链上条数和 DROPPED 会一起变小，三条判据都还成立。
//   程序只能看它拿得到的文件 —— 看不见的东西，不说它没发生。
// ============================================================================

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace doip {
namespace runledger {

// 一级的账：一份历史文件（level 0 = 主文件，1..n = .1..n）
struct Level
{
    std::size_t   level    = 0;
    bool          knownD   = false;   // 这一份的头行有没有 DROPPED=
    std::size_t   dropped  = 0;
    std::size_t   rows     = 0;       // 这一份里有多少条 R 行
    bool          knownW   = false;   // 这一份有没有墙钟（v2 起才有）
    std::string   head;               // M69：头行原文（验签名用，不参与算账）
    std::uint64_t firstWall = 0;
    std::uint64_t lastWall  = 0;
};

enum Code
{
    kOk = 0,          // 对得上
    kNoDropped,       // 主文件头行没有 DROPPED= —— 账对不起来（不是坏账）
    kNoArchive,       // 没有归档 —— 没滚过，没什么可对
    kMainBelow,       // ★ 主 DROPPED < .1 DROPPED —— 头行被改小，或文件被换过
    kNotMonotone,     // ★ 某一级比它更新的那一级还大 —— 归档被调过位置
    kTimeBackwards    // ★ 行的时间往回走 —— 文件被拼过 / 换过
};

struct Verdict
{
    Code        code     = kOk;
    std::size_t badLevel = 0;     // 出在那一级（0 = 主文件与 .1 之间）
    std::size_t a        = 0;     // 算法 A：主.D + 链上条数
    std::size_t b        = 0;     // 算法 B：.1.D + 归档条数 + 主条数
    std::size_t gone     = 0;     // A − B = 上次滚动删掉的那一级有多少条
    std::size_t mainD    = 0;     // 主文件头行说的数
    std::size_t firstD   = 0;     // .1 头行说的数
    std::size_t badD     = 0;     // 出错那一级的数（kNotMonotone 用）
    std::size_t newerD   = 0;     // 比它更新的那一级的数（kNotMonotone 用）

    bool ok () const { return code == kOk; }
};

// 归档按 .1 .2 .3 … 的顺序传进来（**新的在前**）。
inline Verdict check (const Level &main, const std::vector<Level> &arch)
{
    Verdict v;
    v.mainD = main.dropped;

    // 一、先看有没有账可对
    if (!main.knownD)
    {
        v.code = kNoDropped;
        return v;
    }
    if (arch.empty ())
    {
        v.code = kNoArchive;
        return v;
    }
    if (!arch[0].knownD)
    {
        // .1 是 M67 之前那一代搬走的，它头上没有这一笔 —— 比不了，不是坏账。
        // 用「没有归档」的语义：只能说链上还有多少。
        v.code = kNoArchive;
        return v;
    }
    v.firstD = arch[0].dropped;

    // 二、两条算法（条数整项抵消，差额 = 上次滚动删掉的那一级）
    std::size_t archRows = 0;
    for (const Level &l : arch) archRows += l.rows;
    v.a = main.dropped + main.rows + archRows;
    v.b = arch[0].dropped + archRows + main.rows;

    // 三、下界：主 ≥ .1（滚出去只会加，不会减）。
    //    ★ 这一步和「两条算法互校」是同一件事，不是两条证据：
    //      A − B 里条数整项抵消，只剩 主.D − .1.D。主比 .1 小，A 就一定小于 B。
    //      所以只判这一处 —— 分成两处写，反证时会有一处是死的（M68 踩过）。
    if (main.dropped < arch[0].dropped)
    {
        v.code     = kMainBelow;
        v.badLevel = 1;
        return v;
    }
    v.gone = v.a - v.b;

    // 四、逐级不增（新的 ≥ 旧的）
    for (std::size_t i = 1; i < arch.size (); ++i)
    {
        if (!arch[i].knownD || !arch[i - 1].knownD) continue;   // 有一级没记就跳过
        if (arch[i].dropped > arch[i - 1].dropped)
        {
            v.code     = kNotMonotone;
            v.badLevel = arch[i].level;
            v.badD     = arch[i].dropped;
            v.newerD   = arch[i - 1].dropped;
            return v;
        }
    }

    // 五、时间序：更新的那一份，第一条必须晚于旧的最后一条
    for (std::size_t i = 0; i < arch.size (); ++i)
    {
        const Level &older = arch[i];
        const Level &newer = (i == 0) ? main : arch[i - 1];
        if (!older.knownW || !newer.knownW) continue;
        if (older.rows == 0 || newer.rows == 0) continue;
        if (newer.firstWall < older.lastWall)
        {
            v.code     = kTimeBackwards;
            v.badLevel = older.level;
            return v;
        }
    }

    v.code = kOk;
    return v;
}

// 便利入口：all[0] 是主文件，其余是 .1 .2 .3 …（runLoadChain 就是按这个顺序给的）
inline Verdict checkAll (const std::vector<Level> &all)
{
    if (all.empty ()) { Verdict v; v.code = kNoDropped; return v; }
    std::vector<Level> arch (all.begin () + 1, all.end ());
    return check (all[0], arch);
}

// 报告里的人话。只在「对不上」时用；对上不吭声（一致是默认，M42 起的口径）。
inline std::string why (const Verdict &v)
{
    switch (v.code)
    {
    case kMainBelow:
        return "主文件头行写 DROPPED=" + std::to_string (v.mainD) +
               "，.1 写 DROPPED=" + std::to_string (v.firstD) +
               " —— 滚出去只会累加，主文件不可能比 .1 小。"
               "要么头行被改小了，要么文件被换过";
    case kNotMonotone:
        return "." + std::to_string (v.badLevel) + " 写 DROPPED=" + std::to_string (v.badD) +
               "，比它更新的 ." + std::to_string (v.badLevel - 1) + " 的 " +
               std::to_string (v.newerD) +
               " 还大 —— 越老的一级账只会更小。归档被调过位置，或混进了别处的文件";
    case kTimeBackwards:
        return "第 ." + std::to_string (v.badLevel) +
               " 级之后，行的时间往回走了 —— 更新的那一份第一条，比它旧的那份最后一条还早。"
               "文件被拼过，或者换过";
    case kNoDropped:
        return "头行没有 DROPPED=，这份历史的账对不起来（只能数手上还有几次）";
    case kNoArchive:
        return "没有可对的归档（没滚过，或者 .1 是记 DROPPED 之前搬走的）";
    case kOk:
        break;
    }
    return "对得上";
}

}   // namespace runledger
}   // namespace doip

#pragma once
// ============================================================================
// RunTotal.h —— 滚出去的那些，怎么还数得回来（M67）
//
// 【M66 留下的一个坑】
//   M66 学会了「满了就挪」，报告也能说「这份历史由 N 份归档接起来」。
//   但滚出去的行迟早会遇到 **maxArch 那一级被删** —— 那一刻，
//   那些巡检次数就从文件里彻底消失了。
//   于是「这份历史一共看过几次」变成了不可知：
//   报告只能说「手上还有 N 次」，不能说「一共 N 次」。
//
// 【所以要在头行记一笔】
//   DOIPRUNS 3 TZ=28800 DROPPED=<n>
//   DROPPED = 已经滚出去、不再在链上的巡检次数。
//   它只在一个时刻变：**最旧那一级归档被删掉之前**，把它有多少条加进来。
//   而这个时刻恰好就是「滚动」——滚动本来就要重写主文件，顺手写头行，不多一次 IO。
//
// 【为什么不是「总次数」】
//   头行只有一份（在主文件里）。写「总次数」意味着每追加一条都要改头行，
//   而头行在文件开头 —— 那就得每趟重写整个文件，正是 M45/M66 要避开的。
//   写「滚出去多少」只在滚动时变，滚动时本来就在重写。
//
// 【为什么不升版本】
//   M56（TZ=）、M61（M=）立的规矩：**行格式变了才升版本**。
//   这里行一个字节都没动，只是头行多一个后缀 —— 跟 TZ= 同一类东西。
//
// 【缺失不等于 0】
//   M66 之前的文件没有这个字段。那时确实不丢行（只增不减），
//   但 M66 那一段「滚了且丢了 .3」是没记的。所以：
//     · 有 DROPPED      → 一共 = 链上 + DROPPED（确切）
//     · 没有、也没归档   → 没滚过，链上就是全部（确切）
//     · 没有、但有归档   → 滚过但没记丢多少，只能说「至少这么多」
//   三态分开说。把「不知道」写成 0，就是把下界说成确切值。
// ============================================================================

#include <cstddef>
#include <string>

namespace doip {
namespace runtotal {

// DROPPED 的上限：一亿条。--watch 300 一年才 10 万条，
// 一亿条够跑一千年 —— 超过这个数只可能是文件被改坏了。
constexpr std::size_t kMaxDropped = 100000000;

// 十进制，不认符号、不认前导空格、不认空串。
inline bool parseCount (const std::string &s, std::size_t &out)
{
    if (s.empty () || s.size () > 12) return false;
    std::size_t v = 0;
    for (char c : s)
    {
        if (c < '0' || c > '9') return false;
        v = v * 10 + static_cast<std::size_t> (c - '0');
        if (v > kMaxDropped) return false;
    }
    out = v;
    return true;
}

// 头行里有没有 DROPPED=，有就取出来。
// 只认「独立的一个字段」：DROPPED=5 算，XDROPPED=5 不算。
inline bool readTag (const std::string &head, std::size_t &out)
{
    const std::string key = "DROPPED=";
    std::size_t       i   = 0;
    while (i < head.size ())
    {
        while (i < head.size () && head[i] == ' ') ++i;
        std::size_t b = i;
        while (i < head.size () && head[i] != ' ') ++i;
        if (i > b && head.compare (b, key.size (), key) == 0)
            return parseCount (head.substr (b + key.size (), i - b - key.size ()), out);
    }
    return false;
}

// 把 DROPPED=<n> 写进头行：有就换掉，没有就追加在末尾。
// 别的字段一个字不动（TZ=、M= 谁写的谁负责）。
inline std::string withTag (const std::string &head, std::size_t n)
{
    const std::string key = "DROPPED=";
    std::string       out;
    out.reserve (head.size () + 24);

    bool        wrote = false;
    std::size_t i     = 0;
    while (i < head.size ())
    {
        while (i < head.size () && head[i] == ' ') ++i;
        if (i >= head.size ()) break;
        const std::size_t b = i;
        while (i < head.size () && head[i] != ' ') ++i;
        const std::string tok = head.substr (b, i - b);
        if (!out.empty ()) out += ' ';
        if (tok.compare (0, key.size (), key) == 0)
        {
            if (wrote) continue;   // 理论上不该有两个；保守起见只留第一个
            out += key + std::to_string (n);
            wrote = true;
        }
        else
            out += tok;
    }
    if (!wrote)
    {
        if (!out.empty ()) out += ' ';
        out += key + std::to_string (n);
    }
    return out;
}

// 一共看过几次 = 链上还有的 + 已经滚出去的
inline std::size_t grand (std::size_t onChain, std::size_t dropped)
{
    return onChain + dropped;
}

}   // namespace runtotal
}   // namespace doip

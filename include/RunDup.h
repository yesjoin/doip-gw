#pragma once
// ============================================================================
// RunDup.h —— 历史里的序号出没出过事（M65）
//
// 【为什么这件事要单独一个判据】
//   M63/M64 给写的那一端上了锁：同一台机器、同一块本地盘，两个人不会再
//   各写一行同一个序号。但锁有两种防不住的情况：
//
//     ① 这份历史是 M63 之前写的（那时候没有锁）
//     ② 盘不支持 flock（NFS 之类，RunLock 报 unsupported）
//
//   这两种情况下，重号已经躺在文件里了。锁管不了过去，也管不了别人的盘，
//   但**读的时候一定看得见**。
//
// 【为什么不能继续叫「缺号」】
//   M45 的判据是 `seq[i] <= seq[i-1]` 就算一处「缺号（有人删过行）」，把三件
//   事糊成了一件：
//
//     seq 跳过去了   →  有人删过行            （数据真的少了）
//     seq 一样       →  同一趟被记了两遍       （数据多了，而且两个人抢过）
//     seq 往回走     →  文件被覆盖或拼接过     （比上面两种都乱）
//
//   三种病、三种治法。混成一句「有人删过行」，人会去一个空的地方找被删的
//   那一行。这和 M63 第 5 个坑（busy 与 failed 混成一句）是同一种错。
//
// 【为什么重号不等于「整份历史都不能用」】
//   文件是追加写的，**行与行的先后顺序永远可信**。序号只是一列数字。
//   所以重号影响的是「按序号指位置」（「第 7 条」指不准了），
//   不影响「按行数算连续次数」——后者本来就是数行，不读 seq。
//
//   这句话必须在报告里写出来。不然人会以为「历史坏了」，把还能用的
//   「连续 3 次不通过」一起扔掉。
//
// 纯逻辑：只吃一串序号，不碰文件、不认识 RunLog。
// ============================================================================

#include <cstddef>
#include <cstdint>
#include <vector>

namespace doip {
namespace rundup {

enum class Kind
{
    none,
    gap,    // 序号跳过去了：有人删过行
    dup,    // 序号一样：同一趟被写了两遍（写的时候没有锁）
    back    // 序号往回走：文件被覆盖/拼接，或者更糟
};

inline const char *kindName (Kind k)
{
    switch (k)
    {
    case Kind::none: return "没问题";
    case Kind::gap:  return "缺号";
    case Kind::dup:  return "重号";
    case Kind::back: return "回退";
    }
    return "?";
}

struct Hit
{
    std::size_t   at   = 0;   // 第几条（1 起，只数读得出来的行）
    Kind          kind = Kind::none;
    std::uint32_t prev = 0;   // 前一条的序号
    std::uint32_t seq  = 0;   // 这一条的序号
};

struct Report
{
    std::size_t gaps  = 0;
    std::size_t dups  = 0;
    std::size_t backs = 0;

    Hit firstGap;
    Hit firstDup;
    Hit firstBack;

    bool any () const { return gaps + dups + backs > 0; }

    // 序号还能不能拿来「指位置」。
    // 缺号仍然可信（那一条真的没了，序号本身没被重用）；
    // 重号和回退才让序号失去意义。
    bool seqTrust () const { return dups == 0 && backs == 0; }

    // 行数还能不能拿来算「连续几次」。
    // 追加式流水里行序永远可信 → 恒为真。留着这个名字，是为了在调用处
    // 把「不受影响」这件事写明白，而不是让人自己推。
    bool rowsTrust () const { return true; }
};

// seq 按文件里的先后顺序。
inline Report scan (const std::vector<std::uint32_t> &seq)
{
    Report r;
    for (std::size_t i = 1; i < seq.size (); ++i)
    {
        const std::uint32_t prev = seq[i - 1];
        const std::uint32_t cur  = seq[i];

        Kind k = Kind::none;
        if (cur == prev)
            k = Kind::dup;
        else if (cur < prev)
            k = Kind::back;
        else if (cur - prev > 1)   // 不写成 prev + 1：prev 接近上限时会回绕
            k = Kind::gap;

        if (k == Kind::none) continue;

        Hit h;
        h.at   = i + 1;
        h.kind = k;
        h.prev = prev;
        h.seq  = cur;

        if (k == Kind::gap)
        {
            if (r.gaps++ == 0) r.firstGap = h;
        }
        else if (k == Kind::dup)
        {
            if (r.dups++ == 0) r.firstDup = h;
        }
        else
        {
            if (r.backs++ == 0) r.firstBack = h;
        }
    }
    return r;
}

}   // namespace rundup
}   // namespace doip

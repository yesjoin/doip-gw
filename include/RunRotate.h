#pragma once
// ============================================================================
// RunRotate.h —— 历史写满了怎么办（M66）
//
// 【为什么这件事不能等】
//   --watch 300 一天 288 行，一年约 10 万行。而 doip-checkup 每跑一次都把
//   整个文件读进来（内存里只留最近 64 条，读这一下可没有省）。文件越大，
//   每趟巡检越慢，而且慢在「跟本次结论无关」的地方。
//
//   更麻烦的是「连续几次」：M45 起它是数行数出来的。如果为了变小而直接
//   把前面的行删掉，那个数字会从 7 变成 3 —— 这不是清理，是改结论。
//
// 【所以不是删，是挪】
//   主文件写满 → 把**前面**那一半挪到 <runs>.1，主文件留后面一半。
//   读的时候按「.N … .2 .1 主文件」拼起来，行序一点不变，
//   序号也天然连续（切点两侧本来就是 +1 的关系）。
//
// 【为什么一次滚掉一半，而不是「超一行滚一行」】
//   归档不是追加，是**重写主文件**：先写临时文件，再 rename。
//   如果每次超一行就重写一次，这份「追加式流水」就变成了「天天全量重写」，
//   而全量重写正是 M45 当初要避开的那个风险。
//
//   滚一半的代价是主文件在 keep/2 ~ keep 之间浮动，换来的是重写次数
//   少一个量级。**归档的代价是重写，不是磁盘。**
//
// 【这一层只算「切在哪」，不动文件】
//   纯逻辑：给「现有多少数据行」和「上限 keep」，回答「滚不滚、从第几行
//   开始留」。落盘交给 CheckRuns.h（它才认识锁和头行）。
// ============================================================================

#include <cstddef>
#include <string>

namespace doip {
namespace runrotate {

// 归档文件的命名：<runs>.1 是最新的一批，.2 更旧，依此类推。
inline std::string archivePath (const std::string &runsPath, std::size_t level)
{
    return runsPath + "." + std::to_string (level);
}

struct Cut
{
    bool        rotate  = false;   // 这一趟要不要滚
    std::size_t keepFrom = 0;      // 从第几条数据行开始留在主文件（0 起）
    std::size_t drop    = 0;       // 挪走几条（= keepFrom）
};

// dataLines：主文件里现有多少条数据行（R 行，不含头行）
// keep     ：主文件最多留多少条；0 = 不归档（有人就想要一个只增不减的文件）
inline Cut decide (std::size_t dataLines, std::size_t keep)
{
    Cut c;
    if (keep == 0) return c;             // 明说不归档
    if (dataLines <= keep) return c;     // 还没满

    std::size_t keepN = keep / 2;
    if (keepN < 1) keepN = 1;
    if (keepN >= dataLines) keepN = dataLines - 1;   // 至少挪走一条，否则永远滚不动

    c.rotate   = true;
    c.keepFrom = dataLines - keepN;
    c.drop     = c.keepFrom;
    return c;
}

}   // namespace runrotate
}   // namespace doip

#pragma once
// ============================================================================
// AuditReport.h —— M40：一次巡检的"结论"（纯逻辑，谁都能测）
//
// 前面的里程碑各自会判"这一份账坏不坏"：越权账（M33/M35）、流式账（M36/M37）、
// 信封与多处锚（M38/M39）。但它们各说各的，谁也没回答过一个更实际的问题：
//
//   **"这一趟下来，这台车有没有可疑？手里这些材料能不能拿来下结论？"**
//
// 这个头文件只干一件事：把若干"层"的结果收成一个结论。
//
// ★ 为什么是四态，不是"通过 / 不通过"
//   巡检现场最怕的一句话是"有问题"，第二怕的是"没问题"。真正要区分的是四种：
//     通过   —— 这一层查了，没问题
//     资料不全 —— 能读，但**不足以支撑结论**（账没收尾 / 有签名没验 / 压根没信封）
//     不通过 —— 读不出来，或者验不过（这就是要查的）
//     未提供 —— 这次没给这一层（不算坏，但要在结论里数出来）
//   "资料不全"和"不通过"退同样的码（都退 1），但**文案必须分开** ——
//   前者是"再去拿一份"，后者是"连夜排查"，处理方式完全不同。
//
// ★ 为什么逐层不早退
//   巡检要一次看清全貌。第一层坏了就停，等于把"另外两层其实是好的"这个信息也丢了，
//   而下一次重跑又要从头来。宁可跑完再汇总。
// ============================================================================
#include <string>
#include <vector>

namespace doip
{
namespace audit
{

enum class LayerState
{
    Ok       = 0,   // 查了，没问题
    Warn     = 1,   // 能读，但不足以支撑结论（资料不全）
    Bad      = 2,   // 读不出来 / 验不过
    Skipped  = 3    // 这次没给
};

inline const char *stateName (LayerState s)
{
    switch (s)
    {
    case LayerState::Ok:      return "通过";
    case LayerState::Warn:    return "资料不全";
    case LayerState::Bad:     return "不通过";
    case LayerState::Skipped: return "未提供";
    }
    return "?";
}

struct Layer
{
    std::string name;     // "越权账" / "流式账" / "信封（2 处）"
    LayerState  state = LayerState::Skipped;
    std::string detail;   // 一行摘要，给结论页看
};

struct Report
{
    std::vector<Layer> layers;

    void add (const std::string &name, LayerState state, const std::string &detail)
    {
        layers.push_back (Layer {name, state, detail});
    }

    std::size_t count (LayerState s) const
    {
        std::size_t n = 0;
        for (const Layer &l : layers)
            if (l.state == s) ++n;
        return n;
    }
    std::size_t okCount () const { return count (LayerState::Ok); }
    std::size_t warnCount () const { return count (LayerState::Warn); }
    std::size_t badCount () const { return count (LayerState::Bad); }
    std::size_t skippedCount () const { return count (LayerState::Skipped); }

    // 退出码：
    //   0 —— 至少查了一层，且全部通过（"未提供"不算坏）
    //   1 —— 有"不通过"或"资料不全"
    //   2 —— 一层都没给（没东西可巡，跟"查了没问题"是两件事）
    int exitCode () const
    {
        if (layers.empty ()) return 2;
        if (badCount () > 0 || warnCount () > 0) return 1;
        if (okCount () == 0) return 2;   // 全都没提供
        return 0;
    }

    // 一句话结论。三种语气必须不同：没发现 / 资料不全 / 有层级不通过。
    std::string headline () const
    {
        if (layers.empty ()) return "一层都没给：这次巡检没有可查的东西（不是「查了没问题」）";
        if (badCount () > 0)
            return std::to_string (badCount ()) + " 层不通过 —— 这些层的材料不能拿来下结论，" +
                   "先查清楚再谈别的";
        if (warnCount () > 0)
            return "没有发现被改，但有 " + std::to_string (warnCount ()) +
                   " 层资料不全 —— 结论只能停在「不知道」，不能当成「没问题」";
        if (okCount () == 0) return "只给了路径但一层都没查成：没有可用的材料";
        std::string s = std::to_string (okCount ()) + " 层都对得上";
        if (skippedCount () > 0)
            s += "（另有 " + std::to_string (skippedCount ()) + " 层这次没提供）";
        s += "：这次巡检没发现问题";
        return s;
    }
};

}   // namespace audit
}   // namespace doip

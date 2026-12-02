#pragma once
// ============================================================================
// MachineTag.h —— M61：这份历史是哪台机器记的
//
// M60 用「同一次开机里 wall - uptime 恒定」当尺子，判「整份历史偏了一个时区」。
// 可那条等式只在**同一台机器**上成立：换一台机器，两边的开机基准本来就没有
// 「必须谁前谁后」的约束 —— B_hist > B_now 完全可能正常。
//
// 而在此之前，报告里没有任何地方记过「这份历史是谁记的」。
// M60 只能说「先查这份历史是不是这台机器记的」—— 一句让人去查的话。
// 这一步把它变成事实：历史头行带一个 8 位十六进制的机器指纹。
//
// ★ 指纹不是身份证，只是一把「是不是同一台」的尺子
//   它由主机名 + /etc/machine-id 一起哈希而来，只留前 8 位：
//   够区分「同一台 / 不是同一台」，不够也不打算用来标识人。
//   不写主机名原文 —— 报告要能贴到工单里，没必要带上机器叫什么。
//
// ★ 算不出来就不编
//   两样都读不到（极简容器）就返回空串，头行不带 M=，
//   报告说「没记是哪台机器记的」，而不是编一个。
//
// ★ 换了机器**不重写**头行
//   追加式（M45 起的老规矩）：这份文件是谁建的，就永远记着谁。
//   搬到别的机器上读，报告会明说「这是另一台机器记的」——
//   而不是悄悄当成自己的历史。
// ============================================================================
#include <cstdio>
#include <cstdlib>
#include <string>
#if !defined(_WIN32)
#include <unistd.h>
#endif
#include "Sha256.h"

namespace doip
{
namespace machine
{

// 读一个小文本文件（机器标识这类），读不到就给空串
inline std::string readSmall (const char *path)
{
    std::FILE *f = std::fopen (path, "rb");
    if (f == nullptr) return "";
    std::string s;
    char        buf[256];
    std::size_t n = 0;
    while ((n = std::fread (buf, 1, sizeof buf, f)) > 0)
    {
        s.append (buf, n);
        if (s.size () > 4096) break;   // 标识文件不会是长文；防人拿大文件糊弄
    }
    std::fclose (f);
    while (!s.empty () && (s.back () == '\n' || s.back () == '\r' || s.back () == ' ' ||
                           s.back () == '\t'))
        s.pop_back ();
    return s;
}

inline std::string hostText ()
{
#if defined(_WIN32)
    if (const char *n = std::getenv ("COMPUTERNAME")) return std::string (n);
    return "";
#else
    char buf[256] = {0};
    if (gethostname (buf, sizeof buf - 1) == 0) return std::string (buf);
    return "";
#endif
}

// 本机指纹：8 位十六进制。算不出来给空串。
inline std::string tag ()
{
    std::string seed = hostText ();
    seed += "|";
    seed += readSmall ("/etc/machine-id");
    if (seed == "|") return "";   // 主机名和机器标识都读不到 —— 不编
    return doip::Sha256::hex (doip::Sha256::ofText (seed)).substr (0, 8);
}

// 8 位小写十六进制？（头行里的 M= 要按这个验）
inline bool looksLikeTag (const std::string &s)
{
    if (s.size () != 8) return false;
    for (char c : s)
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    return true;
}

}   // namespace machine
}   // namespace doip

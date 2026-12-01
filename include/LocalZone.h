#ifndef DOIP_LOCALZONE_H
#define DOIP_LOCALZONE_H

// M55：报告里每一个「几点」都是这台机器的本地时间 —— 可到底是哪个本地时间？
// 报告贴进 issue、发给异地的同事，「11 月 28 日 16:27」既可能是 UTC+8 的下午，
// 也可能是 UTC 的下午。差 8 小时的两个人看同一句话，说的是两件事。
//
// 所以报告里标一次时区，标在开头，管全篇。
//
// 三条口径：
//   一、只标一次，不逐条标 —— 同一份报告里所有时刻都是同一个时区取的，重复标是噪音。
//   二、偏移是从「此刻」取的，不是从每条历史反算的。历史里存的是当时那一刻的
//       本地时间，中间改过时区就反算不出来（那件事归 M54 的「时钟」段报）。
//   三、取不到就说取不到，**不当成 UTC**。差 25 小时的话比不标更坏。

#include <cstdio>
#include <ctime>
#include <string>

namespace zone
{

// 偏移对齐到分钟：真实时区最细 15 分；历史遗留的 LMT 带秒，取到分就够了。
// 整数除法向零截断，负偏移（西半球）同样成立。
inline int toMinute (int offSec)
{
    const int m = offSec / 60;
    return m * 60;
}

// 「UTC+8」「UTC+5:30」「UTC-3」「UTC+0」
inline std::string zoneText (int offSec)
{
    const int off = toMinute (offSec);
    const int a   = off < 0 ? -off : off;
    const int h   = a / 3600;
    const int m   = (a % 3600) / 60;
    const char *sign = off < 0 ? "-" : "+";

    char buf[32];
    if (m == 0)
        std::snprintf (buf, sizeof buf, "UTC%s%d", sign, h);
    else
        std::snprintf (buf, sizeof buf, "UTC%s%d:%02d", sign, h, m);
    return buf;
}

// 「UTC+8（比 UTC 快 8 小时）」「UTC-3:30（比 UTC 慢 3 小时 30 分）」
// 「UTC+0（就是 UTC）」—— 0 也是要靠说清的，不能只写「UTC+0」让人猜是不是没取到。
inline std::string zoneWords (int offSec)
{
    const int         off = toMinute (offSec);
    const std::string t   = zoneText (off);
    if (off == 0) return t + "（就是 UTC）";

    const int   a  = off < 0 ? -off : off;
    const int   h  = a / 3600;
    const int   m  = (a % 3600) / 60;
    const char *upd = off < 0 ? "慢" : "快";

    char tail[64];
    if (h == 0)
        std::snprintf (tail, sizeof tail, "（比 UTC %s %d 分）", upd, m);
    else if (m == 0)
        std::snprintf (tail, sizeof tail, "（比 UTC %s %d 小时）", upd, h);
    else
        std::snprintf (tail, sizeof tail, "（比 UTC %s %d 小时 %d 分）", upd, h, m);
    return t + tail;
}

// 报告开头那一行 —— 只出这一行，说清「管全篇」，且只在真有时刻可说时才打。
// known=false 时不许假装是 UTC。
inline std::string headLine (int offSec, bool known)
{
    if (!known)
        return "（下面所有时刻都是这台机器的本地时间；这台机器在哪个时区没取到，"
               "跟异地的人核对时刻请先说清）";
    return "（下面所有时刻都是这台机器的本地时间，此刻 " + zoneWords (offSec) + "）";
}

// 历史头行记的时区跟本机现在不一样时，开局补一句（M56）。
// 必须说清两件事：①哪个是记的时候的、哪个是现在的；②下面的时刻按哪个解释。
// 第二件最要紧 —— 不说，人就以为下面已经按现在的时区换算过了。
// 只写时区名（UTC+8 / UTC+0），不带「快多少」—— 那一句抬头行里已经说过了。
//
// M58 起这里不再替「时钟」段指认哪一跳是它 —— 那件事挪到那一跳自己的行上了
// （jumpLooksLikeZone）。抬头只交代「两边不一样」，不让人自己回去比对。
//
// M59 更正：不说「中间改过时区」了。历史里的墙钟是 epoch 秒，改时区**不动它**；
// 所以「中间改过」是推断，不是历史里有的事。抬头只说事实：两边不一样。
inline std::string zoneMismatchLine (int histOff, int nowOff)
{
    return "（这份历史是 " + zoneText (histOff) + " 记的，这台机器现在是 " + zoneText (nowOff) +
           "：两边时区不同，下面的时刻仍按 " + zoneText (histOff) + " 解释）";
}

// ---- M57：人手指定「这份历史是在哪个时区记的」----
//
// 为什么要人给：老 v2 文件头行没记时区，异地打开就只能按本机这个时区猜。
// 人要是知道「那台机器在 UTC+8」，就该能说出来。
//
// 两种写法，**规则不模糊**：
//   带符号 = 小时（可带分钟）：+8 / -5 / +5:30 / -05:30
//   不带符号 = 秒（只能是非负）：28800 / 19800 / 0
// 所以 --tz 8 是 8 秒（不是 8 小时）—— 小于 60 的秒偏移不像时区，直接拒，
// 让人改写成 +8。西半球一律写小时（-5），不写负秒 —— 免得「-5」是 5 小时还是 5 秒
// 要靠猜。宁可报错，也不猜。
inline bool parseTzArg (const std::string &s, int &offSec, std::string &why)
{
    offSec = 0;
    if (s.empty ())
    {
        why = "--tz 后面要有值（小时带符号：+8 / -5 / +5:30；或者秒：28800）";
        return false;
    }

    const bool    signedForm = s[0] == '+' || s[0] == '-';
    const bool    neg        = s[0] == '-';
    std::size_t   i          = signedForm ? 1 : 0;
    if (i >= s.size ())
    {
        why = "--tz 只有一个符号（要 +8 这种）";
        return false;
    }

    long h = 0, m = 0;
    bool hasColon = false;
    for (; i < s.size (); ++i)
    {
        if (s[i] == ':')
        {
            if (hasColon || !signedForm)
            {
                why = "--tz 的写法看不懂（要 +8 / -5 / +5:30，或者秒）";
                return false;
            }
            hasColon = true;
            continue;
        }
        if (s[i] < '0' || s[i] > '9')
        {
            why = "--tz 里只能有数字（和可能的冒号）";
            return false;
        }
        long &slot = hasColon ? m : h;
        slot       = slot * 10 + (s[i] - '0');
        if (slot > 100000)
        {
            why = "--tz 的数太大";
            return false;
        }
    }

    if (signedForm)
    {
        // 小时制：0..14 小时，0..59 分
        if (h > 14 || m > 59)
        {
            why = "--tz 的小时要在 0..14、分钟在 0..59（现实时区就这个范围）";
            return false;
        }
        offSec = static_cast<int> ((h * 3600 + m * 60) * (neg ? -1 : 1));
        return true;
    }

    // 秒制：0 允许（就是 UTC），其它小于 60 的拒（不是时区）
    if (h != 0 && h < 60)
    {
        why = "--tz " + s + " 是 " + std::to_string (h) +
              " 秒，不像时区；要小时请带符号（+8），要秒请给全（28800）";
        return false;
    }
    if (h > 100000)
    {
        why = "--tz 的秒偏移太大";
        return false;
    }
    offSec = static_cast<int> (h);
    return true;
}

// ---- 报告里怎么解释这份历史（M56 + M57 合起来的说法）----
// src：0 = 头行说的，1 = 人给的（--tz），2 = 谁也没说、按本机现在
//
// 三种来源三种说法，不能混成一句：
//   头行说的  → 只有跟本机不一样时才出声（一样就没啥可说，抬头那句已经说了）
//   人给的    → 总要出声：人得看见「我这句话起作用了没有」，以及它和头行一致不一致
//   谁也没说  → 不出声（按本机就是默认，说了是噪音）
inline std::string zoneReadLine (int readOff, int src, bool headKnown, int headOff,
                                 bool nowKnown, int nowOff)
{
    if (src == 0)
    {
        if (nowKnown && nowOff != readOff) return zoneMismatchLine (readOff, nowOff);
        return "";
    }
    if (src == 1)
    {
        if (!headKnown)
            return "（这份历史没记时区，按你给的 " + zoneText (readOff) +
                   " 读：下面的时刻都按这块表解释）";
        if (headOff == readOff)
            return "（按你说的 " + zoneText (readOff) + " 读，和历史头行一致）";
        return "（你给的 " + zoneText (readOff) + " 与历史头行记的 " + zoneText (headOff) +
               " 不同：按你给的读，下面的时刻是 " + zoneText (readOff) + " 的表盘）";
    }
    return "";
}

// 取这台机器此刻的时区偏移。取不到就返回 false，让调用方去说「没取到」。
//
// tm_gmtoff 是 glibc / musl / macOS / BSD 的扩展（POSIX 不是），CMakeLists 里
// 用 _DEFAULT_SOURCE 把它放出来。没有这个字段的平台老实返回 false ——
// 不写没验证过的 Windows 分支，也不猜。
#if defined(__linux__) || defined(__APPLE__) || defined(__FreeBSD__) || defined(__NetBSD__)
inline bool localOffset (int &offSec)
{
    const std::time_t t = std::time (nullptr);
    std::tm           lt {};
    if (::localtime_r (&t, &lt) == nullptr) return false;
    offSec = static_cast<int> (lt.tm_gmtoff);
    return true;
}
#else
inline bool localOffset (int &)
{
    return false;
}
#endif

} // namespace zone

#endif // DOIP_LOCALZONE_H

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
inline std::string zoneMismatchLine (int histOff, int nowOff)
{
    return "（这份历史是 " + zoneText (histOff) + " 记的，这台机器现在是 " + zoneText (nowOff) +
           "：中间改过时区 —— 「时钟」段若报一跳，量正好差这么多，多半就是它；"
           "下面的时刻仍按 " +
           zoneText (histOff) + " 解释）";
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

#pragma once
// ============================================================================
// RunLock.h —— 给「巡检历史」加一把进程间锁（M63）
//
// 【为什么要有它】
//   --runs 做的事是「读最后一条 → 算下一条序号 → 追加一行」。
//   这三步之间没有锁，两个人同时跑就会各读到同一个「最后一条」，
//   于是写出两行同一个序号。文件还在、行也在，只是序号重了 ——
//   之后所有「连续几次」「隔多久」都按重号算，全错，而且看不出错在哪。
//   M62 的机器指纹能让你事后看出来「这份被两台机器写过」，
//   但看不出来「这两条是同一秒抢出来的重号」。指纹管事后，锁管当场。
//
// 【为什么用 flock(2)，不用「锁文件 + 有没有这个文件」】
//   1. 锁挂在内核里，跟着 fd 走：进程被 kill -9，锁自动放，不会留一个
//      「锁文件还在、人却没了」的死局（要人手动删才能继续 = 运维事故）。
//   2. 不用超时清理、不用写 pid、不用判断 pid 是否还活着（那些都会写错）。
//   3. 代价：flock 只在同一台机器上有效。NFS 上语义不可靠 ——
//      所以拿不到要**明说**「这个文件系统不支持」，而不是假装很安全。
//
// 【为什么锁的是 <runs>.lock 而不是 runs 文件本身】
//   runs 文件「存不存在」本身有语义：不存在 = 第一次跑（新建时写头行、
//   写 v3）；存在但空 = 坏文件。要是为了加锁先 O_CREAT 把它建出来，
//   就把「第一次跑」伪装成「文件已存在」，头行和版本判断全跟着歪。
//   所以锁放旁边一个空文件里：它只是个名字，内容永远没人看。
//
// 【为什么不用 O_EXCL 建锁文件】
//   那只能表达「有人在用」，表达不了「等一下」；而且进程一崩就得人来收尸。
//
// 只依赖 POSIX（Linux / macOS 都行），不引第三方。
// ============================================================================

#include <cerrno>
#include <cstring>
#include <ctime>
#include <string>

#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>

namespace doip {
namespace runlock {

// 加锁的四种结果。分得细，是因为四种「没拿到」该说四句不同的话：
//   busy        —— 有人在写，等一会儿、换个时间再跑就行了（正常情况）
//   unsupported —— 这个文件系统压根不支持锁，等多久都没用（要换存储或换办法）
//   failed      —— 打不开、权限不对、路径是目录……（要人去看一眼）
//   ok          —— 拿到了
enum class Got
{
    ok,
    busy,
    unsupported,
    failed
};

inline const char *gotName (Got g)
{
    switch (g)
    {
    case Got::ok: return "拿到了";
    case Got::busy: return "有人在写";
    case Got::unsupported: return "这文件系统不支持锁";
    case Got::failed: return "加锁失败";
    }
    return "?";
}

// RAII：出了作用域自动放。fd 一 close，锁就没了（flock 跟着 open file
// description 走），所以不需要显式 LOCK_UN —— 也就不存在「忘了解锁」。
struct Lock
{
    int         fd = -1;
    std::string path;
    std::string why;   // 失败时的人话原因（strerror 之类）

    Lock () = default;
    Lock (const Lock &)            = delete;
    Lock &operator= (const Lock &) = delete;
    ~Lock () { release (); }

    bool held () const { return fd >= 0; }

    void release ()
    {
        if (fd >= 0)
        {
            ::close (fd);
            fd = -1;
        }
    }
};

inline double nowMs ()
{
    struct timespec ts;
    ::clock_gettime (CLOCK_MONOTONIC, &ts);   // 单调钟：系统时间被改也不影响等多久
    return static_cast<double> (ts.tv_sec) * 1000.0 +
           static_cast<double> (ts.tv_nsec) / 1000000.0;
}

inline void napMs (int ms)
{
    struct timespec ts;
    ts.tv_sec  = ms / 1000;
    ts.tv_nsec = static_cast<long> (ms % 1000) * 1000000L;
    ::nanosleep (&ts, nullptr);   // 被打断就少睡一会儿，下一轮循环会再看一次时间
}

// 拿排他锁。
//   waitMs = 0  → 只试一次，立刻给结论（脚本里要「不等」就用这个）
//   waitMs > 0  → 最多等这么久，期间每 20ms 试一次
//
// 拿到 → Got::ok，lk.held() == true，必须活到「写完」再析构。
// 没拿到 → lk.fd 已经清掉（不留半开的 fd）。
inline Got acquire (Lock &lk, const std::string &path, int waitMs, std::string &why)
{
    lk.release ();
    lk.path = path;
    lk.why.clear ();
    why.clear ();

    if (path.empty ())
    {
        lk.why = "没给锁文件路径";
        why    = lk.why;
        return Got::failed;
    }

    // O_CLOEXEC：别把这个 fd 漏给子进程 —— 子进程活着，锁就跟着活，
    // 我们退出了它还占着，下一个人会一直等一个「已经没有人在写」的文件。
    const int fd = ::open (path.c_str (), O_RDWR | O_CREAT | O_CLOEXEC, 0644);
    if (fd < 0)
    {
        lk.why = std::string ("打不开锁文件（") + std::strerror (errno) + "）";
        why    = lk.why;
        return Got::failed;
    }
    lk.fd = fd;

    const double deadline = nowMs () + (waitMs > 0 ? waitMs : 0);

    for (;;)
    {
        if (::flock (fd, LOCK_EX | LOCK_NB) == 0) return Got::ok;

        const int e = errno;
        if (e == EINTR) continue;   // 被信号打断：立刻再试，不算「有人在写」
        if (e == ENOLCK || e == EOPNOTSUPP || e == ENOTSUP)
        {
            lk.why = "这个文件系统不支持文件锁（NFS 之类）";
            why    = lk.why;
            lk.release ();
            return Got::unsupported;
        }
        if (e != EWOULDBLOCK && e != EAGAIN)
        {
            lk.why = std::string ("加锁失败（") + std::strerror (e) + "）";
            why    = lk.why;
            lk.release ();
            return Got::failed;
        }

        if (nowMs () >= deadline)
        {
            lk.release ();
            return Got::busy;
        }
        napMs (20);
    }
}

// 把结果翻成人话。四种结果四种说法 —— 一句「加锁失败」等于什么都没说：
// 人不知道该等、该换存储，还是该去看权限。
inline std::string lockWords (Got g, const std::string &lockPath, int waitMs)
{
    switch (g)
    {
    case Got::ok:
        return "拿到了";
    case Got::busy:
        if (waitMs > 0)
            return "另一个人在写这份历史（等了 " + std::to_string (waitMs) +
                   " 毫秒还没放），这次先不记 —— 他写完再跑一趟就行";
        return "另一个人在写这份历史（没等），这次先不记 —— 他写完再跑一趟就行";
    case Got::unsupported:
        return "这份历史加不上锁：这个文件系统不支持文件锁（NFS 这类共享盘上很常见）。"
               "两个人同时写的话，序号会重";
    case Got::failed:
        return "加不上锁（" + lockPath + "）";
    }
    return "";
}

}   // namespace runlock
}   // namespace doip

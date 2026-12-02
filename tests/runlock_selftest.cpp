// ============================================================================
// runlock_selftest.cpp —— M63：给巡检历史加一把进程间锁
//
// 为什么单独一套：锁这东西「看起来能用」和「真的能用」差得很远。
//   单进程里试一次拿到就算通过 —— 那叫没测。
//   真正要证的三件事：
//     1. 两个人同时来，只有一个进得去（互斥）
//     2. 进去那个被 kill -9 了，锁自己会放（不然运维要手动删文件）
//     3. 加了锁之后「读-改-写」不丢更新 —— 而且要不加锁的对照组真的会丢，
//        否则这个测试根本没有判别力（测不出问题 = 等于没测）
//
// 六组：A 拿得到拿不到 / B 等多久 / C 进程死了怎么办 / D 四种结果怎么说
//       / E 八个进程真抢 / F 边角
// 共 31 项。
// ============================================================================
#include <cstdio>
#include <cstdlib>
#include <string>

#include <csignal>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "RunLock.h"

namespace rl = doip::runlock;

static int g_pass = 0;
static int g_fail = 0;

#define ck(cond, what)                                                                    \
    do {                                                                                  \
        if (cond) { ++g_pass; std::printf ("[ok ] %s\n", what); }                          \
        else { ++g_fail; std::printf ("[FAIL] %s\n", what); }                              \
    } while (0)

static std::string mkTmp ()
{
    char tmpl[] = "/tmp/doip-runlock-XXXXXX";
    char *d     = ::mkdtemp (tmpl);
    return d != nullptr ? std::string (d) : std::string ("/tmp");
}

static int readInt (const std::string &p)
{
    std::FILE *f = std::fopen (p.c_str (), "rb");
    if (f == nullptr) return 0;
    int v = 0;
    if (std::fscanf (f, "%d", &v) != 1) v = 0;
    std::fclose (f);
    return v;
}

static void writeInt (const std::string &p, int v)
{
    std::FILE *f = std::fopen (p.c_str (), "wb");
    if (f == nullptr) return;
    std::fprintf (f, "%d\n", v);
    std::fclose (f);
}

// 子进程：拿着锁睡一会儿，然后退出。
// 用 _exit 而不是 exit：不跑析构 —— 真实场景里进程崩溃也是这样，
// 锁必须靠内核收，不能靠「记得调析构」。
//
// ★ 必须用管道回报「我拿到了」再睡。
//   第一版没同步，结果父进程 fork 完就抢着去拿锁，子进程还没跑到 flock ——
//   父进程先拿到，于是「等了 300 毫秒」变成「0 毫秒就拿到了」，测试自己红。
//   fork 之后父子谁先跑，是不确定的，测锁的人得先把这件事确定下来。
static void childHold (const std::string &lockPath, int sleepMs, int readyFd)
{
    rl::Lock    lk;
    std::string why;
    const int   got = static_cast<int> (rl::acquire (lk, lockPath, 3000, why));
    const char  c   = static_cast<char> (got);
    const ssize_t w = ::write (readyFd, &c, 1);   // 拿到没拿到，都得告诉父进程
    (void)w;
    ::close (readyFd);
    if (got != static_cast<int> (rl::Got::ok)) ::_exit (3);
    rl::napMs (sleepMs);
    ::_exit (0);
}

// 起一个「已经拿着锁」的子进程，并且等它真的拿到（读回管道那一个字节才算数）。
static pid_t spawnHolder (const std::string &lockPath, int sleepMs, int &readyFd)
{
    int pfd[2];
    if (::pipe (pfd) != 0) { readyFd = -1; return -1; }
    const pid_t pid = ::fork ();
    if (pid == 0)
    {
        ::close (pfd[0]);
        childHold (lockPath, sleepMs, pfd[1]);
    }
    ::close (pfd[1]);
    readyFd = pfd[0];
    return pid;
}

// 等子进程说「我拿到了」，返回它报的 Got。
static rl::Got waitReady (int readyFd)
{
    char          c = 0;
    const ssize_t n = ::read (readyFd, &c, 1);
    ::close (readyFd);
    if (n != 1) return rl::Got::failed;
    return static_cast<rl::Got> (c);
}

// 子进程：读-睡-写（经典的丢更新模型）。
static void childBump (const std::string &counter, const std::string &lockPath, bool useLock)
{
    rl::Lock lk;
    if (useLock)
    {
        std::string why;
        if (rl::acquire (lk, lockPath, 5000, why) != rl::Got::ok) ::_exit (3);
    }
    const int v = readInt (counter);
    rl::napMs (40);   // 这段窗口就是两个人挤在一起的地方（太短会在快机器上「不药而愈」）
    writeInt (counter, v + 1);
    ::_exit (0);
}

int main ()
{
    const std::string dir  = mkTmp ();
    const std::string lock = dir + "/runs.txt.lock";

    // ---------------------------------------------------------------- A
    std::printf ("== A 拿得到、拿不到、放得掉 ==\n");
    {
        rl::Lock    a;
        std::string why;
        const rl::Got g = rl::acquire (a, lock, 0, why);
        ck (g == rl::Got::ok, "A1 文件还不存在时也能拿到（顺便把锁文件建出来）");
        ck (a.held (), "A2 拿到之后 held() 说的是真话");
        ck (::access (lock.c_str (), F_OK) == 0, "A3 锁文件真的在磁盘上（不是只记在内存里）");

        rl::Lock b;
        ck (rl::acquire (b, lock, 0, why) == rl::Got::busy,
            "A4 ★ 自己还没放，第二个来拿就是 busy（同一进程两个 fd 也互斥）");

        a.release ();
        ck (!a.held (), "A5 release 之后 held() 变假");
        ck (rl::acquire (b, lock, 0, why) == rl::Got::ok, "A6 前一个放了，后一个立刻能拿");
        a.release ();   // 重复 release 不该炸
        ck (!a.held (), "A7 重复 release 也不炸（幂等）");
    }

    // ---------------------------------------------------------------- B
    std::printf ("== B 等多久：等得到 / 等不到 ==\n");
    {
        int         rfd = -1;
        const pid_t pid = spawnHolder (lock, 300, rfd);
        ck (waitReady (rfd) == rl::Got::ok, "B0 子进程已经拿着锁了（先确定它拿到了，再谈等）");

        rl::Lock    lk;
        std::string why;
        const double t0  = rl::nowMs ();
        const rl::Got g  = rl::acquire (lk, lock, 2000, why);
        const double dt  = rl::nowMs () - t0;
        ck (g == rl::Got::ok, "B1 对方 300 毫秒后放，我最多等 2 秒 → 等到了");
        ck (dt >= 200.0, "B2 ★ 而且是真等了（不是「一上来就成功」的假象）");
        lk.release ();
        int st = 0;
        ::waitpid (pid, &st, 0);
    }
    {
        int         rfd = -1;
        const pid_t pid = spawnHolder (lock, 1500, rfd);
        ck (waitReady (rfd) == rl::Got::ok, "B2b 这一位也真的拿着锁了");

        rl::Lock    lk;
        std::string why;
        const double t0 = rl::nowMs ();
        const rl::Got g = rl::acquire (lk, lock, 200, why);
        const double dt = rl::nowMs () - t0;
        ck (g == rl::Got::busy, "B3 对方占 1.5 秒、我只等 200 毫秒 → 老实说 busy");
        ck (dt < 1000.0, "B4 而且没有偷偷多等（说 200 就是 200 上下）");
        ck (why.empty (), "B5 busy 不是错误：why 留空，让人话去说");

        int st = 0;
        ::waitpid (pid, &st, 0);
    }
    {
        rl::Lock    lk;
        std::string why;
        const double t0 = rl::nowMs ();
        const rl::Got g = rl::acquire (lk, lock, 0, why);
        const double dt = rl::nowMs () - t0;
        ck (g == rl::Got::ok, "B6 对方已经走了，wait=0 也拿得到");
        ck (dt < 150.0, "B7 wait=0 是真的不等（脚本里要「立刻给结论」就靠这个）");
    }

    // ---------------------------------------------------------------- C
    std::printf ("== C 拿着锁的进程被 kill -9 了 ==\n");
    {
        int         rfd = -1;
        const pid_t pid = spawnHolder (lock, 30000, rfd);   // 30 秒，够长到不会自己走
        ck (waitReady (rfd) == rl::Got::ok, "C0 它拿到锁了，而且不打算很快放");

        rl::Lock    probe;
        std::string why;
        ck (rl::acquire (probe, lock, 0, why) == rl::Got::busy, "C1 它还活着的时候，别人进不去");

        ::kill (pid, SIGKILL);
        int st = 0;
        ::waitpid (pid, &st, 0);

        rl::Lock      lk;
        const double  t0 = rl::nowMs ();
        const rl::Got g  = rl::acquire (lk, lock, 2000, why);
        const double  dt = rl::nowMs () - t0;
        ck (g == rl::Got::ok, "C2 ★ 被 kill -9 → 锁跟着进程一起没了，别人立刻能进");
        ck (dt < 1000.0, "C3 而且是「立刻」，不用等人来删文件、不用等超时");
    }
    {
        // 路径是个目录：open(O_RDWR) 会失败 —— 这时候必须说「加不上」，
        // 不能假装拿到了（假装的锁比没有锁更糟：人以为有人管着）。
        rl::Lock    lk;
        std::string why;
        ck (rl::acquire (lk, dir, 0, why) == rl::Got::failed, "C4 路径是目录 → failed，不假装拿到");
        ck (!lk.held () && !why.empty (), "C5 而且 why 里有原因（不是沉默地失败）");
    }

    // ---------------------------------------------------------------- D
    std::printf ("== D 四种结果怎么说 ==\n");
    {
        const std::string w1 = rl::lockWords (rl::Got::busy, lock, 2000);
        const std::string w2 = rl::lockWords (rl::Got::busy, lock, 0);
        const std::string w3 = rl::lockWords (rl::Got::unsupported, lock, 2000);
        const std::string w4 = rl::lockWords (rl::Got::failed, lock, 2000);
        ck (w1.find ("另一个人在写") != std::string::npos && w1.find ("等了") != std::string::npos,
            "D1 有人在写（等过）→ 「另一个人在写…等了 N 毫秒」");
        ck (w2.find ("另一个人在写") != std::string::npos && w2.find ("等了") == std::string::npos,
            "D2 有人在写（没等）→ 不说「等了」（本来就没等，说了就是假话）");
        ck (w3.find ("不支持") != std::string::npos, "D3 文件系统不支持 → 明说「不支持」，不让人白等");
        ck (w4.find (lock) != std::string::npos, "D4 失败 → 把路径带上（人要去查的就是它）");
        ck (std::string (rl::gotName (rl::Got::ok)) == std::string ("拿到了"), "D5 ok 的名字是「拿到了」");
    }

    // ---------------------------------------------------------------- E
    std::printf ("== E 八个进程真抢（这才是锁存在的理由）==\n");
    {
        const std::string counter = dir + "/counter.txt";
        const std::string clock   = dir + "/counter.lock";

        // 对照组：不加锁。必须真的丢更新，否则下面那组「加锁 = 8」证明不了什么。
        writeInt (counter, 0);
        pid_t kids[8] = {0};
        for (int i = 0; i < 8; ++i)
        {
            kids[i] = ::fork ();
            if (kids[i] == 0) childBump (counter, clock, false);
        }
        for (int i = 0; i < 8; ++i)
        {
            if (kids[i] > 0)
            {
                int st = 0;
                ::waitpid (kids[i], &st, 0);
            }
        }
        const int raw = readInt (counter);
        ck (raw < 8, "E1 ★ 不加锁的对照组真的丢更新了（说明这个测试抓得到问题）");

        // 实验组：加锁。
        writeInt (counter, 0);
        for (int i = 0; i < 8; ++i)
        {
            kids[i] = ::fork ();
            if (kids[i] == 0) childBump (counter, clock, true);
        }
        int okKids = 0;
        for (int i = 0; i < 8; ++i)
        {
            if (kids[i] > 0)
            {
                int st = 0;
                ::waitpid (kids[i], &st, 0);
                if (WIFEXITED (st) && WEXITSTATUS (st) == 0) ++okKids;
            }
        }
        ck (okKids == 8, "E2 八个子进程全都拿到过锁（没有谁被饿死）");
        ck (readInt (counter) == 8, "E3 ★ 加了锁，八个全算上：一次不多一次不少");
    }

    // ---------------------------------------------------------------- F
    std::printf ("== F 边角 ==\n");
    {
        const std::string junk = dir + "/junk.lock";
        {
            std::FILE *f = std::fopen (junk.c_str (), "wb");
            if (f != nullptr)
            {
                std::fprintf (f, "这里写了点垃圾，锁不该看内容\n");
                std::fclose (f);
            }
        }
        rl::Lock    lk;
        std::string why;
        ck (rl::acquire (lk, junk, 0, why) == rl::Got::ok,
            "F1 锁文件里有内容也照样能锁（flock 看的是 inode，不是里面的字）");

        rl::Lock    lk2;
        ck (rl::acquire (lk2, "", 0, why) == rl::Got::failed, "F2 空路径 → failed");
        ck (rl::acquire (lk2, dir + "/没有这个目录/x.lock", 0, why) == rl::Got::failed,
            "F3 目录不存在 → failed（不替人 mkdir，那是人的事）");
        ck (!lk2.held (), "F4 失败之后不留半开的 fd（不然下一次会被自己挡住）");
    }

    std::printf ("\n通过 %d 项，失败 %d 项\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

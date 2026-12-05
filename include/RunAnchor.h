#pragma once
// ============================================================================
// RunAnchor.h —— 账在别处也记一份（M70）
//
// 【M69 收尾时留下的两个洞】
//   M69 给头行签了名，但那笔签名只解决「有写权限、没有密钥」的人：
//     1) 整笔抹掉签名 → 判定成「没签」，跟 M68 之前的老文件分不出来；
//     2) 有密钥的人改完数再重签一遍 → 验得过。
//   还有一个 M68 就写下的：整份历史被换掉/清空，两条判据都不响。
//   根子是同一件事：**判断用的材料，和要被判断的东西，躺在一起。**
//
// 【办法：锚】
//   每趟巡检在另一个文件里追加一行，记下「这一趟我看到的账」：
//       DOIPANCHOR 1
//       A <序号> <秒> <墙钟> <DROPPED 或 ?> <链上条数> <最大序号> <MAC>
//   锚是**只增不减**的：DROPPED 只会变大，链上条数 + 滚出去也只会变大，
//   最大序号只会变大。所以「锚里出现过的最大值」是一个下界：
//      账变得比锚见过的还小 → 不管签名在不在、重不重算，都是被改过。
//
// 【这只有在锚放到别处才有用】
//   程序没有办法知道锚放在了哪、那地方的安全边界如何。所以：
//     - 不给 --anchor 就完全不写锚（默认同目录 = 等于没锚，不制造虚假的安全感）
//     - 锚行带 MAC（域 "doip-anchor|v1|"），改锚要密钥
//     - 锚被整份删掉时，程序**分不出**「第一次用锚」和「锚被删了」——
//       要说就说这两句，不挑一个当结论
//
// 【锚自己也要能坏得明白】
//   锚是追加写的小文件，一样会半行、会被手改、会被删中间几行。
//   序号三种病（缺号 / 重号 / 回退）单独报，不混进「账对不上」里。
//
// 【M71：条数和序号都保住了，内容还是能被换】
//   M70 只记了「DROPPED / 条数 / 最大序号」三个数。把一行删掉、再补一行、
//   序号接得上 —— 三个数一个都没变小，M70 一句话不说。
//   所以 M71 让锚再多记一个「这条链按顺序滚出来的指纹」：
//       h0 = sha256("doip-chain|v1|")
//       h  = sha256(h ‖ 每条数据行 ‖ "\n")   …… 按 .3 .2 .1 主文件 的顺序
//   条数一样、指纹不一样 → 中间那几行的内容被动过。
//   条数不一样就**不比**（追加是正常的、滚动也是正常的），这一点要说清，
//   不然人会以为「没吭声 = 逐字节比过了」。
//
// 【M72：条数一变，M71 就不比了 —— 可「删几行、再补几行」正是在变条数】
//   删掉末尾两行、再补三行，条数还变多了：
//     · M70 三个数（DROPPED / 条数 / 最大序号）全变大，不响
//     · M71 条数不一样，直接不比
//   于是「最后那几条被整段换掉」安安静静地过去了。
//   所以 M72 让锚多记「最后那一行是谁」：
//       ROW=<8 位小写十六进制>   ← 就是那一行的行尾 sha（sha256(行前缀)[:8]）
//   下次巡检**按序号认回来**，不看条数：
//     同一个序号还在，但行指纹不一样 → 那一行被换过
//     同一个序号不在了（还在看得见的窗口里）→ 那一行被删了
//   被滚出去的不算（滚是从头上滚，序号比窗口还老就说明它已经归档走远了）。
//
// 【M73：M71 看得宽但一改条数就闭眼，M72 睁着眼却只认最后那一行】
//   删掉中间三行、末尾再补四行：条数变了（M71 不比），最后一行没动（M72 不响），
//   序号还接得上（M65 不管）—— 又安静地过去了。
//   所以 M73 让锚再记一段**按序号窗口的**东西：
//       WIN=<8hex 位图> <32hex 指纹>     窗口 = 序号落在 [K-31, K] 的那 32 个位置
//   位图第 i 位 = 「第 K-31+i 行当时在不在」，指纹 = 那些行按序号滚出来的摘要。
//   K 是那一趟锚自己记下的最大序号，**这个窗口不跟着账往前走**，
//   所以追加进来的新行不会把窗口撑走，下一趟比的就是同一批序号。
//   两件事分开说：位图不一样 → 该在的不在 / 不该在的冒出来；位图一样而指纹不一样
//   → 序号一个不多一个不少，内容被换了。条数怎么变都比 —— 它对齐的是「序号」。
//   窗口里整段已经被滚出去（keep 太小）→ 位图对不上 → 只说「对不上」，不定案。
//
// 【M74：窗口只有 32 个位置，比它老的行谁也管不着】
//   账跑到 42 条，窗口是 11～42。删掉第 5 条（窗口外）、末尾补 43、44：
//     条数变多（M71 不比）、末尾没动（M72 不响）、窗口那 32 条没碰（M73 不响）
//   → 巡检退 0。比 M73 更狠：老行随便改。
//   所以 M74 按**序号分桶**（一桶 32 条），桶一满就固化：
//       BUCKET=<到第几桶> <32hex 桶链摘要>
//   桶 b 装序号 (b-1)*32+1 … b*32；桶链摘要 = 各桶摘要按顺序再滚一遍。
//   下一趟重算前 N 桶：
//     摘要不一样            → 老行被换过（kBucketChanged）
//     中间某桶不满、新的都满 → 老行被删了（kBucketSet）
//     只缺最底下几桶        → 被 keep 滚出去了，不比，不冤枉
// ============================================================================

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sstream>
#include <string>
#include <vector>

#include "ActivationAuth.h"
#include "RunStamp.h"

namespace doip {
namespace runanchor {

inline constexpr const char *kHeader    = "DOIPANCHOR 7";   // M76 写的版本
inline constexpr const char *kHeaderV6  = "DOIPANCHOR 6";   // M75 写的，还能读
inline constexpr const char *kHeaderV5  = "DOIPANCHOR 5";   // M74 写的，还能读
inline constexpr const char *kHeaderV4  = "DOIPANCHOR 4";   // M73 写的，还能读
inline constexpr const char *kHeaderV3  = "DOIPANCHOR 3";   // M72 写的，还能读
inline constexpr const char *kHeaderV2  = "DOIPANCHOR 2";   // M71 写的，还能读
inline constexpr const char *kHeaderV1  = "DOIPANCHOR 1";   // M70 写的，还能读
inline constexpr std::uint32_t kWindow  = 32;               // M73：按序号窗口比多少条
inline constexpr std::uint32_t kBucket  = 32;               // M74：一桶装多少条（与窗口同宽）
inline constexpr const char *kMacTag    = " MAC=";
inline constexpr const char *kDomain    = "doip-anchor|v1|";
inline constexpr const char *kChainSeed = "doip-chain|v1|";  // 链指纹的域分离前缀

struct Line
{
    std::uint32_t seq          = 0;
    std::uint64_t sec          = 0;      // 这一趟的开机秒（与历史里那条同一个数）
    std::uint64_t wall         = 0;      // 墙钟；0 = 记的时候还没有墙钟
    bool          droppedKnown = false;  // 头行没记 DROPPED 时写 ?
    std::uint64_t dropped      = 0;
    std::uint64_t rows         = 0;      // 链上 R 行总数（主 + 归档）
    std::uint32_t maxSeq       = 0;      // 账里最大的序号
    bool          chainKnown   = false;  // M71：这一行有没有记链指纹（v1 锚没有）
    std::string   chain;                 // 32 位十六进制：整条链按顺序滚出来的
    bool          rowKnown     = false;  // M72：这一行有没有记「最后那一行是谁」
    std::string   row;                   // 8 位小写十六进制：那条行的行尾 sha
    bool          winKnown     = false;  // M73：这一行有没有记「序号窗口」
    std::uint32_t winBits      = 0;      // 窗口里哪些序号当时在（第 i 位 = 第 K-31+i 行）
    std::string   winSha;                // 那些行按序号滚出来的指纹（32 位十六进制）
    // M74：窗口管不到的老行，按序号分桶，桶满了就固化（记到第几桶 + 桶链摘要）
    bool          bucketKnown  = false;
    std::uint32_t bucketN      = 0;      // 已经完整的最后一桶（桶 b 装序号 (b-1)*32+1 … b*32）
    std::string   bucketSha;             // 桶 1..N 的摘要按顺序再滚一遍（32 位十六进制）
    // M75：锚自己的前一行是谁 —— 每行锚把「上一行整行的摘要」记下来，锚就连成一条链
    bool          prevKnown    = false;
    std::string   prev;                  // 16 位小写十六进制：上一整行（含它的 MAC）的 sha256 前 8 字节
    // M76：这份锚记的是「哪台机器记的那份账」—— 换台机器巡检，锚和账根本不该比
    bool          machineKnown = false;
    std::string   machine;               // 8 位小写十六进制（与历史行里的机器指纹同一个口径）
    std::string   mac;                   // 32 位十六进制
};

// 32 位位图 → 8 位小写十六进制（与解析那边一个字节都不许差）
inline std::string bitsHex (std::uint32_t bits)
{
    char buf[16];
    std::snprintf (buf, sizeof buf, "%08x", bits);
    return std::string (buf);
}

// 「前面那一整段」：签的就是它，逐字节。
inline std::string bodyOf (const Line &l)
{
    char buf[192];
    if (l.droppedKnown)
        std::snprintf (buf, sizeof buf, "A %06u %08llu %llu %llu %llu %08u", l.seq,
                       static_cast<unsigned long long> (l.sec), static_cast<unsigned long long> (l.wall),
                       static_cast<unsigned long long> (l.dropped),
                       static_cast<unsigned long long> (l.rows), l.maxSeq);
    else
        std::snprintf (buf, sizeof buf, "A %06u %08llu %llu ? %llu %08u", l.seq,
                       static_cast<unsigned long long> (l.sec), static_cast<unsigned long long> (l.wall),
                       static_cast<unsigned long long> (l.rows), l.maxSeq);
    std::string body (buf);
    if (l.chainKnown && !l.chain.empty ()) body += " " + l.chain;
    // 行指纹排在链指纹后面：只有链指纹在，位置才 unambiguous（v3 行两样都有）。
    if (l.chainKnown && l.rowKnown && !l.row.empty ()) body += " " + l.row;
    // M73：窗口（位图 + 指纹）排在最后，同样依附在链指纹之后。
    if (l.chainKnown && l.winKnown && !l.winSha.empty ())
        body += " " + bitsHex (l.winBits) + " " + l.winSha;
    // M74：桶（到第几桶 + 桶链摘要）排在最末，依附在窗口之后。
    if (l.chainKnown && l.winKnown && !l.winSha.empty () && l.bucketKnown && !l.bucketSha.empty ())
        body += " " + std::to_string (l.bucketN) + " " + l.bucketSha;
    // M75：前一行是谁（P=）压在最后 —— 它是「上一整行」的摘要，与这一行自己的内容无关。
    if (l.prevKnown && !l.prev.empty ()) body += " P=" + l.prev;
    // M76：机器指纹压在最后（P= 之后再一段），一样是「记下比较的前提」。
    if (l.machineKnown && !l.machine.empty ()) body += " M=" + l.machine;
    return body;
}

// M75：一行的摘要（16 位小写十六进制）。取整行原文，连它自己的 MAC 一起算 ——
// 这样「换掉一行」必然换掉下一行记着的前驱，链就断了。
inline std::string lineDigest (const std::string &rawLine)
{
    Sha256 h;
    h.update (rawLine.data (), rawLine.size ());
    return runstamp::hexOf (h.finish ()).substr (0, 16);
}

// M75：第一行的前驱 —— 不是随便一个常量，是域分离过的种子摘要。
inline std::string genesisPrev ()
{
    const char *seed = "doip-anchor|genesis|v1|";
    Sha256      h;
    h.update (seed, std::strlen (seed));
    return runstamp::hexOf (h.finish ()).substr (0, 16);
}

// 拆一行。返回 false = 这一行根本不是 A 行（调用方自己决定怎么算）。
// *why 只在「是 A 行但写坏了」时填。
inline bool parseLine (const std::string &lineIn, Line &out, std::string &why, bool &macShaped)
{
    std::string line = lineIn;
    while (!line.empty () && (line.back () == '\n' || line.back () == '\r' || line.back () == ' '))
        line.pop_back ();

    std::string body = line;
    macShaped        = false;
    const std::string tag = kMacTag;
    const std::size_t p   = line.rfind (tag);
    if (p != std::string::npos)
    {
        out.mac = line.substr (p + tag.size ());
        body    = line.substr (0, p);
        macShaped = (out.mac.size () == runstamp::kSigLen);
        for (char c : out.mac)
            if (!runstamp::isHex (c)) { macShaped = false; break; }
    }

    // A seq sec wall dropped rows maxSeq —— 六段
    std::vector<std::string> f;
    {
        std::size_t i = 0;
        while (i <= body.size ())
        {
            const std::size_t e = body.find (' ', i);
            if (e == std::string::npos) { f.push_back (body.substr (i)); break; }
            f.push_back (body.substr (i, e - i));
            i = e + 1;
        }
    }
    if (f.empty () || f[0] != "A") return false;
    // M75：末段是 P=（前驱）就先摘下来 —— 它压在最后，摘掉之后剩下的段数
    // 与 M74 及更早完全一样（小账没有桶，也可能只有 12 段：窗口 + P=）。
    // M76：末段是 M=（机器指纹）就先摘下来 —— 与 P= 一样压在最后（P= 之后）。
    if (f.size () > 7 && f.back ().rfind ("M=", 0) == 0)
    {
        const std::string mt = f.back ().substr (2);
        if (mt.size () != 8) { why = "机器指纹长度不对"; return true; }
        for (char c : mt)
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            {
                why = "机器指纹不是 8 位小写十六进制";
                return true;
            }
        out.machine      = mt;
        out.machineKnown = true;
        f.pop_back ();
    }
    if (f.size () > 7 && f.back ().rfind ("P=", 0) == 0)
    {
        const std::string pv = f.back ().substr (2);
        if (pv.size () != 16) { why = "前驱摘要长度不对"; return true; }
        for (char c : pv)
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            {
                why = "前驱摘要不是 16 位小写十六进制";
                return true;
            }
        out.prev      = pv;
        out.prevKnown = true;
        f.pop_back ();
    }
    // A + 六段 = M70；+链指纹 = M71；+最后一行 = M72；+窗口（位图、指纹）= M73；
    // +桶（到第几桶、桶链摘要）= M74。五个都收：升级当天不能等于「锚全坏了」。
    if (f.size () < 7 || f.size () > 13 || f.size () == 10 || f.size () == 12)
    {
        why = "A 行的段数不对（六到九段、十一段，或者十三段；末段可以带 P=）";
        return true;
    }

    auto num = [] (const std::string &s, std::uint64_t &v) {
        if (s.empty ()) return false;
        for (char c : s)
            if (c < '0' || c > '9') return false;
        v = std::strtoull (s.c_str (), nullptr, 10);
        return true;
    };
    std::uint64_t v = 0;
    if (!num (f[1], v)) { why = "序号不是数"; return true; }
    out.seq = static_cast<std::uint32_t> (v);
    if (!num (f[2], out.sec)) { why = "秒不是数"; return true; }
    if (!num (f[3], out.wall)) { why = "墙钟不是数"; return true; }
    if (f[4] == "?")
        out.droppedKnown = false;
    else
    {
        if (!num (f[4], out.dropped)) { why = "DROPPED 不是数"; return true; }
        out.droppedKnown = true;
    }
    if (!num (f[5], out.rows)) { why = "条数不是数"; return true; }
    if (!num (f[6], v)) { why = "最大序号不是数"; return true; }
    out.maxSeq = static_cast<std::uint32_t> (v);
    if (f.size () >= 8)
    {
        if (f[7].size () != runstamp::kSigLen) { why = "链指纹长度不对"; return true; }
        for (char c : f[7])
            if (!runstamp::isHex (c)) { why = "链指纹不是十六进制"; return true; }
        out.chain      = f[7];
        out.chainKnown = true;
    }
    if (f.size () >= 9)
    {
        // M72：最后那一行的行尾 sha —— 与历史行本身用的是同一种 8 位小写十六进制
        if (f[8].size () != 8) { why = "最后一行的指纹长度不对"; return true; }
        for (char c : f[8])
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            {
                why = "最后一行的指纹不是 8 位小写十六进制";
                return true;
            }
        out.row      = f[8];
        out.rowKnown = true;
    }
    if (f.size () >= 11)
    {
        // 位图：8 位十六进制 = 32 位，第 i 位 = 「第 K-31+i 行当时在不在」
        if (f[9].size () != 8) { why = "窗口位图长度不对"; return true; }
        std::uint32_t bits = 0;
        for (char c : f[9])
        {
            int v;
            if (c >= '0' && c <= '9')      v = c - '0';
            else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
            else { why = "窗口位图不是十六进制"; return true; }
            bits = (bits << 4) | static_cast<std::uint32_t> (v);
        }
        if (f[10].size () != runstamp::kSigLen) { why = "窗口指纹长度不对"; return true; }
        for (char c : f[10])
            if (!runstamp::isHex (c)) { why = "窗口指纹不是十六进制"; return true; }
        out.winBits  = bits;
        out.winSha   = f[10];
        out.winKnown = true;
    }
    if (f.size () == 13)
    {
        // M74：桶号（十进制）+ 桶链摘要（32 位十六进制）
        std::uint64_t bn = 0;
        if (!num (f[11], bn)) { why = "桶号不是数"; return true; }
        if (f[12].size () != runstamp::kSigLen) { why = "桶链摘要长度不对"; return true; }
        for (char c : f[12])
            if (!runstamp::isHex (c)) { why = "桶链摘要不是十六进制"; return true; }
        out.bucketN     = static_cast<std::uint32_t> (bn);
        out.bucketSha   = f[12];
        out.bucketKnown = true;
    }
    return true;
}

// M75：读整份锚，验「每一行记的 P= 是不是真等于上一整行的摘要」。
// 返回 0 = 连得上；否则返回第一条对不上的 A 行是第几条（从 1 数）。
// anyOld = 文件里还有不带 P= 的老行（M74 及更早写的），那一段无从验，不算断。
inline std::size_t checkAnchorLinks (const std::string &text, bool &anyOld)
{
    anyOld = false;
    std::istringstream in (text);
    std::string        line;
    std::size_t        idx      = 0;   // 第几条 A 行
    std::string        prevRaw;        // 上一整行的原文
    bool               firstSeen = false;
    while (std::getline (in, line))
    {
        if (!line.empty () && line.back () == '\r') line.pop_back ();
        if (line.empty ()) continue;
        if (!firstSeen)
        {
            firstSeen = true;
            if (line.rfind ("DOIPANCHOR ", 0) == 0) continue;   // 头行
        }
        if (line.rfind ("A ", 0) != 0) continue;
        ++idx;
        Line        l;
        std::string why;
        bool        macShaped = false;
        // 读不懂的 A 行不能悄悄跳过 —— 跳过就等于「这一行不存在」，
        // 那正好是「删掉一行」想要的效果。算断。
        if (!parseLine (line, l, why, macShaped) || !why.empty ()) return idx;
        if (!l.prevKnown)
        {
            anyOld = true;             // 老格式：没有前驱记录
            prevRaw = line;
            continue;
        }
        const std::string want = prevRaw.empty () ? genesisPrev () : lineDigest (prevRaw);
        if (l.prev != want) return idx;
        prevRaw = line;
    }
    return 0;
}

// M75：写下一行之前，它的 P= 该填什么 —— 文件里最后一条非空行就是「上一行」。
inline std::string prevForAppend (const std::string &text, bool fresh)
{
    if (fresh) return genesisPrev ();
    std::size_t end = text.size ();
    while (end > 0 && (text[end - 1] == '\n' || text[end - 1] == '\r' || text[end - 1] == ' ')) --end;
    if (end == 0) return genesisPrev ();
    std::size_t beg = text.rfind ('\n', end - 1);
    beg = (beg == std::string::npos) ? 0 : beg + 1;
    std::string last = text.substr (beg, end - beg);
    if (last.rfind ("DOIPANCHOR ", 0) == 0) return genesisPrev ();   // 只有头行，等于空文件
    return lineDigest (last);
}

// 把一串「数据行」按顺序滚成一个 32 位十六进制的指纹（M71）。
// 空链也有指纹（种子的摘要）—— 「空」和「没记」是两件事。
inline std::string chainDigest (const std::vector<std::string> &lines)
{
    Sha256 h;
    h.update (kChainSeed, std::strlen (kChainSeed));
    for (const std::string &ln : lines)
    {
        h.update (ln.data (), ln.size ());
        h.update ("\n", 1);
    }
    return runstamp::hexOf (h.finish ());
}

inline std::string macOf (const auth::Secret &key, const std::string &body)
{
    const std::string msg = std::string (kDomain) + body;
    const Sha256::Digest d =
        auth::hmacSha256 (key.data (), key.size (), msg.data (), msg.size ());
    return runstamp::hexOf (d);
}

inline std::string lineOf (const Line &l, const auth::Secret &key)
{
    const std::string body = bodyOf (l);
    return body + kMacTag + macOf (key, body) + "\n";
}

// ---- 读整份锚 ----
struct Watch
{
    std::size_t   lines       = 0;
    std::size_t   ver         = 0;      // 头行自己说的版本（1..7）—— 「这份锚是第几版的格式」
    std::size_t   badLines    = 0;      // 根本读不懂的行（半行）
    std::size_t   badMac      = 0;      // MAC 不对（有密钥时才可能非 0）
    std::size_t   gap         = 0;      // 缺号
    std::size_t   dup         = 0;      // 重号
    std::size_t   back        = 0;      // 回退
    bool          anyMac      = false;  // 有多少行真的带了 MAC
    std::uint64_t maxDropped  = 0;
    bool          droppedSeen = false;
    std::uint64_t maxRows     = 0;
    std::uint32_t maxSeq      = 0;
    std::uint32_t lastLineSeq = 0;      // 锚自己最后一行的序号（下一行接着往下编）
    std::uint64_t lastWall    = 0;
    // M71：最后一条**记了链指纹**的锚行。条数一起收着 —— 比指纹只在条数相同时才成立。
    bool          chainSeen   = false;
    std::string   chain;
    std::uint64_t chainRows   = 0;
    // M72：最后一条**记了「最后那一行是谁」**的锚行（连同它自己的序号 / 条数）
    bool          rowSeen     = false;
    std::uint32_t rowSeq      = 0;
    std::string   rowSha;
    // M73：最后一条**记了窗口（位图 + 指纹）**的锚行（窗口的 K 就是那一行的 maxSeq）
    bool          winSeen     = false;
    std::uint32_t winK        = 0;
    std::uint32_t winBits     = 0;
    std::string   winSha;
    // M74：最后一条**记了桶**的锚行（桶 1..bucketN 的摘要）
    bool          bucketSeen  = false;
    std::uint32_t bucketN     = 0;
    std::string   bucketSha;
    // M76：最后一条**记了机器指纹**的锚行 —— 它说的是「这份锚对着哪份账记的」
    bool          machineSeen = false;
    std::string   machine;
    std::string   why;
};

inline Watch watchOf (const std::string &text, const auth::Secret *key)
{
    Watch               w;
    std::vector<Line>   got;
    std::istringstream  in (text);
    std::string         line;
    bool                first = true;
    while (std::getline (in, line))
    {
        if (first)
        {
            first = false;
            if (line.rfind (kHeader, 0) == 0)   { w.ver = 7; continue; }
            if (line.rfind (kHeaderV6, 0) == 0) { w.ver = 6; continue; }   // M75 写的锚照样读
            if (line.rfind (kHeaderV5, 0) == 0) { w.ver = 5; continue; }   // M74 写的锚照样读
            if (line.rfind (kHeaderV4, 0) == 0) { w.ver = 4; continue; }   // M73 写的锚照样读
            if (line.rfind (kHeaderV3, 0) == 0) { w.ver = 3; continue; }   // M72 写的锚照样读
            if (line.rfind (kHeaderV2, 0) == 0) { w.ver = 2; continue; }   // M71 写的锚照样读
            if (line.rfind (kHeaderV1, 0) == 0) { w.ver = 1; continue; }   // M70 写的锚照样读
            if (line.empty ()) continue;
            w.why = "锚的头不是 " + std::string (kHeader) + "（也不是 " + kHeaderV6 + " / " +
                    kHeaderV5 + " / " +
                    kHeaderV4 + " / " + kHeaderV3 + " / " + kHeaderV2 + " / " + kHeaderV1 + "）";
            ++w.badLines;
            continue;
        }
        if (line.empty ()) continue;
        Line        l;
        std::string why;
        bool        macShaped = false;
        const bool  isA       = parseLine (line, l, why, macShaped);
        if (!isA) continue;                    // 别的行（比如将来的注释）不参与
        if (!why.empty ()) { ++w.badLines; continue; }
        if (macShaped)
        {
            w.anyMac = true;
            if (key != nullptr && !runstamp::equal (l.mac, macOf (*key, bodyOf (l))))
            {
                ++w.badMac;
                continue;                      // 算过的行不进统计
            }
        }
        else if (key != nullptr)
        {
            ++w.badMac;                        // 缺 MAC / 形状不对：有密钥时就是坏
            continue;
        }
        got.push_back (l);
    }

    // 序号三种病（M65 的扫描口径，这里只报不断案）
    for (std::size_t i = 0; i < got.size (); ++i)
    {
        if (i > 0 && got[i].seq == got[i - 1].seq) ++w.dup;
        if (i > 0 && got[i].seq < got[i - 1].seq) ++w.back;
        if (i > 0 && got[i].seq > got[i - 1].seq + 1) ++w.gap;
        if (got[i].droppedKnown)
        {
            w.droppedSeen = true;
            if (got[i].dropped > w.maxDropped) w.maxDropped = got[i].dropped;
        }
        if (got[i].rows > w.maxRows) w.maxRows = got[i].rows;
        if (got[i].maxSeq > w.maxSeq) w.maxSeq = got[i].maxSeq;
        if (got[i].wall > w.lastWall) w.lastWall = got[i].wall;
        if (got[i].chainKnown)                     // 取最后一条，不是最大值（指纹没有大小）
        {
            w.chainSeen = true;
            w.chain     = got[i].chain;
            w.chainRows = got[i].rows;
        }
        if (got[i].rowKnown)                       // 同上：取最后一条记过的
        {
            w.rowSeen = true;
            w.rowSeq  = got[i].maxSeq;             // 锚行里的 maxSeq 就是那一行的序号
            w.rowSha  = got[i].row;
        }
        if (got[i].winKnown)                       // 同上：取最后一条记过的
        {
            w.winSeen = true;
            w.winK    = got[i].maxSeq;             // 窗口以那一行的 maxSeq 为右端
            w.winBits = got[i].winBits;
            w.winSha  = got[i].winSha;
        }
        if (got[i].bucketKnown)                    // 同上：取最后一条记过的
        {
            w.bucketSeen = true;
            w.bucketN    = got[i].bucketN;
            w.bucketSha  = got[i].bucketSha;
        }
        if (got[i].machineKnown)                   // 同上：取最后一条记过的
        {
            w.machineSeen = true;
            w.machine     = got[i].machine;
        }
    }
    w.lines = got.size ();
    if (!got.empty ()) w.lastLineSeq = got.back ().seq;
    return w;
}

// ---- 判 ----
enum Code
{
    kAgree       = 0,   // 对得上（默认沉默）
    kDroppedLost = 1,   // 账里的 DROPPED 比锚见过的还小
    kRowsLost    = 2,   // 链上条数比锚见过的还少
    kSeqLost     = 3,   // 账里最大序号比锚见过的还小（行被删了）
    kTimeBack    = 4,   // 账里最后一条墙钟比锚记的还早（行被删了）
    kTampered    = 5,   // 锚自己的 MAC 不对
    kAnchorBroken = 6,  // 锚自己缺号 / 重号 / 回退
    kChainChanged = 7,  // M71：条数一样，链上内容却换了（删一行补一行 / 原地改）
    kRowChanged   = 8,  // M72：锚记过的那个序号还在，但那一行不是原来那一行了
    kRowGone      = 9,  // M72：锚记过的那个序号不见了（而它本来还在窗口里）
    kWindowChanged = 10, // M73：同一批序号还在、条数也一样，内容却换了
    kWindowSet     = 11, // M73：窗口里该在的不在、不该在的冒出来了
    kBucketChanged = 12, // M74：窗口之外的老行（已固化的桶）内容变了
    kBucketSet     = 13, // M74：桶里少了一条，而且少的不是最底下那几桶
    kAnchorLink    = 14, // M75：锚自己的链断了（中间那一行被删掉 / 换过）
    kAnchorForeign = 15  // M76：这份锚不是对着这份账记的（换台机器 / 拷错了），不比
};

// M72：调用方去账里「按序号认人」，结果放在这里。
// 只认序号，不看条数 —— 这正是 M71 比不了的那种情形。
struct RowProbe
{
    bool        inWindow = false;  // 这个序号还落在「看得见」的那一段里（不在就无从比）
    bool        found    = false;  // 找到了同序号的行
    std::string sha;               // 找到时：那一行的行尾 sha（8 位小写十六进制）
};

// M73：调用方按「锚记下的那个序号窗口」重算一遍，结果放在这里。
// 比两件事：窗口里**哪些序号在**（位图，条数怎么变都比），以及**那些行的内容**（指纹）。
struct WindowProbe
{
    std::uint32_t bits   = 0;  // 现在窗口里哪些序号在（直接与锚记的位图比）
    std::string   digest;      // 窗口里的行按序号滚出来的指纹（一条都没有就留空）
};

struct Verdict
{
    Code        code = kAgree;
    std::string why;
};

// M74：调用方按「锚记下的第几桶」把那些桶重算一遍，结果放在这里。
struct BucketProbe
{
    std::uint32_t done        = 0;  // 从第 1 桶起，连续完整的最后一桶
    std::uint32_t firstShort  = 0;  // 第一个「中间缺了行」的桶（0 = 没有）
    std::uint32_t firstMissing = 0; // 那一桶里第一个缺的序号（点名字用）
    std::uint32_t rolled      = 0;  // 最底下连续滚出去几桶（缺的全在最低那一段）
    std::string   digest;           // 桶 1..done 的摘要按顺序再滚一遍
};

inline Verdict audit (const Watch &w, bool nowDroppedKnown, std::uint64_t nowDropped,
                      std::uint64_t nowRows, std::uint32_t nowMaxSeq, std::uint64_t nowWall,
                      const std::string &nowChain = std::string (),
                      const RowProbe &probe = RowProbe (),
                      const WindowProbe &win = WindowProbe (),
                      const BucketProbe &buckets = BucketProbe (),
                      const std::string &nowMachine = std::string ())
{
    Verdict v;
    // M76：先问「这份锚是不是对着这份账记的」—— 不是的话，后面那些数一个都不该拿来判。
    // 换台机器巡检、把 A 的锚拷到 B，都会走到这里：不冤枉账，只说「这一趟没比」。
    if (w.machineSeen && !nowMachine.empty () && w.machine != nowMachine)
    {
        v.code = kAnchorForeign;
        v.why  = "锚上记的是 " + w.machine + " 记的那份账，这次读到的账是 " +
                 nowMachine + " 记的";
        return v;
    }
    if (w.badMac > 0)
    {
        v.code = kTampered;
        v.why  = std::to_string (w.badMac) + " 行锚被改过（MAC 对不上）";
        return v;
    }
    if (w.gap > 0 || w.back > 0 || w.dup > 0)
    {
        v.code = kAnchorBroken;
        v.why  = "锚自己的序号不对：缺号 " + std::to_string (w.gap) + " 处、重号 " +
                std::to_string (w.dup) + " 处、回退 " + std::to_string (w.back) + " 处";
        return v;
    }
    if (w.droppedSeen && nowDroppedKnown && w.maxDropped > nowDropped)
    {
        v.code = kDroppedLost;
        v.why  = "锚里记过 DROPPED=" + std::to_string (w.maxDropped) + "，这次只读到 " +
                std::to_string (nowDropped);
        return v;
    }
    if (w.maxSeq > nowMaxSeq)
    {
        v.code = kSeqLost;
        v.why  = "锚见过第 " + std::to_string (w.maxSeq) + " 次，账里最大只到 " +
                std::to_string (nowMaxSeq);
        return v;
    }
    if (w.maxRows > nowRows)
    {
        v.code = kRowsLost;
        v.why  = "锚见过链上 " + std::to_string (w.maxRows) + " 条，这次只有 " +
                std::to_string (nowRows);
        return v;
    }
    if (w.lastWall > 0 && nowWall > 0 && w.lastWall > nowWall)
    {
        v.code = kTimeBack;
        v.why  = "锚记的最后一次在 " + std::to_string (w.lastWall) + "，账里最后一条却更早";
        return v;
    }
    // M71：条数、序号、DROPPED 三个数都对得上，但内容换了 —— M70 到这里就沉默了。
    // 只在「条数一样」时比：追加和滚动都会让条数变，那是正常的事，比了就误报。
    if (w.chainSeen && !nowChain.empty () && w.chainRows == nowRows && w.chain != nowChain)
    {
        v.code = kChainChanged;
        v.why  = "条数还是 " + std::to_string (nowRows) + " 条，链上内容却和锚记的不一样（" +
                 w.chain.substr (0, 8) + " ≠ " + nowChain.substr (0, 8) + "）";
        return v;
    }
    // M72：条数变了就不比指纹 —— 但「锚记过的那一行还在不在」照样能问。
    // 只认序号：同序号的行被换成别的（哪怕条数还变多了），它就不是原来那条了。
    if (w.rowSeen && probe.inWindow)
    {
        if (probe.found && !w.rowSha.empty () && probe.sha != w.rowSha)
        {
            v.code = kRowChanged;
            v.why  = "锚记过第 " + std::to_string (w.rowSeq) + " 行是 " + w.rowSha +
                     "，账里这一行变成了 " + probe.sha;
            return v;
        }
        if (!probe.found)
        {
            v.code = kRowGone;
            v.why  = "锚记过第 " + std::to_string (w.rowSeq) + " 行，账里按序号已经找不到了";
            return v;
        }
    }
    // M73：按锚记下的那个序号窗口重算，比「同一批序号上的内容」——
    // 条数怎么变都比，这是 M71（条数一样才比）和 M72（只认最后一行）都够不着的那一段。
    if (w.winSeen)
    {
        const std::uint32_t lo = (w.winK + 1 > kWindow) ? (w.winK + 1 - kWindow) : 1;
        if (win.bits != w.winBits)
        {
            const std::uint32_t ext  = win.bits & ~w.winBits;
            const std::uint32_t miss = w.winBits & ~win.bits;
            if (ext != 0)
            {
                // 窗口里冒出一行锚没记过的 —— 序号被重排过，不是滚动
                std::uint32_t i = 0;
                while (((ext >> i) & 1u) == 0) ++i;
                v.code = kWindowSet;
                v.why  = "锚没记过第 " + std::to_string (lo + i) +
                         " 行，账里窗口内却冒出这一行";
                return v;
            }
            if (miss != 0 && win.bits != 0)
            {
                std::uint32_t low = 0;
                while (((win.bits >> low) & 1u) == 0) ++low;
                if ((miss >> low) != 0)
                {
                    // 缺的行不在最底下 —— 不是滚出去，是被删了
                    std::uint32_t i = low;
                    while (((miss >> i) & 1u) == 0) ++i;
                    v.code = kWindowSet;
                    v.why  = "锚记过第 " + std::to_string (lo + i) +
                             " 行在窗口里，账里却找不到了（比它新的都还在，不是滚出去的）";
                    return v;
                }
            }
            // 缺的全在「现在最老的那一行」下面 / 窗口整个滚没了：滚动，不比
            return v;
        }
        if (!w.winSha.empty () && !win.digest.empty () && win.digest != w.winSha)
        {
            v.code = kWindowChanged;
            v.why  = "第 " + std::to_string (lo) + "～" + std::to_string (w.winK) +
                     " 行这一窗口里，序号一个不多一个不少，内容却换了（" +
                     w.winSha.substr (0, 8) + " ≠ " + win.digest.substr (0, 8) + "）";
            return v;
        }
    }
    // M74：窗口之外的老行 —— 按「已经固化的桶」重算。
    // 桶一旦满了就不该再变；变了（或中间少了一条）就是有人回去动了老账。
    // 最底下几桶被 keep 滚出去了，只算「滚掉了」，不当成改动。
    if (w.bucketSeen && w.bucketN > 0 && !w.bucketSha.empty ())
    {
        if (buckets.firstShort != 0 && buckets.rolled == 0)
        {
            v.code = kBucketSet;
            v.why  = "第 " + std::to_string (buckets.firstMissing) +
                     " 条（在已经满了的第 " + std::to_string (buckets.firstShort) +
                     " 桶里）不见了，而比它新的行都还在";
            return v;
        }
        if (buckets.rolled == 0 && buckets.done >= w.bucketN && !buckets.digest.empty () &&
            buckets.digest != w.bucketSha)
        {
            v.code = kBucketChanged;
            v.why  = "前 " + std::to_string (w.bucketN) + " 桶（第 1～" +
                     std::to_string (w.bucketN * kBucket) +
                     " 行）早就满了，这次重算的摘要却不一样（" + w.bucketSha.substr (0, 8) +
                     " ≠ " + buckets.digest.substr (0, 8) + "）";
            return v;
        }
    }
    return v;
}

inline const char *codeWords (Code c)
{
    switch (c)
    {
    case kAgree:        return "对得上";
    case kDroppedLost:  return "账被改小了";
    case kRowsLost:     return "账里少了行";
    case kSeqLost:      return "账里少了行（序号退回去了）";
    case kTimeBack:     return "账里少了行（时间倒回去了）";
    case kTampered:     return "锚被改过";
    case kAnchorBroken: return "锚自己坏了";
    case kChainChanged: return "账里的行被换过";
    case kRowChanged:   return "锚记过的那一行被换过";
    case kRowGone:      return "锚记过的那一行不见了";
    case kWindowChanged: return "同一批序号上的内容被换过";
    case kWindowSet:     return "窗口里该在的行不见了（或者多出来了）";
    case kBucketChanged: return "窗口之外的老行被换过";
    case kBucketSet:     return "窗口之外的老行少了一条";
    case kAnchorLink:    return "锚自己断了（中间少了一行）";
    case kAnchorForeign: return "锚不是这份账的";
    }
    return "?";
}

}   // namespace runanchor
}   // namespace doip

cmake_minimum_required(VERSION 3.16)
project(doip_gw LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_compile_options(-Wall -Wextra -Wpedantic)

# M55：要取本机时区偏移，就得用 glibc 的 tm_gmtoff —— 它挂在 __USE_MISC 下面，
# 而 CXX_EXTENSIONS OFF（-std=c++17）会把 __USE_MISC 关掉。这个宏只决定「多暴露
# 哪些 POSIX 声明」，不改语言方言，所以不违背「严格按 C++17 编译」的初衷。
add_compile_definitions(_DEFAULT_SOURCE)

# CI 里把警告升级成错误（项目二沿用的做法：让"零警告"变成机器检查的结论）
option(DOIP_WERROR "把编译警告当错误（-Werror），CI 用" OFF)
if(DOIP_WERROR)
    add_compile_options(-Werror)
    # GCC 15 在 -O2 下会对 libstdc++ 里 std::vector<含 vector 成员的对象> 的扩容/析构
    # 报 -Wfree-nonheap-object，指向 new_allocator.h 的 delete（指针带非零偏移）。
    # 这是编译器的已知误报（PR 109879 一类），不是本仓库代码"对非堆指针 delete"——
    # 触发点全在标准库头里，我们自己没有裸 delete / free。
    # 所以只对 GCC >= 15 关这一条；其余警告仍然 -Werror，老版本编译器不受影响。
    if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND CMAKE_CXX_COMPILER_VERSION VERSION_GREATER_EQUAL 15)
        add_compile_options(-Wno-free-nonheap-object)
        message(STATUS "GCC ${CMAKE_CXX_COMPILER_VERSION}：关掉 -Wfree-nonheap-object（known false positive）")
    endif()
endif()

find_package(Threads REQUIRED)

# ---- M0：报文编解码库（纯逻辑，不碰 socket）----
add_library(doip-codec STATIC src/DoIpCodec.cpp)
target_include_directories(doip-codec PUBLIC include)

# ---- M1：发现层（应答逻辑 + UDP 服务器）----
add_library(doip-discovery STATIC src/DoIpDiscovery.cpp)
target_link_libraries(doip-discovery PUBLIC doip-codec)

# ---- M2：路由激活状态机（纯逻辑，每个连接一个实例）----
add_library(doip-routing STATIC src/DoIpRouting.cpp)
target_link_libraries(doip-routing PUBLIC doip-codec)

# ---- M2：TCP 13400 服务器（收字节、拼报文、心跳）----
add_library(doip-tcp STATIC src/DoIpTcpServer.cpp)
target_link_libraries(doip-tcp PUBLIC doip-routing doip-codec Threads::Threads)

# ---- M3：诊断报文通道（0x8001 校验 + 0x8002/0x8003 回执 + 下游接口）----
add_library(doip-diag STATIC src/DoIpDiagnostic.cpp)
target_link_libraries(doip-diag PUBLIC doip-codec)
target_link_libraries(doip-tcp PUBLIC doip-diag)

# ---- M4：ISO-TP（拆帧/重组纯逻辑 + SocketCAN 客户端 + 网关桥接）----
add_library(doip-isotp STATIC src/IsoTpStack.cpp src/IsoTpClient.cpp src/DoIpGateway.cpp)
target_link_libraries(doip-isotp PUBLIC doip-diag Threads::Threads)

# ---- M6：路由表（TA → CAN 收发 ID），纯逻辑 ----
# M7 起把 CanId 也挂在这里：宽度判断（11 位 / 29 位 + CAN_EFF_FLAG）是纯计算，
# 塞进 doip-route 而不是 doip-isotp，是因为自测不需要 socket 就能把它测完
add_library(doip-route STATIC src/RouteTable.cpp src/CanId.cpp)
target_include_directories(doip-route PUBLIC include)
target_link_libraries(doip-isotp PUBLIC doip-route)

# ---- M0 自测 ----
add_executable(codec-selftest tests/codec_selftest.cpp)
target_link_libraries(codec-selftest PRIVATE doip-codec)

# ---- M1 自测（用了 std::thread 起服务器，所以要 pthread）----
add_executable(discovery-selftest tests/discovery_selftest.cpp)
target_link_libraries(discovery-selftest PRIVATE doip-discovery Threads::Threads)

# ---- M2 自测（A 段纯逻辑 + B 段真 TCP）----
add_executable(routing-selftest tests/routing_selftest.cpp)
target_link_libraries(routing-selftest PRIVATE doip-tcp Threads::Threads)

# ---- M3 自测（A 段纯逻辑 + B 段真 TCP 全链路）----
add_executable(diagnostic-selftest tests/diagnostic_selftest.cpp)
target_link_libraries(diagnostic-selftest PRIVATE doip-tcp Threads::Threads)

# ---- M4 自测（纯逻辑：拆帧/重组/流控/往返，不需要 vcan0）----
add_executable(isotp-selftest tests/isotp_selftest.cpp)
target_link_libraries(isotp-selftest PRIVATE doip-isotp Threads::Threads)

# ---- M6 自测（路由表 + "目标地址不认识就拒" 的通道语义，纯逻辑）----
add_executable(route-selftest tests/route_selftest.cpp)
target_link_libraries(route-selftest PRIVATE doip-route doip-diag doip-codec)

# ---- M10 自测（排队与交卷台的纯逻辑：FIFO / 容量 / stop / 作废）----
add_executable(collector-selftest tests/collector_selftest.cpp)
target_include_directories(collector-selftest PRIVATE include)

add_executable(pool-selftest tests/pool_selftest.cpp)
target_link_libraries(pool-selftest PRIVATE doip-diag Threads::Threads)

# M12：流式交付的记账（纯逻辑，不链任何 socket 库）
add_executable(stream-selftest tests/stream_selftest.cpp)
target_include_directories(stream-selftest PRIVATE include)

# M13：实体级 tester 地址仲裁（纯逻辑：两张 map，不碰 socket）
add_executable(registry-selftest tests/registry_selftest.cpp)
target_include_directories(registry-selftest PRIVATE include)

# M14：实体状态 / 电源模式（纯逻辑：只做 7 字节编解码和两条请求的判据）
# 故意不链 doip-discovery：这一层就不该知道 socket 存在，自测也就不需要端口
add_executable(entity-selftest tests/entity_selftest.cpp)
target_link_libraries(entity-selftest PRIVATE doip-codec)
target_include_directories(entity-selftest PRIVATE include)

# M15：刷写状态机（纯逻辑：BSC 回绕、重发幂等、长度与顺序判据、CRC-32）
add_executable(flash-selftest tests/flash_selftest.cpp)
target_include_directories(flash-selftest PRIVATE include)

# M16：会话层（0x10 / 0x27 / 0x3E / S3）—— 时间当参数传，自测不用 sleep
add_executable(session-selftest tests/session_selftest.cpp)
target_include_directories(session-selftest PRIVATE include)

# M17：0x11 复位 × 会话状态机 × 镜像语义（硬复位清镜像、软复位留镜像）
add_executable(reset-selftest tests/reset_selftest.cpp)
target_include_directories(reset-selftest PRIVATE include)

# M18：SHA-256（标准向量）+ 刷写包清单/标签（结构错 vs 内容错）
add_executable(integrity-selftest tests/integrity_selftest.cpp)
target_include_directories(integrity-selftest PRIVATE include)

# M19：DID 表（0x22 读 / 0x2E 写）+ 刷写前置条件（电压/会话/解锁/下载中）
add_executable(preconditions-selftest tests/preconditions_selftest.cpp)
target_include_directories(preconditions-selftest PRIVATE include)

# M20：版本比较（数值不按字符串）+ 零件号/版本比对 + 凭证（一次一用）
add_executable(policy-selftest tests/policy_selftest.cpp)
target_include_directories(policy-selftest PRIVATE include)

# M22：钥匙表（装 / 退役 / 吊销 / 终态）+ 钥匙状态 × 清单结论
add_executable(keyring-selftest tests/keyring_selftest.cpp)
target_include_directories(keyring-selftest PRIVATE include)

# M23：钥匙表落盘（编码 / 往返 / 坏文件不猜 / 原子写）
add_executable(keyringstore-selftest tests/keyringstore_selftest.cpp)
target_include_directories(keyringstore-selftest PRIVATE include)

# M25：清单指纹 + 变更世代（规范串 / 指纹抓假一致 / 世代绕回 / v2 与 v1 兼容）
add_executable(keyringstamp-selftest tests/keyringstamp_selftest.cpp)
target_include_directories(keyringstamp-selftest PRIVATE include)

# M26：变更流水（环形记录 / 一行文本 / 与表联动的时序 / v3 落盘与自洽）
add_executable(keyringlog-selftest tests/keyringlog_selftest.cpp)
target_include_directories(keyringlog-selftest PRIVATE include)

# M27：激活凭据（HMAC 官方向量 / 与 sha256(secret||msg) 的区别 / token 绑 SA / 固定时间比较）
add_executable(activationauth-selftest tests/activationauth_selftest.cpp)
target_include_directories(activationauth-selftest PRIVATE include)

# M28：源地址位子（SA→槽位分配 / 29 位 ID 最低字节改写 / 11 位帧没有这一格）
add_executable(sourceslot-selftest tests/sourceslot_selftest.cpp)
target_include_directories(sourceslot-selftest PRIVATE include)

# M29：位子租约账（记账照实 / 判谁三态不猜 / 定长 36 与校验和自证）
add_executable(slotledger-selftest tests/slotledger_selftest.cpp)
target_include_directories(slotledger-selftest PRIVATE include)

# M30：按操作分权限（服务号 → 读/写/刷写三档 / 阶梯判定 / 默认档）
add_executable(oppermission-selftest tests/oppermission_selftest.cpp)
target_include_directories(oppermission-selftest PRIVATE include)

# M31：DID 白名单（0x22 读的"是什么"也分档 / 抬档 / 默认级别）
add_executable(didpolicy-selftest tests/didpolicy_selftest.cpp)
target_include_directories(didpolicy-selftest PRIVATE include)

# M33：越权账（聚合 / 上限 / 定长落盘带校验和 / 次数那一格是十进制）
add_executable(denyledger-selftest tests/denyledger_selftest.cpp)
target_include_directories(denyledger-selftest PRIVATE include)

# M34：多份越权账合并（跨份累加 / 每份分布 / 不套 32 组上限 / 按人按物求并集）
add_executable(denymerge-selftest tests/denymerge_selftest.cpp)
target_include_directories(denymerge-selftest PRIVATE include)

# M35：账的签名（DOIPDENY 2 / HMAC 前 16 字节 / 改一位重算 SUM 也验不过 / 三态）
add_executable(denysig-selftest tests/denysig_selftest.cpp)
target_include_directories(denysig-selftest PRIVATE include)

# M36：流式账（DOIPSTREAM 1 / 一条一行 / 序号连续 / 每行 MAC / 尾部半行只许最后一行）
add_executable(denystream-selftest tests/denystream_selftest.cpp)
target_include_directories(denystream-selftest PRIVATE include)

# M38：账的信封（E 行定长 116 / 总行数 / 末尾 MAC / 全文摘要 / 信封自带 MAC）
add_executable(denyenvelope-selftest tests/denyenvelope_selftest.cpp)
target_include_directories(denyenvelope-selftest PRIVATE include)

# M40：巡检结论（四态 + 退出码，纯逻辑）
add_executable(auditreport-selftest tests/auditreport_selftest.cpp)
target_include_directories(auditreport-selftest PRIVATE include)

# M41：巡检基线（便条：格式往返 + SUM 防手滑 + 只报变化）
add_executable(checkpointbaseline-selftest tests/checkpointbaseline_selftest.cpp)
target_include_directories(checkpointbaseline-selftest PRIVATE include)

# M42：这一趟要不要出声（沉默 / 摘要 / 全说，纯逻辑）
add_executable(watchdecision-selftest tests/watchdecision_selftest.cpp)
target_include_directories(watchdecision-selftest PRIVATE include)

# M43：车队清单与汇总（最脏的排第一，纯逻辑）
add_executable(fleetreport-selftest tests/fleetreport_selftest.cpp)
target_include_directories(fleetreport-selftest PRIVATE include)

# M44：车队便条（逐台比、新车、消失的车，纯逻辑）
add_executable(fleetbaseline-selftest tests/fleetbaseline_selftest.cpp)
target_include_directories(fleetbaseline-selftest PRIVATE include)

# M45：巡检历史（追加式流水 + 连续次数，纯逻辑）
add_executable(checkruns-selftest tests/checkruns_selftest.cpp)
target_include_directories(checkruns-selftest PRIVATE include)

# M46：时好时坏（抖动，纯逻辑）
add_executable(flapwatch-selftest tests/flapwatch_selftest.cpp)
target_include_directories(flapwatch-selftest PRIVATE include)

# M47：趋势条（纯逻辑）
add_executable(trendstrip-selftest tests/trendstrip_selftest.cpp)
target_include_directories(trendstrip-selftest PRIVATE include)

# M48：两份记录对得上吗（纯逻辑）
add_executable(recordsagree-selftest tests/recordsagree_selftest.cpp)
target_include_directories(recordsagree-selftest PRIVATE include)

# M49：变了才记（纯逻辑）
add_executable(runchange-selftest tests/runchange_selftest.cpp)
add_executable(timewords-selftest tests/timewords_selftest.cpp)
add_executable(restartmark-selftest tests/restartmark_selftest.cpp)
add_executable(segmenttime-selftest tests/segmenttime_selftest.cpp)
add_executable(wallclock-selftest tests/wallclock_selftest.cpp)
add_executable(clockjump-selftest tests/clockjump_selftest.cpp)
add_executable(localzone-selftest tests/localzone_selftest.cpp)
add_executable(headzone-selftest tests/headzone_selftest.cpp)
add_executable(zonearg-selftest tests/zonearg_selftest.cpp)
add_executable(zonedrift-selftest tests/zonedrift_selftest.cpp)
add_executable(machinetag-selftest tests/machinetag_selftest.cpp)
add_executable(runv3-selftest tests/runv3_selftest.cpp)
add_executable(runlock-selftest tests/runlock_selftest.cpp)
add_executable(recset-selftest tests/recset_selftest.cpp)
add_executable(rundup-selftest tests/rundup_selftest.cpp)
add_executable(runrotate-selftest tests/runrotate_selftest.cpp)
add_executable(runtotal-selftest tests/runtotal_selftest.cpp)
add_executable(runledger-selftest tests/runledger_selftest.cpp)
add_executable(runstamp-selftest tests/runstamp_selftest.cpp)
add_executable(runanchor-selftest tests/runanchor_selftest.cpp)
target_include_directories(clockjump-selftest PRIVATE include)
target_include_directories(localzone-selftest PRIVATE include)
target_include_directories(headzone-selftest PRIVATE include)
target_include_directories(zonearg-selftest PRIVATE include)
target_include_directories(zonedrift-selftest PRIVATE include)
target_include_directories(machinetag-selftest PRIVATE include)
target_include_directories(runv3-selftest PRIVATE include)
target_include_directories(runlock-selftest PRIVATE include)
target_include_directories(recset-selftest PRIVATE include)
target_include_directories(rundup-selftest PRIVATE include)
target_include_directories(runrotate-selftest PRIVATE include)
target_include_directories(runtotal-selftest PRIVATE include)
target_include_directories(runledger-selftest PRIVATE include)
target_include_directories(runstamp-selftest PRIVATE include)
target_include_directories(runanchor-selftest PRIVATE include)
target_include_directories(wallclock-selftest PRIVATE include)
target_include_directories(segmenttime-selftest PRIVATE include)
target_include_directories(restartmark-selftest PRIVATE include)
target_include_directories(timewords-selftest PRIVATE include)
target_include_directories(runchange-selftest PRIVATE include)

# ---- 工具 ----
add_executable(doip-dump tools/doip_dump.cpp)
target_link_libraries(doip-dump PRIVATE doip-codec)

# M29：对账工具（ECU 流水 + 网关位子账 → 谁）
add_executable(doip-audit tools/doip_audit.cpp)
target_include_directories(doip-audit PRIVATE include)

# M33：越权账查询工具（读一份 DOIPDENY，回答"谁在试探什么、多少次"）
add_executable(doip-deny tools/doip_deny.cpp)
target_include_directories(doip-deny PRIVATE include)

# M40：一次巡检、一个结论（把越权账 / 流式账 / 信封按层摆好再汇总）
add_executable(doip-checkup tools/doip_checkup.cpp)
target_include_directories(doip-checkup PRIVATE include)

add_executable(doip-discover tools/doip_discover.cpp)
target_link_libraries(doip-discover PRIVATE doip-discovery Threads::Threads)

add_executable(doip-serve tools/doip_serve.cpp)
target_link_libraries(doip-serve PRIVATE doip-tcp Threads::Threads)

add_executable(doip-client tools/doip_client.cpp)
target_link_libraries(doip-client PRIVATE doip-routing doip-diag Threads::Threads)

add_executable(doip-gateway tools/doip_gateway.cpp)
# doip-discovery：M5 起网关也要回答 UDP 车辆发现（真实实体发现和激活是同一个端口号）
# doip-route：M6 的路由表（经 doip-isotp 传递进来）
target_link_libraries(doip-gateway PRIVATE doip-tcp doip-isotp doip-discovery doip-route Threads::Threads)

# ---- M6：第二台 ECU（真 SocketCAN 节点，用来验证路由打到不同地址）----
add_executable(stub-ecu tools/stub_ecu.cpp)
target_link_libraries(stub-ecu PRIVATE doip-isotp Threads::Threads)
target_include_directories(stub-ecu PRIVATE include)   # M15：FlashTarget.h

# ---------------------------------------------------------------------------
# 测试注册：ctest 一条命令跑全部
# ---------------------------------------------------------------------------
enable_testing()
add_test(NAME doip-codec     COMMAND codec-selftest)
add_test(NAME doip-discovery COMMAND discovery-selftest)
add_test(NAME doip-routing   COMMAND routing-selftest)
add_test(NAME doip-diagnostic COMMAND diagnostic-selftest)
add_test(NAME doip-isotp     COMMAND isotp-selftest)
add_test(NAME doip-route     COMMAND route-selftest)
add_test(NAME doip-pool      COMMAND pool-selftest)
add_test(NAME doip-collector COMMAND collector-selftest)
add_test(NAME doip-stream    COMMAND stream-selftest)
add_test(NAME doip-registry  COMMAND registry-selftest)
add_test(NAME doip-entity    COMMAND entity-selftest)
add_test(NAME doip-flash     COMMAND flash-selftest)
add_test(NAME doip-session   COMMAND session-selftest)
add_test(NAME doip-reset     COMMAND reset-selftest)
add_test(NAME doip-integrity COMMAND integrity-selftest)
add_test(NAME doip-precheck COMMAND preconditions-selftest)
add_test(NAME doip-policy COMMAND policy-selftest)
add_test(NAME doip-keyring COMMAND keyring-selftest)
add_test(NAME doip-keyringstore COMMAND keyringstore-selftest)
add_test(NAME doip-keyringstamp  COMMAND keyringstamp-selftest)
add_test(NAME doip-keyringlog    COMMAND keyringlog-selftest)
add_test(NAME doip-activationauth COMMAND activationauth-selftest)
add_test(NAME doip-sourceslot COMMAND sourceslot-selftest)
add_test(NAME doip-slotledger COMMAND slotledger-selftest)
add_test(NAME doip-oppermission COMMAND oppermission-selftest)
add_test(NAME doip-didpolicy COMMAND didpolicy-selftest)
add_test(NAME doip-denyledger COMMAND denyledger-selftest)
add_test(NAME doip-denymerge  COMMAND denymerge-selftest)
add_test(NAME doip-denysig    COMMAND denysig-selftest)
add_test(NAME doip-denystream  COMMAND denystream-selftest)
add_test(NAME doip-denyenvelope COMMAND denyenvelope-selftest)
add_test(NAME doip-auditreport COMMAND auditreport-selftest)
add_test(NAME doip-checkpoint COMMAND checkpointbaseline-selftest)
add_test(NAME doip-watch COMMAND watchdecision-selftest)
add_test(NAME doip-fleet COMMAND fleetreport-selftest)
add_test(NAME doip-fleetbase COMMAND fleetbaseline-selftest)
add_test(NAME doip-runs COMMAND checkruns-selftest)
add_test(NAME doip-flap COMMAND flapwatch-selftest)
add_test(NAME doip-trend COMMAND trendstrip-selftest)
add_test(NAME doip-records COMMAND recordsagree-selftest)
add_test(NAME doip-change COMMAND runchange-selftest)
add_test(NAME doip-time COMMAND timewords-selftest)
add_test(NAME doip-restart COMMAND restartmark-selftest)
add_test(NAME doip-segtime COMMAND segmenttime-selftest)
add_test(NAME doip-wall COMMAND wallclock-selftest)
add_test(NAME doip-clockjump COMMAND clockjump-selftest)
add_test(NAME doip-localzone COMMAND localzone-selftest)
add_test(NAME doip-headzone COMMAND headzone-selftest)
add_test(NAME doip-zonearg COMMAND zonearg-selftest)
add_test(NAME doip-zonedrift COMMAND zonedrift-selftest)
add_test(NAME doip-machinetag COMMAND machinetag-selftest)
add_test(NAME doip-runv3 COMMAND runv3-selftest)
add_test(NAME doip-runlock COMMAND runlock-selftest)
add_test(NAME doip-recset COMMAND recset-selftest)
add_test(NAME doip-rundup COMMAND rundup-selftest)
add_test(NAME doip-runrotate COMMAND runrotate-selftest)
add_test(NAME doip-runtotal COMMAND runtotal-selftest)
add_test(NAME doip-ledger COMMAND runledger-selftest)
add_test(NAME doip-stamp COMMAND runstamp-selftest)
add_test(NAME doip-anchor COMMAND runanchor-selftest)
set_tests_properties(doip-codec doip-discovery doip-routing doip-diagnostic doip-isotp doip-route doip-pool doip-collector doip-stream doip-registry doip-entity doip-flash doip-session doip-reset doip-integrity doip-precheck doip-policy doip-keyring doip-keyringstore doip-keyringstamp doip-keyringlog doip-activationauth doip-sourceslot doip-slotledger doip-oppermission doip-didpolicy doip-denyledger doip-denymerge doip-denysig doip-denystream doip-denyenvelope doip-auditreport doip-checkpoint doip-watch doip-fleet doip-fleetbase doip-runs doip-flap doip-trend doip-records doip-change doip-time doip-restart doip-segtime doip-wall doip-clockjump doip-localzone doip-headzone doip-zonearg doip-zonedrift doip-machinetag doip-runv3 doip-runlock doip-recset doip-rundup doip-runrotate doip-runtotal doip-ledger doip-stamp doip-anchor PROPERTIES LABELS unit)

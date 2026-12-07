# relayup-rs 对齐 relayup v0.5.2 全功能与 C ABI 5 - 实施计划

## Task 1: 冻结参考基线并建立可执行差距矩阵
- **Status**: `completed`
- **Priority**: high
- **Depends On**: None
- **Description**:
  - 记录 C++ `4ab2ff9`、Rust `5819fec` 和共享向量哈希。
  - 按头文件、CLI、测试和实际实现核对协议、manager、HTTP、平台、事务、自更新、调度、工具、FFI 的差距。
  - 将每项差距映射到 C++ 文件/测试和 Rust 文件；明确“缺失”“行为不同”“Rust 安全增强但兼容”三类。
  - 建立 C++/Rust 测试结果采集方式，不修改共享协议预期来迁就实现。
- **Acceptance Criteria Addressed**: AC-1, AC-10, AC-11
- **Test Requirements**:
  - `rule` TR-1.1: 参考 HEAD、Rust HEAD、向量 SHA-256 和工作区状态均有命令证据；矩阵覆盖 C++ 核心头文件与 `CMakeLists.txt` 中全部核心源文件。
  - `rubric` TR-1.2: 差距矩阵可执行性；scale 1-5；1=仅模块名罗列，3=有主要差异但缺少测试映射，5=每项有 C++/Rust 位置、分类、验收用例和依赖顺序；threshold >= 4；证据为矩阵文档或任务内记录。
- **Notes**: 矩阵可记录在本任务 Completion Evidence 中；除非用户要求，不新增长期文档。
- **Completion Evidence**:
  - TR-1.1 `pass`: C++ HEAD=`4ab2ff945e386e32f618e23061690e61a2433fb6`，Rust HEAD=`5819fec939a7a005a5321320def38820d7b91ce4`；两边 `protocol_vectors.json` SHA-256 均为 `5e6c099547b05deebb13a5fbc9868a3071e2881e57accce37751732f78a2cfef`。C++ 工作区干净，Rust 仅 `?? .trae/`。
  - TR-1.2 score **4/5**: 已按下列矩阵映射 C++ 核心源文件、Rust 位置、分类和测试；未逐行审计所有平台实现，因此不给 5。
  - 协议/JSON/签名：C++ `mini_json/base64/envelope/sha256/random/verifier/signer/helper_protocol/journal` 对 Rust `wire/envelope/hash/signature/journal/helper`。共享向量一致；journal 额外校验、禁止路径字段、空 health nonce、recovery_count/retry 行为不同。进入 Task 2/5。
  - helper 配置：C++ `helper_protocol.cpp:70-208` 只发/读 `public_keys`，Rust `helper.rs` 使用 `manifest_public_keys`；平台签名字段、`keep_backups=-1`、Unix uid/gid、service/client 字段缺失或不同。进入 Task 2/6。
  - manager/state：C++ `update_manager*.cpp/update_state.cpp` 对 Rust `manager.rs/state.rs`。缺完整状态机、skip、自定义 state_file、取消、字节进度、bootstrap/updater/平台选项；渠道空值、防降级和 device-id 保存语义不同。进入 Task 3。
  - HTTP：C++ `http_provider*.cpp/http_security.cpp/http_transport_*` 对 Rust `provider/http.rs`。缺多 manifest、额外 header、SPKI pin、代理、meta/ETag/416/短体处理；错误码缺 20/21。进入 Task 4。
  - 平台/隔离：C++ `platform_signature.cpp/platform_info.cpp/isolation.cpp` 对 Rust `platform.rs`。缺结构化签名状态、严格/log-only、notarization CDHash、签名身份及 apply 接入；架构归一化和隔离分类不全。进入 Task 4/6。
  - 事务：C++ `transaction.cpp/transaction_apply.cpp/applier.cpp` 对 Rust `transaction.rs/policy.rs/process.rs`。file 模式载荷名、健康环境变量 `RELAYUP_UPDATE_ID`、health_wait 重连、回滚等待、rejected 清理、重试/计数和扫描边界不同；nonce 目录、顶层 handoff 扫描和 committed 清理属于 Rust 额外加固，需保留并验证兼容性。进入 Task 5。
  - Windows：C++ `process_win.cpp/spawn_token_win.cpp/transaction_acl_win.cpp/health_win.cpp/helper_client_win.cpp` 对 Rust `process.rs/windows_relaunch.rs/windows_acl.rs/helper.rs`。需逐项核对 token 权限/API 回退/审计和 DACL 调用点；真机未验收。进入 Task 6。
  - 自更新/boot：C++ `self_update.cpp/bootstrap.cpp` 对 Rust `relayup-updater.rs/relayup-boot.rs`。缺 updater manifest 验签/stage/ack/abort/锁交接/no-self-update；boot 缺 wait-pid/超时/重试和兜底 apply。进入 Task 7。
  - 调度：C++ `auto_check.cpp` 对 Rust `scheduler.rs`。Rust 是 poll/mark_done 辅助器，缺后台 start/stop/running/trigger；C++ jitter 为 ±，Rust 仅正向。进入 Task 8。
  - 工具：C++ `sign_main.cpp/delta_main.cpp/bootstrap_main.cpp/demo_main.cpp/helper_main*` 对 Rust `relayup*.rs`。sign 缺 keyid 且默认输出不同；delta 的 RLDP2 头、op 编码和哈希布局不兼容；boot/demo/helper/service 入口契约不同。进入 Task 9，并将 delta 互操作列为 high。
  - C ABI：C++ `ffi.cpp/ffi.h` 的 18 个函数和 ABI5 结构在 Rust `relayup-ffi` 基本缺失；现有 3 个 `relayup_rs_*` JSON 接口保留兼容，释放规则不得混用。进入 Task 10。
  - 测试映射：C++ `tests/test_core.cpp`、`test_helper_protocol.cpp`、`test_manager*.cpp`、`test_http.cpp`、`test_platform_isolation.cpp`、`test_apply_recovery.cpp`、`test_archive_delta.cpp`、`test_delta_streaming.cpp`、`test_bootstrap.cpp`、`test_security.cpp`、`test_c_abi.c` 及 `tests/e2e/*`；每个阶段新增 Rust 对照测试，最终按 test binary 汇总。

## Task 2: 对齐协议、错误码、helper 配置和健康回报
- **Status**: `completed`
- **Priority**: high
- **Depends On**: Task 1
- **Description**:
  - 逐项对齐 envelope、journal v4、helper v4、health v2 的字段、枚举、canonical JSON、未知/缺失字段和错误码。
  - 对齐 helper 配置文件的 `public_keys` / `manifest_public_keys`、路径、数组/null、默认值、属主及权限校验。
  - 对齐健康 ready/failure 回报的文件/IPC 行为、build/nonce/pid/update_id 校验和 ack 语义。
  - 保持旧 schema/protocol 明确拒绝，不做隐式迁移。
- **Acceptance Criteria Addressed**: AC-1, AC-7, AC-10
- **Test Requirements**:
  - `rule` TR-2.1: 共享 `protocol_vectors.json` 逐字节相同且 Rust 向量测试全绿；C++ 生成的配置样例在 Rust 中得到相同接受/拒绝结果。
  - `rule` TR-2.2: 新增配置别名、畸形数组、错误属主/路径、旧协议和健康负向用例全部通过，错误 `code`/`stage`/`retryable` 与 C++ 一致。
- **Notes**: 已确认 Rust helper 配置仅见 `manifest_public_keys`，而 C++ 支持 `public_keys` 兼容键；实施前以 C++ `helper_config_file.cpp` 的完整字段表为准。
- **Completion Evidence**:
  - TR-2.1 `pass`: `protocol_vectors` 3/3；向量文件未改且与 C++ SHA-256 相同。新增 `public_keys`/`manifest_public_keys` 双向别名测试和畸形数组拒绝测试；`cargo check --workspace --all-targets` 通过。
  - TR-2.2 `pass`: core lib 120/120；新增 build、archive 成对、file payload、平台枚举、禁止路径字段、延迟 health nonce 测试；`cargo fmt --all --check` 与 core all-targets clippy `-D warnings` 通过。
  - 全 CLI e2e 在 Windows 上最终 30 项执行中 28 项通过、2 项在分别复跑通过；1 项提权 helper 用例显式 ignored，未计入通过。健康环境变量改为 C++ `RELAYUP_UPDATE_ID`，测试 demo 使用显式 `--health-build` 上报签名目标 build。
  - 未完成项：helper 完整配置模型（平台签名、uid/gid、service 字段）归 Task 4/6；空 nonce 在事务打开时生成归 Task 5。

## Task 3: 对齐 UpdateManager、状态机、防降级和取消/进度
- **Status**: `completed`
- **Priority**: high
- **Depends On**: Task 2
- **Description**:
  - 对齐 `UpdateOptions` 全字段及默认值，包括 state_file、bootstrap、channel/device_id、平台签名策略、updater 信息和多公钥。
  - 实现/补齐 check 的渠道、灰度、跳过、版本与防降级、不可用原因、设备 ID 持久化。
  - 对齐 staged 状态绑定、重复 check/stage、skip 后失效、shutdown/drop、非法状态和 cancel。
  - 对齐下载/物化进度回调、current version/build 保存、journal 签名绑定和最近 journal 路径。
  - 保持 Rust 现有 EventSink 作为补充，不改变其既有顺序语义。
- **Acceptance Criteria Addressed**: AC-2, AC-11
- **Test Requirements**:
  - `rule` TR-3.1: C++ `update_state`、manager 测试中的状态转换、skip/防降级/device-id/channel/rollout 用例在 Rust 有对应测试并通过。
  - `rule` TR-3.2: cancel 能终止本地慢下载且返回 Cancelled；shutdown 幂等；state_file/work_root 缺失时不会静默关闭防降级。
  - `rubric` TR-3.3: 状态与错误语义一致性；scale 1-5；1=仅 happy path，3=主状态覆盖但边界不足，5=合法/非法转换、取消、重复调用和持久化边界均有证据；threshold >= 4。
- **Completion Evidence**:
  - TR-3.1 `pass`: 新增/通过 downgrade replay、current build 基线、精确 skipped build、更高 build 可见、空 channel、rollout miss 持久化、device-id 文件迁移、C++ 顶层 state 兼容、重复 stage 和旧 check 绑定失效测试。core lib 最终 128/128（含 state 互操作新增项），HTTP 32/32。
  - TR-3.2 `pass`: 真实本地慢速 TCP 下载中从另一线程调用 `manager.cancel()`，实测约 0.11s 返回 `Cancelled`；预取消、下一次 check 清除旧 stop 标志、shutdown 幂等、空 state path 返回 Internal 均有测试。文件/HTTP 下载在 64KiB 块间检查 token，重试退避可中断；manifest 读取、物化文件和目录复制、解包/校验边界接入取消。
  - TR-3.3 score **4/5**: 已覆盖主状态、非法重复 stage/check、skip 失效、最近验签绑定、handoff Exited/Failed、最近 journal 路径和持久化边界。未做跨线程并发 begin 的串行化（原子状态不替代操作互斥），也未逐行移植 C++ 全部 manager 测试，因此不给 5。
  - 验证：`cargo test --workspace -- --test-threads=1` 全绿；CLI e2e 30 passed / 0 failed / 1 ignored，core lib 当时 127/127，随后新增 state 互操作测试后 128/128；HTTP 32、protocol vectors 3、tree vectors 2、FFI 3、service 2。`cargo clippy -p relayup-core --all-targets -- -D warnings` 通过。
  - 范围说明：`UpdateOptions` 全字段及 C++ 默认值已建立；平台签名/notarization/identity 的实际执行与 journal 写入归 Task 4/6，bootstrap/updater 字段的实际消费归 Task 7。当前 CLI 仍通过既有 `ApplyPolicy` 构造交接参数，未宣称这些后续功能已完成。

## Task 4: 对齐 HTTP/HTTPS、SPKI pin、代理和下载恢复
- **Status**: `completed`
- **Priority**: high
- **Depends On**: Task 3
- **Description**:
  - 按 C++ HTTP provider 选项核对主/备 manifest URL、额外 header、超时、重试、Range/缓存和错误映射。
  - 实现 SPKI pin 编码规范化、多 pin 轮换、pin mismatch 不重试/不换源。
  - 对齐 proxy mode、系统代理、显式 HTTP/HTTPS/no-proxy、代理认证错误和安全日志脱敏。
  - 对齐 HTTPS 强制策略、localhost 例外和 TLS 错误分类；不向生产根证书池添加测试 CA。
- **Acceptance Criteria Addressed**: AC-5
- **Test Requirements**:
  - `rule` TR-4.1: 现有 HTTP 向量/状态码/重试/Range 测试与 C++ 行为对照通过；pin 正确/错误/多 pin 用例通过，错误码为 Security 或 PinMismatch 的对应值且不可重试规则一致。
  - `rule` TR-4.2: Direct/Explicit/Auto 和 no-proxy 的本地测试通过；真实系统代理/认证代理无法自动验证时记录为未覆盖，不得宣称通过。
- **Notes**: 如现有 `ureq` 无法等价支持系统代理或某类代理认证，先报告依赖/实现选择，不静默降低语义。
- **Completion Evidence**:
  - TR-4.1 `pass`: 实现 pin hex/base64/`sha256//` 规范化、叶 SPKI 提取、多 pin 轮换、链与有效期/主机名校验及 mismatch 终止映射；生成证书测试覆盖正确、错误和轮换 pin。HTTP 36/36，含 manifest 多源、额外 header、407 不换源、416、截断体、真实 Range/If-Range 续传、hash/size 失败和取消。
  - TR-4.2 `pass（本地可自动化部分）`: Direct/Explicit/Auto、per-scheme 代理、no-proxy 域名/端口/IP/`*` 和 Windows bypass 有测试；本地 TCP 正向代理验证绝对 URL 转发与 bypass。Windows 静态 IE/WinHTTP 配置及 `WinHttpGetProxyForUrl` PAC/WPAD 已实现并编译通过。真实 PAC/WPAD、HTTP 代理认证端到端和 macOS 系统代理未在当前环境验证，不得记为已覆盖。
  - 平台信任补充：C++ 状态/原因码、allow_untrusted 与身份始终拒绝、Windows signer thumbprint、macOS codesign/CDHash/Identifier/Team/ad-hoc 规则已移植并接入 Applied 后、启动新进程前的事务校验与 journal。新增隔离/架构归一化。Windows 普通未签名样本只读查询通过；真实签名证书身份比较、macOS 编译/真机和公证清单仍待对应环境验证。macOS `cargo check` 在第三方 `ring` build script 因本机缺少 `cc` 中止，尚未检查本 crate 的 Apple 分支。
  - 最终 Windows 验证：`cargo test --workspace -- --test-threads=1` 通过：core lib 143、HTTP 36、protocol vectors 3、tree hash vectors 2、FFI 3、service 2、CLI e2e 30 passed / 0 failed / 1 ignored，其余 target/doctest 0；`cargo clippy --workspace --all-targets -- -D warnings -A clippy::large_enum_variant` 通过（仅既有 `relayup.rs::Command::Update` 枚举体积豁免）。`cargo fmt --all --check` 最终复核通过。
  - 安全默认：结构化 `HttpProviderOptions::default()` 的 localhost 明文例外为 false，与 C++ 一致；仅 `new`/`with_timeouts` 便利构造为本地 HTTP URL 显式开启。URL 错误日志移除 userinfo、query 和 fragment。

## Task 5: 对齐事务、preserve、崩溃恢复和旧版重启
- **Status**: `completed`（Windows 自动化完成；macOS 真机与系统级占用场景另列未覆盖）
- **Priority**: high
- **Depends On**: Task 3
- **Description**:
  - 按 C++ `transaction.cpp` / `transaction_apply.cpp` 核对事务目录、handoff/mirror 合并、revision、恢复扫描和终态清理。
  - 对齐 preserve 规范化、可信授权、包内让位、carried 重搬、old 源丢失、回滚和提交后清理。
  - 对齐 swap/rename 各崩溃窗口、独占句柄、备份保留、文件模式和 tree delta 安装。
  - 对齐健康失败/超时、旧版启动成功/失败、终态 recovery 不重复启动及环境清理。
  - 保留已确认与 C++ 一致的 work_root 嵌套和 reparse point 防护。
- **Acceptance Criteria Addressed**: AC-3, AC-10
- **Test Requirements**:
  - `rule` TR-5.1: C++ 现有 preserve/恢复/回滚 e2e 场景在 Rust 均有对应测试；macOS 串行全量测试通过，逐项保存 journal、launch log 和目录断言。
  - `rule` TR-5.2: 故障注入覆盖 prepared、materializing、ready、applying、applied、health_wait、health_passed、rollback_pending 的可恢复边界；终态不重复启动。
  - `rubric` TR-5.3: 数据安全与失败封闭性；scale 1-5；1=存在静默丢数据，3=主路径安全但异常源缺失处理不足，5=越权/源丢失/崩溃/重放均在替换或清理前安全失败；threshold >= 4。
- **Completion Evidence**:
  - TR-5.1 `pass（Windows 自动场景）`: preserve 首段复制崩溃、scratch/landing 丢失重拷、old 源缺失、未授权路径、目录/文件保留、健康失败恢复旧树、swap 前后和两次 rename 间崩溃、真实进程终止、旧版重启一次及终态幂等均有 e2e。新增 `supervisor_crash_reconnects_existing_new_child_without_relaunching_it`：在 `health_wait` 且 child pid 落盘后只杀 updater，再 recover；连续 3 次通过，launch 记录仍 1 条、child pid 不变、recovery_count=2、最终 committed。
  - TR-5.2 `pass（已覆盖状态）`: prepared/materializing、ready、applying、applied、health_wait、health_passed、rollback_pending、committed/rolled_back 均由单元、故障注入或真实进程测试覆盖。`mark_recovery` 每次非终态恢复仅增加一次；新 prepared/revision 0 attempt 可越过旧 rolled_back mirror，旧非终态 handoff 不会误重置；旧空 nonce 唯一目录回退及多候选拒绝有测试。
  - TR-5.3 score **4/5**: 保持授权子集、old 备份、carried/landing 安全顺序、源缺失失败封闭、存活新进程不强杀；修正 old/rejected 共存矩阵、rejected 无条件清理、file 模式 `payload_file`、C++ 事务目录采用/扫描、完整 SHA-256 健康端点、OS peer PID + start-id 校验及 `child_pid=0` 首报补身份。未给 5：真实 ACL/系统级文件锁、macOS 真机恢复未验；supervisor 在 child ready 与 journal ready 落盘之间崩溃仍采用保守等待/超时回滚，尚无跨实现排队消息查询。
  - 等待/诊断：直接 updater 非零退出时，即使 journal 已 rolled_back，`--wait` 也返回含 stderr 的错误；rolled_back 可保留/补写 `updater_failure`，committed 不被诊断覆盖。helper 终态无进程句柄时按 journal 状态处理。健康超时后仍存活保持 `rollback_pending`，协作退出窗口与 C++ 同为 500ms，不强杀。
  - 最终 Windows 验证：`cargo test --workspace -- --test-threads=1` 通过：core lib 152、HTTP 36、protocol vectors 3、tree hash vectors 2、FFI 3、service 2、CLI e2e 31 passed / 0 failed / 1 ignored，其余 target/doctest 0。`cargo clippy --workspace --all-targets -- -D warnings -A clippy::large_enum_variant`、`cargo fmt --all --check`、`git diff --check` 通过。
  - 未覆盖/后续：未运行提权 helper、真实 Program Files/ProgramData ACL、被其他用户或系统服务占用、macOS 真机串行恢复与 C++ 宿主互操作；C++ 目录在 `recover_pending` 中的分组/计数仍有重复候选边界，不在本次单事务恢复内宣称完全解决。

## Task 6: 对齐 Windows 令牌 relaunch、特权和事务 DACL
- **Status**: `in_progress`（静态对照与自动测试完成；TR-6.2 真机系统动作待用户当次批准）
- **Priority**: high
- **Depends On**: Task 5
- **Description**:
  - 逐行对照 `process_win.cpp`、`spawn_token_win.cpp`、`transaction_acl_win.cpp`，统一客户端令牌访问权限、API 选择、错误回退和审计字段。
  - 对齐特权启用/恢复、WTS 活动会话令牌、环境块、令牌/子进程默认 DACL、job/句柄和进程启动参数。
  - 对齐 DACL 读取、ACE 过滤/去重/64 条上限、继承标志转换、写入后复核及各 swap 阶段调用点。
  - 在执行系统级动作前列出随机服务名、目录、进程和 UAC 提示，取得用户当次批准。
- **Acceptance Criteria Addressed**: AC-4, AC-10
- **Test Requirements**:
  - `rule` TR-6.1: Windows 纯函数/单元测试、clippy 和全部测试目标编译通过；相关 C++ 用例的 Rust 对应项通过。
  - `rule` TR-6.2: 获批的真机用例证明非提权拒绝、提权 pipe 更新、服务 LocalSystem/Session 0、活动会话重启、特权恢复和 DACL 投影；每个结论有进程/会话、journal 和 ACL 证据。
  - `rubric` TR-6.3: 权限最小化与清理；scale 1-5；1=残留提权/服务或放宽 ACL，3=功能成功但审计/清理不完整，5=令牌/句柄/特权/服务/目录均按请求关闭恢复且可复查；threshold >= 4。

## Task 7: 对齐更新器自更新与稳定 bootstrapper
- **Status**: `pending`
- **Priority**: medium
- **Depends On**: Task 5
- **Description**:
  - 对齐 updater manifest/version/build 校验、密钥绑定、下载/stage 和安全版本字符串。
  - 实现新旧 updater ack/abort、父进程等待、锁交接、`--no-self-update` 和失败后继续主更新。
  - 对齐 bootstrapper 参数、监督关系、退出码、pending journal 扫描及兜底 apply。
  - 补充 demo/integration 所需启动历史和可观测输出。
- **Acceptance Criteria Addressed**: AC-6, AC-7
- **Test Requirements**:
  - `rule` TR-7.1: 自更新成功、ack 超时、abort、锁竞争、重复启动和 no-self-update 循环防护测试通过。
  - `rule` TR-7.2: bootstrapper 正常监督和 updater 失败后兜底恢复测试通过，journal 不被两个进程重复推进。

## Task 8: 对齐自动检查调度器
- **Status**: `pending`
- **Priority**: medium
- **Depends On**: Task 3
- **Description**:
  - 将纯时间辅助器与可启动后台调度能力对齐，或提供与 C++ `AutoCheckScheduler` 等价的宿主接口。
  - 实现 start/stop 幂等、running、trigger、check_on_start、interval/jitter 和回调异常隔离。
  - 保留 Rust 可测试时钟接口，避免测试真实等待 24 小时。
- **Acceptance Criteria Addressed**: AC-9
- **Test Requirements**:
  - `rule` TR-8.1: 启动即检查、周期/jitter、手动 trigger、重复 start、stop 幂等、析构和异常回调后继续运行均有确定性测试并通过。

## Task 9: 对齐 sign/delta/CLI/helper/service/boot/demo 契约
- **Status**: `pending`
- **Priority**: medium
- **Depends On**: Task 4, Task 5, Task 7
- **Description**:
  - 对照 C++ `sign_main.cpp`、`delta_main.cpp`、`bootstrap_main.cpp`、`demo_main.cpp`、helper/service 文档及 integration 入口。
  - 对齐命令名、参数默认值、stdin/stdout/JSON、退出码、错误输出和路径处理。
  - 验证 Ed25519 签名、统一 envelope、binary delta/tree delta 的 C++/Rust 双向互操作。
  - 仅补齐宿主和发布流程实际使用的 integration 能力，不复制 GUI。
- **Acceptance Criteria Addressed**: AC-7
- **Test Requirements**:
  - `rule` TR-9.1: C++ 签名/补丁/树哈希样例由 Rust 验证成功，Rust 产物由 C++ 验证成功；CLI 参数与错误码对照用例通过。
  - `rule` TR-9.2: helper/service/boot/demo 的 `--help`、缺参、权限拒绝和基本 dry-run/临时目录流程通过，不修改真实系统状态。

## Task 10: 实现 C ABI 5 兼容层及 C 宿主测试
- **Status**: `pending`
- **Priority**: high
- **Depends On**: Task 3, Task 4, Task 5
- **Description**:
  - 以 C++ `include/relayup/ffi.h` 为唯一布局基准，对齐所有枚举、常量、结构、回调和函数导出。
  - 实现 manager create/create_with_keys/destroy/state/cancel/check/download_and_stage/skip/apply/shutdown/journal_path。
  - 实现 error/check result/string 的分配与释放、ABI/build info、健康 ready/failure 回报。
  - 按 `abi_version` 和 `struct_size` 读取可选字段；Windows 使用与 C ABI 一致的调用约定和 UTF-8 边界。
  - 用 C 编译期断言和运行时宿主验证字段偏移、结构大小、旧 struct_size 默认值和错误内存所有权。
- **Acceptance Criteria Addressed**: AC-8, AC-2, AC-5
- **Test Requirements**:
  - `rule` TR-10.1: Rust 生成头文件或布局断言与 C++ `ffi.h` 的 ABI 5 定义无差异；导出表包含全部 `relayup_*` 符号且不依赖 C++ 库。
  - `rule` TR-10.2: C 宿主完成本地文件 feed 的 create/check/stage/skip/destroy、错误释放和 ABI 查询；旧 struct_size 调用按默认值工作。
  - `rule` TR-10.3: 在 Windows MSVC 与至少一个 Unix 目标编译链接 C 宿主；跨平台结构体大小和偏移测试通过。

## Task 11: 全量验证、文档基线和独立审查
- **Status**: `pending`
- **Priority**: high
- **Depends On**: Task 2, Task 3, Task 4, Task 5, Task 6, Task 7, Task 8, Task 9, Task 10
- **Description**:
  - 运行 fmt、clippy、workspace/all-targets、共享向量、FFI/C 宿主和全部 e2e；按 test binary 记录结果。
  - 在 macOS 上串行复跑并与 C++ 对照；Windows 上运行全部可执行测试，或明确记录需要管理员/UAC 的剩余项并申请批准。
  - 更新 README/design 中因对齐改变的配置、ABI、测试计数和未覆盖边界；不把未运行项写成通过。
  - 进行一次全新上下文的独立代码审查，修复所有可执行发现并复测。
- **Acceptance Criteria Addressed**: AC-1, AC-2, AC-3, AC-4, AC-5, AC-6, AC-7, AC-8, AC-9, AC-10, AC-11
- **Test Requirements**:
  - `rule` TR-11.1: `cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace --no-run` 成功；实际测试各 binary `failed: 0`，计数有原始汇总。
  - `rule` TR-11.2: Windows x86_64-pc-windows-msvc 完整构建链接成功；真机系统项按批准范围执行，未执行项有明确原因和解除条件。
  - `rubric` TR-11.3: 文档与证据可信度；scale 1-5；1=存在未跑宣称通过，3=主要结果准确但缺少逐 binary 明细，5=平台、提交、命令、计数和未覆盖项均可追溯；threshold >= 4。
  - `rubric` TR-11.4: 独立审查；scale 1-5；1=未审查，3=仅实现者自查，5=全新上下文按 C++ 参考和 AC 逐项审查，所有 actionable finding 已关闭；threshold >= 4。

## Task 12: 提交并双推当前审查分支
- **Status**: `pending`
- **Priority**: high
- **Depends On**: Task 11
- **Description**:
  - 检查最终 diff，仅暂存源代码、测试、共享向量和明确需要的文档；`.trae/` 工作流文件不默认提交。
  - 创建清晰的对齐提交；如分阶段提交，则保留每阶段可构建性和对应证据。
  - 先拉取/核对远端审查分支，再推送到 Gitee 和 GitHub，验证两端 SHA 一致。
- **Acceptance Criteria Addressed**: AC-10, AC-11
- **Test Requirements**:
  - `rule` TR-12.1: 提交后工作区无意外改动；`git ls-remote` 两端 `accept/windows-validation` 均等于最终 HEAD，未推送提交数为 0。
  - `rubric` TR-12.2: 提交聚焦与可回溯；scale 1-5；1=混入无关文件，3=主体相关但提交边界模糊，5=提交说明清楚、文件清单均映射到对齐任务且无临时产物；threshold >= 4。

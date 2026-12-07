# relayup-rs 对齐 relayup v0.5.2 全功能与 C ABI 5 - 需求规格

## Overview
- **Summary**: 以 C++ `relayup` 远端 `main`（`4ab2ff945e386e32f618e23061690e61a2433fb6`，v0.5.2 发布链基线）为行为基准，使 Rust 分支覆盖同一更新核心、辅助工具、自更新/bootstrapper、自动检查和稳定 C ABI 5。
- **Purpose**: 消除两套实现的协议、配置、状态机、平台行为和宿主接入差异，使共享测试向量与 Windows 实机验收能够以 C++ 参考为准。
- **Target Users**: relayup 宿主应用、发布/更新工具链、Windows/macOS/Linux 的更新器与 helper 维护者。

## Goals
- 逐字节保持共享 manifest envelope、journal、helper、health、rollout 等协议向量一致。
- 对齐 check → stage → handoff → apply → health → commit/rollback 的状态、持久化、取消和恢复语义。
- 对齐 HTTP 下载、TLS/HTTPS、SPKI pin、代理、重试、断点续传和错误分类。
- 对齐保留路径、崩溃恢复、旧版重启、Windows 令牌选择、特权审计和 NTFS DACL 行为。
- 对齐更新器自更新、稳定 bootstrapper、自动检查以及 sign/delta 等随核心发布的命令行能力。
- 提供与 C++ `include/relayup/ffi.h` ABI 5 源码兼容、布局兼容和错误语义一致的 Rust C ABI。
- 每个阶段以可执行测试和真实 Windows 证据验收；完成后提交并双推当前审查分支。

## Non-Goals
- 不重写或新增 C++ 的 GUI/WebView 示例应用、安装器 UI 和业务 App。
- 不执行生产 Developer ID/Authenticode 签名、公证、staple、正式发版、OSS 上传或修改线上 feed。
- 不修改系统 UAC 级别、防火墙、Defender、证书存储或其他产品目录；Windows 系统级验收仅使用专用临时服务/目录，单次 UAC 需另行确认。
- 不为通过测试而改变 C++ 协议或信任根；若发现 C++ 参考本身的问题，先记录并汇报，不擅自改变双方共享语义。
- 不做与对齐无关的重构、依赖升级、格式化全仓库或业务功能扩展。

## Background & Context
- 当前 Rust 工作区：`accept/windows-validation`，HEAD `5819fec939a7a005a5321320def38820d7b91ce4`；其父提交为 `670140d8de14a319f85a894dda4d3b12841b29bc`，基线为 `016e4de3cd89085dd7665d6fd22b6cee2935a785`。
- 两个远端均已有 `accept/windows-validation`，指向上述 HEAD；`main` 仍停在 `016e4de`。
- C++ 参考已克隆到 `D:\projects\relayup-cpp-reference`，并核对远端 `main` 为 `4ab2ff9`。Mac mini 的 `/Users/lin/projects/relayup` 工作区干净且位于同一提交。
- 两份 `tests/vectors/protocol_vectors.json` 与 `crates/relayup-core/tests/vectors/protocol_vectors.json` 的 SHA-256 完全相同：`5e6c099547b05deebb13a5fbc9868a3071e2881e57accce37751732f78a2cfef`。
- Rust 已具备 v4 journal/helper、保留路径、多事务恢复扫描、Windows 令牌/DACL 初版实现；但 Windows 运行时尚未验收。
- 已确认的具体差距包括：
  - Rust helper 配置只读取 `manifest_public_keys`；C++ 同时支持 `public_keys` 与 `manifest_public_keys` 兼容输入，需以 C++ 配置字段和文档逐项核对。
  - Rust `relayup-ffi` 当前仅暴露 `relayup_rs_*` 文件 feed 检查接口；C++ 提供完整 `relayup_*` manager ABI、ABI 版本/构建信息、健康结果回报和错误释放接口。
  - Rust 管理器状态、skip/防降级/设备 ID、取消与进度模型尚未覆盖 C++ `UpdateManager` 的完整契约。
  - Rust 尚无完整更新器自更新与稳定 bootstrapper 监督链路；自动检查目前是纯时间辅助器，不是 C++ 的可启动后台调度器。
  - Rust 已有 sign/delta CLI，但参数、输出、错误码和二进制 delta 格式仍需与 C++ 工具及向量逐项验证。
  - HTTP/代理/SPKI、平台签名身份与隔离等能力需要按 C++ 头文件、实现和测试建立完整差距矩阵。

## Functional Requirements
- **FR-1 协议与配置**: journal schema 4、helper protocol 4、health v2、统一 envelope 和共享向量保持逐字节一致；配置字段别名、默认值、未知字段、路径和属主规则与 C++ 一致。
- **FR-2 更新管理器**: 实现等价的状态机、渠道/灰度、设备 ID、版本与防降级状态、skip、取消、进度、check/download/stage/apply/shutdown 生命周期和 journal 路径查询。
- **FR-3 事务与恢复**: 对齐 tree/file 安装、保留清单授权与搬运、rename 崩溃窗口、mirror/handoff 合并、pending 扫描、终态清理、回滚和旧版重启；保留 Rust 已验证且 C++ 同样要求的安全加固。
- **FR-4 Windows 特权与文件安全**: 对齐客户端令牌复制、会话用户令牌、API 选择、特权启用/恢复、环境块、子进程 DACL、审计字段和事务 DACL 投影；在专用环境完成真实服务/UAC/Session 0/NTFS 验收。
- **FR-5 传输与安全**: 对齐 HTTP/HTTPS、备用 URL、Range/断点续传、重试与不可重试错误、额外请求头、超时、SPKI pin、Auto/Explicit/Direct 代理、系统代理和代理认证错误。
- **FR-6 平台信任与隔离**: 按平台对齐 Authenticode/notarization/signing identity、严格或允许不受信签名模式、安装隔离及错误码；不绕过生产信任校验。
- **FR-7 自更新与启动监督**: 对齐 updater manifest、版本/build 校验、新更新器 staging、ack/abort、锁交接、`--no-self-update`、失败回退，以及可选 bootstrapper 的监督/兜底 apply 行为。
- **FR-8 自动检查**: 提供与 C++ 等价的可启动/停止/立即触发的后台周期检查、启动即检查、interval+jitter 和幂等生命周期；保留可测试的时间语义。
- **FR-9 随附工具**: `relayup`、`relayup-updater`、`relayup-boot`、`relayup-helper`、`relayup-service`、`relayup-demo-app` 的命令、配置、退出码和输出契约对齐；sign/delta 能与 C++ 生成的签名、补丁和测试文件互操作。
- **FR-10 C ABI 5**: `relayup_options`、`relayup_provider_options`、结果结构、枚举、函数符号、调用约定、struct_size/abi_version 门控、字符串内存所有权和错误填充与 C++ 头文件一致；旧 ABI 调用方按 struct_size 兼容。
- **FR-11 验证与交付**: 建立 C++/Rust 共享的行为和互操作测试，记录每个测试二进制的通过数；文档明确已验证平台与未覆盖项，最终提交并推送两个远端的当前审查分支。

## Non-Functional Requirements
- **NFR-1 最小改动**: 只修改差距矩阵确认需要的文件；不做顺手重构，不改变无关业务逻辑。
- **NFR-2 安全失败**: 路径穿越、reparse point、越权 preserve、重放 journal、签名/pin/属主错误均须在产生不可逆替换前拒绝。
- **NFR-3 可观测性**: 状态、事件、journal revision、恢复计数、Windows relaunch/特权/ACL 审计和错误 stage 足以定位真机失败。
- **NFR-4 可复现性**: 测试使用临时目录、本地 HTTP、测试密钥和随机服务名；不依赖生产凭据或线上数据。
- **NFR-5 证据真实性**: 区分本机执行、macOS 交叉编译、Windows 真机和历史 C++ 结果；未运行的项目不得标记通过。
- **NFR-6 跨平台构建**: 不破坏 macOS/Unix 与 Windows 条件编译；Windows MSVC 目标必须完成编译链接，Unix 特有调用继续正确门控。

## Constraints
- **Technical**: Rust 版本和现有依赖以 `Cargo.lock` 为准；优先使用现有 `ureq`、`windows-sys`、serde 等，不引入不必要的大型框架。C ABI 必须保持稳定，不能只做 Rust API 形似。
- **Business**: 不改变协议和共享向量来迁就 Rust 当前实现；如 C++ 与文档冲突，以 C++ 可执行行为和共享向量为依据并记录差异。
- **Dependencies**: Windows 运行时验收需要管理员批准；真实签名身份、生产证书、公网 OSS 和无活动会话场景不具备默认验证条件。
- **Git**: 当前分支为 `accept/windows-validation`。验证通过后提交并 `git push origin accept/windows-validation`、`git push github accept/windows-validation`；不合并 `main`、不打 tag，除非用户另行明确要求。
- **清理**: 删除任何不确定归属的构建产物前必须先列清单并取得确认；仅清理可明确识别的测试临时目录、专用服务和测试进程。

## Assumptions
- “全部功能与 ABI”按上述核心库、随附 CLI、后台调度、自更新和完整 C ABI 理解；GUI/WebView 与正式发布链除外。
- C++ `4ab2ff9` 是本轮参考基线；后续若 C++ `main` 前进，是否跟进由用户决定。
- 可通过已配置的 `macmini` SSH 执行 macOS 对照测试；Windows 是主要真机验收环境。
- 现有 `.trae/` 规格文件是工作流产物，不默认加入源代码提交。

## Acceptance Criteria

### AC-1: 协议和配置可互操作
- **Type**: `rule`
- **Given**: 同一共享协议向量及 C++ 生成的 journal/helper 配置样例。
- **When**: Rust 执行序列化、反序列化和 helper 配置加载。
- **Then**: 输出逐字节匹配，字段别名/默认值/拒绝行为符合 C++，旧 schema/v3 请求被明确拒绝。
- **Pass Condition**: 共享向量测试全绿；配置差异矩阵中的正反向用例全部通过。
- **Evidence**: 测试命令与逐二进制结果、向量哈希、配置用例清单。

### AC-2: 管理器生命周期和状态持久化等价
- **Type**: `rule`
- **Given**: 本地/HTTP feed、测试密钥、防降级状态、skip 记录、设备 ID 和可取消下载。
- **When**: 执行 check、skip、download/stage、apply、cancel、shutdown 及非法状态转换。
- **Then**: 状态码、可用原因、版本选择、持久化结果、进度和取消行为与 C++ 契约一致，不发生静默关闭防降级。
- **Pass Condition**: 对照表中每项均有自动测试或明确的不可自动化证据，且全部通过。
- **Evidence**: 新增/更新测试、C++ 对照输出、状态迁移测试日志。

### AC-3: 保留、崩溃恢复和回滚不丢数据
- **Type**: `rule`
- **Given**: 文件/目录保留项、包内同名项、授权边界、journal mirror/handoff 和注入的崩溃点。
- **When**: 执行物化、两次 rename 间/后崩溃、健康失败、旧版启动失败、多事务扫描和终态恢复。
- **Then**: 授权内数据按 v4 搬运或随旧树恢复，越权请求在 swap 前失败；事务计数、终态、清理和旧版重启次数符合 C++，不重复启动。
- **Pass Condition**: 现有及新增故障注入/e2e 在 macOS 串行全绿；Windows 可执行用例全部运行并通过。
- **Evidence**: 每个场景的 journal、launch log、目录内容和 test result。

### AC-4: Windows 特权重启和 DACL 通过真实环境验收
- **Type**: `rule`
- **Given**: 专用随机目录、测试服务/helper、非提权与提权客户端、活动控制台会话和受控 ACL。
- **When**: 执行 UAC 拒绝/允许、pipe 令牌传递、服务 Session 0 更新、旧版重启、进程强杀恢复、DACL 投影和普通用户写入探测。
- **Then**: 进程用户/会话、选择的 relaunch API、特权恢复、journal 审计和实际 NTFS 权限符合 C++ 文档；无越权或服务重启循环。
- **Pass Condition**: 已批准执行的 Windows 用例全部通过；未执行的真实证书、无会话、重启恢复等单独标记未覆盖。
- **Evidence**: 服务状态、进程会话/用户、journal 审计、`icacls`/访问探测、测试日志和事件记录。

### AC-5: HTTP、代理和平台信任行为对齐
- **Type**: `rule`
- **Given**: 本地 HTTP/TLS 测试服务、备用源、Range 响应、错误状态、SPKI pin、代理配置及平台签名样例。
- **When**: 执行下载、重试、断点续传、pin 失败、代理模式切换、签名身份/降级策略检查。
- **Then**: 错误码、重试/换源条件、请求头、超时和安全决策与 C++ 一致；pin mismatch 不重试，非 localhost HTTP 按策略拒绝。
- **Pass Condition**: 可在本机自动运行的网络/安全测试全部通过；需要真实系统代理、生产证书或 Authenticode 证书的项目明确标记未覆盖。
- **Evidence**: 网络测试日志、错误码对照、平台验证输出和未覆盖清单。

### AC-6: 自更新和 bootstrapper 交接安全
- **Type**: `rule`
- **Given**: 新旧 updater、签名 updater manifest、ack 超时/丢失、abort、锁竞争和 journal。
- **When**: 执行自更新成功、ack 失败回退、新 updater 发现 abort、重复交接和 bootstrapper 监督。
- **Then**: 不会双执行同一 journal，不会自更新循环；失败按 C++ 契约回退到当前更新器或 bootstrapper 兜底。
- **Pass Condition**: 自更新/boot 对照 e2e 全绿；未实际覆盖的 Windows 服务重启场景单独列出。
- **Evidence**: 父子进程轨迹、ack/abort 文件、锁与 journal revision、测试结果。

### AC-7: 随附工具和二进制格式可互操作
- **Type**: `rule`
- **Given**: C++ 生成的 Ed25519 签名、二进制 delta、tree hash 和命令行参数样例。
- **When**: 使用 Rust 工具验证/应用/生成相同产物，并执行 helper/service/boot/demo 基本命令。
- **Then**: 签名验证、补丁应用、哈希、参数错误、退出码和 JSON 输出符合对照；Rust/C++ 产物可双向验证。
- **Pass Condition**: 互操作测试通过，CLI 契约差异均已消除或经确认不属于稳定接口。
- **Evidence**: 双向互操作记录、命令输出和测试结果。

### AC-8: C ABI 5 源码和二进制布局兼容
- **Type**: `rule`
- **Given**: C++ `ffi.h`、编译后的 C 宿主程序和 Rust 生成的静态/动态库。
- **When**: 以 ABI 5 和模拟旧 struct_size 调用 manager、check、stage、skip、apply、健康回报、错误/结果释放和版本查询。
- **Then**: 枚举值、字段偏移、结构体大小、导出符号、调用约定、所有权和错误映射一致；旧 struct_size 缺失字段按默认值处理。
- **Pass Condition**: cbindgen/头文件差异检查通过；C 宿主编译并运行成功；必要的 ABI 布局测试通过。
- **Evidence**: 头文件 diff、导出表、C 测试程序运行结果和 ABI 版本/构建信息。

### AC-9: 自动检查生命周期等价
- **Type**: `rule`
- **Given**: 可控时钟/唤醒机制、interval、jitter、check_on_start 和并发 trigger。
- **When**: 启动、立即触发、重复 start/stop、析构和检查回调异常。
- **Then**: 不重复启动线程、stop 幂等、trigger 不改变下一周期、异常不杀死后续调度，行为与 C++ 一致。
- **Pass Condition**: 调度器单元/生命周期测试通过。
- **Evidence**: 测试结果与时间序列断言。

### AC-10: 全量验证和交付记录真实完整
- **Type**: `rule`
- **Given**: 所有阶段改动和最终提交。
- **When**: 运行 fmt、clippy、workspace/all-targets 构建与测试、共享向量、Windows 编译链接及已批准的真机用例。
- **Then**: 每个 test binary 的结果被记录，无未解释失败；文档基线与实际执行平台一致；提交推送到两个远端且远端 SHA 相同。
- **Pass Condition**: 所有可执行检查通过，未执行项明确标记；两个远端审查分支 SHA 等于最终本地 HEAD，工作区仅保留允许的未跟踪规格文件。
- **Evidence**: 命令日志、测试汇总、`git rev-parse`、`git ls-remote` 和状态输出。

### AC-11: 改动聚焦且可审查
- **Type**: `rubric`
- **Dimension**: 与差距矩阵的一致性和最小实现范围。
- **Scale**: 1-5
- **Anchors**: 1 = 大量无关重写且缺少对照；3 = 覆盖主要功能但存在少量无关改动；5 = 每项改动均可映射到 C++ 差距，无顺手重构，提交/文档/测试边界清晰。
- **Pass Threshold**: >= 4
- **Evidence**: 最终 diff、任务完成证据和独立审查报告。

## Open Questions
- [ ] GUI/WebView 与正式发布链确认排除；若也要对齐，需要另立规格。
- [ ] Windows 真机 UAC、专用服务和 Program Files/ProgramData 测试目录将在执行到该阶段前再次列出具体命令与影响范围；未获批准的项目保持 blocked/未验证，不会自动执行。
- [ ] 若 C++ 参考行为与其文档冲突，是以实现为准还是先修 C++，需在发现具体案例时单独确认。

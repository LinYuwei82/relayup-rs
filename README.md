# relayup-rs

> **定位：探索项目，不追求生产特性。** 主线是 C++ 的 [relayup](https://github.com/LinYuwei82/relayup)；本仓库是它的**设计验证场**——增量更新、签名模型这类高风险方案先在这里用 Rust 快速试错，验证过的语义再回到主线。当前代码用于验证机制与语义，**不是生产组件**，请勿直接部署到生产环境。

纯 Rust 的跨平台事务型更新框架：**检查 → 校验 → 暂存 → 同卷换入 → 健康握手 → 提交或自动回滚**，全过程有持久化 journal，可在进程被杀、断电或健康检查失败后恢复。

## 它是什么

- 一个 **Rust 库 + CLI**（`relayup-core` / `relayup-cli`），不是现成的安装器 UI。
- 更新过程与主程序**进程隔离**：`relayup update` 只负责检查、暂存和写 handoff journal，真正的换入由独立的 `relayup-updater` 进程完成。
- 安装实体只有两种粒度：整棵目录树（`install_mode: "tree"`）或单个可执行文件（`install_mode: "file"`）。
- 支持首次安装（没有旧版实体，如 `install_root` 不存在或 file 模式下为空目录）：健康失败会保留新实体并把 journal 置为 `rolled_back`，不会卡在 `rollback_pending`。
- 信任锚是**清单的 Ed25519 签名 + 产物 SHA-256**；平台签名（macOS codesign、Windows Authenticode）只是附加信号，缺失时降级为 `verified:false`，不会单独放行更新。
- 清单里的 `artifact.url` / `signature_url` 可以是相对 feed 的路径，也可以是绝对 `https://`；绝对 `http://` 只允许 `localhost` / `127.0.0.1`，其他主机直接拒绝。

它**不是**：通用包管理器、增量 CDN 分发系统、安装器 UI 框架，也不替代操作系统的代码签名与公证流程。

## 与 relayup 的关系

主线实现是 C++23 的 [relayup](https://github.com/LinYuwei82/relayup)；relayup-rs 是探索与验证分支，用 Rust 复刻核心链路，目标是**语义对齐、可对照、可快速试错**：

- 清单同为 schema 1（`product` / `version` / `build` / `channel` / `rollout` / `artifact` / `signature_url`）。
- journal 状态机一致：`prepared → materializing → ready → applying → applied → health_wait → health_passed → committed`；`applied` / `health_wait` 失败进入 `rollback_pending → rolled_back`，`health_passed` 之后直接提交（ack 丢失也不回滚），`committed` / `rolled_back` 为终态。
- journal schema 与 helper protocol 均对齐到 **4**；v4 的 `preserved_paths` / `preserved_carried` 用于跨目录替换保留用户数据，旧 schema 不做原地迁移。
- 健康握手沿用同一套 env + 本地 IPC + nonce/update_id/build/pid 身份校验。
- 清单极简 JSON 与 journal 字段可直接并排比较，便于两套实现互相验证。

差异：relayup-rs 只覆盖核心更新链路；安装器 UI、稳定 bootstrapper 等产品化能力不在探索范围内，由 C++ 主线承担。

- 单文件增量（RLDP2）对 `FileProvider` 与 `HttpProvider` 都可用：HTTP 会下载补丁、用本地基文件流式应用并核对目标哈希；补丁 404、坏补丁、超过 `StageLimits` 上限、下载超时或哈希不匹配时静默回退全量产物，主产物失败再按 `artifact.mirrors` 顺序回退。
- rollout 分桶与 C++ 主线共用同一算法：`sha256(device_id|version|build)` 十六进制摘要前 8 位解析为 `u32` 再 `% 100`；共享测试向量固定在 `crates/relayup-core/tests/vectors/rollout_buckets.json`。

## 探索实验

- [树级增量更新](docs/experiments/tree-delta.md)：最小实验验证了按文件增量的包格式、当前树哈希定位、应用校验、断链全量回退和 pre-swap 失败回滚；结论是“可作为可选加速层，不做默认路径”。

## 快速上手（macOS / Linux）

前提：Rust **1.88+**（MSRV 由依赖决定），以及 `shasum`（macOS）或 `sha256sum`（Linux）。仓库的 `.cargo/config.toml` 把构建产物放在仓库外的 `../.relayup-rs-target`，下面的示例按这个路径取二进制。

```bash
# 0. 构建（在仓库根目录执行）
cargo build --workspace

CLI=../.relayup-rs-target/debug/relayup
DEMO=../.relayup-rs-target/debug/relayup-demo-app

ROOT=/tmp/relayup-demo
rm -rf "$ROOT"
mkdir -p "$ROOT/feed" "$ROOT/install" "$ROOT/work"

# 1. 生成发布密钥（demo.secret 只留在发布端）
"$CLI" keygen --out "$ROOT/keys/demo" --id demo-key
PUB=$(cat "$ROOT/keys/demo.public")

# 2. 模拟已安装的 1.0.0
cp "$DEMO" "$ROOT/install/demo-app"

# 3. 发布 2.0.0：单文件 payload
cp "$DEMO" "$ROOT/feed/demo-app"
SIZE=$(wc -c < "$ROOT/feed/demo-app" | tr -d ' ')
HASH=$(shasum -a 256 "$ROOT/feed/demo-app" | cut -d' ' -f1)   # Linux: sha256sum "$ROOT/feed/demo-app" | cut -d' ' -f1

cat > "$ROOT/feed/manifest.json" <<JSON
{
  "schema": 1,
  "product": "demo",
  "version": "2.0.0",
  "build": 2,
  "channel": "stable",
  "rollout": 100,
  "key_id": "demo-key",
  "signature_url": "manifest.sig",
  "artifact": {
    "url": "demo-app",
    "size": $SIZE,
    "sha256": "$HASH",
    "install_mode": "file"
  }
}
JSON

"$CLI" sign --key "$ROOT/keys/demo.secret" \
  --input "$ROOT/feed/manifest.json" --output "$ROOT/feed/manifest.sig"

# 4. 检查更新
"$CLI" check --product demo --work-root "$ROOT/work" \
  --public-key "demo-key=$PUB" --feed "$ROOT/feed" \
  --current-version 1.0.0 --current-build 1

# 5. 应用更新（--wait 等更新器结束）
"$CLI" update --product demo --install-root "$ROOT/install" --work-root "$ROOT/work" \
  --relaunch-exe demo-app --public-key "demo-key=$PUB" --feed "$ROOT/feed" \
  --current-version 1.0.0 --current-build 1 \
  --relaunch-arg --version --relaunch-arg 2.0.0 \
  --relaunch-arg --build --relaunch-arg 2 \
  --wait --wait-timeout-ms 20000

# 6. 查看结果：state 应为 committed
"$CLI" status --journal "$ROOT"/work/journal-*.json
```

`update` 的 stdout 是一个包含 `update_id`、`journal` 路径和最终 journal 的 JSON；`status` 也能随时把 journal 打印出来。更新器是独立进程，stderr 固定落在 `<work_root>/updater-<update_id>.log`（`--wait` 的 JSON 里是 `updater_log`）；它启动即失败或 `--wait` 超时时，journal 的 `updater_failure` 会带上退出码和日志尾部，超时错误本身也会把同样的信息打出来，不需要再翻临时目录。

### 回滚演示

把新版本换上去后，新程序要主动报健康（`ready`）。若它报 `failure` 或超时，更新器会**自动回滚**，无需人工命令。换一个干净的 work root（例如把第 5 步的 `--work-root "$ROOT/work"` 改成 `"$ROOT/work2"`），重复上面的步骤 1–5，只把 relaunch 参数改成失败模式：

```bash
# 与第 5 步相同，但换一个 work root，并加上失败模式参数
WORK2="$ROOT/work2"
#   --work-root "$WORK2" \
#   --relaunch-arg --health-mode --relaunch-arg failure \

# 更新结束后查看 journal
"$CLI" status --journal "$WORK2"/journal-*.json
# state: rolled_back, health_passed: false
```

如果想先只观察检查结果、不真正换入，可以只跑第 4 步的 `check`；`check` 不会修改安装目录。

### 中断后恢复

更新器或更新进程被杀后，从 journal 继续（会重新走换入、健康握手与回滚决策）：

```bash
"$CLI" recover --journal "$ROOT"/work/journal-*.json --product demo \
  --install-root "$ROOT/install" --work-root "$ROOT/work" \
  --relaunch-exe demo-app --public-key "demo-key=$PUB" \
  --relaunch-arg --version --relaunch-arg 2.0.0 \
  --relaunch-arg --build --relaunch-arg 2
```

### 关于目录树模式

`install_mode: "tree"` 的 `artifact.sha256` 是**确定性目录树哈希**，不是某个文件的 `shasum`。协议定义见 [docs/tree-hash-protocol.md](docs/tree-hash-protocol.md)（`updater-tree-v1` 的唯一权威出处）。当前 CLI 没有单独暴露“计算树哈希”的命令，发布端应通过 `relayup_core::hash::sha256_tree` 生成清单（仓库的 CLI e2e 测试就是这么发布的）。该哈希与 C++ relayup 逐字节一致：`updater-tree-v1\n` 前缀、只记录文件/链接（目录不参与）、按原始相对路径 UTF-8 字节排序（含非 BMP），文件写 `rel\0<sha256hex>\n`，链接写 `rel\0link:target\n`；非法 UTF-8 文件名按原始字节参与。树中允许安全相对符号链接（目标非空、相对、无反斜杠且不逃逸树根），Windows 仍拒绝全部链接。上例故意使用 `install_mode: "file"`，保证命令可以直接照抄运行。

### 保留用户数据（tree 模式）

目录树更新默认整棵替换。需要保留配置、数据库等安装根内数据时，可重复传入相对路径：

```bash
"$CLI" update ... --preserve data/app.db --preserve config
```

- 只支持 `install_mode: "tree"`；路径必须是安装根内的规范相对路径，拒绝绝对路径、盘符、`.` / `..`、重复或尾部分隔符。POSIX 下字面 `\` 是合法文件名字符，Windows 下 `/` 与 `\` 都按分隔符处理。
- CLI/恢复参数是本次申请集，helper 配置的 `preserved_paths` 是可信授权上限；journal 中的申请集不是授权来源，越权会在任何换入/删除前返回 `InvalidJournal`。
- 旧根改名为 `old/` 后，保留项按 `old/<rel> → new/<rel>.relayup-preserved → new/<rel>` 两段搬运；`preserved_carried` 在第一段完成后落盘。包内同名文件或目录会让位，`old/` 原件保留到 `committed` 之后，因此健康失败回滚仍能恢复整棵旧树。
- 未生成的保留项只记录 `preserved missing`，不阻塞更新；已 carried 但暂存与就位载体都丢失时会从 `old/` 重搬，三处都丢失则判红，不会把包内容伪装成保留成功。
- `relayup recover` 恢复同一事务时必须重新传入相同的 `--preserve` 上限；`relayup-boot --recover-pending` 会扫描 `work_root` 与安装根父目录中的 handoff/事务镜像，按 `update_id + health_nonce` 区分不同运行；同一事务的 handoff/mirror 合并进度后逐个恢复，输出 `discovered` / `attempted` / `already_terminal` / `recovered` / `failed` 计数。损坏 journal 计入 `failed`，其他事务仍继续恢复；`committed` 也会补做保留源与备份清理。

### Windows 快速上手

把上面的 `demo-app` 换成 `demo-app.exe`，并把构建目录改成 `..\.relayup-rs-target\debug\`：

```powershell
cargo build --workspace
$CLI = "..\.relayup-rs-target\debug\relayup.exe"
$DEMO = "..\.relayup-rs-target\debug\relayup-demo-app.exe"
# manifest 里 artifact.url 用 "demo-app.exe"，install_mode 仍为 "file"
# update 时 --relaunch-exe demo-app.exe
# 哈希用 (Get-FileHash -Algorithm SHA256 $DEMO).Hash.ToLower()
```

helper 提交通道在 Windows 上走 named pipe；`HelperConfig` 需要 `allowed_account`。无人值守部署用下面的 `relayup-service` 注册为 LocalSystem 服务；也可以由“最高权限”计划任务启动。配置文件默认要求 root/Administrator 属主；非 root 的本地开发/测试需显式加 `--allow-insecure-config-owner`。

### Windows 服务托管

`relayup-service` 把 helper 注册成自动启动的 Windows 服务，适合无人值守机器。服务以 LocalSystem 运行，安装前需要把 config 属主设为 SYSTEM 或 Administrators（服务启动时会重新做属主校验）：

```powershell
# 以管理员 PowerShell 运行
icacls C:\ProgramData\relayup\helper.json /setowner "BUILTIN\Administrators"
.\relayup-service.exe install --config C:\ProgramData\relayup\helper.json --name relayup-helper --start
.\relayup-service.exe status  --name relayup-helper
.\relayup-service.exe stop    --name relayup-helper
.\relayup-service.exe uninstall --name relayup-helper
```

- 服务类型为 `SERVICE_WIN32_OWN_PROCESS` + `SERVICE_AUTO_START`，账号 LocalSystem；SCM failure actions 依次在 5s / 10s / 30s 后重启，并把非崩溃退出也视为失败；服务内部的 helper 线程异常退出后同样会 5s 后自重启。
- 服务运行在 Session 0。服务模式强制 `relaunch_in_active_session = true`：健康握手阶段优先使用已授权 pipe 客户端的主令牌；独立服务路径通过 `WTSQueryUserToken` 获取活动控制台用户令牌。启动前观测并按需启用 `SeAssignPrimaryTokenPrivilege`、`SeIncreaseQuotaPrivilege` 与交互会话中的 `SeImpersonatePrivilege`，优先 `CreateProcessAsUserW`，不具备 assign-primary 时按会话条件回退 `CreateProcessWithTokenW`；启动后逐项恢复特权。子进程显式 SD 为 `SY/GA + 用户/GA + 当前进程/0x101001`，WithToken 副本补 `TOKEN_ADJUST_SESSIONID` 与 TokenDefaultDacl，并构造完整用户环境块。实际 API 与特权状态写入事务日志；没有可用桌面会话或必要特权时明确失败并回滚，不会把 GUI 静默启动到 Session 0。
- Windows 树/文件实体在物化后及每次 swap 前，将安装根（不存在时取父目录）的 DACL 投影到暂存载体：保留 allow/deny，继承 ACE 转显式，目录保留 OI/CI、文件清零，按完整四元组去重且最多 64 条；写入后重读复核。成功记录 `transaction acl staged`，失败记录 `failed=1` 与原生原因并中止换入。该步骤不递归修改 payload 子项，也不放宽 work_root。
- 真实回滚把旧树移回安装位后，会使用同一用户令牌/特权路径重启旧程序并清空健康握手变量；swap 失败与两次 rename 后、终态落盘前的恢复也走同一启动收敛。journal 先持久化 `rolled_back`（表示文件已恢复），再尝试启动旧版；实际 spawn 失败会记录并作为本次错误返回，但不把文件恢复重新退回 `rollback_pending`，终态 recovery 不重复启动。首次安装没有 old 树时保留新实体供检查，不启动旧版。
- `stop` 通过唤醒 named pipe 让 helper 循环退出并等待在途事务结束；`uninstall` 先停服务再删除。生命周期日志默认写到 config 同目录的 `relayup-service.log`。


## 支持的平台与验证状态

| 平台 | 构建 / 测试 | 说明 |
| --- | --- | --- |
| macOS（arm64，Darwin 24.6） | ✅ 本批次已验证 | `cargo test --workspace -- --test-threads=1` **190 项全绿**（119 core + 30 HTTP + 31 e2e + 3 FFI + 2 service + 3 helper 向量 + 2 tree-hash 向量，2026-12-07 对提交 `670140d` 对应代码实跑）；`cargo clippy --workspace --all-targets -- -D warnings` 通过。覆盖保留搬运/崩溃恢复/多事务扫描、Windows 重启选择/特权审计/DACL 纯函数，以及 swap 失败、健康失败和两次 rename 后崩溃窗口的旧树恢复与旧版启动；旧版启动失败仍保持文件回滚终态，终态 recovery 不重复启动。Developer ID 签名、公证、staple 与 `spctl` 校验为此前发布链验证 |
| Windows 11（i5-12600K，x86_64 MSVC，build 26300） | ⚠️ 历史版本已验证；本批次待复跑 | 此前已验证 `TerminateProcess`、独占句柄恢复、服务安装/自启/停止/卸载、named pipe helper、Authenticode、`Program Files` 提权替换和配置属主校验。本次 v4 保留清单、reparse point、恢复扫描、令牌传递、特权重启和 DACL 落地尚未在 Windows 真机/CI 复跑。2026-12-07 在 macOS 上通过 `cargo-xwin 0.24.2` 配置 MSVC CRT/Windows SDK，真实 `ring` C 编译、完整 workspace/all-targets 检查、core `clippy -D warnings`、Windows binaries 构建链接及 `cargo xwin test --workspace --no-run` 全部通过；`relayup.exe` 为 PE32+ x86-64。该结果验证交叉编译、链接和测试代码生成，**未运行 Windows 测试，也不代表 Session 0、UAC、句柄生命周期或真实 NTFS 继承已通过真机验收**。macOS 复现命令：`brew install llvm && cargo install cargo-xwin --locked`，然后 `PATH="$(brew --prefix llvm)/bin:$PATH" cargo xwin build --target x86_64-pc-windows-msvc --workspace --bins`；也可先 `eval "$(cargo xwin env --target x86_64-pc-windows-msvc)"` 再使用普通 `cargo`。 |
| Linux（Debian 13，x86_64） | ⚠️ 历史版本已验证；本批次待复跑 | 此前已验证 Unix socket helper + `SO_PEERCRED`、完整 commit/健康失败回滚、`SIGKILL` 恢复与同卷断言。本次 v4 保留清单与多事务恢复扫描尚未在 Linux 真机/CI 复跑；以最新 CI 汇总为准 |
| 公网 HTTPS（`dl.xiaotu.online` → 阿里云 OSS） | ✅ 已验证 | DigiCert 证书链校验通过；Range 206 与断点续传哈希一致；404 不重试、连接超时按 4 次策略重试（2026-12-01 起对齐 C++）；check → 下载 → 替换 → 健康握手 → commit 与健康失败自动回滚均经公网完成 |

**测试计数口径与时点：** 上表数字为对应测试命令各 test binary `test result:` 的通过数累加（含 0 项的 doc-tests）。macOS 于 2026-12-07 对提交 `670140d` 对应代码以单线程测试实跑为 **190**；并行 `cargo test --workspace` 曾有一次既有 HTTP 5xx 计数用例实际 3 次/预期 4 次，该用例单独连续 3 次通过，最终串行全量通过；Windows/Linux 的平台条件用例数会不同，不能直接沿用该总数或旧的 122/126。CI 的 `Summarize test counts` step 会把每个 test binary 的 `test result:` 行和 `Total: N passed, M failed across K test binaries` 写入该 job 的 GitHub Step Summary；测试增删后以当次 CI 汇总为准，并同步更新本表与 `docs/design.md`。

**CI 内的 HTTPS 覆盖边界：** CI 的绝对 URL 端到端只使用 `http://127.0.0.1`，**不做封闭的 HTTPS 端到端**。`HttpProvider` 的 TLS 根证书由 `ureq`/webpki 在编译期固定为公共根；要让 CI 信任测试自签证书，必须在核心路径加入测试 CA 或测试专用开关，已明确不采纳，以保持生产路径干净。绝对 `https://` 的覆盖来自 resolver 单测和上表 `dl.xiaotu.online` 公网真机链路；**CI 全绿不代表 HTTPS 下载链路已被 CI 覆盖**。

**不在范围内（探索项目明确不追的生产特性）：**

- Linux systemd 托管：产品化部署形态由 C++ 主线负责；Windows 服务托管由本仓库的 `relayup-service` 覆盖。
- `archive: true` 只支持 tar / tar.gz / `.tgz`，zip 解包不做。
- 树级二进制增量：更新路径回退全量，只使用单文件 RLDP2 delta；树级增量有独立实验实现（`tree_delta.rs` + example），但未接入 updater。
- 更新器自更新。
- Windows Authenticode **签名**：手头没有真实代码签名证书，发布包不做 Authenticode 签名；`relayup platform-verify` 的 Windows 验签路径仍用自签根验证逻辑。macOS 的 Developer ID 签名、公证与 staple 已接入发布流程。
- 生产 CDN 接入与生产 OSS 5xx 演练：生产环境验证由主线承担；本地 nginx 与故障注入已覆盖缓存、Range、续传和重试机制。

**已知边界与实现限制：**

- Linux root 提权下的安装矩阵未覆盖；Windows 只在普通提权令牌 + `Program Files` 场景实测。
- helper 由 `relayup-service` 托管后不再依赖登录会话；服务以 LocalSystem 运行，SCM failure actions 覆盖进程级异常退出。服务模式要求存在活动控制台用户会话，否则更新明确失败并回滚。
- `HelperConfig` 属主默认强制：Unix 要求 uid 0，Windows 要求 SYSTEM / Administrators / 当前提权用户；开发测试可用 `relayup-helper serve --allow-insecure-config-owner` 显式绕过（启动时打印警告）。Unix 仍拒绝 group/other 可写文件。已在 12600K 真机验证：Administrators 属主完成真实更新并 `committed`，当前用户属主被接受，`BUILTIN\Users` 属主被 `PermissionDenied` 拒绝，测试开关可启动并打印警告。
- Unix 的 `HelperConfig` 必须显式配置 `allowed_uid`（Windows 对应 `allowed_account`），否则启动校验失败。
- `minimum_os` 已参与 check：按数字点分组件比较当前系统版本（macOS `kern.osproductversion`、Linux `VERSION_ID`/内核版本、Windows `RtlGetVersion`），不满足时返回不可用；当前系统版本无法读取时按不满足处理。非数字后缀会被忽略。
- 设备身份与防降级状态按 product 分桶：`update-state.json` 的 `products` 下每个 product 各自保存 `device_id` 与 `highest_build`；旧格式加载时迁移到当前 product。`highest_build` 仍只在更新真正判定为 available 后写入。真正提交成功的 build 另存 `applied-build.json`，prepared 阶段据此拒绝重放旧签名清单的降级安装，状态损坏或跨 product 时 fail closed。
- HTTP provider 的 `tree` 载荷必须打包成 archive；未打包目录只有 `FileProvider` 支持，HTTP 会返回 `Unsupported`。
- Windows 若把 updater 放进“退出即杀”的 Job Object，需要 `CREATE_BREAKAWAY_FROM_JOB` 或不共用 Job，否则可能中途被杀。
- Windows 的 `process::start_id` 使用 `GetProcessTimes` 的进程创建时间，PID 复用防护在三个平台都有实际值。
- 原子换入要求 work root 与 install root 在同一卷：`swap` 前用 `st_dev`（Unix）或 `dwVolumeSerialNumber`（Windows）断言，跨卷直接返回 `InvalidState`，不会走到一半才失败；staging → `new` 的物化阶段允许跨卷。
- 崩溃恢复覆盖三类场景并有对应测试：failpoint `abort()`、真实进程终止（Windows `TerminateProcess` / Unix `SIGKILL`）、文件被独占占用（Windows `CreateFileW` 不共享打开 install 实体）。恢复后 journal 只会是 `committed` 或 `rolled_back`，事务目录可安全清理。
- 流式 delta 的基文件索引有上限（约 26 万个窗口，超大文件按步长采样）；补丁质量可能下降，但 `apply_file` 的目标哈希校验保证正确性。

## 里程碑

- **M0**：workspace、本地 file feed、Ed25519 清单签名、tree/file 全量事务、健康握手、回滚、崩溃恢复、CLI、macOS e2e。
- **M1**：HTTP provider（HTTPS、镜像回退、Range 续传、重试、大小上限）、定时检查（interval + jitter）。
- **M2**：受控 tar/tar.gz 解包（`expanded_size`、拒绝链接/越界）、RLDP2 单文件 delta；zip 与树级增量不在范围内。
- **M3**：Unix socket 与 Windows named pipe 两种特权 helper、`relayup-service` Windows 服务托管（自启动 + failure actions + 活动会话 relaunch）、`relayup-boot` 监督与 `--recover-pending`、macOS codesign/spctl、Windows Authenticode。
- **M4**：`UpdateEvent`（console/jsonl）、`mandatory`/channel/rollout 输出、最小 C ABI（`include/relayup.h`，仅 check）。

## 仓库结构

```text
crates/relayup-core/  manager / journal / state / policy / transaction / provider / archive / delta
                      / health / helper / platform / process / scheduler / events / lock / hash
                      / links / fsutil / failpoint / manifest / signature / version / error
                      examples/tree_delta_lab.rs（树级增量实验）
crates/relayup-cli/   relayup / relayup-updater / relayup-helper / relayup-service / relayup-boot / relayup-demo-app
crates/relayup-ffi/   C ABI（cdylib + staticlib）与 include/relayup.h
docs/                 design.md / http-retry-policy.md / tree-hash-protocol.md
                      experiments/tree-delta.md / release-notes/
scripts/              release-macos.sh / merge-sha256sums.sh
.github/workflows/    ci.yml / release.yml / gitee-mirror.yml
```

## CI 与发布

- CI（`.github/workflows/ci.yml`）：push 到 `main` 与 PR 触发 Ubuntu / macOS / Windows 三平台矩阵，运行 `cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`；另有 MSRV job 从 `Cargo.toml` 读取 `rust-version`（当前 **1.88**）并用该版本实际编译、跑全部测试，以及 Dependency audit job 运行 `cargo audit`（RustSec Advisory DB）。
- Release（`.github/workflows/release.yml`）：push `v*` tag 只做 **Linux/Windows 构建 + 测试**并上传 Actions artifacts，**不创建 Release**；对外发布必须在 Actions 里手动 `workflow_dispatch` 并输入已构建成功的 tag（例如当前最新 `v0.2.0`），publish job 下载该 tag 构建 run 的 Linux/Windows 产物、校验文件、合并 `SHA256SUMS.txt` 后再创建 GitHub Release，不重复编译。**macOS 不在 GitHub runner 上构建**：`macos-latest` 排队超过约 15 分钟会被 GitHub 自动 cancelled，会把整条发布链拖红；macOS 一律在本机用 `scripts/release-macos.sh` 构建、签名、公证，发布后用 `scripts/merge-sha256sums.sh` 补传（publish 已容忍 macOS 产物缺失）。发行说明取自 `docs/release-notes/<tag>.md`。Windows Authenticode 签名未接入（无代码签名证书）。发布完成后 publish job 会 dispatch 独立的 `.github/workflows/gitee-mirror.yml`，把 Release 资产与发行说明异步同步到 Gitee；镜像失败不影响 GitHub 发布结果，可手动重跑并支持文件级断点续传。镜像需要仓库 secret `GITEE_TOKEN`；可选仓库变量 `GITEE_REPO` 覆盖默认地址 `lin-yuwei168/relayup-rs`。

- 首个正式版本为 `v0.1.0`：

```bash
git tag -a v0.1.0 -m "relayup-rs v0.1.0"
git push github v0.1.0
```

Gitee 不运行 GitHub Actions：`v0.1.0` 曾通过 Gitee API 手动创建 Release。现在 GitHub 发布后由 `gitee-mirror.yml` 自动同步同一批资产与发行说明到 Gitee（`docs/release-notes/<tag>.md` 作为正文）；重跑幂等，同名且大小一致的附件会跳过，大小不一致的残留会删除重传。

### macOS 发布（本机构建）

**约定：macOS 产物一律在本机构建、签名、公证，不放在 GitHub 的 macOS runner 上。** 原因是 GitHub 托管的 macOS runner 在高峰期排队超过约 15 分钟会被自动 cancelled，导致 tag 构建整条失败。

GitHub 仓库不再需要 macOS 的 `APPLE_*` secrets。本机需要：登录钥匙串里有 `Developer ID Application` 证书、`xcrun notarytool` 可用，并设置三个环境变量：

```bash
export APPLE_ID=...
export APPLE_TEAM_ID=...
export APPLE_APP_SPECIFIC_PASSWORD='<Apple ID 的 app-specific password>'  # 不要写进仓库
./scripts/release-macos.sh --version 0.2.0 --arch arm64
```

脚本依次执行：`cargo build --release --workspace --target aarch64-apple-darwin` → 对六个二进制 `codesign --options runtime --timestamp` → 打 `tar.gz` 与 DMG → 签 DMG → `xcrun notarytool submit --wait` → `stapler staple/validate` → `spctl` 校验 → 生成 `SHA256SUMS-macos-arm64.txt`。`--arch x86_64` 使用 `x86_64-apple-darwin`，产物名与 CI 口径一致（`relayup-rs-v<version>-macos-<arch>.tar.gz` / `.dmg`）。

发布后补传：

```bash
scripts/merge-sha256sums.sh --tag v0.2.0
```

该脚本会补传 `dist/` 下的 tar.gz / DMG 与 `SHA256SUMS-macos-<arch>.txt`，把 macOS 校验行并入 Release 的 `SHA256SUMS.txt`（`gh release download` → 追加 → `sort -k2` → `gh release upload --clobber`）；加 `--mirror` 会随后触发 `gitee-mirror`，让 Gitee 拿到完整资产。`--skip-assets` 只合并校验文件，`--dry-run` 只打印不写入。脚本依赖已登录的 `gh`。

## 许可证

本项目采用 **MIT OR Apache-2.0** 双许可，SPDX 标识为 `MIT OR Apache-2.0`：

- [LICENSE-MIT](LICENSE-MIT)
- [LICENSE-APACHE](LICENSE-APACHE)

你可以按任一许可证的条款使用本项目。

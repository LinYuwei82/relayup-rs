# relayup-rs 设计说明（v0.2.0）

`relayup-rs` 是纯 Rust 的桌面应用自动更新框架，架构与对外语义参照 C++23 的 `relayup`。

项目定位是**探索项目、不追生产特性**：主线是 C++ 的 relayup，本仓库是它的设计验证场，增量、签名这类高风险方案先在这里用 Rust 试错；当前代码不是生产组件。

本文档描述当前实现（workspace 版本 0.2.0）的模块划分、清单与签名、journal 状态机、helper 进程模型、平台范围与验证基线。HTTP、受控 tar/tar.gz 解包、单文件 delta、特权 helper、Windows 服务托管、`relayup-boot`、事件输出与最小 C ABI 均已实现；树级增量有独立实验模块但未接入更新路径，zip、更新器自更新等明确不在范围内。

约束：

- 纯 Rust，不引入 C++ 依赖，不逐行翻译 C++ 代码；按 Rust 习惯组织模块。
- 不发布 crates.io（所有 crate `publish = false`）。
- workspace 根目录为 `relayup-rs`，本地构建目录放在 workspace 之外（`.cargo/config.toml` 指定 `../.relayup-rs-target`），测试临时目录使用系统 temp。
- 远端仓库为 Gitee / GitHub 公开仓库，名字同为 `relayup-rs`；双端 `main` 保持同步。
- 对外语义（清单字段、Ed25519 签名方式、journal 状态名、错误码、helper 进程模型）与 relayup 对齐，便于对照与将来互通。

---

## 1. 总体架构

```text
                     ┌──────────────────────────────┐
                     │          宿主应用             │
                     │  relayup-core::UpdateManager  │
                     │  check → stage → handoff      │
                     └──────────────┬───────────────┘
                                    │ 写交接 journal
                                    │ 拉起独立更新器后退出
                                    ▼
┌─────────────────────────────────────────────────────────────────┐
│ relayup-updater（独立进程）                                       │
│ 复核 journal + 签名清单 → 物化到安装卷 → 同卷 rename 换入          │
│ → 拉起新应用 → 健康握手 / 超时 → commit 或 rollback               │
└──────────────┬──────────────────────────────────────────────────┘
               │ 事务目录 <transaction_parent>/.relayup-rs-<product>-<update_id>-<nonce>/
               │   new/  old/  rejected/  journal/journal.json
               ▼
        安装目录（tree 或单文件）
```

与 relayup 一致的核心约束：

- **不覆盖正在运行的程序**：替换动作全部在独立更新器进程完成，宿主在交接后立即退出。
- **更新器重新校验**：不信任宿主传来的路径、哈希或命令行；只从可信策略和签名清单取授权。
- **持久化事务**：每一步状态写入 journal，进程被杀后可以恢复。
- **健康握手**：新应用真正可用后报告 ready；超时、提前退出、显式 failure 都回滚。
- **失败走返回值**：Rust 使用 `Result<T, Error>`，错误码与 relayup 同名；证书校验失败使用 `Security`（数值 19，对应 C++ `RELAYUP_ERROR_SECURITY`）。

---

## 2. 模块划分与职责（对照 relayup）

| relayup | relayup-rs | 当前状态 | 职责与取舍 |
| --- | --- | --- | --- |
| `update_manager` | `relayup-core::manager` | **要** | 宿主侧无状态门面：`UpdateManager::check → stage/stage_with_base → prepare_handoff/handoff`，分别返回 `CheckResult`、`StagedUpdate`、`HandoffReceipt`。没有管理器状态枚举；进度通过 `UpdateEvent.state` 字符串输出（`checking` / `available` / `up_to_date` / `staging` / `staged` / `handing_off` / `failed`）。 |
| `journal` | `relayup-core::journal` | **要** | 交接 journal 与事务 journal，`update_id` 派生、原子写、`revision` 镜像、状态名与 relayup 一致。 |
| `transaction` / `applier` | `relayup-core::transaction` + `policy` | **要** | 物化到安装卷、同卷换入、回滚、崩溃恢复。`ApplyPolicy` 是唯一可信安装策略。 |
| `health` | `relayup-core::health` | **已实现** | protocol 1 的 ready/failure 认证 IPC：通过 `RELAYUP_HEALTH_ENDPOINT` / `_UPDATE_ID` / `_NONCE` / `_BUILD` 传递通道与身份，请求再带 `pid`，服务端逐项校验；macOS/Linux 用 Unix domain socket，Windows 用 named pipe；客户端读写超时 5 秒，单行报告上限 4 KiB。 |
| `provider` | `relayup-core::provider` | **已实现** | `UpdateProvider` trait；`FileProvider` 与 `HttpProvider`（HTTPS、镜像回退、Range 续传、重试、大小上限）均可用。 |
| `helper_protocol` | `relayup-core::helper` | **要** | helper protocol 4 已实现：Unix socket（`SO_PEERCRED`/`LOCAL_PEERCRED`）与 Windows named pipe（impersonation + SID 比对）。Windows 需由服务/计划任务以管理员身份启动，helper 自身也会拒绝非提权令牌。 |
| `delta` / `binary_delta` | `relayup-core::delta` | **已实现（单文件，流式）** | 自研有界 RLDP2 补丁：base/target 哈希、输出上限；`create_file` / `apply_file` 按块读写，不把基文件或目标整体读入内存；`FileProvider` 与 `HttpProvider` 均实现 `stage_delta`。只用于 `install_mode: "file"`。树级增量是独立实验模块（`tree_delta.rs` + example），未接入更新路径，生产路径回退全量。 |
| `archive` | `relayup-core::archive` | **已实现（tar/tar.gz）** | 受控解包，拒绝链接与越界路径，限制 `expanded_size` 与文件数；zip 返回 `Unsupported`。 |
| installer UI / `webview_ui` | 不实现 | **不在范围** | UI 属于宿主关注点；框架只暴露状态与事件。 |
| `bootstrap` | `relayup-boot` | **已实现（最小）** | 监督应用、早期退出后恢复 journal、`--recover-pending` 扫描未完成 handoff；稳定 bootstrapper 不在范围内。 |
| `self_update` | 不实现 | **不在范围** | 更新器自更新不做，接口也不承诺。 |
| `auto_check` | `relayup-core::scheduler` | **已实现** | `AutoCheckScheduler`：interval + jitter + check-on-start，CLI 通过 `--repeat-seconds` / `--jitter-seconds` 使用。 |
| 事件回调 | `relayup-core::events` | **已实现** | `UpdateEvent { seq, at_unix_ms, state, message, update_id, progress }` 与 `EventSink`；内置 `ConsoleSink` / `JsonLineSink` / `VecSink`，CLI 通过 `--events console\|jsonl\|none --events-file` 接入。 |
| `lock` | `relayup-core::lock` | **要（最小）** | `fs2` 排他锁，保证同一 work root 只有一个 updater。 |
| `process` | `relayup-core::process` | **要（最小）** | 脱离父进程启动、PID 存活检查；start-id 用于防 PID 复用：Linux 读 `/proc/<pid>/stat`、macOS 用 `ps -o lstart`、Windows 用 `GetProcessTimes` 的创建时间。 |
| `platform_info` | 最小实现 | **已实现** | 当前系统版本获取与数字点分比较；`minimum_os` 在 check 中强制执行，当前版本不可读时按不满足处理；架构过滤同时生效。 |
| `platform_signature` | `relayup-core::platform` | **部分** | macOS：`codesign --verify --deep --strict` + `spctl`。Windows：`WinVerifyTrust` Authenticode（离线链校验，未签名/不受信返回 `verified:false` 而不是硬失败）。仍只是附加信任信号，信任锚是清单 Ed25519 + 产物 SHA-256。 |
| `sha256` / `mini_json` | `hash` / `serde_json` | **要** | 目录树哈希、文件哈希、SHA-256 hex；JSON 用 serde，不做自定义极简 JSON。 |
| C ABI / Rust bindings | `relayup-ffi` | **已实现（最小）** | 只导出 `relayup_rs_check_file_feed` / `relayup_rs_version` / `relayup_rs_free_string`（`include/relayup.h`），不暴露 apply/handoff。输入指针不能为 null，字符串必须是 UTF-8（`channel` 允许空串，表示全渠道）；`public_keys_json` 是 keyring spec 的 JSON 字符串数组。返回值一律是 UTF-8 JSON：成功 `{"ok":true,...}`，错误 `{"ok":false,"code","message","stage"}`（含空指针/非 UTF-8）。返回指针归调用方所有，必须用 `relayup_rs_free_string` 释放（null 安全）；无全局句柄，但 check 仍以调用方给的 `work_root` 为状态作用域。 |

### 2.1 crate 划分

```text
crates/relayup-core/  库：manager / journal / state / policy / transaction / provider（file + http）
                      / archive / delta / tree_delta（实验）/ health / helper / platform / process
                      / scheduler / events / lock / hash / links / fsutil / failpoint / manifest
                      / signature / version / error
crates/relayup-cli/   CLI 六个 bin：
  relayup             发布端 keygen/sign/verify/delta + 宿主端 check/update/recover/status/platform-verify
  relayup-updater     独立更新器（apply）
  relayup-helper      特权 helper（serve，Unix socket / Windows named pipe）
  relayup-service     Windows 服务托管（install/uninstall/run/start/stop/status；非 Windows 返回 Unsupported）
  relayup-boot        监督应用与 --recover-pending
  relayup-demo-app    健康上报演示程序（ready / failure / timeout / none）
crates/relayup-core/examples/tree_delta_lab.rs  树级增量实验 harness
crates/relayup-ffi/   C ABI（cdylib + staticlib，仅 check）与 include/relayup.h
```

---

## 3. 清单格式与 Ed25519 签名

### 3.1 清单示例

```json
{
  "schema": 1,
  "product": "demo",
  "version": "2.0.0",
  "build": 2,
  "channel": "stable",
  "rollout": 100,
  "mandatory": false,
  "minimum_os": "12.0",
  "architectures": ["arm64", "x86_64"],
  "release_notes": "修复崩溃并提升启动速度",
  "release_notes_url": "https://example.com/notes/2.0.0",
  "key_id": "release-2026-b",
  "signature_url": "manifest.sig",
  "artifact": {
    "url": "payload",
    "size": 0,
    "sha256": "<目录树哈希或文件哈希>",
    "install_mode": "tree",
    "mirrors": []
  }
}
```

字段以 relayup 为基准，标注了 rs 的兼容扩展：

- `version` + `build`：版本比较以 `build` 为主，`version` 用于展示/语义比较；`build` 为 `u64`，全链路不截断。
- `channel`：空表示对所有渠道可见；非空必须与宿主渠道一致，最长 64 字符。
- `rollout`：0–100；数字或 `{"percentage": 0-100}` 两种写法都接受；按 `sha256(device_id|version|build)` 稳定分桶，未命中视为无更新。实现取十六进制摘要前 8 个字符解析为 `u32` 再 `% 100`，与 C++ 主线 `rollout_bucket` 一致；`2^32 % 100 = 96`，桶偏差约 2.3e-8。共享测试向量见 `crates/relayup-core/tests/vectors/rollout_buckets.json`。
- `mandatory`：仅供宿主 UI/运维展示，事务语义不变；check 输出会带上该字段。
- `minimum_os` / `architectures`：两者都执行。`minimum_os` 按数字点分组件与当前系统版本比较：macOS 取 `kern.osproductversion`，Linux 优先 `/etc/os-release` 的 `VERSION_ID`、回退内核版本，Windows 用 `RtlGetVersion`；不满足或当前版本不可读时返回不可用。非数字字符会被忽略；兼容别名 `minimum_system_version`。
- `architectures` 兼容别名 `supported_architectures`，最多 32 项；`arm64`、`x64`/`amd64` 会归一为 Rust 的 `aarch64` / `x86_64`。
- `release_notes` / `release_notes_url`：透传给宿主；`release_notes` 兼容别名 `notes`，上限 1 MiB。
- `key_id`：选择可信公钥的提示，不是信任来源；最长 128 字符，未知或已吊销直接拒绝。
- `signature_url` / `signature`：detached 签名文件或内嵌签名，两者至少要有一个；二者都有时优先内嵌。`signature_url` 与 `artifact.url` 走同一解析规则。
- `artifact.url`：`file` provider 下是 feed 根目录内的安全相对路径；HTTP provider 下相对路径按清单 URL 解析，绝对 `https://` 直接使用，绝对 `http://` 仅允许 `localhost` / `127.0.0.1`，其他主机报 `InvalidManifest`。
- `artifact.sha256`：文件模式是文件 SHA-256；tree 模式是目录树哈希（见 3.4）。
- `artifact.install_mode`：`tree`（默认）或 `file`。
- `artifact.mirrors`：HTTP provider 的回退镜像，按顺序尝试。
- `artifact.deltas`：单文件安装模式下的 RLDP2 补丁。每项含 `format`（默认 `rldp2`，其他值在清单校验时报 `Unsupported`）、`url`、`from_sha256`、`to_sha256`、`size`；`to_sha256` 必须等于 `artifact.sha256`。补丁 404、下载超时、超过 `StageLimits`、应用失败、哈希不匹配或 `install_mode: "tree"` 时回退全量 `artifact.url`，主产物失败后再按 `artifact.mirrors` 顺序回退。`FileProvider` 与 `HttpProvider` 都实现 `stage_delta`：HTTP 下载补丁后调用 `delta::apply_file` 流式应用，并再次核对目标 SHA-256；只有本机已存在 `from_sha256` 匹配的基文件时才会尝试增量。
- `artifact.archive` / `expanded_size`：`archive=true` 仅支持 tar / tar.gz / `.tgz` 的受控解包，`expanded_size` 用于解包上限；zip 返回 `Unsupported`。HTTP provider 的 `tree` 载荷必须打包成 archive；未打包目录只有 `FileProvider` 支持。

### 3.2 签名方案

- 算法：Ed25519（`ed25519-dalek`）。
- 签名对象：**清单文件的完整原始字节**，不做 JSON 规范化；签完不得再改一个空格或换行。
- 签名编码：base64（64 字节签名）。签名文件建议一行，读取时 trim 前后空白，上限 64 KiB（与 C++ relayup 的 `kMaxSignatureBytes` 一致）。本地清单与签名入口不得是符号链接。
- 公钥：32 字节，base64；私钥文件为 32 字节 seed 的 base64（`<out>.secret`），权限在 Unix 上设为 0600。
- `key_id`：默认 `SHA-256(32 字节公钥)` 的前 32 个十六进制字符，也可用可读别名。
- 可信公钥规格：`id=base64`、`base64`，`!id=base64` 表示已吊销。重复 `id` 直接拒绝。
- 验签策略与 relayup 一致：
  1. 清单声明 `key_id`：只接受同 id 且未吊销的密钥；未知或吊销直接拒绝。
  2. 未声明 `key_id`：按顺序尝试所有未吊销密钥，任一通过即接受。
  3. 全部吊销：拒绝，不退化为“无签名可用”。
- 公钥必须内置在宿主/更新器中，**绝不从清单或网络动态获取**。

### 3.3 校验顺序（fail closed）

1. 清单字节大小上限（8 MiB）、JSON 嵌套深度上限（64 层）、JSON 可解析、`schema == 1`；HTTP 响应体超限同样在解析前拒绝。
2. 字段校验：`product` 1–128 字符、`version` 1–64 字符、`build`、`rollout` 0–100、`channel` ≤64、`architectures` ≤32 项、`key_id` ≤128、`release_notes` ≤1 MiB、必须声明 `signature` 或 `signature_url`、`artifact.sha256` 为 64 位小写 hex、artifact/mirror/delta URL 为安全相对路径（HTTP provider 另允许绝对 `https://` 与 localhost / 127.0.0.1 的 `http://`，见 3.1）。
3. 验签（原始字节 + 签名 + key_id）。
4. product / 防降级 / 版本比较 / 渠道 / 灰度 / `minimum_os` / 架构过滤（顺序与 `UpdateManager::check_inner` 一致）。
5. stage 后重新计算 size 与 SHA-256。
6. 写 journal 时绑定清单原始字节、签名和实际命中的 key id。
7. 更新器再次验签并核对 journal 的 `update_id`、版本、build、产物哈希；任何不一致拒绝执行。

### 3.4 目录树哈希

tree 模式对 payload 目录做确定性哈希：

```text
前缀 "updater-tree-v1\n"；
按原始相对路径字节序排序；
文件： "<relative-path>\0<sha256-hex>\n"
链接： "<relative-path>\0link:<target>\n"
目录不参与；设备文件直接拒绝。
```

完整定义见 [`tree-hash-protocol.md`](tree-hash-protocol.md)（`updater-tree-v1` 的唯一权威出处），C++ `sha256_tree` 与 Rust `hash::sha256_tree` 都按它实现。要点：C++ 与 Rust 必须产生**逐字节相同**的记录序列（不照搬代码结构）；排序按相对路径的 **UTF-8 字节**（unsigned）比较，不用 Windows 的 UTF-16 顺序，非 BMP 字符也按 UTF-8 排；哈希层按字节处理路径，非法 UTF-8 文件名按原始字节参与，其他层仍可保留 UTF-8 严格校验。

`install_mode: "tree"` 允许安全相对符号链接（macOS `.app` 的 `Versions/Current` 等）：目标必须非空、相对、不含反斜杠，且相对于链接所在目录解析后不逃逸树根；Windows 上仍拒绝所有链接。

相对路径使用 `/` 分隔：Windows 的实际路径分隔符归一为 `/`；POSIX 文件名里的字面 `\` 保留，不做改写。feed payload、staging payload、事务 `new/`、安装目录四处使用同一函数，哈希一致才允许换入或提交。

跨实现共享向量：`crates/relayup-core/tests/vectors/tree_hash_vectors.json` 以 `expected.cpp` 为唯一真值，Rust 测试逐字节比对；覆盖相对链接、多级目录、空目录、大小写、特殊字符、反斜杠文件名、非法 UTF-8、Windows 非 ASCII 与 UTF-8/UTF-16 排序差异。

---

## 4. journal 状态机与回滚语义

### 4.1 两种 journal

- **交接 journal**：`<work_root>/journal-<update_id>.json`，宿主写，更新器读。
- **事务 journal**：`<transaction_parent>/.relayup-rs-<product>-<update_id>-<health_nonce>/journal/journal.json`，更新器写。`transaction_parent` 在 `work_root` 与安装根同卷时取 `work_root`，否则取安装根父目录；目录名继续包含每次 handoff 的 nonce，避免相同 feed 复用旧事务。
- 两者互为镜像，每次状态变更 `revision += 1`；打开事务时采用 `revision` 较新的实体。
- 事务目录带 `health_nonce`：`update_id` 只由清单与签名决定，同一份 feed 每次运行都会得到相同 id；若目录只按 id 命名，第二次运行会读到上一次已 `committed` 的镜像，`Transaction::open` 直接采纳终态并跳过写入，交接 journal 永远停在 `prepared`。nonce 每次 handoff 重新生成，同一 journal 恢复时仍命中同一目录，因此既保留崩溃恢复语义，又不会跨运行复用。
- 更新器仍然是独立会话、`stdin/stdout` 为 null，但 **stderr 重定向到 `<work_root>/updater-<update_id>.log`**。父进程保留 `Child` 句柄轮询 `try_wait()`；子进程异常退出或 `--wait` 超时时，把退出码与日志尾部（最多 4096 字节）写入 journal 的 `updater_failure` 字段，并拼进 `--wait` 的超时错误。该字段只是诊断信息，不参与状态机，终态 journal 不会被覆盖。

`update_id`（与 relayup 同构）：

```text
SHA256("relayup-rs/update-id/v1"
       || u64_be(len(product)) || product
       || u64_be(len(manifest_raw)) || manifest_raw
       || u64_be(len(signature)) || signature)
```

journal 只描述已签名更新和恢复状态，**不保存** `install_root`、staging/backup 路径或启动参数；这些来自可信 `ApplyPolicy`。因此篡改 journal 路径不能扩大写权限。

- **状态文件**：`<work_root>/update-state.json` 的 `products` 下按 product 分别保存 `device_id` 与 `highest_build`；旧格式（顶层 `device_id`/`highest_build`）加载时迁移到当前 product。设备身份、rollout 分桶和防降级记忆因此按 product 隔离；换 work root 仍会重新生成 device_id 并重置该 work root 下的记忆。`highest_build` 只在更新真正判定为 available 后写入。
- **已提交 build**：同目录 `applied-build.json` 只记录**成功提交**的 `product`/`build`/`version`/`update_id`，与 `highest_build`（见过的最高版本）分开。事务进入 prepared 时若目标 build 低于该值返回 `DowngradeRejected`；文件损坏或属于其他 product 时 fail closed。恢复旧事务时保留最高 build，不会回退。

### 4.2 状态

```text
prepared → materializing → ready → applying → applied
         → health_wait → health_passed → committed

applied / health_wait 失败
         → rollback_pending → rolled_back

health_passed 后失败 / ack 丢失 → 直接提交（不回滚）
```

| state | 含义 | 再次进入 |
| --- | --- | --- |
| `prepared` | 交接已建立，尚未物化 | 校验身份后开始物化 |
| `materializing` | 正在复制 payload 到安装卷 `new` | 删除不完整 `new`，重新复制并复核哈希 |
| `ready` | `new` 完整且哈希通过 | 执行同卷换入 |
| `applying` | 正在备份、搬运保留项或换入 | 根据 `install/new/old/rejected` 与保留暂存实体恢复；保留数据会改变新树哈希，不能只靠哈希判定是否已换入 |
| `applied` | 新实体已就位 | 进入健康握手 |
| `health_wait` | 已记录子进程身份，等待 ready/failure | 子进程存活则等待；提前退出/超时回滚 |
| `health_passed` | ready 已验证且已持久化 | 直接提交（ack 丢失也不会误回滚） |
| `committed` | 新版本健康且提交完成 | 幂等（终态） |
| `rollback_pending` | 需要恢复旧版，可能被存活进程阻塞 | 可重复恢复；不强杀业务进程 |
| `rolled_back` | 旧版已恢复；首次安装没有旧版时保留新实体 | 终态 |

### 4.3 换入与回滚不变量

- `work_root` 与安装根可以跨文件系统；payload 先物化到安装卷事务 `new/` 并复核哈希，之后所有换入/回滚都是同卷 rename。`swap` 在进入 `applying` 之前用 `fsutil::same_volume`（Unix `st_dev`、Windows `dwVolumeSerialNumber`）断言，条件不满足时直接返回 `InvalidState`。
- 目录换入：`install → old`，然后 `new → install`。若 `old` 已存在（上次停在中途），先把残留 `old` 移入 `rejected` 再继续。
- 单文件换入：同一顺序，目标为 `install_root/relaunch_exe`，`old`/`new` 是对应文件。
- 回滚不先删除安装根：先把当前新实体改名为 `rejected`，再把 `old` rename 回原位；第二步失败时旧版仍在事务目录，可再次恢复。
- 首次安装（`old` 缺失）：回滚不移动新实体，保留安装根并直接进入 `rolled_back`；不会留下空目录或停在 `rollback_pending`。
- `ready` 之前任何失败都不能留下半成品；`new` 只能来自 staging 的完整复核拷贝。
- 健康通过后，**先持久化 `health_passed`，再回 ack**；ack 丢失时恢复直接提交。
- 恢复只依据事务实体与已验证状态，不信任路径字符串。
- 无法安全恢复（业务进程仍占用安装目录）时保持 `rollback_pending`，返回可重试错误，不强杀业务应用。
- 提交后按 `keep_backups` 清理现场：默认 `1` 保留 `old/` 与 `rejected/`；设为 `0` 时删除两者。清理失败记录 `entity remove failed`，不影响 `committed`。
- `work_root` 与实际 `staging_root` 都不得位于 `install_root` 内（同目录也算嵌套），避免整根改名把交接 journal、状态或暂存载体一起搬走；反向嵌套不禁止。
- 保留清单：`ApplyPolicy.preserved_paths` 来自 CLI 或受保护的 helper 配置，是本次/授权上限；journal 的 `preserved_paths` 必须是它的子集。路径使用协议层平台中立判定，拒绝绝对路径、Windows 盘符形、空/`.`/`..` 段、重复或尾部分隔符；解析时排序去重，写前要求规范形且 `preserved_carried ⊆ preserved_paths`。file 模式不允许非空申请集。
- 保留搬运只在 tree 模式、`install → old` 之后执行：`old/<rel>` 复制到 `new/<rel>.relayup-preserved`，第一段成功后立即把 `<rel>` 写入 `preserved_carried` 并双写持久化；随后删除 `new/<rel>` 的包内同名项并 rename 暂存就位。保留目录内的链接/reparse point 与路径父链一样拒绝，不能借复制逃逸事务树。
- `old/<rel>` 在 `committed` 前绝不删除。健康失败回滚把 `old/` 整体恢复，因此保留数据原样返回。进入 `committed` 后才逐项尽力删除 carried 原件；对已是 `committed` 的 journal 再恢复只补做清理，不增加 revision。
- 保留项原本不存在只记 `preserved missing`；已 carried 但 scratch 与 landing 都缺失时从 `old/` 重搬，三者都缺失则失败，不允许包内容顶替。

### 4.4 崩溃恢复矩阵（`applying` / `rollback_pending`）

| 现场 | 动作 |
| --- | --- |
| `new` 存在、安装根缺失、`old` 存在 | 重入保留判位与两段搬运，然后 `new → install`，继续健康握手/提交 |
| 新实体已安装、`new` 不存在 | 不做树哈希比较，直接视为 `applied`（保留数据会改变哈希） |
| 安装根存在且 `old` 存在，`new` 仍在 | 现场冲突，返回错误并保留实体，不盲目删除 |
| `old` 存在且需要回滚 | 必要时先把当前安装根移入 `rejected`，再 `old → install`，`rolled_back` |
| 安装根存在，`old` 缺失（首次安装失败或 `old` 已恢复） | 保留安装根，进入 `rolled_back` |
| 安装根缺失，`old` 缺失，`new` 存在 | `new → install`，视为 `applied`，继续健康 |
| 安装根缺失，`old`/`new` 都缺失 | 不可恢复，返回 `InvalidJournal`，保留现场 |

`relayup recover --journal <path>` 从当前状态继续；`relayup-updater` 启动时也会先走同一恢复逻辑。恢复命令必须重新提供相同的 `--preserve` 授权上限。`relayup-boot --recover-pending` 扫描 `work_root` 与安装根父目录的 handoff/事务镜像，按 `update_id + health_nonce` 区分不同运行（同一签名清单的重试会有相同 `update_id`）；同一事务优先以顶层 handoff 作为写回目标，同时打开较新的 mirror 合并 `preserved_carried`，输出扫描计数，单项失败或损坏 journal 不阻断其余事务，最终返回错误。`committed` 不按普通终态跳过，而会补做 old 侧保留源与 `keep_backups=0` 清理；其他终态计入 `already_terminal`。工作区/暂存区的嵌套判断在 Windows 上使用 `CompareStringOrdinal` 忽略大小写，macOS 也保守忽略大小写，避免不同写法绕过安装根边界。

---

## 5. 提权 helper 的进程模型（已实现 protocol 4）

与 relayup helper protocol 4 对齐：

```text
宿主/更新器            特权 helper
  │  请求：Journal + payload_path 引用
  ├──────────────────────────────►│
  │                               │ 1. 校验客户端身份（Unix peer credential / Windows token SID）
  │                               │ 2. 从受保护配置构造 ApplyPolicy（product/install_root/relaunch_exe/公钥）
  │                               │ 3. 把 payload 复制到特权事务目录，再验签/哈希
  │                               │ 4. 执行事务换入、健康握手、提交或回滚
  │                               │ 5. 以登录用户身份重启应用
  │◄──────────────────────────────┤
```

要点：

- helper 不接受请求中的任意执行路径；`install_root`、`relaunch_exe`、公钥与 `preserved_paths` 授权上限全部来自 root/Administrator 所有的 `HelperConfig`。`preserved_paths`、`relaunch_args` 若存在，必须是字符串数组；显式 `null` 等同缺键的空数组，标量或混合非字符串项拒绝，不再静默跳过。
- `HelperConfig::load` 默认强制属主：Unix 要求 uid 0，Windows 要求 SYSTEM / Administrators / 当前提权用户；Unix 仍拒绝 group/other 可写（`mode & 0o022`）。开发/测试可显式使用 `relayup-helper serve --allow-insecure-config-owner`（或 `HelperConfig::load_with_owner_check(path, false)`）绕过属主校验，绕过时启动打印警告。12600K 真机结果见 §8.2。
- `HelperConfig` 在 Unix 必须显式配置 `allowed_uid`，在 Windows 必须配置 `allowed_account` 且 `socket_path` 为 `\\.\pipe\...`；缺失即拒绝启动。
- 请求只携带更新实体（journal）和 payload 引用；helper 把它复制到自己的 staging（`work_root/stage-<update_id>`）后重新校验，避免用户可写路径直接 rename 到系统目录。若宿主已 stage 到同一位置则原地校验。
- 线协议为一行 JSON：请求 `{protocol, update_id, journal_path, payload_path}`，响应 `{protocol, ok, message, journal?}`；当前 `protocol = 4`，非 4 直接拒绝，请求体上限 64 KiB，配置文件上限 1 MiB。
- 平台形态：
  - macOS：Unix domain socket，`LOCAL_PEERCRED` 校验客户端 uid。
  - Linux：Unix domain socket，`SO_PEERCRED` 校验客户端 uid。
  - Windows：named pipe，`ImpersonateNamedPipeClient` 后比对 token SID；`allowed_account` 必填，SDDL 只放行 SYSTEM / Administrators / 该账号。
- 启动与托管：helper 必须以 root/Administrator 身份运行。Windows 用 `relayup-service` 注册为 LocalSystem 自启动服务（SCM failure actions + 活动会话 relaunch，见 §8.2）；Linux/macOS 仓库不提供 launchd / systemd 单元，从 SSH 会话直接启动会随会话退出，实际使用需由外部服务或“最高权限”计划任务托管。

---

## 6. 平台范围

| 平台 | 状态 | 说明 |
| --- | --- | --- |
| macOS | **已验证** | 目录事务替换、Unix socket 健康握手、同卷 rename；`codesign` / `spctl` 平台签名校验。 |
| Linux | **已验证** | Debian 13 真机；同一套 POSIX 代码，Unix socket helper + `SO_PEERCRED`。 |
| Windows | **已验证** | 目录/文件同卷 rename、named pipe 健康握手与 helper、`relayup-service` 服务托管（自启动 + failure actions + 活动会话 relaunch）、Authenticode（`WinVerifyTrust`）均实测。 |
| 其他 | 不支持 | 明确返回 `Unsupported`。 |

Windows 的额外约束：

- 运行中的 exe 不能覆盖但通常可以改名；换入仍采用 `install → old`、`new → install`，任何一步失败都保留可恢复实体。
- 更新器放在 `%LOCALAPPDATA%\<Vendor>\<Product>\updater\<version>\`，不放进安装目录。
- 宿主若把 updater 放进 “退出即杀” 的 Job Object，需要 `CREATE_BREAKAWAY_FROM_JOB` 或不共用 Job。
- 文件被占用时进入 `rollback_pending`，下次恢复重试，不强杀业务应用。
- `process::start_id` 在 Windows 使用 `GetProcessTimes` 的创建时间（FILETIME 转 u64），Linux/macOS/Windows 三平台都有实际值；恢复时同时比对 PID 与启动时间。

---

## 7. 测试策略

### 7.1 分层

1. **单元测试**（`relayup-core`）
   - 清单解析/字段校验/`archive` 拒绝/不安全 URL 拒绝/JSON 深度上限。
   - Ed25519 签名往返、篡改拒绝、key id 选择、吊销、重复 id。
   - 目录树哈希确定性、安全相对符号链接保留、越界链接拒绝。
   - `update_id` 派生、journal 序列化/原子写、版本比较、防降级、灰度分桶。
   - 归档受控解包、RLDP2 内存/流式应用、树级增量实验往返与断链回退。
   - HTTP resolver（相对/绝对/证书）、可重试状态码集合、helper 配置与平台校验、`fsutil::same_volume`。
2. **集成测试**（temp 目录）
   - staging 复制 + 哈希复核（file/tree/archive/delta）。
   - transaction 物化/换入/回滚/恢复矩阵。
   - 健康握手：ready、failure、错误 nonce、提前退出、超时。
   - HTTP provider（`tests/http_provider.rs`）：镜像回退、Range 续传、重试/退避、残缺内容、增量失败回退。
3. **端到端测试**（`relayup-cli/tests/e2e.rs`，使用真实 bin）
   - 生成密钥 → 写清单 → 签名 → 本地 feed → `relayup update --wait`。
   - 成功更新：新版本文件就位，journal `committed`。
   - 健康失败真回滚：新应用报告 failure 后退出，安装目录恢复旧版本，journal `rolled_back`。
   - 超时回滚：新应用不报告并延迟退出，updater 超时后在宽限期内等待退出并回滚。
   - 崩溃恢复：`RELAYUP_FAILPOINT` 让 updater 在换入中途 abort，`relayup recover` 后安装目录处于旧版或新版之一，绝不缺失。
   - 其余：真实进程终止、Windows 独占句柄、archive、符号链接、纯 delta、helper（Unix socket / Windows named pipe）、boot 恢复、事件顺序、换 work root 重跑、更新器启动即失败诊断、绝对 HTTP URL 全链路与非 localhost 拒绝、大 build 号、旧签名清单重放拒绝。

   CI 的绝对 URL e2e 只使用 `http://127.0.0.1`，不做封闭的 HTTPS 端到端；CI 全绿不代表 HTTPS 下载链路已被 CI 覆盖（原因与替代证据见 8.1）。

### 7.2 “健康检查失败要真回滚”怎么验证

1. feed 中放新版本 payload，relaunch 参数带 `--health-mode failure`。
2. `relayup update --wait` 拉起 updater；updater 完成换入后启动新应用。
3. 新应用通过 Unix socket 发送 `status=failure` 并退出；updater 记录 `rollback_pending`。
4. 断言：
   - 安装目录的 `version.txt` 仍是旧版本；
   - 安装目录哈希等于旧版本树哈希；
   - journal 最终为 `rolled_back`；
   - 事务目录保留 `rejected/`（被替换的新实体），`old/` 已 rename 回安装根（因此不再存在）。
5. 超时路径用 `--health-mode timeout --sleep-ms 1500`，健康超时 500 ms；updater 不能立即强杀，而是在宽限期内等子进程退出后回滚。

### 7.3 “替换必须原子”怎么验证

macOS 与 Windows 都使用同一套 failpoint + 恢复逻辑；完整验证矩阵如下：

1. **failpoint 注入**：在 `after_install_to_old`、`after_new_to_install`、`after_health_passed` 等位置 `abort()`，每个用例结束后运行 `relayup recover`。
2. **不变量断言**：
   - 任意时刻安装根要么是完整旧版、要么是完整新版，不能为空或半棵树；
   - `old/new/rejected` 至少保留一份可恢复实体；
   - 恢复后安装根哈希必须等于其中之一的树哈希；
   - journal 最终只能是 `committed` 或 `rolled_back`。
3. **文件占用测试**（Windows 已执行）：e2e `locked_install_entity_fails_and_recovers_without_corruption` 用 `CreateFileW(GENERIC_READ, share_mode = 0)` 独占打开 install 实体，使 `Transaction::swap` 把 install 改名为 `old` 时失败。断言：update 返回 `FileLocked`、旧版内容原样保留（版本 1.0.0）、journal 停在 `applying`、updater stderr 含 `failed to move install entity to old`；关闭句柄后 `relayup recover` 把 journal 置为 `rolled_back`，同一 feed 重试到达 `committed` 2.0.0。为此 `recover_applying` 增加了“install 存在且 old 不存在”的安全分支，避免被占用后的 journal 卡在“no consistent install entity”。
4. **同卷验证**（三平台已执行）：`fsutil::same_volume` 在 Unix 读 `st_dev`、Windows 读 `GetFileInformationByHandle().dwVolumeSerialNumber`（目录句柄带 `FILE_FLAG_BACKUP_SEMANTICS`），路径不存在时取最近存在的祖先。`Transaction::swap` 在 `transition(Applying)` 之前断言，跨卷直接返回 `InvalidState` 而不是换入中途失败；跨卷 payload 只出现在 staging → `new` 的物化阶段。单测 `paths_in_one_tempdir_share_a_volume`（全平台）与 `separate_filesystems_are_different_volumes`（Unix，比较 `/dev`）覆盖判定本身。
5. **真实崩溃**（三平台已执行）：e2e `real_process_termination_between_renames_recovers` 通过 `RELAYUP_HOLD_FAILPOINT` 让 updater 在 install→old 之后暂停并写 marker 文件，再用 `process::terminate`（Windows `OpenProcess(PROCESS_TERMINATE)` + `TerminateProcess`，Unix `SIGKILL`）真实终止；等待退出后断言 journal 为 `applying`，`relayup recover` 后为 `rolled_back`、版本回到 1.0.0、事务目录可删除。Windows 侧覆盖 `TerminateProcess` 路径；未单独使用 Job Object（若把 updater 放进“退出即杀”的 Job 需 `CREATE_BREAKAWAY_FROM_JOB`，见 README 限制），也未直接调用 `GetFinalPathNameByHandleW`/`handle.exe`，半替换句柄由“恢复后事务目录可删除 + 版本与哈希断言”侧面确认。
6. **原子性观测**：测试代码在换入前后轮询安装根；允许看到“旧版”或“新版”，不允许看到“不存在”或“混合”。

第 1、2、6 条已在 macOS 与 Windows 执行（failpoint + 恢复 + 哈希断言）；第 3–5 条已于 macOS、Windows、Debian 13 执行（Windows 覆盖文件占用与 `TerminateProcess`；三平台覆盖真实 `SIGKILL`/`TerminateProcess` 终止与同卷断言）。

### 7.4 构建与运行

```bash
cd relayup-rs
cargo build            # target 目录由 .cargo/config.toml 放到 workspace 外
cargo test             # 单元 + 集成 + e2e（本机或 CI）
```

---

## 8. 里程碑

- **M0（已完成）**：workspace、本地 file feed、Ed25519、全量 tree/file 事务、健康握手、回滚、崩溃恢复、CLI、文档、macOS e2e。
- **M1（已完成）**：`HttpProvider`（HTTPS、镜像回退、Range 续传、超时与 5xx/传输错误重试、大小上限）、`AutoCheckScheduler`（interval + jitter + check-on-start）、CLI feed URL 与 `--repeat-seconds`。
- **M2（已完成，zip 不在范围）**：`archive`（tar/tar.gz/`.tgz` 受控解包，拒绝链接/越界路径，`expanded_size` 与文件数上限）；`delta` 为自研有界 RLDP2 二进制补丁（base/target 哈希、输出上限），用于**单文件安装模式**；树级增量有独立实验模块（`tree_delta.rs` + example）但未接入更新路径，生产路径回退全量；zip 解包返回 `Unsupported`。
- **M3（Unix 与 Windows 已实现，自更新不在范围）**：
  - `relayup-helper`：helper protocol 4，受保护 `HelperConfig`（Unix 拒绝 group/other 可写），Unix socket + `SO_PEERCRED`（Linux）/ `LOCAL_PEERCRED`（macOS）客户端校验，Windows named pipe + `ImpersonateNamedPipeClient` 后比对 token SID（`allowed_account` 必填，SDDL 仅放行 SYSTEM/Administrators/该账号），payload 复制后复核哈希再执行事务；`relayup update --helper-socket` 在两端走同一通道。Windows 端由 `relayup-service` 注册为 LocalSystem 自启动服务：SCM failure actions 5s/10s/30s 重启（非崩溃退出也算失败），服务内 helper 线程异常退出后 5s 自重启；服务模式用 `WTSQueryUserToken` + `CreateProcessAsUserW` 把程序启动到活动控制台会话，并把健康管道 ACL 放宽到 Interactive Users（nonce/pid 仍校验）。非提权令牌仍会拒绝服务。
  - `relayup-boot`：监督应用、早期退出后恢复 journal；`--recover-pending` 扫描 work root 与安装根父目录中的 handoff/事务镜像并逐个恢复。
  - `platform`：macOS `codesign --verify --deep --strict` + `spctl -a -t exec`；Windows `WinVerifyTrust` Authenticode（缓存/离线链校验，未签名、不受信根、摘要不符均返回 `verified:false` 与原因）。
  - Windows health IPC：`HealthServer` 改为 named pipe（accept 线程 + 通道），应用侧 `report_ready/report_failure` 走同一管道；Windows 上 apply/回滚链路因此可用。
  - Windows 重启令牌与特权：pipe 授权时复制客户端主令牌并仅用于本次 apply；`windows_relaunch` 观测/按需启用并还原 assign-primary、increase-quota、impersonate，按 `AsUser → WithToken` 矩阵选择 API，写入子进程 SD、TokenDefaultDacl、`TOKEN_ADJUST_SESSIONID` 和用户环境块。普通非服务、无客户端令牌的本地重启仍走原 `CreateProcess`。
  - Windows 落地 DACL：`windows_acl` 在 tree 根复制前、file 复制后及 swap 前投影安装根/父目录 DACL，继承 ACE 转显式、文件清继承 flags、四元组去重、64 条上限并复读复核；写 `transaction acl staged` 或失败原因，不递归修改 payload 子项。
  - 真实回滚恢复旧树后使用同一凭据路径重启旧程序并清空健康握手变量；swap 失败及两次 rename 后、终态持久化前的恢复也补做启动收敛。`rolled_back` 先于旧版启动落盘，只表示文件系统恢复完成；实际 spawn 失败写日志并作为本次错误返回，不把状态退回 `rollback_pending`，终态 recovery 不重复启动。首次安装无 old 树时不启动旧版。Windows 用户环境块在 `ImpersonateLoggedOnUser` 下读取并始终 `RevertToSelf`；复制令牌和子进程 SD 由局部 RAII 清理，特权恢复项在启用前登记、复核禁用后才移除。
  - 更新器自更新不在范围内，不实现。
- **M4（已完成，C ABI 最小集）**：`events`（`UpdateEvent`、`console`/`jsonl` sink，`relayup check/update --events ... --events-file ...`）；清单新增 `mandatory`，check 输出带 `channel/rollout/mandatory`；`relayup-ffi` 提供 `relayup_rs_check_file_feed` / `relayup_rs_version` / `relayup_rs_free_string` 与 `include/relayup.h`，仅覆盖 check，apply 仍由 `relayup-updater` 进程完成。

### 8.1 当前验证基线（macOS）

- `cargo build --workspace`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo fmt --all --check` 全通过。
- 2026-12-07 对提交 `670140d` 对应代码：`cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings` 通过；`cargo test --workspace -- --test-threads=1` 全通过，共 **190** 项（119 core + 30 HTTP + 31 CLI e2e + 3 FFI + 2 service + 3 helper 协议向量 + 2 tree-hash 向量）。并行全量曾有一次既有 HTTP 5xx 重试计数波动（3/4），该用例单独连续 3 次通过，最终串行全量通过。
- 覆盖范围：commit、健康失败/超时回滚、首次安装失败保留现场、rename 间与换入后崩溃恢复、真实进程终止恢复、保留文件/目录及包内同名让位、保留数据随旧树回滚、越权申请在移动前拒绝、work root 嵌套拒绝、`preserve-copy` 后崩溃续作、carried 载体丢失重搬、old 同失判红、多 pending handoff/mirror 扫描与写回合并、swap 失败/健康失败/两次 rename 后崩溃窗口的旧树恢复与旧版重启、旧版启动失败保持 rolled_back 且终态恢复不重复启动、archive、安全相对符号链接、纯 delta、helper、boot 恢复、事件顺序、同一 feed 换 work root 重跑、更新器启动即失败诊断、绝对 HTTP URL 全链路、非 localhost http 拒绝、大 build 号、旧签名清单重放拒绝；HTTP 重试/TLS/delta 回退与既有平台测试保持通过。共享 `protocol_vectors.json` 已同步到 C++ v0.5.2，helper request/reply 与 journal v4 扩展逐字节比对。
- 本批次未在 Windows/Linux 真机复跑。2026-12-07 使用 `cargo-xwin 0.24.2` 自动准备 MSVC CRT/Windows SDK，已通过真实 `ring` C 编译、完整 workspace/all-targets Windows 检查、`relayup-core` 全部目标 `clippy -D warnings`、workspace bins 构建链接，以及 `cargo xwin test --target x86_64-pc-windows-msvc --workspace --no-run`；产物为 PE32+ x86-64。临时 ring 构建桩已不再需要。上述结果不包含 Windows 测试执行，不能据此宣称服务 Session 0、UAC WithToken、句柄生命周期或真实 NTFS 继承已通过运行时验收。
- **CI 内 HTTPS 覆盖边界**：绝对 URL 的 e2e 只使用 `http://127.0.0.1`，不做封闭的 HTTPS 端到端。`HttpProvider` 的 TLS 根证书由 `ureq`/webpki 在编译期固定为公共根，测试自签证书需要测试 CA 注入或测试专用开关，已决定不采纳，避免污染生产路径。绝对 `https://` 由 provider 的 resolver 单测与 8.4 的公网 `dl.xiaotu.online` 真机链路覆盖；CI 全绿不代表封闭 HTTPS 端到端已覆盖。
- macOS 发布签名（真机，2026-12-01）：六个 release 二进制用 `Developer ID Application: Yuwei Lin (BMCUC4B6XX)` 加 hardened runtime 与 timestamp 签名，`codesign --verify --strict` 全部通过；DMG 签名后提交 `notarytool`，返回 `Accepted`（submission id 记录在本地验证输出），`stapler staple` + `validate` 通过，`spctl --assess --type open --context context:primary-signature` 返回 `accepted source=Notarized Developer ID`。裸 CLI 二进制用 `spctl --type execute` 会得到 "does not seem to be an app"（CLI 不走 app 评估），因此以 `codesign` 验证为准；tar.gz 内二进制与 DMG 内容同哈希，已随 DMG 公证。

### 8.2 Windows 真机验证基线

- 机器：i5-12600K，Windows 11 专业版 build 26300，`stable-x86_64-pc-windows-msvc`，SSH 会话为已提权管理员令牌。
- **以下是历史基线，不代表 v4 本批次已复跑。** 2026-12-01 HEAD `1ea6207` 在 12600K 真机全绿 108 项；后续 retry/TLS/helper/tree_delta 以及本次 preserved/recovery scan 用例均未在该机复跑。旧的按平台估算 122 项已失效，下一次真机或 CI 汇总后以新数字为准。
- Windows 的 core 比 macOS/Linux 净少 3 项：Windows 有 SID 解析、named pipe、Authenticode、`start_id`、Windows 符号链接拒绝等平台用例，但 Unix 专属用例（Unix socket、SIGKILL、权限位、非 UTF-8 文件名等）更多，抵消后净少 3；HTTP 少 1 项（`http_file_payload_is_marked_executable` 仅 Unix）；e2e 两侧均 19（Windows 专属独占句柄与 named pipe 两项，对 Unix 专属符号链接与 Unix socket helper 两项）。CI 的 `Summarize test counts` step 会把每个 test binary 的 `test result:` 行与总数写入 Step Summary，后续以该输出为准。
- 崩溃恢复第 3–5 条（真机）：`real_process_termination_between_renames_recovers` 用 `RELAYUP_HOLD_FAILPOINT` 暂停 updater 后以 `TerminateProcess` 真实终止，`recover` 后 journal 为 `rolled_back`、版本回到 1.0.0、事务目录可删除；`locked_install_entity_fails_and_recovers_without_corruption` 用不共享写的 `CreateFileW` 独占 install 实体，update 返回 `FileLocked`、旧版保持完整，关闭句柄后 `recover` + 重试到达 `committed` 2.0.0；`fsutil::same_volume` 用 `dwVolumeSerialNumber` 判定，`swap` 在 `Applying` 之前断言同卷。
- 失败诊断回归：`failed_detached_updater_is_recorded_in_the_journal_and_the_wait_error` 用一个启动即退出的替身更新器（demo app 拒绝 `apply` 参数，clap 退出码 2），断言 journal 记录 `exit_code == 2` 与含 "unexpected argument" 的 stderr 尾部，且 `--wait` 报错同时带出退出码和 stderr，而不是只报 timeout。
- 事务隔离回归：`update_in_a_new_work_root_does_not_hit_a_stale_transaction_mirror` 在已提交的 install root 上换新 work root 重跑同一 feed，断言 journal 达到 `committed`、`revision > 0`、安装版本 2.0.0；修复前该场景会读到上一次的终态镜像并卡在 `prepared`。
- helper 通道（真机）：新增 `privileged_helper_applies_the_handoff_over_a_named_pipe` e2e，用 `allowed_account` + `\\.\pipe\...` 配置启动 `relayup-helper`，`relayup update --helper-socket` 经 named pipe 提交，journal 为 `Committed`、安装版本 2.0.0；覆盖提权令牌、SID 校验、超时/错误响应路径。
- apply/回滚链（真机）：health IPC 改为 named pipe 后，commit、健康失败回滚、健康超时回滚、两处崩溃恢复、archive、纯 delta、boot 恢复、事件顺序等 e2e 在 Windows 全部通过。
- Authenticode（真机，`relayup platform-verify`）：
  - 未签名 exe → `verified:false`，`authenticode: unsigned (0x800B0100)`；
  - 自签名但根未受信 → `verified:false`，`authenticode: untrusted root (0x800B0109)`；
  - 自签名根导入 LocalMachine Root 后 → `verified:true`，`authenticode: ok`（与 `Get-AuthenticodeSignature` 的 Valid 一致）；
  - 签名后追加字节 → `verified:false`（WinVerifyTrust 报 `TRUST_E_NOSIGNATURE`，而不是 bad digest）。
  - 测试用自签名证书与临时产物在验证后已删除，未留在机器上。
- 非提权 helper（真机）：以 Medium 完整性级别启动 `relayup-helper serve`，被拒绝服务并返回 `PermissionDenied`，不是静默退出。
- `Program Files` 安装（真机）：安装到 `C:\Program Files\...`，由提权 helper 接收中等完整性客户端的 named pipe 请求，journal 到达 `committed`；安装目录 ACL 保持，Windows Defender 事件日志无相关拦截或静默回滚记录。
- HelperConfig 属主校验（真机，提交 `529ffee`）：`cargo build --workspace` 在 MSVC 下通过；配置属主为 `BUILTIN\Administrators` 时不带测试开关启动 helper，经 named pipe 完成真实更新，journal `committed`、`health_passed=true`，安装文件哈希与 feed 一致，新版本重启标记 `9.9.9` / `99`；属主改为 `I5-12600K\pc` 时 helper 正常启动（当前提权用户分支）；改为 `BUILTIN\Users`（`S-1-5-32-545`）时 helper 退出码 1 并返回 `PermissionDenied`；同配置加 `--allow-insecure-config-owner` 可启动并打印警告。验证后属主已恢复为 `BUILTIN\Administrators`。
- Windows 服务托管（真机）：`relayup-service install --start` 后 `sc qc` 显示 `AUTO_START` 与 `LocalSystem`，`status` 返回 `running`；通过服务托管的 named pipe 完成真实更新，`state=committed`、`health_passed=true`，安装文件哈希与 feed 一致，活动会话中 demo app 的 marker 为 `9.9.9` / `99`。`taskkill /F` 强杀服务进程后系统日志出现 SCM 7031，约 5s 后以新 PID 恢复，并通过恢复后的服务再完成一次 3.0.0 更新（同样 committed）。`stop` 优雅退出（日志 `helper stopped` / `service stopped`），`uninstall` 后 `sc query` 返回 1060。服务停止通过唤醒 named pipe 实现，不依赖硬杀。
- 仍需服务托管：无（已由 `relayup-service` 覆盖）。
- 仍未实测：真实 CA 代码签名证书、真实 root 提权；服务模式在“无活动控制台会话”时的回滚路径只按代码约束设计，未在断开所有用户会话的机器上实测。
- 不在范围内：Windows Authenticode 签名（无代码签名证书）、Linux systemd、zip、更新器自更新；树级增量仅保留实验模块，不接入更新路径。macOS 签名/公证在本机 `scripts/release-macos.sh` 中完成，GitHub Actions 只构建 Linux/Windows（macOS runner 排队约 15 分钟会被自动 cancelled）。

### 8.3 Linux 真机验证基线

- 机器：Debian 13（x86_64），`lin@192.168.50.130`；rustup stable 工具链（`~/.cargo/bin/cargo`），仓库克隆在 `~/relayup-rs-verify`，target 为 `~/.relayup-rs-target`。
- **以下是历史基线，不代表 v4 本批次已复跑。** 最近一次 Debian 13 真机全绿是 2026-12-01 HEAD `1ea6207` 的 112 项；后续 HTTP/helper/tree_delta 以及本次 preserved/recovery scan 用例需在下一次真机或 CI 汇总中复核，旧的 126 项估算不再作为当前结论。
- 完整 CLI 链路（真机）：check → 下载 → 替换 → 健康握手 → `committed`；`--health-mode failure` 触发自动回滚并到达 `rolled_back`，安装实体恢复旧版。
- helper（真机）：Unix socket + `SO_PEERCRED` 客户端校验生效，`relayup update --helper-socket` 经 helper 完成事务。
- 说明：helper 由当前 SSH 会话启动，Linux 侧未做 systemd 托管（不在范围）；会话结束进程即退出。

### 8.4 公网 HTTPS 验证基线（`dl.xiaotu.online`）

- 环境：macOS arm64 执行客户端；对象存放于阿里云 OSS bucket `xiaotu-update-sz`（`cn-shenzhen`），只使用隔离前缀 `relayup-test/`。凭据读取本机 `~/.config/xiaotu-updates/.env`，未写入仓库、日志或提交。
- 证书链：`DigiCert Global Root G2` → `Encryption Everywhere DV TLS CA - G2` → `CN=dl.xiaotu.online`，SAN 含 `dl.xiaotu.online` / `www.dl.xiaotu.online`，`openssl s_client -verify_hostname` 返回 `Verify return code: 0 (ok)`。
- 边缘层：`dl.xiaotu.online` CNAME 到 `xiaotu-update-sz.oss-cn-shenzhen.aliyuncs.com`；响应 `Server: AliyunOSS`，无 `Age` / `X-Cache` / `Via`，重复 GET 的 `x-oss-request-id` 每次不同，确认是 **OSS 直连而非 CDN**。
- 缓存头：分别以 `Cache-Control: no-store` 与 `max-age=600` 上传对象，响应原样返回对应值；`If-None-Match` 命中 ETag 返回 `304 Not Modified`；没有边缘缓存可观测。
- Range：`Range: bytes=0-1048575` 与 `bytes=1048576-` 均返回 `206` 且 `Content-Range` 正确；两段拼接的 SHA-256 与源文件一致。`curl --limit-rate` 中断在 409090 字节后 `curl -C -` 续传返回 `206 Content-Range: bytes 409090-12582911/12582912`，最终哈希一致。
- 重试：本地故障注入下，503×2 后成功（3 次请求，间隔约 100/200 ms）；持续 503 与连接立即断开均恰好重试 3 次后失败，错误 `retryable=true`。公网侧：不存在的对象返回 `HTTP 404`，0.09 s 失败且不重试；被过滤的 8443 端口耗时 30.36 s（3 × 10 s 连接超时 + 退避）后报 `Network`。生产 OSS 的 5xx 未能主动诱导。（以上为 2026-12-01 对齐 C++ 之前的记录；当前策略为 4 次、500ms 指数退避，见 [http-retry-policy.md](http-retry-policy.md)。）
- 完整链路：相对 `artifact.url` 的清单 + detached Ed25519 签名；`relayup check` 识别 `2.0.0+2`，`relayup update --wait` 经 HTTPS 下载 4,467,600 字节、暂存、换入、重启演示应用并收到健康握手，journal `state=committed`、`health_passed=true`，安装文件 SHA-256 与清单一致。改用 `--health-mode failure` 后 `state=rolled_back`、`health_passed=false`，安装实体恢复为旧版。
- 过程中发现并修复：HTTP provider 下载的 file payload 在 Unix 上是 0644，换入后重启报 `Permission denied (os error 13)`；`stage_from_http` 现在补齐执行位（`mode | 0o111`），并新增 `http_file_payload_is_marked_executable` 测试。
- 清理：测试结束后删除 `relayup-test/` 下全部 6 个对象，前缀列表为 0，对应 URL 返回 404。

### 8.5 缓存层与 CDN 验证清单（供主线参考）

以下内容属于生产部署参考，不是本探索仓库的交付范围。

**策略结论**

- 验证环境用 Debian 上的本地带缓存反向代理（nginx `proxy_cache`），仅用于验证缓存语义，不是上线方案。
- 生产应使用阿里云 CDN 加速域名回源 `xiaotu-update-sz` 桶。**不要用 ECS 自建缓存代理**：公网带宽小、单点故障，会拖慢站点。
- 事实澄清：`xiaotu.online` 是 ECS 站点；`dl.xiaotu.online` 是 OSS 直连（CNAME 到 `xiaotu-update-sz.oss-cn-shenzhen.aliyuncs.com`），当前前面没有 CDN。

**本地代理实测（2026-11-30，Debian 13，nginx 1.26.3）**

- 方式：普通用户解包 Debian nginx 包运行，监听 `127.0.0.1:18080`，回源 `https://dl.xiaotu.online`（`proxy_ssl_server_name on`），`proxy_cache_valid 200 20s`，响应加 `X-Cache: $upstream_cache_status`；测试对象仍在 `relayup-test/` 隔离前缀。
- 命中/回源：同一对象连续两次 GET，`X-Cache: MISS` → `HIT`，两次 SHA-256 相同。
- 过期：缓存 v1 后回源覆盖为 v2；20 s 内仍 `HIT` 且返回 v1，21 s 后 `EXPIRED` 且返回 v2。
- Range：完整对象预热后，`bytes=0-1048575` 与 `bytes=1048576-` 均 `206` 且 `X-Cache: HIT`，`Content-Range` 正确，两段拼接 SHA-256 与源文件一致。
- 断点续传：`curl --limit-rate 200k --max-time 2` 中断在 481472 字节，`curl -C -` 返回 `206`、`Content-Range: bytes 481472-12582911/12582912`，最终哈希一致。
- 更新器链路：`--feed http://127.0.0.1:18080/relayup-test/cdn/manifest.json`（清单内相对 `artifact.url` 经本地 http 解析）完成 check → 下载 43,620,368 字节 → 替换 → 健康握手 → `committed`，`health_passed=true`，安装哈希与清单一致；`--health-mode failure` 到达 `rolled_back`。
- 说明：nginx 未额外输出 `Age`，命中判断使用 `X-Cache`；以上均为**本地缓存代理**，不代表阿里云 CDN 行为。

**CDN 配好后的验证清单（每项含判定标准）**

1. **缓存命中与回源**：对同一 URL 连续 GET 两次。通过：首次 `X-Cache: MISS`（或 `Age` 缺失），第二次 `X-Cache: HIT` 且 `Age` 增长，两次 body SHA-256 相同。不通过：第二次仍 MISS，或内容/长度不同。
2. **过期回源**：TTL 设短（如 20 s），预热后回源覆盖对象。通过：TTL 内返回旧内容且 HIT，超过 TTL 后 MISS/EXPIRED 并返回新内容。不通过：TTL 后仍是旧内容，或未过期就返回新内容（除非主动 purge）。
3. **Range 透传**：先完整 GET 预热，再 `curl -r 0-1048575` 与 `-r 1048576-`。通过：两者均 `206`，`Content-Range` 的起始/结束/总长正确，拼接 SHA-256 与源文件一致。不通过：返回 `200` 全量、`Content-Range` 错误、拼接哈希不符。
4. **断点续传**：`curl --limit-rate ... --max-time ...` 制造部分文件，再 `curl -C -`。通过：续传返回 `206` 且 `Content-Range` 从已有偏移开始，最终哈希一致。不通过：回 `200` 重下、`416`、或哈希不符。
5. **更新器全链路**：用 CDN 域名作为 `--feed`，跑 check → 下载 → 替换 → 健康握手 → commit；再用 `--health-mode failure` 跑一次。通过：前者 `state=committed`、`health_passed=true`、安装哈希等于清单；后者 `state=rolled_back`。不通过：回滚失败、哈希不符、健康超时。
6. **5xx / 超时重试**：在边缘或源站制造 503，或指向不可达端口。通过：恰好 4 次尝试（退避 500ms / 1s / 2s），408/425/429/5xx 可重试，最终错误 `retryable=true`；连接超时按 10 s/次。不通过：不重试、重试次数不对、把其他 4xx 当可重试。注：生产 OSS 的 5xx 未主动诱导，5xx 重试目前只有本地故障注入证据。

**照单执行（本地缓存代理示例）**

```bash
# Debian，普通用户即可
mkdir -p /tmp/relayup-proxy/pkg && cd /tmp/relayup-proxy/pkg
apt-get download nginx
dpkg-deb -x nginx_*.deb /tmp/relayup-proxy/root
mkdir -p /tmp/relayup-proxy/tmp/{client,proxy,fastcgi,uwsgi,scgi} /tmp/relayup-proxy/cache
cat > /tmp/relayup-proxy/nginx.conf <<'EOF'
worker_processes 1;
pid /tmp/relayup-proxy/nginx.pid;
error_log /tmp/relayup-proxy/error.log notice;
events { worker_connections 256; }
http {
  access_log /tmp/relayup-proxy/access.log;
  client_body_temp_path /tmp/relayup-proxy/tmp/client;
  proxy_temp_path /tmp/relayup-proxy/tmp/proxy;
  fastcgi_temp_path /tmp/relayup-proxy/tmp/fastcgi;
  uwsgi_temp_path /tmp/relayup-proxy/tmp/uwsgi;
  scgi_temp_path /tmp/relayup-proxy/tmp/scgi;
  proxy_cache_path /tmp/relayup-proxy/cache levels=1:2 keys_zone=relayup:10m
                   inactive=120s max_size=512m use_temp_path=off;
  server {
    listen 127.0.0.1:18080;
    location / {
      proxy_pass https://dl.xiaotu.online;
      proxy_ssl_server_name on;
      proxy_ssl_name dl.xiaotu.online;
      proxy_set_header Host dl.xiaotu.online;
      proxy_set_header Accept-Encoding "";
      proxy_http_version 1.1;
      proxy_set_header Connection "";
      proxy_cache relayup;
      proxy_cache_key "$request_method$host$request_uri";
      proxy_cache_valid 200 20s;
      proxy_ignore_headers Cache-Control Expires Set-Cookie Vary;
      add_header X-Cache $upstream_cache_status always;
    }
  }
}
EOF
/tmp/relayup-proxy/root/usr/sbin/nginx -p /tmp/relayup-proxy -c /tmp/relayup-proxy/nginx.conf
# 之后按上面 1–6 用 curl / relayup 指向 http://127.0.0.1:18080/...
```

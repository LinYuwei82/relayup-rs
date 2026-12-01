# HTTP 下载重试与残缺内容策略

本文锁定 relayup-rs `HttpProvider` 的重试、退避与完整性判定行为。

**协议基准：C++ relayup。** 2026-12-01 起，参数与可重试集合已按 C++ 对齐；唯一有意保留的差异是“调用内带 `Range` 续传”（见第 3 节）。

- 实现：[`crates/relayup-core/src/provider/http.rs`](../crates/relayup-core/src/provider/http.rs)
- 测试：[`crates/relayup-core/tests/http_provider.rs`](../crates/relayup-core/tests/http_provider.rs)
- C++ 对照：[`src/http_provider_internal.h`](../../relayup/src/http_provider_internal.h)、[`src/http_provider_download.cpp`](../../relayup/src/http_provider_download.cpp)

文件 provider 不走这套逻辑。

## 1. 参数

| 项 | 值 |
| --- | --- |
| 最大尝试次数 | **4**（含首次），`MAX_ATTEMPTS = 4` |
| 退避 | **指数**：`500ms × 2^min(n, 4)`，n 为已失败次数（0 基）→ 500ms、1s、2s、4s，封顶 **8s** |
| 抖动 | **无** |
| `Retry-After` | **不读取、不遵守** |
| 连接超时 | 默认 10s |
| 读取超时 | 默认 60s（测试可注入更短值） |
| 重试预算 | 每个 URL 独立 4 次；mirror 依次尝试，各自拥有 4 次 |

4 次尝试的最坏额外等待为 500ms + 1s + 2s = **3.5s**。

## 2. 哪些会重试，哪些直接失败

**会重试**

- HTTP 状态码 **408 / 425 / 429 / 500–599**（与 C++ `retryable_status` 一致）。
- 传输类错误：连接失败/拒绝、DNS 失败、TLS 握手瞬时断连、连接重置、读超时。
- 响应体读取中断：manifest、签名、产物均适用。

**不重试**

- TLS 证书校验失败（`Security`，见第 4 节）。
- 其他 4xx（400/401/403/404/409/416 等）。
- 大小不符、SHA-256 不符（`HashMismatch`）。
- 超过大小上限（`Unsupported`）。
- 磁盘写入错误（`DiskFull` / `Internal`）。

## 3. 请求级与响应体级

- **manifest / 签名**：`fetch_body` 把“请求失败”和“响应体读取失败”放在同一个 4 次预算里；任一失败都可重试。
- **产物下载**：`download` 同样把请求失败与响应体读失败放在同一个 4 次预算里，不再叠加两层重试。

### 调用内 `Range` 续传（Rust 有意保留的差异）

产物写入 `<dest>.part`。若响应体读取中断：

- 下一次尝试按 `.part` 已写字节数发送 `Range: bytes=<n>-`。
- 服务器返回 **206** 且 offset > 0：追加写入。
- 服务器忽略 Range 返回 **200**：截断 `.part`，从头重下。

**C++ 目前不做调用内续传**：实测在“200 声明满长、半包断流”下，C++ 四次请求均为 `Range=-`，传输层报错后从 0 重来。Rust 保留调用内续传，视为有意差异，不视为需要对齐的偏差。

Rust 的 `.part` 只在单次 `download` 调用内有效（调用开始时会删除）；不做跨进程持久化、不发送 `If-Range`、未单独处理 416——这些不在本轮对齐范围内。

## 4. 证书错误（Security）

- 新增独立错误码 `ErrorCode::Security`，数值 **19**，对应 C++ `ErrorCode::Security` / `RELAYUP_ERROR_SECURITY = 19`；追加在枚举末尾，旧编号不变。
- TLS 握手时证书校验失败（未知签发者、过期、主机名不匹配、自签名等）由传输层直接映射为 `Security`，`retryable=false`：
  - 只发 **1 次**请求，不进入 4 次预算，不等待退避。
  - 同一 URL 不重试。
- 握手期**瞬时断连**（EOF、RST、连接失败）不是证书错误，仍是 `Network`，按 4 次指数退避重试。
- `Security` 仍允许镜像故障转移：主 URL 失败后继续尝试下一个 mirror；每个 mirror 只尝试 1 次（因为不可重试）。

## 5. 残缺内容不会被当成完整产物

下载完成后依次校验：

1. `expected_size != 0` 且实际大小不符 → `HashMismatch`，删除 `.part`，**不重试**。
2. 提供 `expected_sha256` 且哈希不符 → `HashMismatch`，删除 `.part`，**不重试**。
3. 两者都通过才 `fs::rename(.part, dest)`。

因此：

- **声明了完整 Content-Length 但连接提前断开**：读错误 → 可重试；Rust 用 Range 续传。4 次仍失败则 `Network`，目标文件不会出现。
- **干净 EOF 但内容偏短**：读完成功，但大小/哈希校验失败 → `HashMismatch`，`.part` 被删除，不会落成目标文件。
- 任何情况下，最终目标文件只在大小与哈希都通过后才出现。

## 6. 实测（macOS 本机，本地故障端点）

| 场景 | 尝试次数 | 实测间隔/耗时 | 最终结果 |
| --- | --- | --- | --- |
| 连续 500 | 4 | 510.7ms、1.011s、2.007s | `ErrorCode::HttpStatus`，消息 `HTTP 500` |
| 503 × 2 后 200 | 3 | 总耗时 1.524s | 成功落盘 |
| 429 后 200 | 2 | 约 500ms | 成功落盘（429 现在会重试） |
| 200 + 半包（声明长度完整） | 4 | 每次读中断后 Range 重试 | `Network` 错误，无最终文件 |
| 200 + 短包（Content-Length 与短包一致） | 1 | 立即返回 | `HashMismatch`，`.part` 已删除，无最终文件 |
| manifest body 半包后恢复 | 2 | 约 500ms | `check` 成功 |
| 签名 body 半包后恢复 | 2 | 约 500ms | `check` 成功 |
| TLS 证书校验失败（自签名） | **1** | **2.2ms** | `Security`，`retryable=false`，无最终文件 |
| 主 URL 证书失败 + mirror 正常 | 主 1 + mirror 1 | 约 40ms | 成功落盘（镜像切换仍生效） |

CLI 错误映射与退出码未变：重试耗尽后 stderr 输出 JSON（5xx 为 `code=HttpStatus`，证书错误为 `code=Security`），进程退出码 **1**。

## 7. 与 C++ 的对照状态

已对齐：

1. 最大尝试次数 4（含首次）。
2. 退避 `500ms × 2^min(n,4)`，上限 8s，无抖动、不读 `Retry-After`。
3. 可重试集合：408 / 425 / 429 / 500–599 + 传输错误。
4. manifest 与签名响应体读取失败纳入重试。
5. 产物下载的请求失败与 body 读失败共用同一个 4 次预算。
6. 证书校验失败映射为不可重试的 `Security`（19），握手瞬时断连仍为可重试的 `Network`，镜像故障转移保留。

有意保留的差异：

7. 调用内带 `Range` 续传；C++ 目前不做调用内续传。
8. `.part` 不跨进程持久化、不发 `If-Range`、未单独处理 416（C++ 有 `.part` + `.meta.json`、`If-Range` 与 416 重试）。

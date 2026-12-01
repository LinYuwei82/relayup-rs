# HTTP 下载重试与残缺内容策略

本文锁定 relayup-rs `HttpProvider` 的重试、退避与完整性判定行为。参数以代码为准：

- 实现：[`crates/relayup-core/src/provider/http.rs`](../crates/relayup-core/src/provider/http.rs)
- 测试：[`crates/relayup-core/tests/http_provider.rs`](../crates/relayup-core/tests/http_provider.rs)
- CLI 退出码：[`crates/relayup-cli/src/bin/relayup.rs`](../crates/relayup-cli/src/bin/relayup.rs)

文件 provider 不走这套逻辑。

## 1. 参数

| 项 | 值 |
| --- | --- |
| 最大尝试次数 | **3**（含首次），`MAX_ATTEMPTS = 3` |
| 退避 | **线性**：失败第 n 次后等待 `100ms × n`，即 100ms、200ms |
| 抖动 | **无** |
| 指数增长 | **无** |
| `Retry-After` | **不读取、不遵守** |
| 连接超时 | 默认 10s |
| 读取超时 | 默认 60s（测试可注入更短值） |
| 重试预算 | 每个 URL 独立计算；mirror 依次尝试，各自拥有 3 次 |

顺序：请求 1 → 失败 → 等 100ms → 请求 2 → 失败 → 等 200ms → 请求 3 → 失败 → 返回错误。最坏额外等待约 300ms。

## 2. 哪些会重试，哪些直接失败

**会重试**

- HTTP 状态码 `>= 500`（500、502、503、504 等）。
- 传输类错误：连接失败/拒绝、DNS 失败、TLS 失败、连接重置、读超时。
- 响应体读取中断：`copy_body` 的任意读错误都标记为可重试（`ErrorCode::Network`）。

**不重试**

- 4xx，包括 **429**（没有 `Retry-After` 支持）。
- 大小不符、SHA-256 不符（`HashMismatch`）。
- 超过大小上限（`Unsupported`）。
- 磁盘写入错误（`DiskFull` / `Internal`）。

manifest 的请求级错误按上述规则重试；manifest 响应体读取失败不重试，直接返回 `Network`。

## 3. 请求级与响应体级

- **请求级**（`fetch`）：在拿到响应头之前失败，按第 2 节规则重试。
- **响应体级**（`download`）：先写 `<dest>.part`，读中断后按已写字节数发 `Range: bytes=<n>-`：
  - 服务器返回 **206** 且 offset > 0：追加写入。
  - 服务器忽略 Range 返回 **200**：截断 `.part`，从头重下。
- `.part` 在开始下载前会被删除；成功后才 `rename` 为目标文件。

## 4. 残缺内容不会被当成完整产物

下载完成后依次校验：

1. `expected_size != 0` 且实际大小不符 → `HashMismatch`，删除 `.part`，**不重试**。
2. 提供 `expected_sha256` 且哈希不符 → `HashMismatch`，删除 `.part`，**不重试**。
3. 两者都通过才 `fs::rename(.part, dest)`。

因此：

- **声明了完整 Content-Length 但连接提前断开**：HTTP 客户端报读错误 → 可重试 → 用 Range 续传；3 次仍失败则 `Network` 错误，目标文件不会出现。
- **干净 EOF 但内容偏短**（Content-Length 与短包一致，或 manifest 期望更大）：读完成功，但大小/哈希校验失败 → `HashMismatch`，`.part` 被删除，不会落成目标文件。
- 任何情况下，最终目标文件只在大小与哈希都通过后才出现。

## 5. 实测（macOS 本机，本地故障端点）

测试用例（`http_provider.rs`）：

| 场景 | 尝试次数 | 实测间隔/耗时 | 最终结果 |
| --- | --- | --- | --- |
| 连续 500 | 3 | 109.7ms、205.6ms | `ErrorCode::HttpStatus`，消息 `HTTP 500` |
| 503 × 2 后 200 | 3 | 总耗时 322.3ms | 成功落盘，内容与预期一致 |
| 429 | 1 | 立即返回 | `HttpStatus`，消息 `HTTP 429` |
| 200 + 半包（声明长度完整） | 3 | 每次读中断后 Range 重试 | `Network` 错误，无最终文件 |
| 200 + 短包（Content-Length 与短包一致） | 1 | 立即返回 | `HashMismatch`，`.part` 已删除，无最终文件 |

CLI 端到端（`relayup check` 指向始终 500 的本地端点）：

```text
请求时间线：3 次，间隔 107.0ms、205.9ms
stderr: {"code":"HttpStatus","message":"HTTP 500 for ...","stage":"http","retryable":true,"sys_error":0}
退出码: 1
```

注意：最终错误里的 `retryable` 是“错误类别可重试”的标记，不表示还剩重试次数；5xx 耗尽后它仍为 `true`。

## 6. C++ 侧对齐点

拿 C++ 同场景实测对比时，建议逐项核对：

1. **最大尝试次数**：是否 3 次（含首次），还是 3 次重试共 4 次请求。
2. **退避形状**：是否 `100ms × attempt` 线性增长、无抖动；是否读取 `Retry-After`。
3. **可重试集合**：是否仅 5xx + 传输错误；429 与其他 4xx 是否直接失败。
4. **Range 续传**：是否有 `.part` 文件、206 追加、200 截断重下；offset 如何计算。
5. **完整性判定**：是否在下载后校验大小与 SHA-256；失败是否删除临时文件；是否只在双校验通过后 rename。
6. **manifest 与 artifact 的差异**：manifest 响应体读取失败是否也重试。
7. **mirror 预算**：每个 mirror 是否独立 3 次，还是一次失败就整体放弃。
8. **对外错误与退出码**：错误码分类（HttpStatus/Network/HashMismatch）与 CLI 退出码（本仓为 1）。

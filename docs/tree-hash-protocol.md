# `updater-tree-v1` 目录树哈希协议

本文是目录树哈希的**唯一权威定义**。C++ 与 Rust 两个实现都必须产出本文规定的字节序列；实现语言、内部数据结构与代码结构可以不同，但喂给 SHA-256 的字节必须逐字节一致。

- C++ 参考实现：`relayup/src/sha256.cpp` 的 `sha256_tree`
- Rust 参考实现：`relayup-rs/crates/relayup-core/src/hash.rs` 的 `sha256_tree`
- 一致性向量：`relayup-rs/crates/relayup-core/tests/vectors/tree_hash_vectors.json`（`expected.cpp` 是唯一真值）
- 消费方：Rust `crates/relayup-core/tests/tree_hash_vectors.rs`、C++ `tests/test_tree_hash_vectors.cpp`

出现分歧时以本文和向量文件为准，不以任一实现的当前行为为准。

## 1. 总定义

设目录树根为 `root`，`R_1 … R_n` 为按第 4 节排序后的记录，则：

```text
tree_hash = SHA-256( "updater-tree-v1\n" || R_1 || R_2 || … || R_n )
```

- 前缀是 16 个字节：ASCII `updater-tree-v1` 后接一个 `0x0A`。
- `||` 表示字节拼接。
- 输出为 64 位小写十六进制字符串。
- 根目录本身不产生记录（没有 `"."` 记录）。
- 没有文件或链接时，结果就是 `SHA-256("updater-tree-v1\n")`。

## 2. 记录集：只记文件与链接

参与哈希的条目只有两类：

1. **普通文件**（regular file）
2. **符号链接**（symbolic link）

以下条目不产生记录，但目录仍会被递归遍历：

- 目录（包括空目录）。空目录不会改变哈希；`empty_dirs` 向量锁定该行为。

以下条目直接报错（`Unsupported`），不会静默跳过：

- 设备文件、FIFO、socket 等非普通文件。

## 3. 记录格式

每条记录以路径字节开头，后接 `0x00`，再接载荷，最后是 `0x0A`。

### 3.1 文件

```text
<path_bytes> 0x00 <sha256_hex_of_file_content> 0x0A
```

- `sha256_hex_of_file_content`：文件原始内容的 SHA-256，64 位小写十六进制 ASCII。
- 按字节读文件，不做换行转换、编码转换或内容规范化。
- 内容为空时固定为 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`。

### 3.2 符号链接

```text
<path_bytes> 0x00 "link:" <target_bytes> 0x0A
```

- `"link:"` 是 5 个 ASCII 字节，用于与 64 位十六进制文件摘要区分，避免歧义。
- `target_bytes` 是链接目标字符串的字节，编码规则与路径相同（见第 5 节）。
- `target` 必须是**相对**目标，且满足第 6 节的校验；不满足时哈希失败，不产生记录。

## 4. 排序

所有记录按 `path_bytes` 做**字典序升序**，比较时把每个字节当作 **unsigned 8-bit** 处理：

- 不按本地化规则、不按字符、不按 `std::filesystem::path` 的原生表示排序。
- 不做 Unicode 规范化（NFC/NFD 等）；文件名以文件系统返回的原始字节参与。
- 只比较路径字节；路径唯一，因此不会出现相等。

### 非 BMP 字符

路径统一按 **UTF-8 字节**排序，因此非 BMP 字符（例如 emoji `😀` U+1F600）按其 UTF-8 编码 `F0 9F 98 80` 排序，位于 `U+E000`（`EE 80 80`）和 `U+F900`（`EF A4 80`）之后。

不要使用 Windows 的 UTF-16 code unit 顺序：UTF-16 会把 `😀` 的代理对 `D83D DE00` 排到 `U+E000–U+FFFF` 之前，顺序与 UTF-8 相反。向量 `utf8_byte_order_vs_utf16` 锁定这一点，旧 Windows 实现对该树得到 `6125fb70…`，正确结果为 `969804d5…`。

## 5. 路径编码

### 5.1 相对路径

- 路径相对于树根，不含根前缀，不含开头的 `./` 或 `/`，不以 `/` 结尾。
- 分隔符统一为 `/`（generic 形式）。
- Windows 原生的 `\` 是分隔符，编码为 `/`。
- POSIX 文件名中的字面 `\` 是普通字符，**原样保留，不改写为 `/`**；向量 `separator_backslash_name` 锁定该行为。
- 中文、重音字母等可打印 Unicode 按 UTF-8 编码参与；向量 `windows_non_ascii_names` 覆盖 Windows 非 ASCII 场景。

### 5.2 非法 UTF-8（POSIX）

POSIX 文件名允许任意非 NUL 字节，不要求是合法 UTF-8。哈希层**按原始字节**处理：

- 不做 UTF-8 校验，不替换、不丢失、不重新编码。
- 上层（清单、日志、JSON 等）可以继续保留更严格的 UTF-8 校验，但哈希层不得因此拒绝。
- 向量 `invalid_utf8_name` 锁定该行为（仅在 Linux 等允许创建此类名字的文件系统上运行）。

### 5.3 Windows 的 Unicode

Windows 文件名是 UTF-16，哈希前统一编码为 UTF-8（路径分隔符仍为 `/`）。合法 Unicode 名字按 UTF-8 字节参与，与非 Windows 平台一致。

不成对的 UTF-16 代理项（非法的 Windows 文件名）不在本协议支持范围内，向量不覆盖；实现可以拒绝或做有损替换，但不应把它当作合法输入依赖。

## 6. 符号链接策略

符号链接是否允许由平台策略决定：

- **Unix（Linux/macOS）**：允许安全相对链接。
- **Windows**：不允许任何符号链接，遇到即返回 `Unsupported`。

允许链接时，目标必须满足：

- 非空；
- 相对路径（不是绝对路径）；
- 不含 `\`；
- 以链接所在目录为基准解析后不逃逸树根（允许 `..`，但结果必须仍在根内）。

校验失败时整个树哈希失败，不产生部分结果。

## 7. 平台差异一览

| 主题 | Unix | Windows |
| --- | --- | --- |
| 路径分隔符 | 原生就是 `/` | 原生 `\` 归一为 `/` |
| 字面 `\` 文件名 | 保留 | 不可能（是分隔符） |
| 非法 UTF-8 文件名 | 按原始字节 | 不适用（文件名是 UTF-16） |
| 符号链接 | 允许安全相对链接 | 一律 `Unsupported` |
| 排序键 | 相对路径 UTF-8 字节 | 同左（不是 UTF-16） |
| 目录记录 | 无 | 无 |

## 8. 一致性向量

向量文件为 `crates/relayup-core/tests/vectors/tree_hash_vectors.json`，字段约定：

- `entries`：按顺序物化的目录/文件/链接；`path` 为 UTF-8 字符串，`path_b64` 用于非法 UTF-8 原始字节。
- `platforms`：`unix` / `linux` / `macos` / `windows`，两端测试按同一规则筛选。
- `requires_case_sensitive_fs`：为 `true` 时，大小写不敏感的文件系统跳过该向量。
- `expected.cpp`：**唯一真值**。Rust 测试直接断言与它相等；C++ 测试直接断言 `sha256_tree` 与它相等。不得再维护第二份期望值。

Rust 运行：

```bash
cargo test -p relayup-core --test tree_hash_vectors
```

覆盖的边界：相对链接、多级目录、空目录、大小写、特殊字符、反斜杠文件名、非法 UTF-8、Windows 非 ASCII、UTF-8 与 UTF-16 排序差异。

## 9. 版本演进

`updater-tree-v1` 的字节流一经发布不得静默修改。任何会改变记录的变更（新增字段、改变排序、改变前缀等）都必须使用新前缀（例如 `updater-tree-v2`），并同步更新两个实现与向量文件。

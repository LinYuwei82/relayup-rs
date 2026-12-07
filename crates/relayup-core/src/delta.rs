use crate::error::{Error, ErrorCode, Result};
use crate::hash::sha256_file;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Cursor, Read, Seek, SeekFrom, Write};
use std::path::Path;

/// Bounded native binary patch format (RLDP2), used for single-file updates.
///
/// Layout:
/// `"RLDP2" | old_size varint | new_size varint | target SHA-256 (32) | ops`.
/// Sizes and operation lengths are canonical unsigned LEB128. There is no base
/// digest or operation count. Operations are EOF=0, COPY=1 followed by offset
/// and length, and INSERT=2 followed by length and raw bytes. The applier
/// verifies the actual old size, copy bounds, output size and target hash.
pub const PATCH_MAGIC: &[u8; 5] = b"RLDP2";
/// Retained for source compatibility; the on-disk RLDP2 header has no version.
pub const PATCH_VERSION: u8 = 2;
const OP_EOF: u8 = 0x00;
const OP_COPY: u8 = 0x01;
const OP_INSERT: u8 = 0x02;
const BLOCK: usize = 64;
const MAX_INDEX_OFFSETS: usize = 8;
const MAX_COPY_BYTES: u64 = 4 * 1024 * 1024;
const MAX_LITERAL_BYTES: usize = 64 * 1024;
const READ_CHUNK: usize = 256 * 1024;
const IO_BUFFER: usize = 64 * 1024;
pub const DEFAULT_DELTA_MEMORY_BUDGET: u64 = 16 * 1024 * 1024;
const SLOT_BYTES: u64 = 24;
const FIXED_MEMORY_BYTES: u64 = MAX_LITERAL_BYTES as u64 + BLOCK as u64 + 3 * IO_BUFFER as u64;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Op {
    Copy { offset: u64, len: u64 },
    Insert(Vec<u8>),
}

/// Creates a patch that reconstructs `target` from `base`.
pub fn create(base: &[u8], target: &[u8]) -> Result<Vec<u8>> {
    let mut index: HashMap<[u8; BLOCK], Vec<usize>> = HashMap::new();
    if base.len() >= BLOCK {
        for offset in 0..=base.len() - BLOCK {
            let mut key = [0u8; BLOCK];
            key.copy_from_slice(&base[offset..offset + BLOCK]);
            let slots = index.entry(key).or_default();
            if slots.len() < 4 {
                slots.push(offset);
            }
        }
    }

    let mut ops: Vec<Op> = Vec::new();
    let mut literals: Vec<u8> = Vec::new();
    let mut position = 0usize;
    while position < target.len() {
        let matched = if position + BLOCK <= target.len() {
            let mut key = [0u8; BLOCK];
            key.copy_from_slice(&target[position..position + BLOCK]);
            index.get(&key).and_then(|offsets| {
                offsets.iter().copied().find(|offset| {
                    base[*offset..*offset + BLOCK] == target[position..position + BLOCK]
                })
            })
        } else {
            None
        };
        match matched {
            Some(offset) => {
                flush_literals(&mut ops, &mut literals);
                let mut len = BLOCK;
                while position + len + BLOCK <= target.len()
                    && offset + len + BLOCK <= base.len()
                    && base[offset + len..offset + len + BLOCK]
                        == target[position + len..position + len + BLOCK]
                {
                    len += BLOCK;
                }
                push_copy(&mut ops, offset as u64, len as u64);
                position += len;
            }
            None => {
                literals.push(target[position]);
                position += 1;
            }
        }
    }
    flush_literals(&mut ops, &mut literals);

    let mut out = Vec::new();
    write_header(
        &mut out,
        base.len() as u64,
        target.len() as u64,
        &Sha256::digest(target),
    )?;
    for op in ops {
        match op {
            Op::Copy { offset, len } => {
                out.push(OP_COPY);
                write_varint(&mut out, offset)?;
                write_varint(&mut out, len)?;
            }
            Op::Insert(bytes) => {
                out.push(OP_INSERT);
                write_varint(&mut out, bytes.len() as u64)?;
                out.extend_from_slice(&bytes);
            }
        }
    }
    out.push(OP_EOF);
    Ok(out)
}

/// Applies a patch, verifying the old size, operation bounds, output size and
/// target hash. The base is matched by size, not by a base digest.
pub fn apply(base: &[u8], patch: &[u8], max_output: u64) -> Result<Vec<u8>> {
    let mut reader = Cursor::new(patch);
    let header = read_patch_header(&mut reader)?;
    if header.old_size != base.len() as u64 {
        return Err(invalid("patch old_size does not match the actual old data"));
    }
    if header.new_size > max_output {
        return Err(output_limit(header.new_size, max_output));
    }

    let expected_size = usize::try_from(header.new_size)
        .map_err(|_| invalid("declared target size exceeds platform capacity"))?;
    let mut output = Vec::with_capacity(expected_size.min(READ_CHUNK));
    loop {
        match read_u8_patch(&mut reader)? {
            OP_EOF => break,
            OP_COPY => {
                let offset = read_varint_patch(&mut reader)?;
                let len = read_varint_patch(&mut reader)?;
                apply_copy_memory(base, &mut output, offset, len, header.new_size)?;
            }
            OP_INSERT => {
                let len = read_varint_patch(&mut reader)?;
                if len == 0 {
                    return Err(invalid("patch insert length is zero"));
                }
                ensure_output_room(output.len() as u64, len, header.new_size)?;
                let patch_remaining = (patch.len() as u64).saturating_sub(reader.position());
                if len > patch_remaining {
                    return Err(invalid("truncated patch insert data"));
                }
                let len = usize::try_from(len)
                    .map_err(|_| invalid("insert length exceeds platform capacity"))?;
                let start = output.len();
                output.resize(
                    start
                        .checked_add(len)
                        .ok_or_else(|| invalid("output length overflow"))?,
                    0,
                );
                read_exact_patch(&mut reader, &mut output[start..])?;
            }
            _ => return Err(invalid("unknown patch operation")),
        }
    }
    if reader.position() != patch.len() as u64 {
        return Err(invalid("trailing bytes after EOF"));
    }
    if output.len() != expected_size {
        return Err(invalid("patch produced the wrong output size"));
    }
    if Sha256::digest(&output).as_slice() != header.target_hash {
        return Err(Error::new(
            ErrorCode::HashMismatch,
            "delta",
            "patched output does not match the target hash",
        ));
    }
    Ok(output)
}

fn apply_copy_memory(
    base: &[u8],
    output: &mut Vec<u8>,
    offset: u64,
    len: u64,
    target_size: u64,
) -> Result<()> {
    validate_copy(offset, len, base.len() as u64)?;
    ensure_output_room(output.len() as u64, len, target_size)?;
    let offset =
        usize::try_from(offset).map_err(|_| invalid("copy offset exceeds platform capacity"))?;
    let len = usize::try_from(len).map_err(|_| invalid("copy length exceeds platform capacity"))?;
    output.extend_from_slice(&base[offset..offset + len]);
    Ok(())
}

fn ensure_output_room(produced: u64, len: u64, target_size: u64) -> Result<()> {
    let remaining = target_size
        .checked_sub(produced)
        .ok_or_else(|| invalid("patch produced more than new_size"))?;
    if len > remaining {
        return Err(invalid("patch output exceeds new_size"));
    }
    Ok(())
}

/// Applies a patch to files on disk without loading the base or the patch into
/// memory. Callers should write to a temporary path and rename it after success.
pub fn apply_file(base: &Path, patch: &Path, destination: &Path, max_output: u64) -> Result<()> {
    let base_meta = fs::metadata(base)?;
    if !base_meta.is_file() {
        return Err(invalid("base is not a regular file"));
    }
    let actual_old_size = base_meta.len();
    let mut reader = BufReader::new(File::open(patch)?);
    let header = read_patch_header(&mut reader)?;
    if header.old_size != actual_old_size {
        return Err(invalid("patch old_size does not match the actual old file"));
    }
    if header.new_size > max_output {
        return Err(output_limit(header.new_size, max_output));
    }

    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut base_file = BufReader::new(File::open(base)?);
    let mut output = BufWriter::new(File::create(destination)?);
    let mut hasher = Sha256::new();
    let mut produced: u64 = 0;
    let mut buffer = [0u8; IO_BUFFER];

    loop {
        match read_u8_patch(&mut reader)? {
            OP_EOF => break,
            OP_COPY => {
                let offset = read_varint_patch(&mut reader)?;
                let len = read_varint_patch(&mut reader)?;
                validate_copy(offset, len, actual_old_size)?;
                ensure_output_room(produced, len, header.new_size)?;
                produced += len;
                base_file.seek(SeekFrom::Start(offset))?;
                copy_stream(
                    &mut base_file,
                    &mut output,
                    &mut hasher,
                    &mut buffer,
                    len,
                    false,
                )?;
            }
            OP_INSERT => {
                let len = read_varint_patch(&mut reader)?;
                validate_nonzero_length(len, "insert")?;
                ensure_output_room(produced, len, header.new_size)?;
                produced += len;
                copy_stream(
                    &mut reader,
                    &mut output,
                    &mut hasher,
                    &mut buffer,
                    len,
                    true,
                )?;
            }
            _ => return Err(invalid("unknown patch operation")),
        }
    }

    let mut trailing = [0u8; 1];
    if reader.read(&mut trailing)? != 0 {
        return Err(invalid("trailing bytes after EOF"));
    }
    output.flush()?;
    if produced != header.new_size {
        return Err(invalid("patch produced the wrong output size"));
    }
    if hasher.finalize().as_slice() != header.target_hash {
        return Err(Error::new(
            ErrorCode::HashMismatch,
            "delta",
            "patched output does not match the target hash",
        ));
    }
    Ok(())
}

fn copy_stream(
    source: &mut impl Read,
    output: &mut BufWriter<File>,
    hasher: &mut Sha256,
    buffer: &mut [u8],
    mut remaining: u64,
    patch_data: bool,
) -> Result<()> {
    while remaining > 0 {
        let chunk = remaining.min(buffer.len() as u64) as usize;
        if patch_data {
            read_exact_patch(source, &mut buffer[..chunk])?;
        } else {
            read_exact_base(source, &mut buffer[..chunk])?;
        }
        output.write_all(&buffer[..chunk])?;
        hasher.update(&buffer[..chunk]);
        remaining -= chunk as u64;
    }
    Ok(())
}

fn validate_copy(offset: u64, len: u64, old_size: u64) -> Result<()> {
    if len == 0 || offset > old_size || len > old_size - offset {
        return Err(invalid("patch copy operation is out of bounds or zero"));
    }
    Ok(())
}

fn validate_nonzero_length(len: u64, operation: &str) -> Result<()> {
    if len == 0 {
        return Err(invalid(format!("patch {operation} length is zero")));
    }
    Ok(())
}

fn output_limit(new_size: u64, max_output: u64) -> Error {
    Error::new(
        ErrorCode::Unsupported,
        "delta",
        format!("patch target is {new_size} bytes, limit is {max_output}"),
    )
}

/// Creates a patch from files on disk. The base is indexed once with a bounded
/// window index, then the target is streamed; neither file is loaded whole.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CreateStats {
    pub op_count: u64,
    pub copied_bytes: u64,
    pub literal_bytes: u64,
    pub patch_bytes: u64,
    pub memory_budget: u64,
    pub memory_bytes: u64,
    pub index_slots: u64,
    pub window_size: u64,
    pub literal_capacity: u64,
}

pub fn index_slot_count(memory_budget: u64) -> Result<u64> {
    let minimum = FIXED_MEMORY_BYTES + 16 * SLOT_BYTES;
    if memory_budget < minimum {
        return Err(invalid(
            "memory budget is below the RLDP2 fixed-buffer minimum",
        ));
    }
    let capacity = (memory_budget - FIXED_MEMORY_BYTES) / SLOT_BYTES;
    let mut slots = 16u64;
    while slots <= capacity / 2 && slots <= u64::MAX / 2 {
        slots *= 2;
    }
    Ok(slots)
}

pub fn create_file(base: &Path, target: &Path, patch: &Path) -> Result<()> {
    create_file_with_budget(base, target, patch, DEFAULT_DELTA_MEMORY_BUDGET).map(|_| ())
}

pub fn create_file_with_budget(
    base: &Path,
    target: &Path,
    patch: &Path,
    memory_budget: u64,
) -> Result<CreateStats> {
    let index_slots = index_slot_count(memory_budget)?;
    let base_meta = fs::metadata(base)?;
    if !base_meta.is_file() {
        return Err(invalid("base is not a regular file"));
    }
    let target_meta = fs::metadata(target)?;
    if !target_meta.is_file() {
        return Err(invalid("target is not a regular file"));
    }

    let index = build_index(base, base_meta.len(), index_slots)?;
    let target_hash = decode_hash(&sha256_file(target)?)?;
    let target_size = target_meta.len();

    let mut writer = BufWriter::new(File::create(patch)?);
    write_header(&mut writer, base_meta.len(), target_size, &target_hash)?;

    let mut base_file = BufReader::new(File::open(base)?);
    let mut target_reader = TargetBuffer::new(BufReader::new(File::open(target)?));
    let mut literals = Vec::new();
    let mut pending: Option<u64> = None;
    let mut stats = CreateStats {
        op_count: 0,
        copied_bytes: 0,
        literal_bytes: 0,
        patch_bytes: 0,
        memory_budget,
        memory_bytes: index_slots * SLOT_BYTES + FIXED_MEMORY_BYTES,
        index_slots,
        window_size: BLOCK as u64,
        literal_capacity: MAX_LITERAL_BYTES as u64,
    };

    loop {
        target_reader.fill_at_least(BLOCK)?;
        if target_reader.available().is_empty() {
            break;
        }
        let mut matched = None;
        if target_reader.available().len() >= BLOCK {
            if let Some(offset) = pending.take() {
                let mut block = [0u8; BLOCK];
                block.copy_from_slice(&target_reader.available()[..BLOCK]);
                if base_block_matches(&mut base_file, offset, &block)? {
                    matched = Some(offset);
                }
            }
            if matched.is_none() {
                let mut key = [0u8; BLOCK];
                key.copy_from_slice(&target_reader.available()[..BLOCK]);
                if let Some(offsets) = index.get(&key) {
                    for offset in offsets {
                        if base_block_matches(&mut base_file, *offset, &key)? {
                            matched = Some(*offset);
                            break;
                        }
                    }
                }
            }
        }

        match matched {
            Some(offset) => {
                flush_literals_file(&mut writer, &mut literals, &mut stats)?;
                let mut len = BLOCK as u64;
                while len < MAX_COPY_BYTES {
                    if offset.saturating_add(len).saturating_add(BLOCK as u64) > base_meta.len() {
                        break;
                    }
                    target_reader.fill_at_least(len as usize + BLOCK)?;
                    if target_reader.available().len() < len as usize + BLOCK {
                        break;
                    }
                    let mut target_block = [0u8; BLOCK];
                    target_block.copy_from_slice(
                        &target_reader.available()[len as usize..len as usize + BLOCK],
                    );
                    let mut base_block = [0u8; BLOCK];
                    read_exact_base(&mut base_file, &mut base_block)?;
                    if base_block != target_block {
                        break;
                    }
                    len += BLOCK as u64;
                }
                write_copy(&mut writer, offset, len)?;
                stats.op_count += 1;
                stats.copied_bytes += len;
                target_reader.consume(len as usize);
                pending = Some(offset + len);
            }
            None => {
                let byte = target_reader.available()[0];
                literals.push(byte);
                target_reader.consume(1);
                if literals.len() >= MAX_LITERAL_BYTES {
                    flush_literals_file(&mut writer, &mut literals, &mut stats)?;
                }
            }
        }
    }

    flush_literals_file(&mut writer, &mut literals, &mut stats)?;
    writer.write_all(&[OP_EOF])?;
    writer.flush()?;
    stats.patch_bytes = fs::metadata(patch)?.len();
    Ok(stats)
}

type WindowIndex = HashMap<[u8; BLOCK], Vec<u64>>;

fn build_index(path: &Path, base_len: u64, index_slots: u64) -> Result<WindowIndex> {
    let blocks = base_len / BLOCK as u64;
    if blocks == 0 {
        return Ok(HashMap::new());
    }
    let max_samples = index_slots / 2;
    let stride = blocks / max_samples + u64::from(!blocks.is_multiple_of(max_samples));
    let mut index: WindowIndex = HashMap::new();
    let mut reader = BufReader::new(File::open(path)?);
    let mut carry: Vec<u8> = Vec::new();
    let mut base_position = 0u64;
    let mut chunk = vec![0u8; READ_CHUNK];

    loop {
        let read = reader.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        let mut data = Vec::with_capacity(carry.len() + read);
        data.extend_from_slice(&carry);
        data.extend_from_slice(&chunk[..read]);
        let usable = data.len() / BLOCK * BLOCK;
        for offset in (0..usable).step_by(BLOCK) {
            let position = base_position + offset as u64;
            if !(position / BLOCK as u64).is_multiple_of(stride) {
                continue;
            }
            let mut key = [0u8; BLOCK];
            key.copy_from_slice(&data[offset..offset + BLOCK]);
            let slots = index.entry(key).or_default();
            if slots.len() < MAX_INDEX_OFFSETS {
                slots.push(position);
            }
        }
        carry.clear();
        carry.extend_from_slice(&data[usable..]);
        base_position += usable as u64;
    }
    Ok(index)
}

fn base_block_matches(
    reader: &mut BufReader<File>,
    offset: u64,
    expected: &[u8; BLOCK],
) -> Result<bool> {
    reader.seek(SeekFrom::Start(offset))?;
    let mut block = [0u8; BLOCK];
    match reader.read_exact(&mut block) {
        Ok(()) => Ok(&block == expected),
        Err(_) => Ok(false),
    }
}

fn write_copy(writer: &mut impl Write, offset: u64, len: u64) -> Result<()> {
    writer.write_all(&[OP_COPY])?;
    write_varint(writer, offset)?;
    write_varint(writer, len)?;
    Ok(())
}

fn flush_literals_file(
    writer: &mut impl Write,
    literals: &mut Vec<u8>,
    stats: &mut CreateStats,
) -> Result<()> {
    if literals.is_empty() {
        return Ok(());
    }
    let len = literals.len() as u64;
    writer.write_all(&[OP_INSERT])?;
    write_varint(writer, len)?;
    writer.write_all(literals)?;
    stats.op_count += 1;
    stats.literal_bytes += len;
    literals.clear();
    Ok(())
}

struct TargetBuffer<R: Read> {
    reader: R,
    buffer: Vec<u8>,
    start: usize,
    eof: bool,
}

impl<R: Read> TargetBuffer<R> {
    fn new(reader: R) -> Self {
        Self {
            reader,
            buffer: Vec::new(),
            start: 0,
            eof: false,
        }
    }

    fn fill_at_least(&mut self, need: usize) -> Result<()> {
        while self.buffer.len() - self.start < need && !self.eof {
            if self.start >= READ_CHUNK {
                self.buffer.drain(..self.start);
                self.start = 0;
            }
            let old_len = self.buffer.len();
            self.buffer.resize(old_len + READ_CHUNK, 0);
            let read = self.reader.read(&mut self.buffer[old_len..])?;
            self.buffer.truncate(old_len + read);
            if read == 0 {
                self.eof = true;
            }
        }
        Ok(())
    }

    fn available(&self) -> &[u8] {
        &self.buffer[self.start..]
    }

    fn consume(&mut self, len: usize) {
        self.start += len;
    }
}

/// Structural and accounting information for an RLDP2 patch.
///
/// `result_sha256` is the digest stored in the patch; it is not recomputed by
/// metadata inspection. `op_count` excludes EOF and byte counters count COPY
/// output bytes and INSERT payload bytes respectively.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct PatchMetadata {
    pub format: &'static str,
    pub old_size: u64,
    pub result_size: u64,
    pub result_sha256: String,
    pub op_count: u64,
    pub copied_bytes: u64,
    pub literal_bytes: u64,
    pub patch_bytes: u64,
}

/// Parses and validates a patch without an old file or an output size limit.
pub fn inspect_patch(patch: &[u8]) -> Result<PatchMetadata> {
    inspect_patch_reader(Cursor::new(patch), patch.len() as u64)
}

/// Streaming variant of [`inspect_patch`] for a patch file.
pub fn patch_metadata(patch_path: &Path) -> Result<PatchMetadata> {
    let metadata = fs::metadata(patch_path)?;
    if !metadata.is_file() {
        return Err(invalid("patch is not a regular file"));
    }
    inspect_patch_reader(BufReader::new(File::open(patch_path)?), metadata.len())
}

fn inspect_patch_reader(mut reader: impl Read, patch_bytes: u64) -> Result<PatchMetadata> {
    let header = read_patch_header(&mut reader)?;
    let mut produced = 0u64;
    let mut op_count = 0u64;
    let mut copied_bytes = 0u64;
    let mut literal_bytes = 0u64;
    let mut buffer = [0u8; IO_BUFFER];

    loop {
        match read_u8_patch(&mut reader)? {
            OP_EOF => break,
            OP_COPY => {
                let offset = read_varint_patch(&mut reader)?;
                let len = read_varint_patch(&mut reader)?;
                validate_copy(offset, len, header.old_size)?;
                ensure_output_room(produced, len, header.new_size)?;
                produced += len;
                copied_bytes = copied_bytes
                    .checked_add(len)
                    .ok_or_else(|| invalid("copied byte count overflow"))?;
                op_count = op_count
                    .checked_add(1)
                    .ok_or_else(|| invalid("operation count overflow"))?;
            }
            OP_INSERT => {
                let len = read_varint_patch(&mut reader)?;
                validate_nonzero_length(len, "insert")?;
                ensure_output_room(produced, len, header.new_size)?;
                produced += len;
                literal_bytes = literal_bytes
                    .checked_add(len)
                    .ok_or_else(|| invalid("literal byte count overflow"))?;
                op_count = op_count
                    .checked_add(1)
                    .ok_or_else(|| invalid("operation count overflow"))?;
                skip_patch_bytes(&mut reader, len, &mut buffer)?;
            }
            _ => return Err(invalid("unknown patch operation")),
        }
    }

    let mut trailing = [0u8; 1];
    if reader.read(&mut trailing)? != 0 {
        return Err(invalid("trailing bytes after EOF"));
    }
    if produced != header.new_size {
        return Err(invalid("patch produced the wrong output size"));
    }

    Ok(PatchMetadata {
        format: "RLDP2",
        old_size: header.old_size,
        result_size: header.new_size,
        result_sha256: hex::encode(header.target_hash),
        op_count,
        copied_bytes,
        literal_bytes,
        patch_bytes,
    })
}

fn skip_patch_bytes(reader: &mut impl Read, mut len: u64, buffer: &mut [u8]) -> Result<()> {
    while len > 0 {
        let chunk = len.min(buffer.len() as u64) as usize;
        read_exact_patch(reader, &mut buffer[..chunk])?;
        len -= chunk as u64;
    }
    Ok(())
}

struct PatchHeader {
    old_size: u64,
    new_size: u64,
    target_hash: [u8; 32],
}

fn read_patch_header(reader: &mut impl Read) -> Result<PatchHeader> {
    let mut magic = [0u8; PATCH_MAGIC.len()];
    read_exact_patch(reader, &mut magic)?;
    if &magic != PATCH_MAGIC {
        return Err(invalid("patch magic mismatch"));
    }
    let old_size = read_varint_patch(reader)?;
    let new_size = read_varint_patch(reader)?;
    let mut target_hash = [0u8; 32];
    read_exact_patch(reader, &mut target_hash)?;
    Ok(PatchHeader {
        old_size,
        new_size,
        target_hash,
    })
}

fn write_header(
    writer: &mut impl Write,
    old_size: u64,
    new_size: u64,
    target_hash: &[u8],
) -> Result<()> {
    if target_hash.len() != 32 {
        return Err(invalid("target hash is not 32 bytes"));
    }
    writer.write_all(PATCH_MAGIC)?;
    write_varint(writer, old_size)?;
    write_varint(writer, new_size)?;
    writer.write_all(target_hash)?;
    Ok(())
}

fn write_varint(writer: &mut impl Write, mut value: u64) -> Result<()> {
    let mut encoded = [0u8; 10];
    let mut len = 0usize;
    while value >= 0x80 {
        encoded[len] = (value as u8 & 0x7f) | 0x80;
        len += 1;
        value >>= 7;
    }
    encoded[len] = value as u8;
    len += 1;
    writer.write_all(&encoded[..len])?;
    Ok(())
}

fn read_varint_patch(reader: &mut impl Read) -> Result<u64> {
    let mut value = 0u64;
    for index in 0..10usize {
        let octet = read_u8_patch(reader)?;
        if index == 9 && octet > 1 {
            return Err(invalid("patch varint integer overflow"));
        }
        value |= u64::from(octet & 0x7f) << (index * 7);
        if octet & 0x80 == 0 {
            if index > 0 && octet == 0 {
                return Err(invalid("patch varint is not canonical"));
            }
            return Ok(value);
        }
    }
    Err(invalid("patch varint is too long"))
}

pub fn is_patch(bytes: &[u8]) -> bool {
    bytes.starts_with(PATCH_MAGIC)
}

fn read_exact_patch(reader: &mut impl Read, buffer: &mut [u8]) -> Result<()> {
    reader
        .read_exact(buffer)
        .map_err(|_| invalid("truncated patch"))
}

fn read_exact_base(reader: &mut impl Read, buffer: &mut [u8]) -> Result<()> {
    reader
        .read_exact(buffer)
        .map_err(|_| invalid("base file is shorter than the patch requires"))
}

fn read_u8_patch(reader: &mut impl Read) -> Result<u8> {
    let mut value = [0u8; 1];
    read_exact_patch(reader, &mut value)?;
    Ok(value[0])
}

fn push_copy(ops: &mut Vec<Op>, offset: u64, len: u64) {
    if let Some(Op::Copy {
        offset: last_offset,
        len: last_len,
    }) = ops.last_mut()
    {
        if *last_offset + *last_len == offset {
            *last_len += len;
            return;
        }
    }
    ops.push(Op::Copy { offset, len });
}

fn flush_literals(ops: &mut Vec<Op>, literals: &mut Vec<u8>) {
    if literals.is_empty() {
        return;
    }
    ops.push(Op::Insert(std::mem::take(literals)));
}

fn decode_hash(value: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(value).map_err(|error| invalid(error.to_string()))?;
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| invalid("hash is not 32 bytes"))
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidPatch, "delta", message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_with_small_mutation() {
        let base: Vec<u8> = (0..4096u32).flat_map(|value| value.to_le_bytes()).collect();
        let mut target = base.clone();
        target[100..104].copy_from_slice(b"rust");
        target.extend_from_slice(b"tail");
        let patch = create(&base, &target).unwrap();
        assert!(is_patch(&patch));
        assert!(patch.len() < target.len());
        assert_eq!(apply(&base, &patch, 1 << 20).unwrap(), target);
    }

    #[test]
    fn rejects_wrong_base_and_tampering() {
        let base = b"the quick brown fox jumps over the lazy dog".repeat(8);
        let target = b"the quick brown cat jumps over the lazy dog".repeat(8);
        let patch = create(&base, &target).unwrap();
        assert_eq!(
            apply(b"different", &patch, 1 << 20).unwrap_err().code,
            ErrorCode::InvalidPatch
        );

        let mut tampered = patch.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(apply(&base, &tampered, 1 << 20).is_err());
    }

    #[test]
    fn rejects_output_limit() {
        let base = vec![0u8; 64];
        let target = vec![1u8; 64];
        let patch = create(&base, &target).unwrap();
        assert_eq!(
            apply(&base, &patch, 8).unwrap_err().code,
            ErrorCode::Unsupported
        );
    }

    #[test]
    fn file_apply_matches_in_memory_apply() {
        let dir = tempfile::tempdir().unwrap();
        let base: Vec<u8> = (0..200_000u32)
            .flat_map(|value| value.to_le_bytes())
            .collect();
        let mut target = base.clone();
        target[1000..1004].copy_from_slice(b"rust");
        target.extend_from_slice(b"tail");
        let patch = create(&base, &target).unwrap();

        let base_path = dir.path().join("base.bin");
        let patch_path = dir.path().join("patch.rldp2");
        let output_path = dir.path().join("target.bin");
        fs::write(&base_path, &base).unwrap();
        fs::write(&patch_path, &patch).unwrap();
        apply_file(&base_path, &patch_path, &output_path, 1 << 20).unwrap();
        assert_eq!(fs::read(&output_path).unwrap(), target);
    }

    #[test]
    fn file_apply_rejects_a_wrong_base() {
        let dir = tempfile::tempdir().unwrap();
        let base = b"the quick brown fox jumps over the lazy dog".repeat(8);
        let target = b"the quick brown cat jumps over the lazy dog".repeat(8);
        let patch = create(&base, &target).unwrap();
        let base_path = dir.path().join("base.bin");
        let patch_path = dir.path().join("patch.rldp2");
        let output_path = dir.path().join("target.bin");
        fs::write(&base_path, b"different").unwrap();
        fs::write(&patch_path, &patch).unwrap();
        assert_eq!(
            apply_file(&base_path, &patch_path, &output_path, 1 << 20)
                .unwrap_err()
                .code,
            ErrorCode::InvalidPatch
        );
    }

    #[test]
    fn file_create_roundtrips_a_shifted_large_target() {
        let dir = tempfile::tempdir().unwrap();
        let base: Vec<u8> = (0..512_000u32)
            .flat_map(|value| value.to_le_bytes())
            .collect();
        let mut target = Vec::with_capacity(base.len() + 1000);
        target.extend_from_slice(b"prefix");
        target.extend_from_slice(&base);
        target.extend_from_slice(b"suffix");
        target[1000..1004].copy_from_slice(b"rust");

        let base_path = dir.path().join("base.bin");
        let target_path = dir.path().join("target.bin");
        let patch_path = dir.path().join("patch.rldp2");
        let output_path = dir.path().join("output.bin");
        fs::write(&base_path, &base).unwrap();
        fs::write(&target_path, &target).unwrap();
        create_file(&base_path, &target_path, &patch_path).unwrap();
        assert!(
            fs::metadata(&patch_path).unwrap().len() < target.len() as u64,
            "streaming patch should be smaller than the target"
        );
        apply_file(&base_path, &patch_path, &output_path, 8 << 20).unwrap();
        assert_eq!(fs::read(&output_path).unwrap(), target);
    }

    #[test]
    fn file_apply_writes_a_chinese_destination() {
        let directory = tempfile::tempdir().unwrap();
        let base: Vec<u8> = (0..4096u32).flat_map(|value| value.to_le_bytes()).collect();
        let mut target = base.clone();
        target[64..68].copy_from_slice(b"rust");
        target.extend_from_slice(b"tail");
        let patch = create(&base, &target).unwrap();

        let base_path = directory.path().join("base.bin");
        let patch_path = directory.path().join("patch.rldp2");
        let output_path = directory.path().join("中文目录").join("目标文件.bin");
        fs::write(&base_path, &base).unwrap();
        fs::write(&patch_path, &patch).unwrap();
        apply_file(&base_path, &patch_path, &output_path, 1 << 20).unwrap();
        assert_eq!(fs::read(&output_path).unwrap(), target);
    }

    #[test]
    fn file_create_handles_disjoint_data() {
        let directory = tempfile::tempdir().unwrap();
        let base = vec![0u8; 128 * 1024];
        let target: Vec<u8> = (0..256 * 1024u32)
            .map(|value| (value.wrapping_mul(31) % 251) as u8)
            .collect();
        let base_path = directory.path().join("base.bin");
        let target_path = directory.path().join("target.bin");
        let patch_path = directory.path().join("patch.rldp2");
        let output_path = directory.path().join("output.bin");
        fs::write(&base_path, &base).unwrap();
        fs::write(&target_path, &target).unwrap();
        create_file(&base_path, &target_path, &patch_path).unwrap();
        apply_file(&base_path, &patch_path, &output_path, 1 << 20).unwrap();
        assert_eq!(fs::read(&output_path).unwrap(), target);
    }

    fn varint(value: u64) -> Vec<u8> {
        let mut encoded = Vec::new();
        write_varint(&mut encoded, value).unwrap();
        encoded
    }

    fn manual_patch(old_size: u64, new_size: u64, result: &[u8], operations: &[u8]) -> Vec<u8> {
        let mut patch = PATCH_MAGIC.to_vec();
        patch.extend(varint(old_size));
        patch.extend(varint(new_size));
        patch.extend_from_slice(&Sha256::digest(result));
        patch.extend_from_slice(operations);
        patch
    }

    #[test]
    fn create_uses_exact_cpp_header_and_copy_encoding() {
        let base = vec![7u8; 64];
        let patch = create(&base, &base).unwrap();
        let mut expected = b"RLDP2\x40\x40".to_vec();
        expected.extend_from_slice(&Sha256::digest(&base));
        expected.extend_from_slice(&[OP_COPY, 0, 64, OP_EOF]);
        assert_eq!(patch, expected);
        assert_eq!(patch.len(), 43);
        assert!(is_patch(&patch));
    }

    #[test]
    fn empty_roundtrip_has_no_base_hash_or_op_count() {
        let patch = create(&[], &[]).unwrap();
        let mut expected = b"RLDP2\x00\x00".to_vec();
        expected.extend_from_slice(&Sha256::digest([]));
        expected.push(OP_EOF);
        assert_eq!(patch, expected);
        assert_eq!(patch.len(), 40);
        assert_eq!(apply(&[], &patch, 0).unwrap(), Vec::<u8>::new());

        let metadata = inspect_patch(&patch).unwrap();
        assert_eq!(metadata.format, "RLDP2");
        assert_eq!(metadata.old_size, 0);
        assert_eq!(metadata.result_size, 0);
        assert_eq!(metadata.result_sha256, hex::encode(Sha256::digest([])));
        assert_eq!(metadata.op_count, 0);
        assert_eq!(metadata.copied_bytes, 0);
        assert_eq!(metadata.literal_bytes, 0);
    }

    #[test]
    fn varints_are_canonical_bounded_and_roundtrip_u64() {
        for value in [0, 1, 127, 128, 300, 16_384, u64::MAX - 1, u64::MAX] {
            let encoded = varint(value);
            assert_eq!(read_varint_patch(&mut encoded.as_slice()).unwrap(), value);
            assert!(encoded.len() <= 10);
        }
        assert_eq!(varint(300), vec![0xac, 0x02]);
        assert_eq!(varint(u64::MAX).last(), Some(&1));

        assert_eq!(
            read_varint_patch(&mut [0x80, 0x00].as_slice())
                .unwrap_err()
                .code,
            ErrorCode::InvalidPatch
        );
        let mut overflow = vec![0x80; 9];
        overflow.push(0x02);
        assert_eq!(
            read_varint_patch(&mut overflow.as_slice())
                .unwrap_err()
                .code,
            ErrorCode::InvalidPatch
        );
        let mut too_long = vec![0x80; 10];
        too_long.push(0x00);
        assert!(read_varint_patch(&mut too_long.as_slice()).is_err());
    }

    #[test]
    fn malformed_operations_are_invalid_for_memory_and_file_apply() {
        let valid_insert = || {
            let mut ops = vec![OP_INSERT];
            ops.extend(varint(5));
            ops.extend_from_slice(b"hello");
            ops.push(OP_EOF);
            ops
        };
        let mut noncanonical_header = b"RLDP2\x80\x00".to_vec();
        noncanonical_header.extend_from_slice(&[0; 40]);
        let mut overflow_header = b"RLDP2".to_vec();
        overflow_header.extend(std::iter::repeat_n(0x80, 9));
        overflow_header.push(0x02);

        let cases = vec![
            ("old-size", manual_patch(4, 5, b"hello", &valid_insert())),
            (
                "copy-zero",
                manual_patch(3, 4, b"abcd", &[OP_COPY, 0, 0, OP_EOF]),
            ),
            (
                "copy-outside",
                manual_patch(3, 1, b"x", &[OP_COPY, 3, 1, OP_EOF]),
            ),
            (
                "copy-overflow",
                manual_patch(3, 2, b"xx", &[OP_COPY, 2, 2, OP_EOF]),
            ),
            (
                "insert-zero",
                manual_patch(3, 0, b"", &[OP_INSERT, 0, OP_EOF]),
            ),
            (
                "output-overrun",
                manual_patch(3, 0, b"", &[OP_INSERT, 1, b'x', OP_EOF]),
            ),
            (
                "output-underflow",
                manual_patch(3, 5, b"hello", &[OP_INSERT, 2, b'h', b'i', OP_EOF]),
            ),
            ("unknown-op", manual_patch(3, 0, b"", &[3, OP_EOF])),
            (
                "missing-eof",
                manual_patch(3, 5, b"hello", &valid_insert()[..7]),
            ),
            (
                "truncated-insert",
                manual_patch(3, 5, b"hello", &[OP_INSERT, 5, b'h', b'e']),
            ),
            (
                "trailing-eof",
                manual_patch(3, 5, b"hello", &{
                    let mut ops = valid_insert();
                    ops.push(b'x');
                    ops
                }),
            ),
            (
                "noncanonical-op-varint",
                manual_patch(3, 0, b"", &[OP_INSERT, 0x80, 0x00, OP_EOF]),
            ),
            ("noncanonical-header-varint", noncanonical_header),
            ("overflow-header-varint", overflow_header),
        ];

        let directory = tempfile::tempdir().unwrap();
        let base_path = directory.path().join("old.bin");
        let patch_path = directory.path().join("bad.rldp2");
        let output_path = directory.path().join("bad.out");
        fs::write(&base_path, b"abc").unwrap();

        for (name, bytes) in cases {
            let memory = apply(b"abc", &bytes, 1 << 20)
                .expect_err(&format!("{name} unexpectedly applied in memory"));
            assert_eq!(
                memory.code,
                ErrorCode::InvalidPatch,
                "{name}: {}",
                memory.message
            );

            fs::write(&patch_path, &bytes).unwrap();
            let file = apply_file(&base_path, &patch_path, &output_path, 1 << 20)
                .expect_err(&format!("{name} unexpectedly applied from file"));
            assert_eq!(
                file.code,
                ErrorCode::InvalidPatch,
                "{name}: {}",
                file.message
            );
            if name != "old-size" {
                assert_eq!(
                    inspect_patch(&bytes).unwrap_err().code,
                    ErrorCode::InvalidPatch,
                    "{name}: metadata inspection accepted it"
                );
            }
        }
    }

    #[test]
    fn same_size_wrong_base_is_detected_only_by_target_hash() {
        let patch = manual_patch(3, 3, b"abc", &[OP_COPY, 0, 3, OP_EOF]);
        assert_eq!(apply(b"abc", &patch, 16).unwrap(), b"abc");
        assert_eq!(
            apply(b"xyz", &patch, 16).unwrap_err().code,
            ErrorCode::HashMismatch
        );

        let mut wrong_hash = patch.clone();
        wrong_hash[7] ^= 1;
        assert_eq!(
            apply(b"abc", &wrong_hash, 16).unwrap_err().code,
            ErrorCode::HashMismatch
        );
    }

    #[test]
    fn metadata_counts_non_eof_operations_and_checks_insert_payload() {
        let operations = [
            vec![OP_COPY, 1, 2],
            vec![OP_INSERT, 4, b'a', b'b', b'c', b'd'],
            vec![OP_COPY, 0, 1],
            vec![OP_EOF],
        ]
        .concat();
        let patch = manual_patch(3, 7, b"unused", &operations);
        let metadata = inspect_patch(&patch).unwrap();
        assert_eq!(metadata.old_size, 3);
        assert_eq!(metadata.result_size, 7);
        assert_eq!(
            metadata.result_sha256,
            hex::encode(Sha256::digest(b"unused"))
        );
        assert_eq!(metadata.op_count, 3);
        assert_eq!(metadata.copied_bytes, 3);
        assert_eq!(metadata.literal_bytes, 4);
        assert_eq!(metadata.patch_bytes, patch.len() as u64);

        let directory = tempfile::tempdir().unwrap();
        let patch_path = directory.path().join("meta.rldp2");
        fs::write(&patch_path, &patch).unwrap();
        assert_eq!(patch_metadata(&patch_path).unwrap(), metadata);

        let truncated = manual_patch(3, 7, b"unused", &operations[..operations.len() - 3]);
        assert_eq!(
            inspect_patch(&truncated).unwrap_err().code,
            ErrorCode::InvalidPatch
        );
        let bad_copy = manual_patch(3, 1, b"x", &[OP_COPY, 3, 1, OP_EOF]);
        assert_eq!(
            inspect_patch(&bad_copy).unwrap_err().code,
            ErrorCode::InvalidPatch
        );
    }

    #[test]
    fn file_create_and_memory_create_share_format_and_large_insert_handling() {
        let directory = tempfile::tempdir().unwrap();
        let base = b"same base".repeat(4);
        let target = vec![0x5au8; 200_000];
        let memory_patch = create(&base, &target).unwrap();
        assert_eq!(apply(&base, &memory_patch, 1 << 20).unwrap(), target);

        let base_path = directory.path().join("base.bin");
        let target_path = directory.path().join("target.bin");
        let patch_path = directory.path().join("large.rldp2");
        let output_path = directory.path().join("output.bin");
        fs::write(&base_path, &base).unwrap();
        fs::write(&target_path, &target).unwrap();
        create_file(&base_path, &target_path, &patch_path).unwrap();
        let file_patch = fs::read(&patch_path).unwrap();
        assert_eq!(&file_patch[..7], &memory_patch[..7]);
        assert_eq!(inspect_patch(&file_patch).unwrap().literal_bytes, 200_000);
        assert_eq!(patch_metadata(&patch_path).unwrap().op_count, 4);
        apply_file(&base_path, &patch_path, &output_path, 1 << 20).unwrap();
        assert_eq!(fs::read(output_path).unwrap(), target);
    }
}

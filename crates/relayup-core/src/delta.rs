use crate::error::{Error, ErrorCode, Result};
use crate::hash::{sha256_bytes, sha256_file};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

/// Bounded native binary patch format (RLDP2), used for single-file updates.
///
/// Layout (big endian):
/// `"RLDP2\0" | version u8 | base SHA-256 (32) | target SHA-256 (32) |
///  target size u64 | op count u32 | ops`
///
/// Op 0 copies `len` bytes from `offset` in the base. Op 1 inserts `len` bytes.
/// The applier verifies the base hash, bounds, output size and target hash.
pub const PATCH_MAGIC: &[u8; 6] = b"RLDP2\0";
pub const PATCH_VERSION: u8 = 2;
const BLOCK: usize = 16;
const MAX_OP_COUNT: u32 = 1_000_000;
const MAX_INDEX_ENTRIES: u64 = 262_144;
const MAX_INDEX_OFFSETS: usize = 4;
const MAX_COPY_BYTES: u64 = 4 * 1024 * 1024;
const MAX_LITERAL_BYTES: usize = 64 * 1024;
const READ_CHUNK: usize = 256 * 1024;
const OP_COUNT_OFFSET: usize = PATCH_MAGIC.len() + 1 + 32 + 32 + 8;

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

    if ops.len() as u32 > MAX_OP_COUNT {
        return Err(Error::new(
            ErrorCode::Internal,
            "delta",
            "patch has too many operations",
        ));
    }

    let mut out = Vec::new();
    out.extend_from_slice(PATCH_MAGIC);
    out.push(PATCH_VERSION);
    out.extend_from_slice(&decode_hash(&sha256_bytes(base))?);
    out.extend_from_slice(&decode_hash(&sha256_bytes(target))?);
    out.extend_from_slice(&(target.len() as u64).to_be_bytes());
    out.extend_from_slice(&(ops.len() as u32).to_be_bytes());
    for op in ops {
        match op {
            Op::Copy { offset, len } => {
                out.push(0);
                out.extend_from_slice(&offset.to_be_bytes());
                out.extend_from_slice(&len.to_be_bytes());
            }
            Op::Insert(bytes) => {
                out.push(1);
                out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
                out.extend_from_slice(&bytes);
            }
        }
    }
    Ok(out)
}

/// Applies a patch, verifying both hashes and the declared output size.
pub fn apply(base: &[u8], patch: &[u8], max_output: u64) -> Result<Vec<u8>> {
    let mut reader = Cursor::new(patch);
    if reader.take(PATCH_MAGIC.len())? != PATCH_MAGIC {
        return Err(invalid("patch magic mismatch"));
    }
    if reader.read_u8()? != PATCH_VERSION {
        return Err(invalid("unsupported patch version"));
    }
    let base_hash = reader.take(32)?;
    let target_hash = reader.take(32)?;
    let target_size = reader.read_u64()?;
    if target_size > max_output {
        return Err(Error::new(
            ErrorCode::Unsupported,
            "delta",
            format!("patch target is {target_size} bytes, limit is {max_output}"),
        ));
    }
    if sha256_bytes(base) != hex::encode(base_hash) {
        return Err(Error::new(
            ErrorCode::InvalidPatch,
            "delta",
            "base hash does not match the patch",
        ));
    }
    let op_count = reader.read_u32()?;
    if op_count > MAX_OP_COUNT {
        return Err(invalid("patch has too many operations"));
    }

    let expected_size = target_size as usize;
    let mut output = Vec::with_capacity(expected_size);
    for _ in 0..op_count {
        match reader.read_u8()? {
            0 => {
                let offset = reader.read_u64()? as usize;
                let len = reader.read_u64()? as usize;
                let end = offset
                    .checked_add(len)
                    .ok_or_else(|| invalid("copy range overflow"))?;
                if end > base.len() {
                    return Err(invalid("copy range is outside the base file"));
                }
                if output.len() + len > expected_size {
                    return Err(invalid("patch output exceeds the declared size"));
                }
                output.extend_from_slice(&base[offset..end]);
            }
            1 => {
                let len = reader.read_u32()? as usize;
                if output.len() + len > expected_size {
                    return Err(invalid("patch output exceeds the declared size"));
                }
                output.extend_from_slice(reader.take(len)?);
            }
            _ => return Err(invalid("unknown patch operation")),
        }
    }
    if !reader.is_empty() {
        return Err(invalid("trailing bytes after the patch operations"));
    }
    if output.len() != expected_size {
        return Err(invalid("patch produced the wrong output size"));
    }
    if sha256_bytes(&output) != hex::encode(target_hash) {
        return Err(Error::new(
            ErrorCode::HashMismatch,
            "delta",
            "patched output does not match the target hash",
        ));
    }
    Ok(output)
}

/// Applies a patch to files on disk without loading the base or the patch into
/// memory. Callers should write to a temporary path and rename it after success.
pub fn apply_file(base: &Path, patch: &Path, destination: &Path, max_output: u64) -> Result<()> {
    let base_meta = fs::metadata(base)?;
    if !base_meta.is_file() {
        return Err(invalid("base is not a regular file"));
    }
    let base_hash = sha256_file(base)?;
    let mut reader = BufReader::new(File::open(patch)?);
    let mut header = [0u8; PATCH_MAGIC.len() + 1 + 32 + 32 + 8 + 4];
    read_exact_patch(&mut reader, &mut header)?;

    let magic_end = PATCH_MAGIC.len();
    if &header[..magic_end] != PATCH_MAGIC {
        return Err(invalid("patch magic mismatch"));
    }
    if header[magic_end] != PATCH_VERSION {
        return Err(invalid("unsupported patch version"));
    }
    let hash_start = magic_end + 1;
    let base_hash_bytes = &header[hash_start..hash_start + 32];
    let target_hash_bytes = &header[hash_start + 32..hash_start + 64];
    let size_start = hash_start + 64;
    let target_size = u64::from_be_bytes(
        header[size_start..size_start + 8]
            .try_into()
            .expect("fixed header"),
    );
    let op_count = u32::from_be_bytes(
        header[size_start + 8..size_start + 12]
            .try_into()
            .expect("fixed header"),
    );
    if target_size > max_output {
        return Err(Error::new(
            ErrorCode::Unsupported,
            "delta",
            format!("patch target is {target_size} bytes, limit is {max_output}"),
        ));
    }
    if base_hash != hex::encode(base_hash_bytes) {
        return Err(Error::new(
            ErrorCode::InvalidPatch,
            "delta",
            "base hash does not match the patch",
        ));
    }
    if op_count > MAX_OP_COUNT {
        return Err(invalid("patch has too many operations"));
    }

    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut base_file = BufReader::new(File::open(base)?);
    let mut output = BufWriter::new(File::create(destination)?);
    let mut hasher = Sha256::new();
    let mut written: u64 = 0;
    let mut buffer = [0u8; 64 * 1024];

    for _ in 0..op_count {
        match read_u8_patch(&mut reader)? {
            0 => {
                let offset = read_u64_patch(&mut reader)?;
                let len = read_u64_patch(&mut reader)?;
                let end = offset
                    .checked_add(len)
                    .ok_or_else(|| invalid("copy range overflow"))?;
                if end > base_meta.len() {
                    return Err(invalid("copy range is outside the base file"));
                }
                written = written
                    .checked_add(len)
                    .ok_or_else(|| invalid("patch output overflow"))?;
                if written > target_size {
                    return Err(invalid("patch output exceeds the declared size"));
                }
                base_file.seek(SeekFrom::Start(offset))?;
                let mut remaining = len;
                while remaining > 0 {
                    let chunk = remaining.min(buffer.len() as u64) as usize;
                    read_exact_base(&mut base_file, &mut buffer[..chunk])?;
                    output.write_all(&buffer[..chunk])?;
                    hasher.update(&buffer[..chunk]);
                    remaining -= chunk as u64;
                }
            }
            1 => {
                let len = read_u32_patch(&mut reader)? as u64;
                written = written
                    .checked_add(len)
                    .ok_or_else(|| invalid("patch output overflow"))?;
                if written > target_size {
                    return Err(invalid("patch output exceeds the declared size"));
                }
                let mut remaining = len;
                while remaining > 0 {
                    let chunk = remaining.min(buffer.len() as u64) as usize;
                    read_exact_patch(&mut reader, &mut buffer[..chunk])?;
                    output.write_all(&buffer[..chunk])?;
                    hasher.update(&buffer[..chunk]);
                    remaining -= chunk as u64;
                }
            }
            _ => return Err(invalid("unknown patch operation")),
        }
    }

    let mut trailing = [0u8; 1];
    if reader.read(&mut trailing)? != 0 {
        return Err(invalid("trailing bytes after the patch operations"));
    }
    output.flush()?;
    if written != target_size {
        return Err(invalid("patch produced the wrong output size"));
    }
    if hex::encode(hasher.finalize()) != hex::encode(target_hash_bytes) {
        return Err(Error::new(
            ErrorCode::HashMismatch,
            "delta",
            "patched output does not match the target hash",
        ));
    }
    Ok(())
}

/// Creates a patch from files on disk. The base is indexed once with a bounded
/// window index, then the target is streamed; neither file is loaded whole.
pub fn create_file(base: &Path, target: &Path, patch: &Path) -> Result<()> {
    let base_meta = fs::metadata(base)?;
    if !base_meta.is_file() {
        return Err(invalid("base is not a regular file"));
    }
    let target_meta = fs::metadata(target)?;
    if !target_meta.is_file() {
        return Err(invalid("target is not a regular file"));
    }

    let (index, base_hash) = build_index(base, base_meta.len())?;
    let target_hash = sha256_file(target)?;
    let target_size = target_meta.len();

    let mut writer = BufWriter::new(File::create(patch)?);
    writer.write_all(PATCH_MAGIC)?;
    writer.write_all(&[PATCH_VERSION])?;
    writer.write_all(&decode_hash(&base_hash)?)?;
    writer.write_all(&decode_hash(&target_hash)?)?;
    writer.write_all(&target_size.to_be_bytes())?;
    writer.write_all(&0u32.to_be_bytes())?;

    let mut base_file = BufReader::new(File::open(base)?);
    let mut target_reader = TargetBuffer::new(BufReader::new(File::open(target)?));
    let mut literals = Vec::new();
    let mut op_count = 0u32;
    let mut pending: Option<u64> = None;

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
                flush_literals_file(&mut writer, &mut literals, &mut op_count)?;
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
                write_copy(&mut writer, offset, len, &mut op_count)?;
                target_reader.consume(len as usize);
                pending = Some(offset + len);
            }
            None => {
                let byte = target_reader.available()[0];
                literals.push(byte);
                target_reader.consume(1);
                if literals.len() >= MAX_LITERAL_BYTES {
                    flush_literals_file(&mut writer, &mut literals, &mut op_count)?;
                }
            }
        }
    }

    flush_literals_file(&mut writer, &mut literals, &mut op_count)?;
    writer.seek(SeekFrom::Start(OP_COUNT_OFFSET as u64))?;
    writer.write_all(&op_count.to_be_bytes())?;
    writer.flush()?;
    Ok(())
}

type WindowIndex = HashMap<[u8; BLOCK], Vec<u64>>;

fn build_index(path: &Path, base_len: u64) -> Result<(WindowIndex, String)> {
    let window_count = base_len.saturating_sub(BLOCK as u64).saturating_add(1);
    let step = if window_count <= MAX_INDEX_ENTRIES {
        1
    } else {
        window_count.div_ceil(MAX_INDEX_ENTRIES)
    };
    let mut index: WindowIndex = HashMap::new();
    let mut reader = BufReader::new(File::open(path)?);
    let mut hasher = Sha256::new();
    let mut carry: Vec<u8> = Vec::new();
    let mut base_position = 0u64;
    let mut chunk = vec![0u8; READ_CHUNK];

    loop {
        let read = reader.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        hasher.update(&chunk[..read]);
        let mut data = Vec::with_capacity(carry.len() + read);
        data.extend_from_slice(&carry);
        data.extend_from_slice(&chunk[..read]);
        if data.len() >= BLOCK {
            for offset in 0..=data.len() - BLOCK {
                let position = base_position + offset as u64;
                if !position.is_multiple_of(step) {
                    continue;
                }
                let mut key = [0u8; BLOCK];
                key.copy_from_slice(&data[offset..offset + BLOCK]);
                let slots = index.entry(key).or_default();
                if slots.len() < MAX_INDEX_OFFSETS {
                    slots.push(position);
                }
            }
            let next = base_position + (data.len() - (BLOCK - 1)) as u64;
            carry.clear();
            carry.extend_from_slice(&data[data.len() - (BLOCK - 1)..]);
            base_position = next;
        } else {
            carry = data;
        }
    }
    Ok((index, hex::encode(hasher.finalize())))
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

fn write_copy(writer: &mut impl Write, offset: u64, len: u64, count: &mut u32) -> Result<()> {
    *count = count
        .checked_add(1)
        .ok_or_else(|| invalid("patch has too many operations"))?;
    if *count > MAX_OP_COUNT {
        return Err(invalid("patch has too many operations"));
    }
    writer.write_all(&[0])?;
    writer.write_all(&offset.to_be_bytes())?;
    writer.write_all(&len.to_be_bytes())?;
    Ok(())
}

fn flush_literals_file(
    writer: &mut impl Write,
    literals: &mut Vec<u8>,
    count: &mut u32,
) -> Result<()> {
    if literals.is_empty() {
        return Ok(());
    }
    *count = count
        .checked_add(1)
        .ok_or_else(|| invalid("patch has too many operations"))?;
    if *count > MAX_OP_COUNT {
        return Err(invalid("patch has too many operations"));
    }
    let len = u32::try_from(literals.len()).map_err(|_| invalid("literal run is too large"))?;
    writer.write_all(&[1])?;
    writer.write_all(&len.to_be_bytes())?;
    writer.write_all(literals)?;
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

pub fn is_patch(bytes: &[u8]) -> bool {
    bytes.len() > PATCH_MAGIC.len()
        && &bytes[..PATCH_MAGIC.len()] == PATCH_MAGIC
        && bytes[PATCH_MAGIC.len()] == PATCH_VERSION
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

fn read_u32_patch(reader: &mut impl Read) -> Result<u32> {
    let mut value = [0u8; 4];
    read_exact_patch(reader, &mut value)?;
    Ok(u32::from_be_bytes(value))
}

fn read_u64_patch(reader: &mut impl Read) -> Result<u64> {
    let mut value = [0u8; 8];
    read_exact_patch(reader, &mut value)?;
    Ok(u64::from_be_bytes(value))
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

struct Cursor<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .position
            .checked_add(len)
            .ok_or_else(|| invalid("patch offset overflow"))?;
        if end > self.bytes.len() {
            return Err(invalid("truncated patch"));
        }
        let slice = &self.bytes[self.position..end];
        self.position = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn read_u32(&mut self) -> Result<u32> {
        let bytes: [u8; 4] = self.take(4)?.try_into().unwrap();
        Ok(u32::from_be_bytes(bytes))
    }

    fn read_u64(&mut self) -> Result<u64> {
        let bytes: [u8; 8] = self.take(8)?.try_into().unwrap();
        Ok(u64::from_be_bytes(bytes))
    }

    fn is_empty(&self) -> bool {
        self.position == self.bytes.len()
    }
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
}

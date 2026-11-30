use crate::error::{Error, ErrorCode, Result};
use crate::hash::sha256_bytes;
use std::collections::HashMap;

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

pub fn is_patch(bytes: &[u8]) -> bool {
    bytes.len() > PATCH_MAGIC.len()
        && &bytes[..PATCH_MAGIC.len()] == PATCH_MAGIC
        && bytes[PATCH_MAGIC.len()] == PATCH_VERSION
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
}

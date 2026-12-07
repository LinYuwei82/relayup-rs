//! Projection and replay of Windows file DACLs.
//!
//! The pure selection logic is shared with non-Windows test hosts; the actual
//! security-descriptor APIs are compiled only on Windows.
#![cfg_attr(not(windows), allow(dead_code))]

pub const ACE_TYPE_ALLOWED: u8 = 0x00;
pub const ACE_TYPE_DENIED: u8 = 0x01;
#[cfg(any(test, not(windows)))]
pub const ACE_FLAG_OBJECT_INHERIT: u8 = 0x01;
#[cfg(any(test, not(windows)))]
pub const ACE_FLAG_CONTAINER_INHERIT: u8 = 0x02;
pub const ACE_FLAG_INHERITED: u8 = 0x10;
pub const USERS_GROUP_SID: &str = "S-1-5-32-545";
pub const MAX_REPLAY_ENTRIES: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AclEntry {
    pub ace_type: u8,
    pub flags: u8,
    pub access_mask: u32,
    pub sid: String,
}

pub fn acl_entry_replayable(entry: &AclEntry) -> bool {
    (entry.ace_type == ACE_TYPE_ALLOWED || entry.ace_type == ACE_TYPE_DENIED)
        && !entry.sid.is_empty()
}

pub fn explicit_flags(flags: u8, target_is_directory: bool) -> u8 {
    if target_is_directory {
        flags & !ACE_FLAG_INHERITED
    } else {
        0
    }
}

pub fn select_replay_entries(source: &[AclEntry], target_is_directory: bool) -> Vec<AclEntry> {
    let mut replay = Vec::new();
    for entry in source {
        if replay.len() >= MAX_REPLAY_ENTRIES {
            break;
        }
        if !acl_entry_replayable(entry) {
            continue;
        }
        let mut staged = entry.clone();
        staged.flags = explicit_flags(entry.flags, target_is_directory);
        if replay.contains(&staged) {
            continue;
        }
        replay.push(staged);
    }
    replay
}

pub fn users_allow_mask(entries: &[AclEntry]) -> Option<u32> {
    for entry in entries {
        if entry.sid != USERS_GROUP_SID {
            continue;
        }
        if entry.ace_type == ACE_TYPE_DENIED {
            return None;
        }
        return Some(entry.access_mask);
    }
    None
}

pub fn access_mask_label(mask: Option<u32>) -> String {
    match mask {
        Some(mask) => format!("0x{mask:x}"),
        None => "absent".to_string(),
    }
}

pub fn transaction_acl_audit(source: &str, replay: &[AclEntry], origin: &[AclEntry]) -> String {
    let inherited = origin
        .iter()
        .filter(|entry| entry.flags & ACE_FLAG_INHERITED != 0)
        .count();
    format!(
        "source={} users={} entries={}/{} inherit={}",
        if source.is_empty() { "unknown" } else { source },
        access_mask_label(users_allow_mask(replay)),
        replay.len(),
        origin.len(),
        inherited
    )
}

#[cfg(windows)]
pub(crate) fn stage_transaction_dacl(
    target: &std::path::Path,
    baseline: &std::path::Path,
    target_is_directory: bool,
) -> crate::Result<String> {
    platform::stage_transaction_dacl(target, baseline, target_is_directory)
}

#[cfg(not(windows))]
pub(crate) fn stage_transaction_dacl(
    _target: &std::path::Path,
    _baseline: &std::path::Path,
    _target_is_directory: bool,
) -> crate::Result<String> {
    Ok(String::new())
}

#[cfg(windows)]
mod platform {
    use super::*;
    use crate::error::{Error, ErrorCode, Result};
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use windows_sys::Win32::Foundation::{
        LocalFree, ERROR_FILE_NOT_FOUND, ERROR_INVALID_ACL, ERROR_INVALID_SECURITY_DESCR,
        ERROR_PATH_NOT_FOUND, HLOCAL,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSidToSidW, GetNamedSecurityInfoW,
        SetNamedSecurityInfoW, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        AclSizeInformation, AddAccessAllowedAceEx, AddAccessDeniedAceEx, GetAce, GetAclInformation,
        GetSecurityDescriptorControl, InitializeAcl, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL,
        ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SE_DACL_DEFAULTED,
    };

    const ENTRY_BUDGET: usize = std::mem::size_of::<ACCESS_ALLOWED_ACE>() + 256;

    struct DescriptorGuard(PSECURITY_DESCRIPTOR);

    impl Drop for DescriptorGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { LocalFree(self.0 as HLOCAL) };
            }
        }
    }

    fn wide(path: &Path) -> Vec<u16> {
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn dacl_error(error: u32, reason: &str, path: &Path) -> Error {
        Error::new(
            ErrorCode::PermissionDenied,
            "materialize",
            format!("{reason}{}（GetLastError={error}）", path.display()),
        )
        .with_sys_error(error as i32)
    }

    fn sid_to_text(sid: *mut c_void) -> Option<String> {
        if sid.is_null() {
            return None;
        }
        let mut text = std::ptr::null_mut();
        if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 || text.is_null() {
            return None;
        }
        let mut len = 0usize;
        while unsafe { *text.add(len) } != 0 {
            len += 1;
        }
        let value = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len) });
        unsafe { LocalFree(text as HLOCAL) };
        Some(value)
    }

    fn read_file_dacl(path: &Path) -> Result<(Vec<AclEntry>, bool)> {
        let mut path_wide = wide(path);
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut descriptor = std::ptr::null_mut();
        let status = unsafe {
            GetNamedSecurityInfoW(
                path_wide.as_mut_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                &mut descriptor,
            )
        };
        let _guard = DescriptorGuard(descriptor);
        if status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND {
            return Ok((Vec::new(), true));
        }
        if status != 0 {
            return Err(dacl_error(status, "读取访问权表失败：", path));
        }
        if dacl.is_null() || descriptor.is_null() {
            return Err(dacl_error(
                ERROR_INVALID_SECURITY_DESCR,
                "访问权表不是可复制的形状（空 DACL）：",
                path,
            ));
        }
        let mut control = 0u16;
        let mut revision = 0u32;
        if unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) } == 0 {
            return Err(dacl_error(
                unsafe { windows_sys::Win32::Foundation::GetLastError() },
                "读取安全描述符控件失败：",
                path,
            ));
        }
        if control & SE_DACL_DEFAULTED != 0 {
            return Err(dacl_error(
                ERROR_INVALID_SECURITY_DESCR,
                "访问权表为系统默认值，不可作为来源：",
                path,
            ));
        }
        let mut size = unsafe { std::mem::zeroed::<ACL_SIZE_INFORMATION>() };
        if unsafe {
            GetAclInformation(
                dacl,
                &mut size as *mut _ as *mut c_void,
                std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        } == 0
        {
            return Err(dacl_error(
                unsafe { windows_sys::Win32::Foundation::GetLastError() },
                "解析访问权表失败：",
                path,
            ));
        }
        let mut entries = Vec::with_capacity(size.AceCount as usize);
        for index in 0..size.AceCount {
            let mut raw: *mut c_void = std::ptr::null_mut();
            if unsafe { GetAce(dacl, index, &mut raw) } == 0 || raw.is_null() {
                return Err(dacl_error(ERROR_INVALID_ACL, "读取访问权条目失败：", path));
            }
            let header = raw as *const ACE_HEADER;
            let ace_type = unsafe { (*header).AceType };
            let flags = unsafe { (*header).AceFlags };
            if ace_type == ACE_TYPE_ALLOWED || ace_type == ACE_TYPE_DENIED {
                let ace = raw as *const ACCESS_ALLOWED_ACE;
                let sid =
                    sid_to_text(unsafe { std::ptr::addr_of!((*ace).SidStart) as *mut c_void })
                        .ok_or_else(|| {
                            dacl_error(
                                unsafe { windows_sys::Win32::Foundation::GetLastError() },
                                "转换访问权账户标识失败：",
                                path,
                            )
                        })?;
                entries.push(AclEntry {
                    ace_type,
                    flags,
                    access_mask: unsafe { (*ace).Mask },
                    sid,
                });
            } else {
                entries.push(AclEntry {
                    ace_type,
                    flags,
                    access_mask: 0,
                    sid: String::new(),
                });
            }
        }
        Ok((entries, false))
    }

    fn write_file_dacl(path: &Path, entries: &[AclEntry]) -> Result<()> {
        if entries.is_empty() {
            return Err(Error::new(
                ErrorCode::InvalidState,
                "materialize",
                format!("没有可落地的访问权条目：{}", path.display()),
            ));
        }
        let room = std::mem::size_of::<ACL>() + ENTRY_BUDGET * entries.len();
        let mut buffer = vec![0u32; room.div_ceil(std::mem::size_of::<u32>())];
        let acl = buffer.as_mut_ptr() as *mut ACL;
        if unsafe {
            InitializeAcl(
                acl,
                (buffer.len() * std::mem::size_of::<u32>()) as u32,
                windows_sys::Win32::Security::ACL_REVISION,
            )
        } == 0
        {
            return Err(dacl_error(
                unsafe { windows_sys::Win32::Foundation::GetLastError() },
                "初始化事务访问权表失败：",
                path,
            ));
        }
        for entry in entries {
            let sid_wide = wide(Path::new(&entry.sid));
            let _ = sid_wide;
            let mut sid = std::ptr::null_mut();
            let sid_text: Vec<u16> = entry.sid.encode_utf16().chain(std::iter::once(0)).collect();
            if unsafe { ConvertStringSidToSidW(sid_text.as_ptr(), &mut sid) } == 0 || sid.is_null()
            {
                return Err(Error::new(
                    ErrorCode::InvalidState,
                    "materialize",
                    format!(
                        "事务访问权条目的账户标识无法解析：{} -> {}",
                        entry.sid,
                        path.display()
                    ),
                ));
            }
            let added = if entry.ace_type == ACE_TYPE_ALLOWED {
                unsafe {
                    AddAccessAllowedAceEx(
                        acl,
                        windows_sys::Win32::Security::ACL_REVISION,
                        entry.flags as u32,
                        entry.access_mask,
                        sid,
                    )
                }
            } else {
                unsafe {
                    AddAccessDeniedAceEx(
                        acl,
                        windows_sys::Win32::Security::ACL_REVISION,
                        entry.flags as u32,
                        entry.access_mask,
                        sid,
                    )
                }
            };
            let error = unsafe { windows_sys::Win32::Foundation::GetLastError() };
            unsafe { LocalFree(sid as HLOCAL) };
            if added == 0 {
                return Err(dacl_error(
                    error,
                    "组装事务访问权失败（超出预算或被拒）：",
                    path,
                ));
            }
        }
        let mut target = wide(path);
        let status = unsafe {
            SetNamedSecurityInfoW(
                target.as_mut_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                acl,
                std::ptr::null_mut(),
            )
        };
        if status != 0 {
            return Err(dacl_error(status, "写入事务落地访问权失败：", path));
        }
        let (back, absent) = read_file_dacl(path)?;
        if absent {
            return Err(Error::new(
                ErrorCode::PermissionDenied,
                "materialize",
                format!("写入后无法读回事务落地访问权：{}", path.display()),
            ));
        }
        let explicit = back
            .iter()
            .filter(|entry| entry.flags & ACE_FLAG_INHERITED == 0)
            .count();
        if explicit < entries.len() {
            return Err(Error::new(
                ErrorCode::PermissionDenied,
                "materialize",
                format!(
                    "事务落地访问权复核不符（期望显式条目 {}，实得 {explicit}）：{}",
                    entries.len(),
                    path.display()
                ),
            ));
        }
        Ok(())
    }

    pub(crate) fn stage_transaction_dacl(
        target: &Path,
        baseline: &Path,
        target_is_directory: bool,
    ) -> Result<String> {
        let (mut origin, absent) = read_file_dacl(baseline)?;
        let source = if absent {
            let parent: PathBuf = baseline
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf();
            let (parent_entries, parent_absent) = read_file_dacl(&parent)?;
            if parent_absent {
                return Err(Error::new(
                    ErrorCode::NotFound,
                    "materialize",
                    format!(
                        "安装根与其父目录都不存在，无法为换入实体定型：{}",
                        baseline.display()
                    ),
                ));
            }
            origin = parent_entries;
            "parent"
        } else {
            "install-root"
        };
        let replay = select_replay_entries(&origin, target_is_directory);
        if replay.is_empty() {
            return Err(Error::new(
                ErrorCode::PermissionDenied,
                "materialize",
                format!(
                    "来源访问权没有可重放的条目（来源 {source}，读到 {} 条）：{}",
                    origin.len(),
                    baseline.display()
                ),
            ));
        }
        write_file_dacl(target, &replay)?;
        Ok(transaction_acl_audit(source, &replay, &origin))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(ace_type: u8, flags: u8, mask: u32, sid: &str) -> AclEntry {
        AclEntry {
            ace_type,
            flags,
            access_mask: mask,
            sid: sid.to_string(),
        }
    }

    #[test]
    fn replay_strips_inheritance_and_preserves_directory_container_flags() {
        let source = [
            entry(ACE_TYPE_ALLOWED, 0x13, 0x1200a9, USERS_GROUP_SID),
            entry(ACE_TYPE_DENIED, 0x10, 7, "S-1-5-18"),
        ];
        let replay = select_replay_entries(&source, true);
        assert_eq!(
            replay[0].flags,
            ACE_FLAG_OBJECT_INHERIT | ACE_FLAG_CONTAINER_INHERIT
        );
        assert_eq!(replay[1].flags, 0);
        assert_eq!(replay[0].ace_type, ACE_TYPE_ALLOWED);
        assert_eq!(replay[1].ace_type, ACE_TYPE_DENIED);
        let file = select_replay_entries(&source, false);
        assert!(file.iter().all(|entry| entry.flags == 0));
    }

    #[test]
    fn replay_deduplicates_after_normalization_and_skips_unknown_types() {
        let source = [
            entry(ACE_TYPE_ALLOWED, ACE_FLAG_INHERITED, 9, "S-1-5-32-545"),
            entry(ACE_TYPE_ALLOWED, 0, 9, "S-1-5-32-545"),
            entry(0x05, 0, 9, "object"),
            entry(ACE_TYPE_ALLOWED, 0, 9, ""),
        ];
        let replay = select_replay_entries(&source, true);
        assert_eq!(replay.len(), 1);
        assert_eq!(replay[0].sid, USERS_GROUP_SID);
    }

    #[test]
    fn replay_has_a_bounded_entry_count() {
        let source: Vec<AclEntry> = (0..100)
            .map(|index| entry(ACE_TYPE_ALLOWED, 0, index, &format!("S-1-5-{index}")))
            .collect();
        assert_eq!(select_replay_entries(&source, true).len(), 64);
    }

    #[test]
    fn audit_reports_users_and_inherited_originals() {
        let origin = [
            entry(
                ACE_TYPE_ALLOWED,
                ACE_FLAG_INHERITED,
                0x200a9,
                USERS_GROUP_SID,
            ),
            entry(ACE_TYPE_ALLOWED, 0, 0xf01ff, "S-1-5-18"),
        ];
        let replay = select_replay_entries(&origin, true);
        let audit = transaction_acl_audit("install-root", &replay, &origin);
        assert_eq!(
            audit,
            "source=install-root users=0x200a9 entries=2/2 inherit=1"
        );
        let denied = [entry(ACE_TYPE_DENIED, 0, 1, USERS_GROUP_SID)];
        assert_eq!(users_allow_mask(&denied), None);
    }
}

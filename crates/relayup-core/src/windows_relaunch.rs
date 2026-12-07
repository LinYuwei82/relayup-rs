//! Windows relaunch capability and privilege handling.
//!
//! The selection and audit types are platform-independent so the decision
//! matrix can be tested on every development host.
#![cfg_attr(not(windows), allow(dead_code))]

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelaunchApi {
    AsUser,
    WithToken,
    Unsupported,
}

impl RelaunchApi {
    pub fn audit_name(self) -> &'static str {
        match self {
            Self::AsUser => "create-process-as-user",
            Self::WithToken => "create-process-with-token",
            Self::Unsupported => "",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PrivilegeState {
    #[default]
    Missing,
    Disabled,
    Enabled,
}

impl PrivilegeState {
    pub fn is_enabled(self) -> bool {
        self == Self::Enabled
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Missing => "不在令牌",
            Self::Disabled => "存在但未启用",
            Self::Enabled => "已启用",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Privilege {
    AssignPrimary,
    IncreaseQuota,
    Impersonate,
}

impl Privilege {
    fn audit_name(self) -> &'static str {
        match self {
            Self::AssignPrimary => "assign_primary",
            Self::IncreaseQuota => "increase_quota",
            Self::Impersonate => "impersonate",
        }
    }

    #[cfg(windows)]
    fn wide_name(self) -> Vec<u16> {
        let name = match self {
            Self::AssignPrimary => "SeAssignPrimaryTokenPrivilege",
            Self::IncreaseQuota => "SeIncreaseQuotaPrivilege",
            Self::Impersonate => "SeImpersonatePrivilege",
        };
        name.encode_utf16().chain(std::iter::once(0)).collect()
    }
}

#[derive(Debug, Clone, Default)]
pub struct PrivilegeAcquisitionEntry {
    pub before: PrivilegeState,
    pub after: PrivilegeState,
    pub requested: bool,
    pub enabled_by_us: bool,
    pub last_error: u32,
}

#[derive(Debug, Clone, Default)]
pub struct PrivilegeAcquisition {
    pub assign_primary: PrivilegeAcquisitionEntry,
    pub increase_quota: PrivilegeAcquisitionEntry,
    pub impersonate: PrivilegeAcquisitionEntry,
}

impl PrivilegeAcquisition {
    pub fn adjusted(&self) -> bool {
        self.assign_primary.enabled_by_us
            || self.increase_quota.enabled_by_us
            || self.impersonate.enabled_by_us
    }

    fn entry_mut(&mut self, privilege: Privilege) -> &mut PrivilegeAcquisitionEntry {
        match privilege {
            Privilege::AssignPrimary => &mut self.assign_primary,
            Privilege::IncreaseQuota => &mut self.increase_quota,
            Privilege::Impersonate => &mut self.impersonate,
        }
    }
}

pub fn select_relaunch_api(
    assign_primary_enabled: bool,
    impersonate_enabled: bool,
    caller_interactive: bool,
) -> RelaunchApi {
    if assign_primary_enabled {
        RelaunchApi::AsUser
    } else if !impersonate_enabled || !caller_interactive {
        RelaunchApi::Unsupported
    } else {
        RelaunchApi::WithToken
    }
}

fn privilege_state_label(entry: &PrivilegeAcquisitionEntry) -> String {
    if !entry.requested {
        return entry.after.name().to_string();
    }
    match entry.after {
        PrivilegeState::Enabled if entry.before == PrivilegeState::Disabled => {
            "已授予→已启用".to_string()
        }
        PrivilegeState::Enabled => "已启用".to_string(),
        PrivilegeState::Disabled => {
            format!("已授予但启用失败（GetLastError={}）", entry.last_error)
        }
        PrivilegeState::Missing => "未授予".to_string(),
    }
}

pub fn privilege_acquire_audit(acquisition: &PrivilegeAcquisition) -> String {
    format!(
        "assign_primary={} increase_quota={} impersonate={} adjusted={}",
        privilege_state_label(&acquisition.assign_primary),
        privilege_state_label(&acquisition.increase_quota),
        privilege_state_label(&acquisition.impersonate),
        if acquisition.adjusted() { 1 } else { 0 }
    )
}

pub fn relaunch_api_unavailable_message(
    acquisition: &PrivilegeAcquisition,
    session_label: &str,
) -> String {
    format!(
        "提权令牌缺少重启桌面应用所需特权（需 SeAssignPrimaryToken，或交互会话中的 \
         SeImpersonate）；当前：SeAssignPrimaryToken {}、SeImpersonate {}、会话 {}",
        privilege_state_label(&acquisition.assign_primary),
        privilege_state_label(&acquisition.impersonate),
        if session_label.is_empty() {
            "未知"
        } else {
            session_label
        }
    )
}

#[cfg(windows)]
pub(crate) use platform::{duplicate_token_with_default_dacl, EnabledPrivileges};

#[cfg(windows)]
mod platform {
    use super::*;
    use crate::error::{Error, ErrorCode, Result};
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_BAD_LENGTH,
        ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_HANDLE, ERROR_NOT_ALL_ASSIGNED,
        ERROR_PRIVILEGE_NOT_HELD, HANDLE, LUID,
    };
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, DuplicateTokenEx, GetTokenInformation, LookupPrivilegeValueW,
        SecurityImpersonation, SetTokenInformation, TokenDefaultDacl, TokenPrimary,
        TokenPrivileges, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_DEFAULT,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_ADJUST_SESSIONID, TOKEN_ASSIGN_PRIMARY, TOKEN_DEFAULT_DACL,
        TOKEN_DUPLICATE, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    const OBSERVED: [Privilege; 3] = [
        Privilege::AssignPrimary,
        Privilege::IncreaseQuota,
        Privilege::Impersonate,
    ];

    #[derive(Clone, Copy)]
    struct ObservedPrivilege {
        privilege: Privilege,
        luid: LUID,
        state: PrivilegeState,
    }

    #[derive(Clone, Copy)]
    struct Restoration {
        privilege: Privilege,
        luid: LUID,
    }

    pub(crate) struct EnabledPrivileges {
        token: HANDLE,
        owns_token: bool,
        acquisition: PrivilegeAcquisition,
        capability: RelaunchCapability,
        restorations: Vec<Restoration>,
        closed: bool,
    }

    pub(crate) struct RelaunchCapability {
        pub api: RelaunchApi,
        pub session_label: String,
    }

    impl EnabledPrivileges {
        pub fn acquire_for_relaunch() -> Result<Self> {
            let mut token = std::ptr::null_mut();
            if unsafe {
                OpenProcessToken(
                    GetCurrentProcess(),
                    TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES,
                    &mut token,
                )
            } == 0
            {
                return Err(win_error("无法打开本进程令牌以启用重启特权", 0, false));
            }
            let interactive = caller_interactive();
            let unconditional = [Privilege::AssignPrimary, Privilege::IncreaseQuota];
            let fallback = if interactive {
                [Privilege::Impersonate].as_slice()
            } else {
                [].as_slice()
            };
            Self::build(token, true, &unconditional, fallback)
        }

        fn build(
            token: HANDLE,
            owns_token: bool,
            unconditional: &[Privilege],
            fallback: &[Privilege],
        ) -> Result<Self> {
            if token.is_null() || token == -1isize as HANDLE {
                return Err(Error::new(
                    ErrorCode::PermissionDenied,
                    "spawn",
                    "令牌句柄非法，无法启用重启特权",
                )
                .with_sys_error(ERROR_INVALID_HANDLE as i32));
            }
            let initial = match observe(token) {
                Ok(value) => value,
                Err(error) => {
                    if owns_token {
                        unsafe { CloseHandle(token) };
                    }
                    return Err(error);
                }
            };
            let mut acquisition = PrivilegeAcquisition::default();
            for item in &initial {
                let entry = acquisition.entry_mut(item.privilege);
                entry.before = item.state;
                entry.after = item.state;
                entry.requested = unconditional.contains(&item.privilege);
            }
            let mut guard = Self {
                token,
                owns_token,
                acquisition,
                capability: RelaunchCapability {
                    api: RelaunchApi::Unsupported,
                    session_label: session_label(),
                },
                restorations: Vec::new(),
                closed: false,
            };
            // `?` drops `guard`, restoring tracked privileges before closing
            // the token even when the post-adjust observation failed.
            guard.enable(unconditional)?;
            if !guard.acquisition.assign_primary.after.is_enabled() && !fallback.is_empty() {
                guard.enable(fallback)?;
            }
            guard.refresh_capability();
            Ok(guard)
        }

        fn enable(&mut self, names: &[Privilege]) -> Result<()> {
            let current = observe(self.token)?;
            for name in names {
                let Some(item) = current.iter().find(|item| item.privilege == *name) else {
                    return Err(Error::new(
                        ErrorCode::Internal,
                        "spawn",
                        "刷新后丢失特权观测",
                    ));
                };
                let entry = self.acquisition.entry_mut(*name);
                entry.requested = true;
                if item.state == PrivilegeState::Disabled {
                    // Track restoration before AdjustTokenPrivileges and before
                    // the post-adjust observation. If that observation fails,
                    // Drop must still try to disable a privilege that may have
                    // been enabled successfully.
                    self.restorations.push(Restoration {
                        privilege: *name,
                        luid: item.luid,
                    });
                    let adjust_error = enable_one(self.token, item.luid);
                    let refreshed = observe(self.token)?;
                    let Some(after) = refreshed.iter().find(|item| item.privilege == *name) else {
                        return Err(Error::new(
                            ErrorCode::Internal,
                            "spawn",
                            "刷新后丢失特权观测",
                        ));
                    };
                    entry.after = after.state;
                    if after.state == PrivilegeState::Enabled {
                        entry.enabled_by_us = true;
                    } else {
                        self.restorations.pop();
                        entry.last_error = if adjust_error == 0 {
                            ERROR_NOT_ALL_ASSIGNED
                        } else {
                            adjust_error
                        };
                    }
                } else {
                    entry.after = item.state;
                }
            }
            Ok(())
        }

        fn refresh_capability(&mut self) {
            let interactive = caller_interactive();
            self.capability.api = select_relaunch_api(
                self.acquisition.assign_primary.after.is_enabled(),
                self.acquisition.impersonate.after.is_enabled(),
                interactive,
            );
            self.capability.session_label = session_label();
        }

        pub fn capability(&self) -> &RelaunchCapability {
            &self.capability
        }

        pub fn audit_text(&self) -> String {
            privilege_acquire_audit(&self.acquisition)
        }

        pub fn unavailable_message(&self) -> String {
            relaunch_api_unavailable_message(&self.acquisition, &self.capability.session_label)
        }

        pub fn restore(&mut self) -> Result<()> {
            // Keep each entry on the stack until disabling and verification
            // both succeed. A failed attempt must be retried by Drop instead
            // of being forgotten permanently.
            while let Some(item) = self.restorations.last().copied() {
                disable_one(self.token, item.luid)?;
                let state = observe(self.token)?
                    .into_iter()
                    .find(|entry| entry.privilege == item.privilege)
                    .map(|entry| entry.state)
                    .ok_or_else(|| {
                        Error::new(ErrorCode::Internal, "spawn", "还原后丢失特权观测")
                    })?;
                if state != PrivilegeState::Disabled {
                    return Err(Error::new(
                        ErrorCode::PermissionDenied,
                        "spawn",
                        format!(
                            "重启特权未能置回原状态：{}={}",
                            item.privilege.audit_name(),
                            state.name()
                        ),
                    )
                    .with_sys_error(ERROR_PRIVILEGE_NOT_HELD as i32));
                }
                self.restorations.pop();
                self.acquisition.entry_mut(item.privilege).enabled_by_us = false;
            }
            Ok(())
        }

        fn close(&mut self) {
            if !self.closed && self.owns_token {
                unsafe { CloseHandle(self.token) };
                self.closed = true;
            }
        }
    }

    impl Drop for EnabledPrivileges {
        fn drop(&mut self) {
            let _ = self.restore();
            self.close();
        }
    }

    pub(crate) fn caller_interactive() -> bool {
        let mut session = 0u32;
        unsafe { ProcessIdToSessionId(std::process::id(), &mut session) != 0 && session != 0 }
    }

    fn session_label() -> String {
        let mut session = 0u32;
        if unsafe { ProcessIdToSessionId(std::process::id(), &mut session) } == 0 {
            "未知".to_string()
        } else {
            session.to_string()
        }
    }

    fn lookup(privilege: Privilege) -> Result<LUID> {
        let name = privilege.wide_name();
        let mut luid = unsafe { std::mem::zeroed() };
        if unsafe { LookupPrivilegeValueW(std::ptr::null(), name.as_ptr(), &mut luid) } == 0 {
            return Err(win_error("查询特权标识失败", 0, false));
        }
        Ok(luid)
    }

    fn read_privileges(token: HANDLE) -> Result<Vec<u8>> {
        let mut capacity = std::mem::size_of::<TOKEN_PRIVILEGES>()
            + 64 * std::mem::size_of::<LUID_AND_ATTRIBUTES>();
        for _ in 0..4 {
            let mut buffer = vec![0u64; capacity.div_ceil(8)];
            let mut needed = 0u32;
            if unsafe {
                GetTokenInformation(
                    token,
                    TokenPrivileges,
                    buffer.as_mut_ptr() as *mut c_void,
                    (buffer.len() * 8) as u32,
                    &mut needed,
                )
            } != 0
            {
                return Ok(unsafe {
                    std::slice::from_raw_parts(buffer.as_ptr() as *const u8, needed as usize)
                        .to_vec()
                });
            }
            let error = unsafe { GetLastError() };
            if error == ERROR_INVALID_HANDLE || error == ERROR_ACCESS_DENIED {
                return Err(win_error("无法读取令牌特权表", error, false));
            }
            if (error == ERROR_INSUFFICIENT_BUFFER || error == ERROR_BAD_LENGTH)
                && needed as usize > capacity
            {
                capacity = needed as usize;
                continue;
            }
            return Err(win_error("读取令牌特权表失败", error, false));
        }
        Err(Error::new(
            ErrorCode::Internal,
            "spawn",
            "令牌特权表长度不稳定，无法完成读取",
        ))
    }

    fn observe(token: HANDLE) -> Result<Vec<ObservedPrivilege>> {
        let buffer = read_privileges(token)?;
        let table = buffer.as_ptr() as *const TOKEN_PRIVILEGES;
        let count = unsafe { (*table).PrivilegeCount };
        let privileges =
            unsafe { std::slice::from_raw_parts((*table).Privileges.as_ptr(), count as usize) };
        let mut result = Vec::with_capacity(3);
        for privilege in OBSERVED {
            let target = lookup(privilege)?;
            let state = privileges
                .iter()
                .find(|entry| {
                    entry.Luid.LowPart == target.LowPart && entry.Luid.HighPart == target.HighPart
                })
                .map(|entry| {
                    if entry.Attributes & SE_PRIVILEGE_ENABLED != 0 {
                        PrivilegeState::Enabled
                    } else {
                        PrivilegeState::Disabled
                    }
                })
                .unwrap_or(PrivilegeState::Missing);
            result.push(ObservedPrivilege {
                privilege,
                luid: target,
                state,
            });
        }
        Ok(result)
    }

    #[repr(C)]
    struct PrivilegeBlob {
        count: u32,
        items: [LUID_AND_ATTRIBUTES; 3],
    }

    fn set_privilege(token: HANDLE, luid: LUID, enabled: bool) -> u32 {
        let mut blob = PrivilegeBlob {
            count: 1,
            items: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: if enabled { SE_PRIVILEGE_ENABLED } else { 0 },
            }; 3],
        };
        let length = std::mem::size_of::<u32>() + std::mem::size_of::<LUID_AND_ATTRIBUTES>();
        let ok = unsafe {
            AdjustTokenPrivileges(
                token,
                0,
                &mut blob as *mut PrivilegeBlob as *const TOKEN_PRIVILEGES,
                length as u32,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            unsafe { GetLastError() }
        } else {
            // AdjustTokenPrivileges can succeed while GetLastError carries
            // ERROR_NOT_ALL_ASSIGNED; the caller relies on the refreshed
            // privilege attributes, so do not invent an error on success.
            0
        }
    }

    fn enable_one(token: HANDLE, luid: LUID) -> u32 {
        set_privilege(token, luid, true)
    }

    fn disable_one(token: HANDLE, luid: LUID) -> Result<()> {
        let error = set_privilege(token, luid, false);
        if error != 0 {
            Err(win_error("还原重启特权失败", error, false))
        } else {
            Ok(())
        }
    }

    pub(crate) fn duplicate_token_with_default_dacl(
        primary: HANDLE,
        child_sd: windows_sys::Win32::Security::PSECURITY_DESCRIPTOR,
    ) -> Result<HANDLE> {
        let mut dacl: *mut windows_sys::Win32::Security::ACL = std::ptr::null_mut();
        let mut present = 0;
        let mut defaulted = 0;
        if unsafe {
            windows_sys::Win32::Security::GetSecurityDescriptorDacl(
                child_sd,
                &mut present,
                &mut dacl,
                &mut defaulted,
            )
        } == 0
            || present == 0
            || dacl.is_null()
        {
            return Err(Error::new(
                ErrorCode::Internal,
                "spawn",
                "子进程安全描述符中没有 DACL，无法写入令牌副本",
            ));
        }
        let mut duplicate: HANDLE = std::ptr::null_mut();
        let access = TOKEN_ASSIGN_PRIMARY
            | TOKEN_QUERY
            | TOKEN_DUPLICATE
            | TOKEN_ADJUST_DEFAULT
            | TOKEN_ADJUST_SESSIONID;
        if unsafe {
            DuplicateTokenEx(
                primary,
                access,
                std::ptr::null(),
                SecurityImpersonation,
                TokenPrimary,
                &mut duplicate,
            )
        } == 0
        {
            return Err(win_error("复制桌面用户令牌失败", 0, false));
        }
        let mut default_dacl = TOKEN_DEFAULT_DACL { DefaultDacl: dacl };
        if unsafe {
            SetTokenInformation(
                duplicate,
                TokenDefaultDacl,
                &mut default_dacl as *mut _ as *mut c_void,
                std::mem::size_of::<TOKEN_DEFAULT_DACL>() as u32,
            )
        } == 0
        {
            let error = unsafe { GetLastError() };
            unsafe { CloseHandle(duplicate) };
            return Err(win_error("写入令牌副本默认 DACL 失败", error, false));
        }
        Ok(duplicate)
    }

    fn win_error(context: &str, error: u32, retryable: bool) -> Error {
        let error = if error == 0 {
            unsafe { GetLastError() }
        } else {
            error
        };
        let mut result = Error::new(
            ErrorCode::PermissionDenied,
            "spawn",
            format!("{context}（GetLastError={error}）"),
        )
        .with_sys_error(error as i32);
        if retryable {
            result = result.retryable();
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relaunch_selection_matches_the_reference_matrix() {
        assert_eq!(select_relaunch_api(true, false, false), RelaunchApi::AsUser);
        assert_eq!(select_relaunch_api(true, false, true), RelaunchApi::AsUser);
        assert_eq!(
            select_relaunch_api(false, true, true),
            RelaunchApi::WithToken
        );
        assert_eq!(
            select_relaunch_api(false, true, false),
            RelaunchApi::Unsupported
        );
        assert_eq!(
            select_relaunch_api(false, false, true),
            RelaunchApi::Unsupported
        );
    }

    #[test]
    fn acquisition_audit_distinguishes_missing_disabled_and_enabled() {
        let acquisition = PrivilegeAcquisition {
            assign_primary: PrivilegeAcquisitionEntry {
                before: PrivilegeState::Disabled,
                after: PrivilegeState::Enabled,
                requested: true,
                enabled_by_us: true,
                ..Default::default()
            },
            increase_quota: PrivilegeAcquisitionEntry {
                before: PrivilegeState::Missing,
                after: PrivilegeState::Missing,
                requested: true,
                ..Default::default()
            },
            impersonate: PrivilegeAcquisitionEntry {
                after: PrivilegeState::Enabled,
                ..Default::default()
            },
        };
        let audit = privilege_acquire_audit(&acquisition);
        assert!(audit.contains("assign_primary=已授予→已启用"));
        assert!(audit.contains("increase_quota=未授予"));
        assert!(audit.contains("impersonate=已启用"));
        assert!(audit.ends_with("adjusted=1"));
        let message = relaunch_api_unavailable_message(&acquisition, "0");
        assert!(message.contains("SeAssignPrimaryToken"));
        assert!(message.contains("会话 0"));
    }
}

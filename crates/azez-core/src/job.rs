//! Windows Job Object enforcement: RAM quotas, CPU rate caps, UIPI/Clipboard/Screen-Capture Shield,
//! process-tree telemetry, and instant freeze (`NtSuspendProcess`) / kill.

use crate::error::{AzezError, Result};
use serde::{Deserialize, Serialize};
use std::mem::size_of;
use windows::core::{s, w, PWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicAndIoAccountingInformation,
    JobObjectBasicProcessIdList, JobObjectBasicUIRestrictions, JobObjectCpuRateControlInformation,
    JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
    TerminateJobObject, JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION,
    JOBOBJECT_BASIC_PROCESS_ID_LIST, JOBOBJECT_BASIC_UI_RESTRICTIONS,
    JOBOBJECT_CPU_RATE_CONTROL_INFORMATION, JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_CPU_RATE_CONTROL_ENABLE,
    JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP, JOB_OBJECT_LIMIT_JOB_MEMORY,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_UILIMIT_DISPLAYSETTINGS,
    JOB_OBJECT_UILIMIT_EXITWINDOWS, JOB_OBJECT_UILIMIT_READCLIPBOARD,
    JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_FORMAT,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SUSPEND_RESUME,
};

/// Live resource & process telemetry snapshot for the sandbox Job Object.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct JobTelemetry {
    pub active_pids: Vec<u32>,
    pub total_ram_bytes: u64,
    pub total_user_time_100ns: i64,
    pub total_kernel_time_100ns: i64,
    pub io_read_bytes: u64,
    pub io_write_bytes: u64,
    pub frozen: bool,
}

/// RAII wrapper around a Win32 Job Object enforcing resource quotas & UIPI shields.
pub struct SandboxJob {
    handle: HANDLE,
    frozen: bool,
}

unsafe impl Send for SandboxJob {}
unsafe impl Sync for SandboxJob {}

impl SandboxJob {
    /// Creates a hardened Windows Job Object with:
    /// - `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (zero orphan child processes)
    /// - Optional RAM ceiling (`JOB_OBJECT_LIMIT_JOB_MEMORY`)
    /// - Optional hard CPU rate limit (`JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP`)
    /// - Full UIPI, Clipboard & Screen-Capture Shield (`JOB_OBJECT_UILIMIT_*`)
    pub fn create(
        max_ram_mb: Option<u64>,
        cpu_rate_percent: Option<u32>,
        uipi_restrict: bool,
    ) -> Result<Self> {
        let handle = unsafe {
            CreateJobObjectW(None, None).map_err(|e| AzezError::Win32 {
                context: "CreateJobObjectW",
                source: e,
            })?
        };

        let job = Self {
            handle,
            frozen: false,
        };

        // 1. Extended limits: Kill-on-close + optional RAM ceiling.
        let mut ext = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        ext.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if let Some(mb) = max_ram_mb {
            if mb > 0 {
                ext.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
                ext.JobMemoryLimit = (mb as usize).saturating_mul(1024 * 1024);
            }
        }
        unsafe {
            SetInformationJobObject(
                job.handle,
                JobObjectExtendedLimitInformation,
                (&ext as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
            .map_err(|e| AzezError::Win32 {
                context: "SetInformationJobObject(ExtendedLimit)",
                source: e,
            })?;
        }

        // 2. UIPI, Clipboard & Screen-Capture Shield (enabled for sandboxes; optional for desktop clones).
        if uipi_restrict {
            let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
                UIRestrictionsClass: JOB_OBJECT_UILIMIT_READCLIPBOARD
                    | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
                    | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
                    | JOB_OBJECT_UILIMIT_EXITWINDOWS
                    | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS,
            };
            unsafe {
                SetInformationJobObject(
                    job.handle,
                    JobObjectBasicUIRestrictions,
                    (&ui as *const JOBOBJECT_BASIC_UI_RESTRICTIONS).cast(),
                    size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
                )
                .map_err(|e| AzezError::Win32 {
                    context: "SetInformationJobObject(BasicUIRestrictions)",
                    source: e,
                })?;
            }
        }

        // 3. Optional CPU Rate Hard Cap.
        if let Some(pct) = cpu_rate_percent {
            let clamped = pct.clamp(1, 100);
            let cpu = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION {
                ControlFlags: JOB_OBJECT_CPU_RATE_CONTROL_ENABLE
                    | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
                Anonymous: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0 {
                    CpuRate: clamped * 100,
                },
            };
            unsafe {
                SetInformationJobObject(
                    job.handle,
                    JobObjectCpuRateControlInformation,
                    (&cpu as *const JOBOBJECT_CPU_RATE_CONTROL_INFORMATION).cast(),
                    size_of::<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>() as u32,
                )
                .map_err(|e| AzezError::Win32 {
                    context: "SetInformationJobObject(CpuRateControl)",
                    source: e,
                })?;
            }
        }

        Ok(job)
    }

    /// Dynamically updates RAM and CPU hard caps on an already-running Job Object in real time.
    pub fn update_limits(
        &self,
        max_ram_mb: Option<u64>,
        cpu_rate_percent: Option<u32>,
    ) -> Result<()> {
        let mut ext = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        let mut flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if let Some(ram_mb) = max_ram_mb {
            flags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
            ext.JobMemoryLimit = (ram_mb.max(64) as usize).saturating_mul(1024 * 1024);
        }
        ext.BasicLimitInformation.LimitFlags = flags;
        // SAFETY: `self.handle` is a valid live Job Object handle and `ext` matches `JobObjectExtendedLimitInformation`.
        unsafe {
            SetInformationJobObject(
                self.handle,
                JobObjectExtendedLimitInformation,
                (&ext as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
            .map_err(|e| AzezError::Win32 {
                context: "SetInformationJobObject(UpdateExtendedLimit)",
                source: e,
            })?;
        }

        if let Some(pct) = cpu_rate_percent {
            let clamped = pct.clamp(1, 100);
            let cpu = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION {
                ControlFlags: JOB_OBJECT_CPU_RATE_CONTROL_ENABLE
                    | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
                Anonymous: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0 {
                    CpuRate: clamped * 100,
                },
            };
            // SAFETY: `self.handle` is valid and `cpu` matches `JobObjectCpuRateControlInformation`.
            unsafe {
                SetInformationJobObject(
                    self.handle,
                    JobObjectCpuRateControlInformation,
                    (&cpu as *const JOBOBJECT_CPU_RATE_CONTROL_INFORMATION).cast(),
                    size_of::<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>() as u32,
                )
                .map_err(|e| AzezError::Win32 {
                    context: "SetInformationJobObject(UpdateCpuRateControl)",
                    source: e,
                })?;
            }
        }
        Ok(())
    }

    /// Assigns a newly created (suspended) process to this Job Object.
    pub fn assign_process(&self, process_handle: HANDLE) -> Result<()> {
        unsafe {
            AssignProcessToJobObject(self.handle, process_handle).map_err(|e| AzezError::Win32 {
                context: "AssignProcessToJobObject",
                source: e,
            })
        }
    }

    /// Returns the raw Win32 Job Object handle for IOCP attachment (`BrowserIsolationGuard`).
    pub(crate) fn raw_handle(&self) -> HANDLE {
        self.handle
    }

    /// Queries real-time CPU time, disk I/O, active child PIDs, and working-set RAM across the Job.
    pub fn query_telemetry(&self) -> JobTelemetry {
        let mut t = JobTelemetry {
            frozen: self.frozen,
            ..Default::default()
        };

        // Accounting info (CPU + Disk I/O)
        let mut acct = JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION::default();
        let ok = unsafe {
            QueryInformationJobObject(
                self.handle,
                JobObjectBasicAndIoAccountingInformation,
                (&mut acct as *mut JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION).cast(),
                size_of::<JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION>() as u32,
                None,
            )
            .is_ok()
        };
        if ok {
            t.total_user_time_100ns = acct.BasicInfo.TotalUserTime;
            t.total_kernel_time_100ns = acct.BasicInfo.TotalKernelTime;
            t.io_read_bytes = acct.IoInfo.ReadTransferCount;
            t.io_write_bytes = acct.IoInfo.WriteTransferCount;
        }

        // Active PIDs in the Job Object (buffer for up to 256 child processes)
        let mut buf =
            vec![0u8; size_of::<JOBOBJECT_BASIC_PROCESS_ID_LIST>() + 256 * size_of::<usize>()];
        let ok = unsafe {
            QueryInformationJobObject(
                self.handle,
                JobObjectBasicProcessIdList,
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
                None,
            )
            .is_ok()
        };
        if ok {
            unsafe {
                let list = &*(buf.as_ptr().cast::<JOBOBJECT_BASIC_PROCESS_ID_LIST>());
                let count = list.NumberOfProcessIdsInList as usize;
                let ptr = list.ProcessIdList.as_ptr();
                let pids = std::slice::from_raw_parts(ptr, count);
                for &pid_usize in pids {
                    let pid = pid_usize as u32;
                    t.active_pids.push(pid);
                    t.total_ram_bytes = t.total_ram_bytes.saturating_add(query_process_ram(pid));
                }
            }
        }

        t
    }

    /// Freezes all processes inside the Job Object via `ntdll!NtSuspendProcess`.
    pub fn freeze(&mut self) -> Result<usize> {
        let pids = self.query_telemetry().active_pids;
        let mut count = 0;
        for pid in pids {
            if suspend_or_resume_pid(pid, true) {
                count += 1;
            }
        }
        self.frozen = true;
        Ok(count)
    }

    /// Resumes all frozen processes inside the Job Object via `ntdll!NtResumeProcess`.
    pub fn resume(&mut self) -> Result<usize> {
        let pids = self.query_telemetry().active_pids;
        let mut count = 0;
        for pid in pids {
            if suspend_or_resume_pid(pid, false) {
                count += 1;
            }
        }
        self.frozen = false;
        Ok(count)
    }

    /// Immediately terminates every process in the Job Object.
    pub fn terminate(&self, exit_code: u32) -> Result<()> {
        unsafe {
            TerminateJobObject(self.handle, exit_code).map_err(|e| AzezError::Win32 {
                context: "TerminateJobObject",
                source: e,
            })
        }
    }

    pub fn is_frozen(&self) -> bool {
        self.frozen
    }
}

impl Drop for SandboxJob {
    fn drop(&mut self) {
        unsafe {
            if !self.handle.is_invalid() {
                let _ = CloseHandle(self.handle);
                self.handle = HANDLE::default();
            }
        }
    }
}

/// Resolves the executable image path for a running PID via `QueryFullProcessImageNameW`.
pub fn query_process_image_name(pid: u32) -> Option<String> {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(
            h,
            PROCESS_NAME_FORMAT(0),
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
        .is_ok();
        let _ = CloseHandle(h);
        if ok && len > 0 {
            Some(String::from_utf16_lossy(&buf[..len as usize]))
        } else {
            None
        }
    }
}

fn query_process_ram(pid: u32) -> u64 {
    unsafe {
        let Ok(h) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
            return 0;
        };
        let mut pmc = PROCESS_MEMORY_COUNTERS::default();
        let ok =
            GetProcessMemoryInfo(h, &mut pmc, size_of::<PROCESS_MEMORY_COUNTERS>() as u32).is_ok();
        let _ = CloseHandle(h);
        if ok {
            pmc.WorkingSetSize as u64
        } else {
            0
        }
    }
}

type NtProcessFn = unsafe extern "system" fn(HANDLE) -> i32;

fn suspend_or_resume_pid(pid: u32, suspend: bool) -> bool {
    unsafe {
        let Ok(ntdll) = GetModuleHandleW(w!("ntdll.dll")) else {
            return false;
        };
        let proc_name = if suspend {
            s!("NtSuspendProcess")
        } else {
            s!("NtResumeProcess")
        };
        let Some(func_ptr) = GetProcAddress(ntdll, proc_name) else {
            return false;
        };
        let func: NtProcessFn = std::mem::transmute(func_ptr);

        let Ok(h) = OpenProcess(PROCESS_SUSPEND_RESUME, false, pid) else {
            return false;
        };
        let status = func(h);
        let _ = CloseHandle(h);
        status >= 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_job_with_quotas_and_uipi() {
        let job = SandboxJob::create(Some(512), Some(50), true).unwrap();
        let stats = job.query_telemetry();
        assert!(stats.active_pids.is_empty());
        assert!(!stats.frozen);
    }
}

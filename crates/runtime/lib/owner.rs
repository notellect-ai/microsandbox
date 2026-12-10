//! Stop the VM when the process that owns it exits.
//!
//! A detached `msb machine` outlives the CLI that started it by design. A caller that
//! wants every VM it starts bound to its own lifetime names itself in the environment
//! of the `msb` commands it runs:
//!
//! - `MSB_OWNER_PID`: the owner's PID.
//! - `MSB_OWNER_STARTED`: the owner's start time, in the platform's own unit:
//!   microseconds since the Unix epoch on macOS (`kern.proc.pid` `p_starttime`),
//!   clock ticks since boot on Linux (`/proc/<pid>/stat` field 22), FILETIME ticks
//!   on Windows (`GetProcessTimes` creation time).
//!
//! The runtime opens the owner once, before the guest boots, and compares the start
//! time, so a later holder of the PID is never taken for the owner. It then blocks on
//! an exit notification the kernel delivers for that process instance: kqueue
//! `NOTE_EXIT` (macOS), a pidfd (Linux), the process handle (Windows). There is no
//! timer and no polling. An owner that is already gone, or a PID now held by another
//! process, fails the start.

use std::io;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Environment variable naming the owner's PID.
pub const OWNER_PID_ENV: &str = "MSB_OWNER_PID";

/// Environment variable naming the owner's start time (see the module docs for the unit).
pub const OWNER_STARTED_ENV: &str = "MSB_OWNER_STARTED";

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// The process a VM must not outlive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Owner {
    pid: i32,
    started: u64,
}

/// A registered exit notification for one owner process instance.
pub struct OwnerExit {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    handle: std::os::fd::OwnedFd,
    #[cfg(windows)]
    handle: WindowsHandle,
}

#[cfg(windows)]
struct WindowsHandle(windows_sys::Win32::Foundation::HANDLE);

// SAFETY: a process handle is a kernel object reference usable from any thread.
#[cfg(windows)]
unsafe impl Send for WindowsHandle {}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl Owner {
    /// Name an owner directly.
    pub fn new(pid: i32, started: u64) -> Self {
        Self { pid, started }
    }

    /// The owner named by this process's environment, if any.
    ///
    /// Both variables or neither: one alone, or a value that is not a positive
    /// number, is an error rather than an unowned VM.
    pub fn from_env() -> Result<Option<Self>, String> {
        Self::parse(
            std::env::var(OWNER_PID_ENV).ok().as_deref(),
            std::env::var(OWNER_STARTED_ENV).ok().as_deref(),
        )
    }

    fn parse(pid: Option<&str>, started: Option<&str>) -> Result<Option<Self>, String> {
        match (pid, started) {
            (None, None) => Ok(None),
            (Some(pid), Some(started)) => {
                let pid = pid
                    .trim()
                    .parse::<i32>()
                    .ok()
                    .filter(|pid| *pid > 0)
                    .ok_or_else(|| format!("{OWNER_PID_ENV} is not a process ID: {pid:?}"))?;
                let started = started
                    .trim()
                    .parse::<u64>()
                    .ok()
                    .filter(|started| *started > 0)
                    .ok_or_else(|| {
                        format!("{OWNER_STARTED_ENV} is not a process start time: {started:?}")
                    })?;
                Ok(Some(Self { pid, started }))
            }
            (Some(_), None) => Err(format!(
                "{OWNER_PID_ENV} is set without {OWNER_STARTED_ENV}"
            )),
            (None, Some(_)) => Err(format!(
                "{OWNER_STARTED_ENV} is set without {OWNER_PID_ENV}"
            )),
        }
    }

    /// The owner's PID.
    pub fn pid(&self) -> i32 {
        self.pid
    }

    /// Register for the owner's exit. `Ok(None)` when the owner has already exited or
    /// its PID now names another process.
    pub fn watch(&self) -> io::Result<Option<OwnerExit>> {
        platform::watch(self)
    }
}

impl OwnerExit {
    /// Block until the owner exits.
    pub fn wait(&self) -> io::Result<()> {
        platform::wait(self)
    }
}

#[cfg(windows)]
impl Drop for WindowsHandle {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// The start time of `pid` in the unit `MSB_OWNER_STARTED` uses. `Ok(None)` when no
/// live process has the PID.
pub fn process_started(pid: i32) -> io::Result<Option<u64>> {
    platform::started(pid)
}

#[cfg(target_os = "macos")]
mod platform {
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    use super::{Owner, OwnerExit};

    pub(super) fn watch(owner: &Owner) -> io::Result<Option<OwnerExit>> {
        let raw = unsafe { libc::kqueue() };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let queue = unsafe { OwnedFd::from_raw_fd(raw) };
        if unsafe { libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let change = libc::kevent64_s {
            ident: owner.pid as u64,
            filter: libc::EVFILT_PROC,
            flags: libc::EV_ADD | libc::EV_ENABLE,
            fflags: libc::NOTE_EXIT,
            data: 0,
            udata: 0,
            ext: [0; 2],
        };
        loop {
            let result = unsafe {
                libc::kevent64(
                    raw,
                    &change,
                    1,
                    std::ptr::null_mut(),
                    0,
                    0,
                    std::ptr::null(),
                )
            };
            if result >= 0 {
                break;
            }
            let error = io::Error::last_os_error();
            match error.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::ESRCH) => return Ok(None),
                _ => return Err(error),
            }
        }

        // Registered on whatever holds the PID now: keep it only if that is the owner.
        // A zombie has exited; its NOTE_EXIT may have fired before registration.
        match state(owner.pid)? {
            Some((started, zombie)) if started == owner.started && !zombie => {
                Ok(Some(OwnerExit { handle: queue }))
            }
            _ => Ok(None),
        }
    }

    pub(super) fn wait(exit: &OwnerExit) -> io::Result<()> {
        let mut event = libc::kevent64_s {
            ident: 0,
            filter: 0,
            flags: 0,
            fflags: 0,
            data: 0,
            udata: 0,
            ext: [0; 2],
        };
        loop {
            let result = unsafe {
                libc::kevent64(
                    exit.handle.as_raw_fd(),
                    std::ptr::null(),
                    0,
                    &mut event,
                    1,
                    0,
                    std::ptr::null(),
                )
            };
            if result > 0 {
                // Only NOTE_EXIT is registered.
                return Ok(());
            }
            if result < 0 {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
        }
    }

    pub(super) fn started(pid: i32) -> io::Result<Option<u64>> {
        Ok(state(pid)?
            .filter(|(_, zombie)| !zombie)
            .map(|(started, _)| started))
    }

    /// `(start time in microseconds, zombie)` of `pid`, from `kern.proc.pid`.
    fn state(pid: i32) -> io::Result<Option<(u64, bool)>> {
        // The 64-bit Darwin kern.proc.pid ABI starts with extern_proc: the start
        // timeval at 0 (i64 seconds, i32 microseconds), status at 36, PID at 40.
        let mut mib = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_PID, pid];
        // kinfo_proc is 648 bytes on 64-bit Darwin; ask for the size rather than assume it.
        let mut size = 0;
        if unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                4,
                std::ptr::null_mut(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        if size == 0 {
            return Ok(None);
        }
        let mut bytes = vec![0_u8; size];
        if unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                4,
                bytes.as_mut_ptr().cast(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        if size == 0 {
            return Ok(None);
        }
        if size < 44 || size > bytes.len() {
            return Err(io::Error::other("incomplete Darwin process identity"));
        }
        if i32::from_ne_bytes(bytes[40..44].try_into().unwrap()) != pid {
            return Err(io::Error::other(
                "Darwin process identity does not match requested PID",
            ));
        }
        let seconds = i64::from_ne_bytes(bytes[0..8].try_into().unwrap());
        let micros = i32::from_ne_bytes(bytes[8..12].try_into().unwrap());
        let started = u64::try_from(seconds)
            .ok()
            .and_then(|seconds| seconds.checked_mul(1_000_000))
            .and_then(|total| total.checked_add(u64::try_from(micros).ok()?))
            .ok_or_else(|| io::Error::other("invalid Darwin process start time"))?;
        Ok(Some((started, bytes[36] == libc::SZOMB as u8)))
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    use super::{Owner, OwnerExit};

    pub(super) fn watch(owner: &Owner) -> io::Result<Option<OwnerExit>> {
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, owner.pid, 0) };
        if raw < 0 {
            let error = io::Error::last_os_error();
            return match error.raw_os_error() {
                Some(libc::ESRCH) => Ok(None),
                _ => Err(error),
            };
        }
        let pidfd = unsafe { OwnedFd::from_raw_fd(raw as i32) };
        if unsafe { libc::fcntl(pidfd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // The pidfd names whatever held the PID when it was opened: keep it only if
        // that is the owner and it has not exited.
        match state(owner.pid)? {
            Some((started, zombie)) if started == owner.started && !zombie => {
                Ok(Some(OwnerExit { handle: pidfd }))
            }
            _ => Ok(None),
        }
    }

    pub(super) fn wait(exit: &OwnerExit) -> io::Result<()> {
        let mut event = libc::pollfd {
            fd: exit.handle.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        loop {
            let result = unsafe { libc::poll(&mut event, 1, -1) };
            if result > 0 {
                return Ok(());
            }
            if result < 0 {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
        }
    }

    pub(super) fn started(pid: i32) -> io::Result<Option<u64>> {
        Ok(state(pid)?
            .filter(|(_, zombie)| !zombie)
            .map(|(started, _)| started))
    }

    /// `(start time in clock ticks since boot, zombie)` of `pid`, from `/proc`.
    fn state(pid: i32) -> io::Result<Option<(u64, bool)>> {
        let stat = match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(stat) => stat,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        // The command name may hold spaces and parentheses; fields follow the last ')'.
        let fields = stat
            .rsplit_once(')')
            .map(|(_, rest)| rest.split_whitespace().collect::<Vec<_>>())
            .ok_or_else(|| io::Error::other("malformed /proc stat"))?;
        // fields[0] is field 3 (state); field 22 (starttime) is fields[19].
        let zombie = fields
            .first()
            .is_some_and(|state| *state == "Z" || *state == "X");
        let started = fields
            .get(19)
            .and_then(|value| value.parse::<u64>().ok())
            .ok_or_else(|| io::Error::other("malformed /proc stat start time"))?;
        Ok(Some((started, zombie)))
    }
}

#[cfg(windows)]
mod platform {
    use std::io;

    use windows_sys::Win32::Foundation::{
        ERROR_INVALID_PARAMETER, FILETIME, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, INFINITE, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_SYNCHRONIZE, WaitForSingleObject,
    };

    use super::{Owner, OwnerExit, WindowsHandle};

    pub(super) fn watch(owner: &Owner) -> io::Result<Option<OwnerExit>> {
        let Some(handle) = open(owner.pid)? else {
            return Ok(None);
        };
        if creation(&handle)? != owner.started || exited(&handle)? {
            return Ok(None);
        }
        Ok(Some(OwnerExit { handle }))
    }

    pub(super) fn wait(exit: &OwnerExit) -> io::Result<()> {
        match unsafe { WaitForSingleObject(exit.handle.0, INFINITE) } {
            WAIT_OBJECT_0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    }

    pub(super) fn started(pid: i32) -> io::Result<Option<u64>> {
        let Some(handle) = open(pid)? else {
            return Ok(None);
        };
        if exited(&handle)? {
            return Ok(None);
        }
        creation(&handle).map(Some)
    }

    fn open(pid: i32) -> io::Result<Option<WindowsHandle>> {
        let handle = unsafe {
            OpenProcess(
                PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                pid as u32,
            )
        };
        if handle.is_null() {
            let error = io::Error::last_os_error();
            // No process has the PID.
            if error.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) {
                return Ok(None);
            }
            return Err(error);
        }
        Ok(Some(WindowsHandle(handle)))
    }

    fn exited(handle: &WindowsHandle) -> io::Result<bool> {
        match unsafe { WaitForSingleObject(handle.0, 0) } {
            WAIT_OBJECT_0 => Ok(true),
            WAIT_TIMEOUT => Ok(false),
            WAIT_FAILED => Err(io::Error::last_os_error()),
            other => Err(io::Error::other(format!("unexpected wait result {other}"))),
        }
    }

    fn creation(handle: &WindowsHandle) -> io::Result<u64> {
        let mut created = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let mut exited = created;
        let mut kernel = created;
        let mut user = created;
        if unsafe { GetProcessTimes(handle.0, &mut created, &mut exited, &mut kernel, &mut user) }
            == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok((u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
mod platform {
    use std::io;

    use super::{Owner, OwnerExit};

    pub(super) fn watch(_owner: &Owner) -> io::Result<Option<OwnerExit>> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    pub(super) fn wait(_exit: &OwnerExit) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    pub(super) fn started(_pid: i32) -> io::Result<Option<u64>> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::process::{Child, Command, Stdio};
    use std::sync::mpsc;
    use std::time::Duration;

    use super::*;

    fn sleeper() -> Child {
        #[cfg(unix)]
        let mut command = Command::new("sleep");
        #[cfg(unix)]
        command.arg("600");
        #[cfg(windows)]
        let mut command = Command::new("powershell.exe");
        #[cfg(windows)]
        command.args(["-NoProfile", "-Command", "Start-Sleep -Seconds 600"]);
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sleeper")
    }

    fn owner_of(child: &Child) -> Owner {
        let pid = child.id() as i32;
        let started = process_started(pid)
            .expect("read start time")
            .expect("sleeper is alive");
        Owner::new(pid, started)
    }

    /// Wait on `exit` on another thread; the receiver gets one message when it returns.
    fn waiter(exit: OwnerExit) -> mpsc::Receiver<io::Result<()>> {
        let (send, receive) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = send.send(exit.wait());
        });
        receive
    }

    #[test]
    fn parse_accepts_both_or_neither() {
        assert_eq!(Owner::parse(None, None), Ok(None));
        assert_eq!(
            Owner::parse(Some("42"), Some(" 7 ")),
            Ok(Some(Owner::new(42, 7)))
        );
        for (pid, started) in [
            (Some("42"), None),
            (None, Some("7")),
            (Some("0"), Some("7")),
            (Some("-1"), Some("7")),
            (Some("x"), Some("7")),
            (Some("42"), Some("0")),
            (Some("42"), Some("-7")),
            (Some(""), Some("")),
        ] {
            assert!(Owner::parse(pid, started).is_err(), "{pid:?} {started:?}");
        }
    }

    #[test]
    fn a_killed_owner_ends_the_wait() {
        let mut child = sleeper();
        let exit = owner_of(&child)
            .watch()
            .expect("watch")
            .expect("owner alive");
        let done = waiter(exit);
        assert!(
            done.recv_timeout(Duration::from_millis(200)).is_err(),
            "the wait returned while the owner lives"
        );

        child.kill().expect("kill owner");
        done.recv_timeout(Duration::from_secs(10))
            .expect("the wait did not return after the owner was killed")
            .expect("wait");
        let _ = child.wait();
    }

    #[test]
    fn an_owner_killed_before_waiting_is_still_reported() {
        let mut child = sleeper();
        let exit = owner_of(&child)
            .watch()
            .expect("watch")
            .expect("owner alive");

        child.kill().expect("kill owner");
        let _ = child.wait();
        waiter(exit)
            .recv_timeout(Duration::from_secs(10))
            .expect("an exit before the wait was lost")
            .expect("wait");
    }

    #[test]
    fn an_owner_gone_before_registration_is_not_watched() {
        let mut child = sleeper();
        let owner = owner_of(&child);
        child.kill().expect("kill owner");
        let _ = child.wait();

        assert!(owner.watch().expect("watch").is_none());
    }

    #[test]
    fn an_unreaped_owner_is_not_watched() {
        let mut child = sleeper();
        let owner = owner_of(&child);
        child.kill().expect("kill owner");
        // Not reaped: on Unix it lingers as a zombie, which has exited.
        std::thread::sleep(Duration::from_millis(100));

        assert!(owner.watch().expect("watch").is_none());
        let _ = child.wait();
    }

    #[test]
    fn another_start_time_is_another_process() {
        let mut child = sleeper();
        let owner = owner_of(&child);
        let impostor = Owner::new(owner.pid(), owner.started + 1);

        assert!(impostor.watch().expect("watch").is_none());
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn two_watchers_of_one_owner_both_end() {
        let mut child = sleeper();
        let owner = owner_of(&child);
        let first = waiter(owner.watch().expect("watch").expect("alive"));
        let second = waiter(owner.watch().expect("watch").expect("alive"));

        child.kill().expect("kill owner");
        for done in [first, second] {
            done.recv_timeout(Duration::from_secs(10))
                .expect("a watcher missed the exit")
                .expect("wait");
        }
        let _ = child.wait();
    }

    #[test]
    fn the_current_process_has_a_start_time() {
        let pid = std::process::id() as i32;
        let started = process_started(pid).expect("read").expect("alive");
        assert!(started > 0);
        assert_eq!(process_started(pid).unwrap(), Some(started));
    }

    /// Open descriptors (Unix) or handles (Windows) of this process.
    fn open_handles() -> usize {
        #[cfg(windows)]
        {
            use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessHandleCount};
            let mut count = 0u32;
            assert_ne!(
                unsafe { GetProcessHandleCount(GetCurrentProcess(), &mut count) },
                0
            );
            count as usize
        }
        #[cfg(not(windows))]
        {
            std::fs::read_dir("/dev/fd").expect("list fds").count()
        }
    }

    /// Each watch holds one kqueue, pidfd or process handle and gives it back
    /// when dropped: a thousand watches leave the count where it was. Other
    /// tests open files in parallel, so a few count as noise; a leak shows as
    /// hundreds.
    #[test]
    fn a_thousand_watches_leak_no_handle() {
        let mut child = sleeper();
        let owner = owner_of(&child);
        drop(owner.watch().expect("watch").expect("alive"));
        let before = open_handles();
        for _ in 0..1000 {
            drop(owner.watch().expect("watch").expect("alive"));
        }
        let after = open_handles();
        assert!(
            after <= before + 16,
            "open handles grew from {before} to {after} over 1000 watches"
        );
        child.kill().expect("kill owner");
        let _ = child.wait();
    }

    /// A live process this one may not watch (another user's) is reported as an
    /// error, which the runner turns into an unwatched start, never as gone,
    /// which would refuse the start.
    #[test]
    fn another_users_process_is_never_taken_for_gone() {
        // init / launchd; on Windows the System process, which an elevated
        // runner may open and an ordinary user may not even read.
        let pid = if cfg!(windows) { 4 } else { 1 };
        let started = match process_started(pid) {
            Ok(Some(started)) => started,
            Ok(None) => panic!("process {pid} taken for exited"),
            // Not even readable: any start time names it.
            Err(_) => 1,
        };
        match Owner::new(pid, started).watch() {
            Ok(Some(_)) | Err(_) => {}
            Ok(None) => panic!("live process {pid} was taken for an exited owner"),
        }
    }
}

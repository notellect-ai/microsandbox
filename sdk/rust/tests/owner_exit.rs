//! A VM whose `msb machine` names an owner (`MSB_OWNER_PID` + `MSB_OWNER_STARTED`)
//! stops when that owner dies, however the VM was created and whatever it is doing.
//! The owner is a separate process the test hard-kills (SIGKILL / TerminateProcess),
//! so the VM sees a real OS exit, never a polite shutdown.
//!
//! Requires a VM backend and an installed runtime. Run with:
//!
//!     cargo test -p microsandbox --test owner_exit -- --ignored --test-threads=1

#![cfg(feature = "local")]

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use microsandbox::Sandbox;
use microsandbox_runtime::owner::{OWNER_PID_ENV, OWNER_STARTED_ENV, process_started};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const CASE_ENV: &str = "MSB_OWNER_EXIT_CASE";
const SLEEPER_ENV: &str = "MSB_OWNER_EXIT_SLEEPER";
const IMAGE: &str = "mirror.gcr.io/library/alpine";
/// Bound on waiting for the OS to report the VM gone after its owner died. The
/// runtime itself needs the guest shutdown request plus the flush timeout.
const EXIT_BOUND: Duration = Duration::from_secs(20);
const POLL: Duration = Duration::from_millis(50);

//--------------------------------------------------------------------------------------------------
// Helpers
//--------------------------------------------------------------------------------------------------

/// A process that only sleeps; it plays the Notellect App owning the VM.
struct OwnerProcess {
    child: Child,
    started: u64,
}

impl OwnerProcess {
    fn spawn() -> Self {
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "owner_sleeper", "--ignored", "--nocapture"])
            .env(SLEEPER_ENV, "1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id() as i32;
        let started = process_started(pid)
            .unwrap()
            .expect("owner process is running");
        Self { child, started }
    }

    fn env(&self) -> [(&'static str, String); 2] {
        [
            (OWNER_PID_ENV, self.child.id().to_string()),
            (OWNER_STARTED_ENV, self.started.to_string()),
        ]
    }

    /// Hard kill: SIGKILL on Unix, TerminateProcess on Windows.
    fn kill(&mut self) -> Instant {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
        Instant::now()
    }
}

impl Drop for OwnerProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A process identity: PID plus start time, so a reused PID never counts as alive.
#[derive(Clone, Copy, Debug)]
struct Machine {
    pid: i32,
    started: u64,
}

impl Machine {
    fn of(pid: u32) -> Self {
        let pid = pid as i32;
        let started = process_started(pid)
            .unwrap()
            .expect("VM process is running");
        Self { pid, started }
    }

    fn alive(&self) -> bool {
        process_started(self.pid).unwrap() == Some(self.started)
    }

    /// Wait for the OS to report the VM process gone; returns how long it took.
    async fn exited_within(&self, since: Instant) -> Duration {
        while self.alive() {
            assert!(
                since.elapsed() < EXIT_BOUND,
                "VM {} still running {:?} after its owner died",
                self.pid,
                since.elapsed()
            );
            tokio::time::sleep(POLL).await;
        }
        since.elapsed()
    }
}

/// Every wait in these cases has a limit and names its step when it runs out.
async fn within<T>(step: &str, limit: Duration, work: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(limit, work)
        .await
        .unwrap_or_else(|_| panic!("{step} did not finish within {limit:?}"))
}

const CREATE_LIMIT: Duration = Duration::from_secs(180);
const SHELL_LIMIT: Duration = Duration::from_secs(30);

async fn machine_of(sandbox: &Sandbox) -> Machine {
    let pid = sandbox
        .local_state()
        .unwrap()
        .handle
        .as_ref()
        .unwrap()
        .lock()
        .await
        .pid();
    Machine::of(pid)
}

/// Create a detached VM (as `msb create` does) whose machine names `owner`.
async fn create_owned(
    name: &str,
    owner: &OwnerProcess,
) -> microsandbox::MicrosandboxResult<Sandbox> {
    for (key, value) in owner.env() {
        // SAFETY: each case runs alone in its own test process (see run_isolated).
        unsafe { std::env::set_var(key, value) };
    }
    let result = within(
        "create",
        CREATE_LIMIT,
        Sandbox::builder(name)
            .image(IMAGE)
            .cpus(1)
            .memory(256)
            .replace()
            .create_detached(),
    )
    .await;
    for key in [OWNER_PID_ENV, OWNER_STARTED_ENV] {
        // SAFETY: as above.
        unsafe { std::env::remove_var(key) };
    }
    result
}

async fn assert_ready(sandbox: &Sandbox) {
    let output = within("echo ready", SHELL_LIMIT, sandbox.shell("echo ready"))
        .await
        .unwrap();
    assert!(output.status().success);
    assert_eq!(output.stdout().unwrap_or_default().trim(), "ready");
}

fn run_isolated(case: &str) {
    let home = tempfile::Builder::new().prefix("owner-").tempdir().unwrap();
    let runtime = std::env::var_os("MSB_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            if let Some(directory) = std::env::var_os("MSB_TEST_RUNTIME_DIR") {
                PathBuf::from(directory).join("msb")
            } else {
                PathBuf::from(std::env::var_os("HOME").expect("HOME is required"))
                    .join(".microsandbox/bin/msb")
            }
        });
    assert!(
        runtime.is_file(),
        "missing test runtime: {}",
        runtime.display()
    );
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "isolated_case", "--ignored", "--nocapture"])
        .env(CASE_ENV, case)
        .env("MSB_PATH", runtime)
        .env("MSB_HOME", home.path())
        .env_remove("MSB_TEST_ISOLATE_HOME")
        .env_remove(OWNER_PID_ENV)
        .env_remove(OWNER_STARTED_ENV)
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(300);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success(), "owner case {case} failed");
            return;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("owner case {case} timed out");
        }
        std::thread::sleep(POLL);
    }
}

//--------------------------------------------------------------------------------------------------
// Cases
//--------------------------------------------------------------------------------------------------

/// Owner dies while the VM is idle.
async fn idle() {
    let mut owner = OwnerProcess::spawn();
    let sandbox = create_owned("owner-idle", &owner).await.unwrap();
    assert_ready(&sandbox).await;
    let machine = machine_of(&sandbox).await;
    let took = machine.exited_within(owner.kill()).await;
    eprintln!("owner-exit idle: VM gone {took:?} after owner kill");
}

/// Owner dies while a command runs inside the VM.
async fn batch() {
    let mut owner = OwnerProcess::spawn();
    let sandbox = create_owned("owner-batch", &owner).await.unwrap();
    assert_ready(&sandbox).await;
    let machine = machine_of(&sandbox).await;
    let running = tokio::spawn({
        let sandbox = Sandbox::get("owner-batch").await.unwrap();
        async move {
            sandbox
                .shell("echo started; sleep 120; echo finished")
                .await
        }
    });
    // The command is running once the guest has a `sleep 120` process.
    let probe = Instant::now();
    loop {
        let ps = within(
            "ps",
            SHELL_LIMIT,
            sandbox.shell("ps | grep -c '[s]leep 120'"),
        )
        .await
        .unwrap();
        if ps.stdout().unwrap_or_default().trim() != "0" {
            break;
        }
        assert!(probe.elapsed() < EXIT_BOUND, "batch command never started");
        tokio::time::sleep(POLL).await;
    }
    let took = machine.exited_within(owner.kill()).await;
    eprintln!("owner-exit batch: VM gone {took:?} after owner kill");
    // The interrupted command must end (with an error or a failed status), not hang.
    let finished = tokio::time::timeout(EXIT_BOUND, running).await;
    assert!(finished.is_ok(), "exec stayed pending after the VM exited");
    if let Ok(Ok(Ok(output))) = finished {
        assert!(
            !output.stdout().unwrap_or_default().contains("finished"),
            "the command ran to completion: the VM did not stop"
        );
    }
}

/// Owner dies while the VM is booting: create either fails or yields a VM that
/// then exits; in both cases nothing keeps running.
async fn boot() {
    let mut owner = OwnerProcess::spawn();
    let name = "owner-boot";
    let creating = tokio::spawn({
        for (key, value) in owner.env() {
            // SAFETY: this case runs alone in its own process.
            unsafe { std::env::set_var(key, value) };
        }
        Sandbox::builder(name)
            .image(IMAGE)
            .cpus(1)
            .memory(256)
            .replace()
            .create_detached()
    });
    // The runtime has spawned once the sandbox record exists.
    let probe = Instant::now();
    while Sandbox::get(name).await.is_err() {
        assert!(
            probe.elapsed() < Duration::from_secs(120),
            "sandbox never started"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let killed = owner.kill();
    match within("create during boot", CREATE_LIMIT, creating)
        .await
        .unwrap()
    {
        Ok(sandbox) => {
            let machine = machine_of(&sandbox).await;
            let took = machine.exited_within(killed).await;
            eprintln!("owner-exit boot: create succeeded, VM gone {took:?} after owner kill");
        }
        Err(error) => eprintln!("owner-exit boot: create failed as the owner died: {error}"),
    }
    // Whatever create reported, no VM process for the sandbox survives.
    let handle = Sandbox::get(name).await.unwrap();
    while handle.status().await.unwrap() == microsandbox::sandbox::SandboxStatus::Running {
        assert!(
            killed.elapsed() < EXIT_BOUND,
            "sandbox still Running after owner died"
        );
        tokio::time::sleep(POLL).await;
    }
}

/// An owner already gone (or a PID now naming another process) fails the start.
async fn gone() {
    let mut owner = OwnerProcess::spawn();
    let stale = owner.env();
    owner.kill();
    for (key, value) in stale {
        // SAFETY: this case runs alone in its own process.
        unsafe { std::env::set_var(key, value) };
    }
    let result = within(
        "create",
        CREATE_LIMIT,
        Sandbox::builder("owner-gone")
            .image(IMAGE)
            .cpus(1)
            .memory(256)
            .replace()
            .create_detached(),
    )
    .await;
    assert!(
        result.is_err(),
        "a VM started for an owner that had already exited"
    );

    // Live PID, wrong start time: a reused PID is not the owner.
    let live = OwnerProcess::spawn();
    unsafe {
        std::env::set_var(OWNER_PID_ENV, live.child.id().to_string());
        std::env::set_var(OWNER_STARTED_ENV, (live.started + 1).to_string());
    }
    let result = within(
        "create",
        CREATE_LIMIT,
        Sandbox::builder("owner-reused")
            .image(IMAGE)
            .cpus(1)
            .memory(256)
            .replace()
            .create_detached(),
    )
    .await;
    assert!(result.is_err(), "a VM started for a reused owner PID");
}

/// Two owners, one VM each: killing one stops only its VM.
async fn two_owners() {
    let mut first = OwnerProcess::spawn();
    let mut second = OwnerProcess::spawn();
    let a = create_owned("owner-a", &first).await.unwrap();
    let b = create_owned("owner-b", &second).await.unwrap();
    assert_ready(&a).await;
    assert_ready(&b).await;
    let (machine_a, machine_b) = (machine_of(&a).await, machine_of(&b).await);

    let took = machine_a.exited_within(first.kill()).await;
    eprintln!("owner-exit two owners: first VM gone {took:?} after its owner kill");
    assert!(machine_b.alive(), "the other owner's VM stopped too");
    assert_ready(&b).await;

    let took = machine_b.exited_within(second.kill()).await;
    eprintln!("owner-exit two owners: second VM gone {took:?} after its owner kill");
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[test]
#[ignore = "helper process for owner_exit cases"]
fn owner_sleeper() {
    if std::env::var_os(SLEEPER_ENV).is_none() {
        return;
    }
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}

#[test]
#[ignore = "requires a VM backend and installed runtime"]
fn isolated_case() {
    let Ok(case) = std::env::var(CASE_ENV) else {
        return;
    };
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            match case.as_str() {
                "idle" => idle().await,
                "batch" => batch().await,
                "boot" => boot().await,
                "gone" => gone().await,
                "two-owners" => two_owners().await,
                other => panic!("unknown case {other}"),
            }
        });
}

#[test]
#[ignore = "requires a VM backend and installed runtime"]
fn owner_killed_while_idle_stops_vm() {
    run_isolated("idle");
}

#[test]
#[ignore = "requires a VM backend and installed runtime"]
fn owner_killed_during_exec_stops_vm() {
    run_isolated("batch");
}

#[test]
#[ignore = "requires a VM backend and installed runtime"]
fn owner_killed_during_boot_leaves_no_vm() {
    run_isolated("boot");
}

#[test]
#[ignore = "requires a VM backend and installed runtime"]
fn owner_already_gone_fails_start() {
    run_isolated("gone");
}

#[test]
#[ignore = "requires a VM backend and installed runtime"]
fn two_owners_stop_only_their_own_vm() {
    run_isolated("two-owners");
}

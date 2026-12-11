//! A VM whose `msb machine` names an owner (`MSB_OWNER_PID` + `MSB_OWNER_STARTED`)
//! stops when that owner dies, however the VM was created and whatever it is doing.
//! The owner is a separate process the test hard-kills (SIGKILL / TerminateProcess),
//! so the VM sees a real OS exit, never a polite shutdown.
//!
//! Requires a VM backend and an installed runtime. Run with:
//!
//!     cargo test -p microsandbox --test owner_exit -- --ignored --test-threads=1

#![cfg(feature = "local")]

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::time::{Duration, Instant};

use microsandbox::{Sandbox, sandbox::SandboxStatus};
use microsandbox_runtime::owner::{OWNER_PID_ENV, OWNER_STARTED_ENV, process_started};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const CASE_ENV: &str = "MSB_OWNER_EXIT_CASE";
const SLEEPER_ENV: &str = "MSB_OWNER_EXIT_SLEEPER";
/// Where the `hang` case writes its owner's and VM's identities.
const IDS_ENV: &str = "MSB_OWNER_EXIT_IDS";
/// How long one isolated case may run before the harness kills it.
const CASE_LIMIT: Duration = Duration::from_secs(300);
const IMAGE: &str = "mirror.gcr.io/library/alpine";
/// Bound on waiting for the OS to report the VM gone after its owner died. The
/// runtime itself needs the guest shutdown request plus the flush timeout.
const EXIT_BOUND: Duration = Duration::from_secs(20);
const POLL: Duration = Duration::from_millis(50);

//--------------------------------------------------------------------------------------------------
// Helpers
//--------------------------------------------------------------------------------------------------

/// A process that only sleeps; it plays the Notellect App owning the VM.
///
/// It lives exactly as long as the case process holding it: it exits when its
/// stdin reaches end of file, which happens when `lifeline` is dropped or the
/// case process dies in any way (the harness kills a case that runs out of
/// time, and then no `Drop` runs). Without this, a timed-out case left its
/// owner sleeping and the VMs it owned running, correctly, forever.
struct OwnerProcess {
    child: Child,
    started: u64,
    _lifeline: ChildStdin,
}

impl OwnerProcess {
    fn spawn() -> Self {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "owner_sleeper", "--ignored", "--nocapture"])
            .env(SLEEPER_ENV, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let lifeline = child.stdin.take().unwrap();
        let pid = child.id() as i32;
        let started = process_started(pid)
            .unwrap()
            .expect("owner process is running");
        Self {
            child,
            started,
            _lifeline: lifeline,
        }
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
    create_owned_with(name, owner, 256).await
}

/// Create a detached VM of `memory` MiB whose machine names `owner`.
async fn create_owned_with(
    name: &str,
    owner: &OwnerProcess,
    memory: u32,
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
            .memory(memory)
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
    run_isolated_within(case, CASE_LIMIT);
}

fn run_isolated_within(case: &str, limit: Duration) {
    let home = tempfile::Builder::new().prefix("owner-").tempdir().unwrap();
    if let Err(failure) = isolate(case, limit, home.path(), &[], || false) {
        panic!("{failure}");
    }
}

/// Run one case in its own test process with its own MSB_HOME; kill it once
/// `limit` has passed, or as soon as `kill_when` says so.
fn isolate(
    case: &str,
    limit: Duration,
    home: &Path,
    env: &[(&str, &Path)],
    kill_when: impl Fn() -> bool,
) -> Result<(), String> {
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
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", "isolated_case", "--ignored", "--nocapture"])
        .env(CASE_ENV, case)
        .env("MSB_PATH", runtime)
        .env("MSB_HOME", home)
        .env_remove("MSB_TEST_ISOLATE_HOME")
        .env_remove(OWNER_PID_ENV)
        .env_remove(OWNER_STARTED_ENV)
        .stdin(Stdio::null());
    for (key, value) in env {
        command.env(key, value);
    }
    let mut child = command.spawn().unwrap();
    let deadline = Instant::now() + limit;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return if status.success() {
                Ok(())
            } else {
                Err(format!("owner case {case} failed"))
            };
        }
        if kill_when() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("owner case {case} killed"));
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("owner case {case} timed out after {limit:?}"));
        }
        std::thread::sleep(POLL);
    }
}

fn cycle_rounds() -> usize {
    std::env::var("MSB_OWNER_EXIT_CYCLES")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(25)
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

/// The msb CLI in the runtime under test.
fn msb_cli() -> PathBuf {
    PathBuf::from(std::env::var_os("MSB_PATH").expect("MSB_PATH names the runtime"))
}

/// Run one msb CLI command, as Notellect does, and wait for it to exit.
/// `owner` names the VM's owner in the command's environment.
fn cli(owner: Option<&OwnerProcess>, args: &[&str]) -> std::process::Output {
    let mut command = Command::new(msb_cli());
    command
        .args(args)
        .env_remove(OWNER_PID_ENV)
        .env_remove(OWNER_STARTED_ENV)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(owner) = owner {
        command.envs(owner.env());
    }
    let child = command.spawn().unwrap();
    test_utils::with_deadline(
        &format!("msb {}", args.join(" ")),
        CREATE_LIMIT,
        move || child.wait_with_output().unwrap(),
    )
}

fn cli_ok(owner: Option<&OwnerProcess>, args: &[&str]) {
    let output = cli(owner, args);
    assert!(
        output.status.success(),
        "msb {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr)
    );
}

async fn status_of(name: &str) -> SandboxStatus {
    within("status", SHELL_LIMIT, async {
        Sandbox::get(name).await.unwrap().status().await.unwrap()
    })
    .await
}

/// Wait for the sandbox to leave Running after its owner died.
async fn stops_within(name: &str, since: Instant) -> Duration {
    while status_of(name).await == SandboxStatus::Running {
        assert!(
            since.elapsed() < EXIT_BOUND,
            "sandbox `{name}` still Running {:?} after its owner died",
            since.elapsed()
        );
        tokio::time::sleep(POLL).await;
    }
    since.elapsed()
}

/// Seconds an idle VM must keep running while its owner lives.
fn idle_window() -> Duration {
    Duration::from_secs(
        std::env::var("MSB_OWNER_EXIT_IDLE_SECS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(10),
    )
}

/// Notellect's path: a detached `msb create` whose CLI exits at once. The VM
/// names the long-lived owner, not the CLI, so it keeps running after the CLI
/// is gone and stops only when the owner dies.
async fn cli_create() {
    let mut owner = OwnerProcess::spawn();
    cli_ok(
        Some(&owner),
        &["create", "--name", "owner-cli", "--memory", "256M", IMAGE],
    );
    let sandbox = Sandbox::get("owner-cli").await.unwrap();
    tokio::time::sleep(idle_window()).await;
    assert_eq!(status_of("owner-cli").await, SandboxStatus::Running);
    assert_ready(&sandbox).await;
    let took = stops_within("owner-cli", owner.kill()).await;
    eprintln!("owner-exit cli: VM stopped {took:?} after owner kill");
}

/// A VM booted from a snapshot (`create --from-snapshot`) or restored
/// (`msb restore --proxy`) watches the owner its own command named.
async fn snapshot() {
    let mut first = OwnerProcess::spawn();
    cli_ok(
        Some(&first),
        &[
            "create",
            "--name",
            "owner-snap-src",
            "--memory",
            "256M",
            IMAGE,
        ],
    );
    let source = Sandbox::get("owner-snap-src").await.unwrap();
    assert_ready(&source).await;
    cli_ok(
        None,
        &[
            "exec",
            "owner-snap-src",
            "--",
            "sh",
            "-c",
            "echo kept > /root/mark",
        ],
    );
    cli_ok(None, &["stop", "owner-snap-src"]);
    cli_ok(
        None,
        &[
            "snapshot",
            "create",
            "--sandbox",
            "owner-snap-src",
            "owner-snap",
        ],
    );
    first.kill();

    let mut second = OwnerProcess::spawn();
    cli_ok(
        Some(&second),
        &[
            "create",
            "--from-snapshot",
            "owner-snap",
            "--name",
            "owner-snap-boot",
        ],
    );
    let booted = Sandbox::get("owner-snap-boot").await.unwrap();
    assert_ready(&booted).await;
    let mut names = vec!["owner-snap-boot"];
    let restore = cli(
        Some(&second),
        &[
            "restore",
            "--name",
            "owner-snap-restore",
            "--proxy",
            "http://127.0.0.1:9",
            "owner-snap",
        ],
    );
    if restore.status.success() {
        names.push("owner-snap-restore");
    } else {
        // A disk snapshot may not be restorable; restore then must not leave a VM.
        eprintln!(
            "owner-exit snapshot: restore refused: {}",
            String::from_utf8_lossy(&restore.stderr).trim()
        );
    }
    let killed = second.kill();
    for name in names {
        let took = stops_within(name, killed).await;
        eprintln!("owner-exit snapshot: {name} stopped {took:?} after owner kill");
    }
}

/// Many VMs of one owner all stop when it dies.
async fn many() {
    let count: usize = std::env::var("MSB_OWNER_EXIT_MANY")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(20);
    let mut owner = OwnerProcess::spawn();
    let mut machines = Vec::with_capacity(count);
    for index in 0..count {
        let sandbox = create_owned_with(&format!("owner-many-{index}"), &owner, 128)
            .await
            .unwrap();
        machines.push(machine_of(&sandbox).await);
    }
    assert!(machines.iter().all(Machine::alive));
    let killed = owner.kill();
    let mut slowest = Duration::ZERO;
    for machine in &machines {
        slowest = slowest.max(machine.exited_within(killed).await);
    }
    eprintln!("owner-exit many: all {count} VMs gone within {slowest:?} of owner kill");
}

/// A living owner's idle VMs are never stopped: the watch fires only on exit.
async fn long_idle() {
    let mut owner = OwnerProcess::spawn();
    let a = create_owned("owner-idle-a", &owner).await.unwrap();
    let b = create_owned("owner-idle-b", &owner).await.unwrap();
    let machines = [machine_of(&a).await, machine_of(&b).await];
    let window = idle_window();
    tokio::time::sleep(window).await;
    assert!(
        machines.iter().all(Machine::alive),
        "a VM stopped while its owner lived"
    );
    assert_ready(&a).await;
    assert_ready(&b).await;
    eprintln!("owner-exit long idle: both VMs alive after {window:?}");
    let killed = owner.kill();
    for machine in &machines {
        machine.exited_within(killed).await;
    }
}

/// Open descriptors (Unix) or handles (Windows) of this process.
fn open_handles() -> usize {
    #[cfg(windows)]
    {
        let mut count = 0u32;
        let ok = unsafe {
            windows_sys::Win32::System::Threading::GetProcessHandleCount(
                windows_sys::Win32::System::Threading::GetCurrentProcess(),
                &mut count,
            )
        };
        assert_ne!(ok, 0, "GetProcessHandleCount failed");
        count as usize
    }
    #[cfg(not(windows))]
    {
        std::fs::read_dir("/dev/fd").unwrap().count()
    }
}

/// Repeated create/stop with an owner leaves no VM and no handle behind.
async fn cycles() {
    let rounds = cycle_rounds();
    let owner = OwnerProcess::spawn();
    let mut baseline = None;
    for round in 0..rounds {
        let sandbox = create_owned_with("owner-cycle", &owner, 128).await.unwrap();
        let machine = machine_of(&sandbox).await;
        within("stop", SHELL_LIMIT, sandbox.stop()).await.unwrap();
        machine.exited_within(Instant::now()).await;
        drop(sandbox);
        // The first round warms the SDK's pools; later rounds must not grow.
        if round == 0 {
            baseline = Some(open_handles());
        }
    }
    let after = open_handles();
    let baseline = baseline.unwrap();
    assert!(
        after <= baseline + 2,
        "open handles grew from {baseline} to {after} over {rounds} create/stop rounds"
    );
    eprintln!("owner-exit cycles: {rounds} rounds, open handles {baseline} -> {after}");
}

/// Creates an owned VM, records both identities, then never finishes: the
/// harness kills this process when its time runs out.
async fn hang() {
    let owner = OwnerProcess::spawn();
    let sandbox = create_owned("owner-hang", &owner).await.unwrap();
    let machine = machine_of(&sandbox).await;
    let ids = format!(
        "{} {} {} {}",
        owner.child.id(),
        owner.started,
        machine.pid,
        machine.started
    );
    std::fs::write(std::env::var_os(IDS_ENV).unwrap(), ids).unwrap();
    std::future::pending::<()>().await;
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
    // Until the case process holding the other end of stdin is gone.
    let mut sink = Vec::new();
    let _ = std::io::stdin().read_to_end(&mut sink);
    std::process::exit(0);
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
                "cli" => cli_create().await,
                "snapshot" => snapshot().await,
                "many" => many().await,
                "long-idle" => long_idle().await,
                "cycles" => cycles().await,
                "hang" => hang().await,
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

#[test]
#[ignore = "requires a VM backend and installed runtime"]
fn cli_create_exits_and_vm_keeps_running_until_owner_dies() {
    run_isolated("cli");
}

#[test]
#[ignore = "requires a VM backend and installed runtime"]
fn snapshot_boot_and_restore_watch_their_owner() {
    run_isolated("snapshot");
}

#[test]
#[ignore = "requires a VM backend and installed runtime"]
fn many_vms_all_stop_with_their_owner() {
    run_isolated("many");
}

#[test]
#[ignore = "requires a VM backend and installed runtime; MSB_OWNER_EXIT_IDLE_SECS sets the soak"]
fn living_owner_keeps_idle_vms() {
    run_isolated("long-idle");
}

#[test]
#[ignore = "requires a VM backend and installed runtime; MSB_OWNER_EXIT_CYCLES sets the rounds"]
fn create_stop_cycles_leave_no_vm_or_handle() {
    // About 0.7 s a round; the default limit fits only a few hundred.
    let rounds = cycle_rounds() as u64;
    run_isolated_within("cycles", CASE_LIMIT + Duration::from_secs(2 * rounds));
}

/// A case the harness kills for running out of time takes its owner with it,
/// and so its VMs. Before the owner sleeper watched its stdin, a timed-out
/// case's owner slept on and kept its VM running (Windows handheld, 12-11).
#[test]
#[ignore = "requires a VM backend and installed runtime"]
fn a_killed_case_leaves_no_owner_or_vm() {
    let home = tempfile::Builder::new().prefix("owner-").tempdir().unwrap();
    let ids_path = home.path().join("hang-ids");
    let read_ids = || {
        std::fs::read_to_string(&ids_path)
            .ok()
            .filter(|text| text.split_whitespace().count() == 4)
    };
    // Killed the moment the VM runs, as the time limit would kill it later.
    let killed = isolate(
        "hang",
        CREATE_LIMIT + SHELL_LIMIT,
        home.path(),
        &[(IDS_ENV, &ids_path)],
        || read_ids().is_some(),
    );
    assert_eq!(killed, Err("owner case hang killed".to_string()));
    let numbers: Vec<u64> = read_ids()
        .unwrap()
        .split_whitespace()
        .map(|n| n.parse().unwrap())
        .collect();
    let owner = Machine {
        pid: numbers[0] as i32,
        started: numbers[1],
    };
    let vm = Machine {
        pid: numbers[2] as i32,
        started: numbers[3],
    };
    let since = Instant::now();
    while owner.alive() || vm.alive() {
        assert!(
            since.elapsed() < EXIT_BOUND,
            "after the case was killed: owner {} alive {}, VM {} alive {}",
            owner.pid,
            owner.alive(),
            vm.pid,
            vm.alive()
        );
        std::thread::sleep(POLL);
    }
    eprintln!(
        "owner-exit killed case: owner and VM gone {:?} after the kill",
        since.elapsed()
    );
}

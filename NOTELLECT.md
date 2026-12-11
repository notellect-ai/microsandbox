# Notellect's microsandbox

This fork exists only to ship `msb` with the small fixes Notellect needs
before they are available upstream. Each upstream version Notellect uses has a
branch `notellect/vX.Y.Z` (the upstream tag plus Notellect's commits) and
release tags `vX.Y.Z-notellect.N`. Pushing such a tag builds `msb` (with agentd
embedded) and `libkrunfw` for macOS, Linux and Windows from this source, as
upstream's release does, and publishes them with `checksums.sha256`.

For v0.8.1 the current branch is `notellect/v0.8.1-owner-exit`:
`notellect/v0.8.1-safe-kill` (tag `.9`: `notellect/v0.8.1-proxy-l7`, tag `.8`,
plus the balloon fix and the safe kill by recorded PID) plus the owner-exit
watch. The next tag is cut from it. The
earlier branches (`notellect/v0.8.1`, `-ci`, `-ci2` to `-ci15`, some `-wip`)
are earlier pushes of the same work, left as they were.

| Tag | Cut from |
|---|---|
| `v0.8.1-notellect.1` | `notellect/v0.8.1-ci3` |
| `v0.8.1-notellect.2` | `notellect/v0.8.1-ci4` |
| `v0.8.1-notellect.3` | `notellect/v0.8.1-ci8` |
| `v0.8.1-notellect.4` | `notellect/v0.8.1-ci9` (late filesystem read credit) |
| `v0.8.1-notellect.5` | `notellect/v0.8.1-ci15` (performance work and the root inode guard) |
| `v0.8.1-notellect.6` | `notellect/windows-lookup-final-path` (Windows one-open lookup) |
| `v0.8.1-notellect.7` | `notellect/v0.8.1-proxy` (outbound proxy: host names, CONNECT by name, bypass, restore) |
| `v0.8.1-notellect.8` | `notellect/v0.8.1-proxy-l7` (a recorded runtime PID this user may not open counts as alive) |
| `v0.8.1-notellect.9` | `notellect/v0.8.1-safe-kill` (no free page reporting on Windows; a recorded PID is judged and ended only as the run's own runtime) |
| `v0.8.1-notellect.10` | `notellect/v0.8.1-owner-exit` (`msb machine` stops when the process named in `MSB_OWNER_PID` exits) |
| `v0.8.1-notellect.11` | `notellect/v0.8.1-owner-exit` (an owner it may not watch runs unwatched; Windows check no longer on every push) |

Commits on top of upstream v0.8.1 (carried over from `notellect/v0.7.16`; the
`snapshot restore` mount flags were dropped because 0.8 boots snapshots with
`create --from-snapshot`, which takes every create flag):

- Directory mounts turn off FUSE entry and attribute caching, so a running
  guest sees a file the Host has atomically replaced.
- Windows directory mounts keep a file the guest has open usable after it is
  unlinked or replaced by a rename (POSIX semantics): fstat, read, write and
  chmod work through the handle until its last close. A request for an inode
  whose name is gone returns ESTALE instead of EBADF, so the guest kernel
  redoes an open or stat that raced the removal with a fresh lookup. An open
  by path that races a rename-over and reaches the replacing file also
  returns ESTALE, so the replaced inode is never attached to the new file.
  When the Host itself replaces a name (delete and rename, or rename over,
  of a file or a directory), the next lookup gives it a new inode, and the
  old inode and the names cached under it are finished as an unlink would.
- Mount host paths may contain `,`, `;` and `:`, as real folder and file
  names do (for example "Smith, John"). The SDK percent-encodes `%`, `,`, `;`
  and `:` in the host path on the spawn-to-runtime wire, and the runtime
  decodes it (an escape is `%` and exactly two hex digits), so a name can
  never inject mount options. A single-file mount
  is exported under the guest file name, so the host file name never reaches
  the agentd file-mount list.
- On Windows, a detached runtime that cannot leave its launcher's job
  (Task Scheduler, some terminals and CI agents give their children a job
  without JOB_OBJECT_LIMIT_BREAKAWAY_OK, so CREATE_BREAKAWAY_FROM_JOB fails
  with ERROR_ACCESS_DENIED) starts inside that job instead. It then ends with
  the job, and a warning says so.
- On Windows, the memory snapshot cache grants the account's user SID instead
  of OWNER RIGHTS. An elevated run makes BUILTIN\Administrators the owner of
  what it creates, so with OWNER RIGHTS a later non-elevated run of the same
  user was denied the cache. The user SID is the same in both runs.
- On Windows, `runtime.share_elevated_sandboxes` defaults to on (upstream
  default: off). An elevated `msb` (the full half of a UAC split token) then
  tells its runtime to create its agent, control and console pipes with a
  security descriptor that grants the sign-in's logon SID read and write (no
  new pipe instances). Both halves of the split token carry that SID and no
  other logon does, so a later non-elevated run in the same sign-in session can
  exec into, stop and remove a sandbox an elevated run left running, while
  another logon of the same user (RDP, SSH, a service, an S4U task) cannot. The runtime process keeps Windows' default security, which already
  gives that session wait and terminate but not WRITE_DAC; the metrics mapping
  is reachable through the session object directory's ACL. The upstream PR is
  the same code with the default off; with it off, a non-elevated run gets an
  access-denied error that explains the cause. This replaces the earlier fork
  design (user SID as owner), which let a medium process gain WRITE_DAC on the
  elevated runtime.
- On Windows, vsock blocks on the Host named pipe instead of polling it every
  10 ms, and a Host that replies and closes delivers its reply, then EOF.
- A vsock reset carries the Host's receive credit (buf_alloc and the
  connection's real fwd_cnt) instead of zeros, so
  a guest that connects with a timeout sees its socket writable when the Host
  accepts, replies and closes before the guest reads. This lives in
  `vendor/msb_krun_devices` (libkrun `src/devices` at the rev the workspace
  pins, patched in for that git source); the vendoring and the fix are
  separate commits. Re-vendor from the new rev when upstream moves libkrun.

- Directory mounts take `cache=on|off`. The default stays off (zero entry
  and attribute timeouts, above); a Host tree that does not change while it
  is mounted can opt in to the passthrough default (5 s) with `cache=on`.
- On Windows the mount root's inode is never given to another name, and it
  keeps its inode when the Host replaces the root directory.
- `msb` answers its own launch-protocol checks in process, and the SDK
  answers every launch check from one cached runtime advertisement, instead
  of spawning a probe per check.
- Windows passthroughfs opens the Host fewer times per lookup, getattr and
  readdir (readdir trusts listing file IDs only on local NTFS). A lookup on
  a local NTFS or ReFS root opens the object once by its full path and checks
  the opened name, instead of opening every ancestor.
- On Windows x86_64 the VMM presets the guest kernel's lpj from the Host TSC
  frequency for the bundled kernel, so the guest skips delay-loop
  calibration on every vCPU (under WHP the secondary CPUs' calibration
  failed and fell back to the slow path).
- The outbound proxy address may be a host name (`http://proxy.corp:8080`),
  resolved on the Host each time a connection is opened, as company proxy
  settings (PAC files, `HTTPS_PROXY`) usually give it.
- When a guest connects to an address its DNS answers named (through the
  sandbox resolver), the proxy is asked for that name: `CONNECT name:port`
  for HTTP CONNECT and a domain address for SOCKS5 (SOCKS4 keeps the IP).
  The TLS SNI picks among several names for one address. Proxies that filter
  by host name, as most company proxies do, then allow the connection.
  The proxy resolves the name itself, so it may reach another address of the
  same name than the one the sandbox policy checked.
- `--proxy-bypass` (create, run, restore; `SandboxBuilder::proxy_bypass`)
  lists destinations reached directly instead of through the proxy, in the
  spirit of `NO_PROXY`: `*`, IP addresses, CIDR ranges and host names with
  their subdomains (matched against the names the guest resolved).
- `msb restore` takes `--proxy`, its credential flags and `--proxy-bypass`,
  replacing the proxy recorded in the snapshot.

Upstream status (open PRs from this fork, 2026-11-24): microsandbox #2128
(vsock pipe wait), #2131 (late read credit), #2132 (job breakaway), #2133
(snapshot cache SID), #2134 (open files after unlink), #2135 (rename window
lookup), #2136 (Host directory move), #2137 (directory mount coherence),
#2138 (mount path separators), #2139 (elevated sandbox sharing, default off),
#2141 (in-process launch checks), #2142 (root inode guard), #2153
(inaccessible recorded runtime pid); libkrun #191 (reset receive credit).
Not yet proposed upstream: the lpj preset, the passthroughfs open reductions,
the one-open lookup and the outbound proxy commits.

Known and left as they are (from a review of the v0.8.1 commits):

- Intentional: the elevated-run sharing above weakens the UAC boundary for
  this user: any medium-integrity process of that user in the same sign-in
  session can talk to the elevated runtime's pipes (exec, stop). It cannot
  take over the runtime process. Runs in another sign-in session (RDP, fast
  user switching, over-the-shoulder elevation) are not reached. Notellect
  accepts this for a single-user desktop tool.
- Windows open-after-unlink: the retain fallback reads a removed file's
  ownership and mode from its old path's stat store entry, which after a
  rename-over (ADS store) is the new file's and after an unlink is gone; a
  failure while preparing the pin fails the unlink instead of skipping the
  pin; a pinned clone of a read-only handle cannot chmod in mirror-perms mode;
  the fallback takes a file mutex under the inode table write lock, so an
  unlink can wait for a long fsync; capture fails while a directory snapshot
  still lists a retained inode; ESTALE replaces EBADF where retaining failed.
- Windows memory snapshot cache: SYSTEM is no longer granted; a directory an
  older elevated run created cannot be repaired by a normal run; with
  over-the-shoulder elevation the elevated token's user is the administrator,
  not the logged-in user.
- Windows vsock: a guest close() drops bytes not yet written to the Host and
  a guest shutdown(SHUT_WR) never reaches it (both upstream behaviour); a
  Host that closes with DisconnectNamedPipe without flushing can lose its
  reply; a worker that panics on a poisoned lock leaves the stream connected.
- Directory mounts without entry and attribute caching still send every
  path component to the Host as its own lookup. On Windows each lookup now
  opens the object once by its full path and checks the opened name instead
  of opening every ancestor (local NTFS/ReFS roots only; other roots, names
  in another case and filter-served reparse points take the old walk).
  Measured in a guest on a Windows 10 19045 handheld, 2000 ops each, 3
  rounds: stat 0.95 -> 0.88 ms, six levels deep stat 4.72 -> 3.45 ms and
  stat of a missing name 4.31 -> 2.88 ms; create, pread unchanged. What is
  left is mostly one guest-to-Host round trip per component.
- A detached spawn that hits ERROR_ACCESS_DENIED for another reason (an exe
  ACL, antivirus) also retries inside the job, with the same warning.
- On Windows a recorded runtime PID this user may not open (ERROR_ACCESS_DENIED,
  e.g. a PID Windows reused for a protected or elevated process) counts as
  alive, as `pid_is_alive` already treats it, instead of failing `msb list`,
  stop and reconcile with a bare "io error: Access is denied"; other record
  and capture I/O errors name the record path and PID. Upstream later.
- The balloon device does not offer free page reporting on Windows, so the
  guest never sets up that queue: reporting made the host
  `DiscardVirtualMemory` guest RAM still mapped into the running WHP
  partition, the prime suspect for the memory-corruption bugchecks (0x139/3,
  0x1A) on Windows hosts running many VMs. Windows guests' free memory is no
  longer returned to the host. On every platform a reported range must lie in
  guest memory (`check_range`; only its start was checked, as libkrun #930
  fixed). Upstream later.
- A run's recorded PID is judged and ended in one place
  (`sdk/rust/lib/context/local/sandbox/safe_kill.rs`). Every OS reuses PIDs,
  Windows at once, and without `sdk-process.json` `remove --force` after a
  crash terminated whatever process held the PID (on a Windows 10 handheld, a
  `ping` of the same user). A run's process is now its PID plus a start time:
  the record's creation time, or else the run row's `started_at` (the runtime
  inserts its row while running, so a process born after it is a later holder
  of the PID; Linux, whose birth is estimated from the boot time, allows 1 s);
  as a backstop against clock steps the process must also run the runtime's
  image (`msb`). Kill, drain, replace, stop, reconcile and the Windows
  `remove` reaper (`sandbox/reap.rs`, which had its own check) open the PID
  once, compare, and end the process through that handle (Windows handle,
  Linux pidfd, macOS compare right before `kill`); `runtime/reap.rs` keeps the
  shared rules. No start time to compare, or ERROR_ACCESS_DENIED, is unknown:
  never killed and never reconciled as exited. Upstream later.
- `msb machine` stops its VM when an owner process exits, whoever spawned it
  and however (detached `msb create` included, whose parent-watch pipe is
  off). The owner is named by `MSB_OWNER_PID` plus `MSB_OWNER_STARTED`, its
  start time in the platform's own unit (macOS kern.proc µs, Linux
  /proc stat ticks, Windows creation FILETIME), so a reused PID is never
  watched. The machine registers before the guest boots: kqueue
  `EVFILT_PROC`/`NOTE_EXIT` on macOS, `pidfd_open` on Linux, a SYNCHRONIZE
  handle on Windows; an owner already gone fails the start. On exit it asks
  the guest to shut down, waits the flush timeout and exits
  (`EXIT_REASON_PARENT_EXIT`). Unset variables change nothing. Notellect sets
  them for every VM so none outlives the App. An owner this process may not
  watch (another user's, access denied) is logged and the VM runs unwatched;
  the start never fails for it. `owner_exit.rs` hard-kills the owner while
  idle, during exec and during boot, with two owners, with 20 VMs, after a
  CLI `create` that exited at once, and after snapshot boot and restore;
  a living owner's idle VMs keep running, and create/stop cycles leave no
  process or handle. The test owner exits when its case process dies, so a
  case the harness kills for time leaves no owner and no VM behind. Upstream
  later.

`notellect-windows-check.yml` runs formatting, clippy and the tests of these
commits that need no microVM on a GitHub Windows runner, when the release
calls it (the release waits for it) or when dispatched by hand; not on every
push, since Actions minutes are paid. The other workflows (PR proof, mutants,
perf builds, branch check) are disabled: run mutation and performance work
locally or on the Windows handheld. Tests that boot a microVM run
on Notellect's Windows VM. Every test step that waits (a read, write, join,
recv or wait) has an explicit limit and fails naming that step; use
`test_utils::{with_deadline, join_within, recv_within, Deadline}`.

To move to a new upstream version, branch from its tag, cherry-pick these
commits (the CI commit again deletes every upstream workflow but
`notellect-release.yml` and `notellect-windows-check.yml`, including ones
upstream added since), and push `vX.Y.Z-notellect.1`.

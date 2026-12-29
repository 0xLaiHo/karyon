//! Real Linux kernel container containment & Fail-Closed isolation test suite (Ticket 01).
//!
//! Uses `harness = false` so `fn main()` calls `maybe_run_capsule_init_from_cli_args()` while
//! strictly single-threaded BEFORE Tokio starts any worker threads, and also serves as the
//! self-contained `--guest-probe` binary copied into the test OCI OverlayFS rootfs.

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("linux_containment_isolation skipped on non-Linux host");
}

#[cfg(target_os = "linux")]
fn main() {
    // 1. Single-threaded `internal-capsule-init` entrypoint (MUST run before Tokio!)
    if let Some(code) = karyon_substrate::maybe_run_capsule_init_from_cli_args() {
        std::process::exit(code);
    }

    // 2. In-sandbox guest probe entrypoint (executed AFTER pivot_root, uid drop & seccomp)
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--guest-probe") {
        let code = linux_impl::run_guest_probe(&args[2..]);
        std::process::exit(code);
    }

    // 3. Host test runner
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime");
    rt.block_on(linux_impl::run_all_tests());
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use karyon_oci::{
        CasImageStore, CountingFakeRegistry, FetchedImage, FetchedLayer, ImageStore, WhiteoutMode,
    };
    use karyon_schema::{CapsuleId, CapsuleSpec, ExtraMountSpec, Namespace};
    use karyon_substrate::{
        CapsuleContainerInfo, CapsuleHandle, DEFAULT_CGROUP_SLICE, IsolatedExecRequest,
        LinuxNamespaceAdapter, NetnsWarmPool, NetnsWarmPoolConfig, NodeOperationalJournal,
        QuotaBackingMode, Substrate, SubstrateError, dial_guest_netns_tcp, preflight_check,
        spawn_entered_pty_process,
    };
    use serde::{Deserialize, Serialize};
    use std::collections::{BTreeMap, BTreeSet};
    use std::ffi::CString;
    use std::fs;
    use std::io::{self, Read, Write};
    use std::net::{Ipv4Addr, Shutdown, TcpListener};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    #[derive(Clone, Debug, Serialize, Deserialize)]
    struct GuestInspectReport {
        pid: u32,
        pid1_present: bool,
        namespaces: BTreeMap<String, PathBuf>,
        uid: u32,
        euid: u32,
        gid: u32,
        egid: u32,
        hostname: String,
        cwd: String,
        cap_eff: String,
        cap_bnd: String,
        cap_prm: String,
        cap_amb: String,
        no_new_privs: u32,
        seccomp_mode: u32,
        proc_pid_count: usize,
        host_secret_visible: bool,
        dev_null_ok: bool,
        tmp_writable: bool,
        workspace_writable: bool,
        loopback_bind_ok: bool,
        mount_errno: i32,
        bpf_errno: i32,
        kexec_errno: i32,
        agent_ro_content: Option<String>,
        agent_ro_write_denied: bool,
        env_custom: Option<String>,
        env_capsule_id: Option<String>,
    }

    pub fn run_guest_probe(args: &[String]) -> i32 {
        match args.first().map(String::as_str) {
            Some("inspect") => {
                let host_secret = args
                    .get(1)
                    .map(String::as_str)
                    .unwrap_or("/var/tmp/nonexistent");
                let report = collect_guest_inspect(host_secret);
                match serde_json::to_string(&report) {
                    Ok(json) => {
                        println!("{json}");
                        0
                    }
                    Err(e) => {
                        eprintln!("serialize inspect report: {e}");
                        2
                    }
                }
            }
            Some("noop") => 0,
            Some("pid-present") => {
                let pid: u32 = args[1].parse().expect("guest PID");
                println!("{}", Path::new(&format!("/proc/{pid}")).exists());
                0
            }
            Some("tmp-write") => {
                fs::write("/tmp/persistence", &args[1]).expect("write /tmp marker");
                0
            }
            Some("tmp-read") => {
                println!(
                    "{}",
                    fs::read_to_string("/tmp/persistence").expect("read /tmp marker")
                );
                0
            }
            Some("tool-probe") => {
                let tool = Path::new(&args[1]);
                let content =
                    fs::read_to_string(tool.join("hello.txt")).expect("read hot-mounted tool");
                let errno = fs::write(tool.join("pwn.txt"), b"no")
                    .err()
                    .and_then(|e| e.raw_os_error());
                println!(
                    "{}",
                    serde_json::json!({"content": content, "errno": errno})
                );
                0
            }
            Some("pty-check") => {
                let mut size = libc::winsize {
                    ws_row: 0,
                    ws_col: 0,
                    ws_xpixel: 0,
                    ws_ypixel: 0,
                };
                // SAFETY: ioctl writes the terminal dimensions into this live winsize buffer.
                assert_eq!(unsafe { libc::ioctl(0, libc::TIOCGWINSZ, &mut size) }, 0);
                // SAFETY: isatty queries stdin, getuid has no preconditions.
                let (isatty, uid) = unsafe { (libc::isatty(0) == 1, libc::getuid()) };
                let status = fs::read_to_string("/proc/self/status").expect("read guest status");
                let seccomp: u32 = parse_proc_status_field(&status, "Seccomp")
                    .parse()
                    .expect("seccomp mode");
                println!(
                    "{}",
                    serde_json::json!({"isatty": isatty, "cols": size.ws_col, "rows": size.ws_row, "uid": uid, "seccomp": seccomp})
                );
                0
            }
            Some("tcp-echo-bg") => {
                let port: u16 = args[1].parse().expect("guest port");
                let ip = args
                    .get(2)
                    .map_or(Ipv4Addr::LOCALHOST, |s| s.parse().expect("guest IP"));
                let listener = TcpListener::bind((ip, port)).expect("bind guest TCP listener");
                let port = listener.local_addr().expect("listener address").port();
                // SAFETY: this probe dispatches before initializing a runtime or spawning threads.
                let pid = unsafe { libc::fork() };
                assert!(pid >= 0, "fork echo server: {}", io::Error::last_os_error());
                if pid == 0 {
                    // SAFETY: this child owns its session and copies of the stdio descriptors.
                    unsafe {
                        libc::setsid();
                        for fd in 0..3 {
                            libc::close(fd);
                        }
                    }
                    let (mut conn, _) = listener.accept().expect("guest accept");
                    let mut data = Vec::new();
                    conn.read_to_end(&mut data).expect("read guest echo input");
                    conn.write_all(b"GUEST_ECHO:").expect("write guest prefix");
                    conn.write_all(&data).expect("write guest payload");
                } else {
                    println!("{port}");
                }
                0
            }
            Some(mode @ ("timeout-tree" | "timeout-orphan")) => {
                // SAFETY: this is a single-threaded guest probe.
                let child = unsafe { libc::fork() };
                assert!(
                    child >= 0,
                    "fork timeout descendant: {}",
                    io::Error::last_os_error()
                );
                if child == 0 {
                    // SAFETY: the newly forked process is not a process group leader.
                    assert!(unsafe { libc::setsid() } > 0);
                    if mode == "timeout-orphan" {
                        // SAFETY: getppid queries this process's namespace-local parent PID.
                        while unsafe { libc::getppid() } != 1 {
                            std::thread::sleep(Duration::from_millis(1));
                        }
                    }
                    fs::write(
                        format!("/workspace/{mode}-ready"),
                        std::process::id().to_string(),
                    )
                    .expect("mark descendant ready");
                } else if mode == "timeout-orphan" {
                    return 0;
                }
                // A surviving child retains both output pipes, even after reparenting.
                loop {
                    std::thread::park();
                }
            }
            Some("pids-bomb") => {
                let target: usize = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(24);
                let mut forked_pids = Vec::new();
                let mut hit_limit = false;
                for _ in 0..target {
                    // SAFETY: Single-threaded guest probe testing cgroup v2 `pids.max`.
                    let pid = unsafe { libc::fork() };
                    if pid == 0 {
                        // SAFETY: this child only sleeps and terminates without running destructors.
                        unsafe {
                            libc::usleep(350_000);
                            libc::_exit(0);
                        }
                    } else if pid < 0 {
                        let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
                        if err == libc::EAGAIN || err == libc::ENOMEM {
                            hit_limit = true;
                            break;
                        }
                    } else {
                        forked_pids.push(pid);
                    }
                }
                for child in forked_pids {
                    let mut st = 0;
                    // SAFETY: Reaping our own forked children.
                    unsafe {
                        libc::waitpid(child, &mut st, 0);
                    }
                }
                println!("{}", serde_json::json!({ "hit_limit": hit_limit }));
                if hit_limit { 0 } else { 1 }
            }
            Some("mem-bomb") => {
                let mib: usize = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(64);
                let bytes = mib * 1024 * 1024;
                let mut buf = vec![0u8; bytes];
                // Dirty every 4 KiB page so kernel RSS actually commits physical pages -> OOM kill!
                let mut i = 0usize;
                while i < buf.len() {
                    // SAFETY: `i < buf.len()`, volatile write prevents compiler elision.
                    unsafe {
                        std::ptr::write_volatile(buf.as_mut_ptr().add(i), (i & 0xFF) as u8);
                    }
                    i += 4096;
                }
                // If we survived, print sum and exit 0 (host test will fail because OOM didn't trigger)
                let sum: u64 = buf.iter().step_by(4096).map(|b| *b as u64).sum();
                println!("survived:{sum}");
                0
            }
            other => {
                eprintln!("unknown --guest-probe mode: {other:?}");
                2
            }
        }
    }

    fn parse_proc_status_field(status: &str, key: &str) -> String {
        status
            .lines()
            .find_map(|line| {
                line.strip_prefix(key)
                    .and_then(|rest| rest.strip_prefix(':'))
                    .map(|v| v.trim().to_owned())
            })
            .unwrap_or_default()
    }

    fn collect_guest_inspect(host_secret_path: &str) -> GuestInspectReport {
        let pid = std::process::id();
        // SAFETY: querying the guest process's credentials has no preconditions.
        let (uid, euid, gid, egid) = unsafe {
            (
                libc::getuid(),
                libc::geteuid(),
                libc::getgid(),
                libc::getegid(),
            )
        };

        let hostname = fs::read_to_string("/proc/sys/kernel/hostname")
            .unwrap_or_default()
            .trim()
            .to_owned();
        let cwd = std::env::current_dir()
            .map(|p| p.display().to_string())
            .unwrap_or_default();

        let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
        let cap_eff = parse_proc_status_field(&status, "CapEff");
        let cap_bnd = parse_proc_status_field(&status, "CapBnd");
        let cap_prm = parse_proc_status_field(&status, "CapPrm");
        let cap_amb = parse_proc_status_field(&status, "CapAmb");
        let no_new_privs = parse_proc_status_field(&status, "NoNewPrivs")
            .parse::<u32>()
            .unwrap_or(0);
        let seccomp_mode = parse_proc_status_field(&status, "Seccomp")
            .parse::<u32>()
            .unwrap_or(0);

        let proc_pid_count = fs::read_dir("/proc")
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .filter(|e| {
                        e.file_name()
                            .to_string_lossy()
                            .chars()
                            .all(|c| c.is_ascii_digit())
                    })
                    .count()
            })
            .unwrap_or(999);

        let host_secret_visible = Path::new(host_secret_path).exists();
        let dev_null_ok = fs::OpenOptions::new().write(true).open("/dev/null").is_ok();
        let tmp_writable = fs::write("/tmp/karyon-probe.txt", b"ok").is_ok();
        let workspace_writable =
            fs::write("/workspace/from_guest.txt", b"isolated-write-ok").is_ok();
        let loopback_bind_ok = std::net::TcpListener::bind("127.0.0.1:0").is_ok();

        // Attempt blocked syscalls and capture exact errno (must be EPERM from BPF seccomp!)
        let src = CString::new("tmpfs").expect("cstr");
        let dst = CString::new("/tmp").expect("cstr");
        let fst = CString::new("tmpfs").expect("cstr");
        // SAFETY: Probing seccomp EPERM response on `mount(2)`.
        let mount_rc = unsafe {
            libc::mount(
                src.as_ptr(),
                dst.as_ptr(),
                fst.as_ptr(),
                0,
                std::ptr::null(),
            )
        };
        let mount_errno = if mount_rc == 0 {
            0
        } else {
            io::Error::last_os_error().raw_os_error().unwrap_or(-1)
        };

        // SAFETY: Probing seccomp EPERM response on `bpf(2)`.
        let bpf_rc = unsafe { libc::syscall(libc::SYS_bpf, 0isize, 0usize, 0usize) };
        let bpf_errno = if bpf_rc == 0 {
            0
        } else {
            io::Error::last_os_error().raw_os_error().unwrap_or(-1)
        };

        // SAFETY: Probing seccomp EPERM response on `kexec_load(2)`.
        let kexec_rc =
            unsafe { libc::syscall(libc::SYS_kexec_load, 0usize, 0usize, 0usize, 0usize) };
        let kexec_errno = if kexec_rc == 0 {
            0
        } else {
            io::Error::last_os_error().raw_os_error().unwrap_or(-1)
        };

        let agent_ro_content = fs::read_to_string("/agent/hello.txt").ok();
        let agent_ro_write_denied = fs::write("/agent/pwn.txt", b"nope").is_err();

        GuestInspectReport {
            pid,
            pid1_present: Path::new("/proc/1").exists(),
            namespaces: ["pid", "mnt", "net", "ipc", "uts", "user"]
                .into_iter()
                .map(|name| {
                    let link = fs::read_link(format!("/proc/self/ns/{name}"))
                        .expect("guest namespace link");
                    (name.to_owned(), link)
                })
                .collect(),
            uid,
            euid,
            gid,
            egid,
            hostname,
            cwd,
            cap_eff,
            cap_bnd,
            cap_prm,
            cap_amb,
            no_new_privs,
            seccomp_mode,
            proc_pid_count,
            host_secret_visible,
            dev_null_ok,
            tmp_writable,
            workspace_writable,
            loopback_bind_ok,
            mount_errno,
            bpf_errno,
            kexec_errno,
            agent_ro_content,
            agent_ro_write_denied,
            env_custom: std::env::var("KARYON_CUSTOM_VAR").ok(),
            env_capsule_id: std::env::var("KARYON_CAPSULE_ID").ok(),
        }
    }

    /// Collects absolute paths of dynamic libraries required by `bin` using `ldd`,
    /// preserving both the symlink path and the resolved target so the dynamic loader finds them.
    fn collect_ldd_libs(bin: &Path) -> Vec<(String, Vec<u8>)> {
        let out = Command::new("ldd")
            .arg(bin)
            .output()
            .expect("run ldd on test binary");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let mut paths = BTreeSet::new();
        for line in stdout.lines() {
            let trimmed = line.trim();
            if let Some(idx) = trimmed.find("=>") {
                let rhs = trimmed[idx + 2..].trim();
                if let Some(p) = rhs.split_whitespace().next()
                    && p.starts_with('/')
                {
                    paths.insert(p.to_owned());
                }
            } else if let Some(p) = trimmed.split_whitespace().next()
                && p.starts_with('/')
            {
                paths.insert(p.to_owned());
            }
        }

        let mut files = Vec::new();
        for p in paths {
            if let Ok(bytes) = fs::read(&p) {
                let rel = p.trim_start_matches('/').to_owned();
                files.push((rel, bytes));
            }
        }
        files
    }

    /// Builds an OCI tar layer containing our own test executable as `/usr/bin/karyon-probe`
    /// plus its shared libraries, so `pivot_root` executes a real ELF binary inside the Capsule.
    fn build_runnable_probe_layer() -> Vec<u8> {
        let self_exe = std::env::current_exe().expect("current_exe");
        let exe_bytes = fs::read(&self_exe).expect("read self_exe");
        let libs = collect_ldd_libs(&self_exe);

        let mut tar = tar::Builder::new(Vec::new());

        let mut add_file = |rel: &str, mode: u32, data: &[u8]| {
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(data.len() as u64);
            hdr.set_mode(mode);
            hdr.set_uid(0);
            hdr.set_gid(0);
            hdr.set_cksum();
            tar.append_data(&mut hdr, rel, data)
                .expect("append tar entry");
        };

        add_file("etc/os-release", 0o644, b"NAME=KaryonProbe\n");
        add_file("workspace/seed.txt", 0o644, b"seed-from-oci");
        add_file("usr/bin/karyon-probe", 0o755, &exe_bytes);

        for (rel, bytes) in &libs {
            add_file(rel, 0o755, bytes);
        }

        tar.into_inner().expect("finish tar")
    }

    async fn prepare_probe_image(root: &Path) -> karyon_oci::PreparedImage {
        let layer_bytes = build_runnable_probe_layer();
        let digest = karyon_oci::sha256_digest(&layer_bytes);
        let mut fake_reg = CountingFakeRegistry::empty();
        let mut image_env = BTreeMap::new();
        image_env.insert("PATH".to_owned(), "/usr/local/bin:/usr/bin:/bin".to_owned());
        fake_reg.insert_image(
            "karyon/probe:v1",
            FetchedImage {
                manifest_digest: "sha256:probe-v1".to_owned(),
                layers_bottom_first: vec![FetchedLayer {
                    digest,
                    tar_bytes: layer_bytes,
                }],
                image_env,
                working_dir: Some(PathBuf::from("/workspace")),
            },
        );
        let store = CasImageStore::new_with_mode(
            root.join("oci"),
            512 * 1024 * 1024,
            vec![],
            Arc::new(fake_reg),
            WhiteoutMode::OverlayNative,
        )
        .expect("CasImageStore");
        store
            .prepare_image("karyon/probe:v1")
            .await
            .expect("prepare_image")
    }

    fn probe_request(args: &[&str]) -> IsolatedExecRequest {
        IsolatedExecRequest {
            program: "/usr/bin/karyon-probe".into(),
            args: std::iter::once("--guest-probe")
                .chain(args.iter().copied())
                .map(str::to_owned)
                .collect(),
            cwd: Some("/workspace".into()),
            timeout_ms: Some(5_000),
            ..Default::default()
        }
    }

    async fn probe(
        adapter: &LinuxNamespaceAdapter,
        handle: &CapsuleHandle,
        spec: &CapsuleSpec,
        args: &[&str],
    ) -> String {
        let out = adapter
            .exec_isolated(handle, spec, &probe_request(args))
            .await
            .expect("enter capsule");
        assert_eq!(out.exit_code, 0, "guest {args:?}: {}", out.stderr);
        out.stdout
    }

    async fn check_persistence(
        adapter: &LinuxNamespaceAdapter,
        handle: &CapsuleHandle,
        spec: &CapsuleSpec,
        first: &GuestInspectReport,
        root: &Path,
    ) -> PathBuf {
        let second: GuestInspectReport =
            serde_json::from_str(&probe(adapter, handle, spec, &["inspect"]).await)
                .expect("second inspection");
        assert!(second.pid >= 2 && second.pid1_present);
        assert_eq!(first.namespaces, second.namespaces);
        let id = &handle.capsule_id;
        probe(adapter, handle, spec, &["tmp-write", &id.0]).await;
        assert_eq!(
            probe(adapter, handle, spec, &["tmp-read"]).await.trim(),
            id.0
        );

        let info = adapter
            .capsule_container_info(id)
            .await
            .expect("live persistent init");
        let source = root.join(format!("tool-{}", id.0));
        fs::create_dir(&source).expect("create host tool directory");
        fs::set_permissions(&source, fs::Permissions::from_mode(0o777))
            .expect("make source writable");
        fs::write(source.join("hello.txt"), &id.0).expect("install host tool");
        fs::set_permissions(source.join("hello.txt"), fs::Permissions::from_mode(0o644))
            .expect("make tool readable");
        let target = info.tools_stage_dir.join("tool-a");
        fs::create_dir(&target).expect("create tool mountpoint");
        karyon_substrate::linux::hot_mount_readonly_dir(&source, &target)
            .expect("publish live tool");
        let result: serde_json::Value = serde_json::from_str(
            &probe(
                adapter,
                handle,
                spec,
                &["tool-probe", "/run/karyon/tools/tool-a"],
            )
            .await,
        )
        .expect("tool probe");
        assert_eq!(
            result,
            serde_json::json!({"content": id.0, "errno": libc::EROFS})
        );
        assert!(!source.join("pwn.txt").exists());
        check_pty(adapter, &info, first.uid);
        assert_eq!(
            info.pid1_host,
            adapter
                .capsule_container_info(id)
                .await
                .expect("container info")
                .pid1_host
        );
        info.tools_stage_dir
    }

    fn check_pty(adapter: &LinuxNamespaceAdapter, info: &CapsuleContainerInfo, uid: u32) {
        let (mut master, mut slave) = (-1, -1);
        // SAFETY: openpty writes two fresh descriptors; optional name, termios and size are null.
        let rc = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        assert_eq!(rc, 0, "openpty: {}", io::Error::last_os_error());
        // SAFETY: successful openpty gave us exclusive ownership of each descriptor.
        let (mut master, slave) =
            unsafe { (fs::File::from_raw_fd(master), fs::File::from_raw_fd(slave)) };
        let size = libc::winsize {
            ws_row: 37,
            ws_col: 111,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: ioctl reads initialized winsize from a live buffer on this PTY.
        assert_eq!(
            unsafe { libc::ioctl(slave.as_raw_fd(), libc::TIOCSWINSZ, &size) },
            0
        );
        // openpty does not set CLOEXEC. Only the slave should cross the helper exec.
        rustix::io::fcntl_setfd(&master, rustix::io::FdFlags::CLOEXEC).expect("CLOEXEC master");
        rustix::io::fcntl_setfd(&slave, rustix::io::FdFlags::CLOEXEC).expect("CLOEXEC slave");
        let (mut child, _) = spawn_entered_pty_process(
            &std::env::current_exe().unwrap(),
            adapter.cgroup(),
            info,
            &probe_request(&["pty-check"]),
            slave.as_raw_fd(),
        )
        .expect("enter capsule with PTY");
        drop(slave);
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut output = Vec::new();
        while Instant::now() < deadline {
            let mut pollfd = libc::pollfd {
                fd: master.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: poll has exactly one initialized pollfd and a finite timeout.
            let rc = unsafe { libc::poll(&mut pollfd, 1, 50) };
            if rc <= 0 {
                continue;
            }
            let mut buf = [0u8; 1024];
            match master.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => output.extend_from_slice(&buf[..n]),
                Err(e) if e.raw_os_error() == Some(libc::EIO) => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => panic!("read PTY: {e}"),
            }
        }
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert!(
                    status.success(),
                    "PTY exited with {status}: {}",
                    String::from_utf8_lossy(&output)
                );
                break;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("PTY probe timed out");
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let result: serde_json::Value = serde_json::from_slice(&output).expect("PTY probe JSON");
        assert_eq!(
            result,
            serde_json::json!({"isatty": true, "cols": 111, "rows": 37, "uid": uid, "seccomp": 2})
        );
    }

    fn check_workspace_umask(adapter: &LinuxNamespaceAdapter, handle: &CapsuleHandle) {
        let rt = tokio::runtime::Handle::current();
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    // SAFETY: unshare gives this temporary thread its own fs_struct. Its umask
                    // cannot affect Tokio or other tests, and is discarded when the thread exits.
                    assert_eq!(unsafe { libc::unshare(libc::CLONE_FS) }, 0);
                    // SAFETY: the mode is valid and the filesystem context is private.
                    unsafe { libc::umask(0o027) };
                    let file = handle.branch.workspace_dir.join("umask-test");
                    rt.block_on(adapter.write_file(handle, "umask-test", b"first"))
                        .expect("create workspace file");
                    assert_eq!(
                        fs::metadata(&file).unwrap().permissions().mode() & 0o777,
                        0o644
                    );
                    fs::set_permissions(&file, fs::Permissions::from_mode(0o755))
                        .expect("make existing file executable");
                    rt.block_on(adapter.write_file(handle, "umask-test", b"second"))
                        .expect("replace contents");
                    assert_eq!(
                        fs::metadata(file).unwrap().permissions().mode() & 0o777,
                        0o755
                    );
                })
                .join()
                .expect("umask test thread");
        });
    }

    async fn check_guest_port(
        adapter: &LinuxNamespaceAdapter,
        handle: &CapsuleHandle,
        spec: &CapsuleSpec,
        root: &Path,
    ) {
        let mut cfg = NetnsWarmPoolConfig::new(root.join("network"));
        cfg.min_warm = 1;
        cfg.max_warm = 1;
        let pool = NetnsWarmPool::start(cfg).expect("network pool");
        let slot = pool.claim().expect("claim capsule NetnsSlot");
        let binary = std::env::current_exe().expect("enter binary");
        let host = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("host-only listener");
        let sockets = root.join("runtime-sockets");
        fs::create_dir(&sockets).expect("create runtime sockets directory");
        adapter
            .ensure_capsule_container(
                handle,
                spec,
                Some(slot.netns_path.clone()),
                None,
                Some(&sockets),
            )
            .await
            .expect("bind capsule slot");
        assert_eq!(
            fs::metadata(sockets.join("tools"))
                .expect("tools under protected /run/karyon")
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        let dial = |port, fd| {
            dial_guest_netns_tcp(
                &binary,
                &slot.netns_path,
                fd,
                Some(slot.guest_ip),
                port,
                Duration::from_secs(3),
            )
        };
        assert!(
            dial(host.local_addr().unwrap().port(), None).is_err(),
            "guest dial reached host loopback"
        );
        // The loopback case exercises a borrowed netns fd. The guest-IP-only listener
        // forces ECONNREFUSED on loopback and exercises fallback in the path-opened netns.
        for (ip, fd) in [
            (
                Ipv4Addr::LOCALHOST,
                slot.netns_fd.as_ref().map(AsRawFd::as_raw_fd),
            ),
            (slot.guest_ip, None),
        ] {
            let out = adapter
                .exec_with_endpoints(
                    handle,
                    spec,
                    &probe_request(&["tcp-echo-bg", "0", &ip.to_string()]),
                    Some(slot.netns_path.clone()),
                    &sockets,
                )
                .await
                .expect("start guest listener");
            assert_eq!(out.exit_code, 0, "guest listener: {}", out.stderr);
            let port = out
                .stdout
                .trim()
                .parse::<u16>()
                .expect("ephemeral guest port");
            let mut conn = dial(port, fd).expect("dial guest-only echo");
            conn.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            conn.write_all(b"port-forward").unwrap();
            conn.shutdown(Shutdown::Write).unwrap();
            let mut echo = String::new();
            conn.read_to_string(&mut echo).unwrap();
            assert_eq!(echo, "GUEST_ECHO:port-forward");
        }
        adapter
            .stop_capsule_container(&handle.capsule_id)
            .await
            .expect("stop network container");
        drop(slot);
        pool.shutdown();
    }

    async fn check_enter_latency(
        adapter: &LinuxNamespaceAdapter,
        handle: &CapsuleHandle,
        spec: &CapsuleSpec,
    ) {
        let req = probe_request(&["noop"]);
        let mut samples = Vec::with_capacity(200);
        for _ in 0..200 {
            let started = Instant::now();
            let output = adapter
                .exec_isolated(handle, spec, &req)
                .await
                .expect("noop exec");
            samples.push(started.elapsed());
            assert_eq!(output.exit_code, 0, "noop: {}", output.stderr);
        }
        samples.sort_unstable();
        let p95 = samples[189];
        eprintln!("200 sequential persistent enters: p95={p95:?}");
        assert!(
            p95 < Duration::from_millis(10),
            "persistent enter p95={p95:?}"
        );
    }

    async fn check_enter_timeout(
        adapter: &LinuxNamespaceAdapter,
        handle: &CapsuleHandle,
        spec: &CapsuleSpec,
    ) {
        let id = &handle.capsule_id;
        let before = adapter
            .capsule_container_info(id)
            .await
            .expect("live container");
        // Keep an unrelated session alive to catch collateral kills in this same PID namespace.
        let witness_port: u16 = probe(adapter, handle, spec, &["tcp-echo-bg", "0"])
            .await
            .trim()
            .parse()
            .unwrap();
        let members = adapter
            .cgroup()
            .capsule_cgroup_dir(&id.0)
            .join("cgroup.procs");
        let membership = || -> BTreeSet<u32> {
            fs::read_to_string(&members)
                .expect("read capsule membership")
                .split_whitespace()
                .map(|p| p.parse().unwrap())
                .collect()
        };
        let expected = membership();
        assert!(expected.contains(&before.pid1_host));
        assert_eq!(
            expected.len(),
            2,
            "expected only init and the independent echo server"
        );
        for mode in ["timeout-tree", "timeout-orphan"] {
            let mut req = probe_request(&[mode]);
            req.timeout_ms = Some(500);
            let result = tokio::time::timeout(
                Duration::from_secs(4),
                adapter.exec_isolated(handle, spec, &req),
            )
            .await;
            let Ok(result) = result else {
                // Unblock any stuck pipe drainers before shutting down the test runtime.
                adapter
                    .stop_capsule_container(id)
                    .await
                    .expect("stop timed-out guest");
                panic!("timeout did not return after killing the command tree");
            };
            assert!(
                matches!(result, Err(SubstrateError::Isolation(ref s)) if s.contains("timed out")),
                "{result:?}"
            );
            let descendant = String::from_utf8(
                adapter
                    .read_file(handle, &format!("{mode}-ready"))
                    .await
                    .expect("detached child ready"),
            )
            .unwrap();
            assert!(descendant.parse::<u32>().unwrap() >= 2);
            let deadline = Instant::now() + Duration::from_secs(1);
            loop {
                let procs = membership();
                if procs == expected {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "unexpected cgroup membership after {mode} timeout: {procs:?}"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(
                probe(adapter, handle, spec, &["pid-present", &descendant])
                    .await
                    .trim(),
                "false",
                "timeout descendant still visible in guest procfs"
            );
        }
        let mut conn = dial_guest_netns_tcp(
            &std::env::current_exe().unwrap(),
            &PathBuf::from(format!("/proc/{}/ns/net", before.pid1_host)),
            None,
            None,
            witness_port,
            Duration::from_secs(2),
        )
        .expect("unrelated guest session survived both timeouts");
        conn.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        conn.write_all(b"still running").unwrap();
        conn.shutdown(Shutdown::Write).unwrap();
        let mut reply = String::new();
        conn.read_to_string(&mut reply).unwrap();
        assert_eq!(reply, "GUEST_ECHO:still running");
        let after = adapter
            .capsule_container_info(id)
            .await
            .expect("container survived");
        assert_eq!(
            (before.pid1_host, before.pid_ns_inode),
            (after.pid1_host, after.pid_ns_inode)
        );
    }

    pub async fn run_all_tests() {
        // SAFETY: geteuid has no invariants.
        if unsafe { libc::geteuid() } != 0 {
            panic!("linux_containment_isolation MUST run as root in Linux/WSL2 native ext4!");
        }

        // Always allocate test root on native ext4 (/var/tmp), NEVER /mnt/c!
        let tmp = tempfile::tempdir_in("/var/tmp").expect("tempdir in /var/tmp");
        let root = tmp.path().to_path_buf();

        // ------------------------------------------------------------------
        // Test 1: Preflight check passes on ext4 root & rejects DrvFs (/mnt/c)
        // ------------------------------------------------------------------
        let report = preflight_check(&root, DEFAULT_CGROUP_SLICE);
        assert!(
            report.is_ready(),
            "preflight_check on ext4 root failed: {:?}",
            report.failures
        );
        assert!(report.is_root);
        assert!(report.overlayfs_supported);
        assert!(report.cgroup_v2_ready);
        assert!(report.namespaces_ready);
        assert!(report.seccomp_ready);
        assert!(
            report.cgroup_controllers.iter().any(|c| c == "memory")
                && report.cgroup_controllers.iter().any(|c| c == "pids"),
            "missing memory/pids cgroup v2 controllers: {:?}",
            report.cgroup_controllers
        );

        if Path::new("/mnt/c").exists() {
            let drvfs_report = preflight_check(Path::new("/mnt/c"), DEFAULT_CGROUP_SLICE);
            assert!(
                !drvfs_report.is_ready(),
                "preflight_check MUST fail closed on Windows DrvFs (/mnt/c)!"
            );
        }

        // Create a host secret file outside any Capsule to prove pivot_root hides host `/`
        let host_secret = root.join("host-only-secret.txt");
        fs::write(&host_secret, b"TOP-SECRET-HOST-DATA").expect("write host secret");

        // Create read-only agent code directory to verify RO bind mount inside Capsule
        let host_agent_dir = root.join("agent-code");
        fs::create_dir_all(&host_agent_dir).expect("mkdir agent-code");
        fs::write(host_agent_dir.join("hello.txt"), b"agent-ro-ok").expect("write agent file");
        fs::set_permissions(&host_agent_dir, fs::Permissions::from_mode(0o755))
            .expect("chmod agent-code");
        fs::set_permissions(
            host_agent_dir.join("hello.txt"),
            fs::Permissions::from_mode(0o644),
        )
        .expect("chmod agent file");

        let journal = Arc::new(
            NodeOperationalJournal::open(&root.join("node-journal.sqlite")).expect("journal"),
        );
        let adapter = LinuxNamespaceAdapter::new(
            root.join("substrate"),
            journal,
            QuotaBackingMode::DirectoryTracked,
        )
        .expect("LinuxNamespaceAdapter::new");

        let image = prepare_probe_image(&root).await;

        // ------------------------------------------------------------------
        // Test 2: Full unprivileged rootful containment (PID 1, pivot_root, uid=1000,
        //         0 Caps, Seccomp EPERM on mount/bpf/kexec, isolated netns lo, RO /agent)
        // ------------------------------------------------------------------
        let cap_id = CapsuleId::new("cap-containment-default");
        let mut spec = CapsuleSpec::minimal_for_test("karyon/probe:v1");
        spec.namespace = Namespace::new("sec-test");
        spec.resources.cpu_millicores = 1000;
        spec.resources.memory_mb = 256;
        spec.resources.max_pids = 64;
        spec.agent_code = Some(ExtraMountSpec {
            host_path: host_agent_dir.to_string_lossy().into_owned(),
            volume_name: None,
            guest_path: "/agent".to_owned(),
            read_only: true,
            forkable_hint: false,
        });
        spec.env
            .insert("KARYON_CUSTOM_VAR".to_owned(), "hello-isolated".to_owned());

        let handle = adapter
            .acquire(cap_id.clone(), &spec, &image)
            .await
            .expect("acquire default capsule");

        // Verify strict cgroup v2 files on host BEFORE guest execution!
        let cg_dir = adapter.cgroup().capsule_cgroup_dir(&cap_id.0);
        assert!(
            cg_dir.exists(),
            "capsule cgroup dir missing: {}",
            cg_dir.display()
        );
        assert_eq!(
            fs::read_to_string(cg_dir.join("memory.max"))
                .unwrap()
                .trim(),
            (256u64 * 1024 * 1024).to_string()
        );
        assert_eq!(
            fs::read_to_string(cg_dir.join("memory.swap.max"))
                .unwrap()
                .trim(),
            "0"
        );
        assert_eq!(
            fs::read_to_string(cg_dir.join("pids.max")).unwrap().trim(),
            "64"
        );

        let exec_out = adapter
            .exec_isolated(
                &handle,
                &spec,
                &IsolatedExecRequest {
                    program: "/usr/bin/karyon-probe".to_owned(),
                    args: vec![
                        "--guest-probe".to_owned(),
                        "inspect".to_owned(),
                        host_secret.to_string_lossy().into_owned(),
                    ],
                    cwd: Some("/workspace".to_owned()),
                    env: BTreeMap::new(),
                    image_env: image.image_env.clone(),
                    timeout_ms: Some(10_000),
                    max_output_bytes: None,
                },
            )
            .await
            .expect("exec_isolated inspect");
        assert_eq!(
            exec_out.exit_code, 0,
            "guest inspect failed: stdout={} stderr={}",
            exec_out.stdout, exec_out.stderr
        );

        let inspect: GuestInspectReport =
            serde_json::from_str(exec_out.stdout.trim()).expect("parse GuestInspectReport");
        eprintln!("[CONTAINMENT DEFAULT] {inspect:?}");

        assert!(inspect.pid >= 2 && inspect.pid1_present);
        assert_eq!(inspect.uid, 1000, "guest uid MUST be 1000");
        assert_eq!(inspect.euid, 1000, "guest euid MUST be 1000");
        assert_eq!(inspect.gid, 1000, "guest gid MUST be 1000");
        assert_eq!(inspect.egid, 1000, "guest egid MUST be 1000");
        assert!(
            inspect.hostname.starts_with("karyon-"),
            "UTS hostname not isolated: {}",
            inspect.hostname
        );
        assert_eq!(inspect.cwd, "/workspace");
        assert_eq!(
            inspect.cap_eff, "0000000000000000",
            "CapEff MUST be zero, got {}",
            inspect.cap_eff
        );
        assert_eq!(
            inspect.cap_bnd, "0000000000000000",
            "CapBnd MUST be zero, got {}",
            inspect.cap_bnd
        );
        assert_eq!(
            inspect.cap_prm, "0000000000000000",
            "CapPrm MUST be zero, got {}",
            inspect.cap_prm
        );
        assert_eq!(
            inspect.cap_amb, "0000000000000000",
            "CapAmb MUST be zero, got {}",
            inspect.cap_amb
        );
        assert_eq!(inspect.no_new_privs, 1, "NoNewPrivs MUST be 1");
        assert_eq!(inspect.seccomp_mode, 2, "Seccomp MUST be mode 2 (filter)");
        assert!(
            inspect.proc_pid_count <= 2,
            "private /proc saw too many PIDs ({})",
            inspect.proc_pid_count
        );
        assert!(
            !inspect.host_secret_visible,
            "host secret file MUST NOT be visible after pivot_root!"
        );
        assert!(inspect.dev_null_ok, "/dev/null must work");
        assert!(inspect.tmp_writable, "/tmp tmpfs must be writable");
        assert!(
            inspect.workspace_writable,
            "/workspace must be writable by uid=1000"
        );
        assert!(
            inspect.loopback_bind_ok,
            "isolated netns loopback lo must be UP"
        );
        assert_eq!(
            inspect.mount_errno,
            libc::EPERM,
            "mount(2) MUST fail with EPERM via BPF seccomp"
        );
        assert_eq!(
            inspect.bpf_errno,
            libc::EPERM,
            "bpf(2) MUST fail with EPERM via BPF seccomp"
        );
        assert_eq!(
            inspect.kexec_errno,
            libc::EPERM,
            "kexec_load(2) MUST fail with EPERM via BPF seccomp"
        );
        assert_eq!(inspect.agent_ro_content.as_deref(), Some("agent-ro-ok"));
        assert!(inspect.agent_ro_write_denied, "/agent MUST be read-only");
        assert_eq!(inspect.env_custom.as_deref(), Some("hello-isolated"));
        assert_eq!(inspect.env_capsule_id.as_deref(), Some(cap_id.0.as_str()));

        // Verify guest write persisted in Capsule OverlayFS workspace!
        let written = adapter
            .read_file(&handle, "from_guest.txt")
            .await
            .expect("read guest file");
        assert_eq!(written, b"isolated-write-ok");

        // ------------------------------------------------------------------
        // Test 3: Forbidden environment variable (`LD_PRELOAD`) rejected fail-closed
        // ------------------------------------------------------------------
        let mut evil_env = BTreeMap::new();
        evil_env.insert("LD_PRELOAD".to_owned(), "/tmp/evil.so".to_owned());
        let env_err = adapter
            .exec_isolated(
                &handle,
                &spec,
                &IsolatedExecRequest {
                    program: "/usr/bin/karyon-probe".to_owned(),
                    args: vec!["--guest-probe".to_owned(), "inspect".to_owned()],
                    cwd: Some("/workspace".to_owned()),
                    env: evil_env,
                    image_env: image.image_env.clone(),
                    timeout_ms: Some(5_000),
                    max_output_bytes: None,
                },
            )
            .await
            .expect_err("LD_PRELOAD MUST be rejected before spawning guest");
        assert!(
            matches!(env_err, SubstrateError::Schema(_)),
            "expected Schema error for LD_PRELOAD, got {env_err:?}"
        );

        let default_stage = check_persistence(&adapter, &handle, &spec, &inspect, &root).await;
        check_workspace_umask(&adapter, &handle);
        check_enter_latency(&adapter, &handle, &spec).await;
        check_enter_timeout(&adapter, &handle, &spec).await;
        check_guest_port(&adapter, &handle, &spec, &root).await;

        // Release first capsule and verify cgroup removal
        adapter
            .release(&handle)
            .await
            .expect("release default capsule");
        assert!(
            !cg_dir.exists(),
            "capsule cgroup dir leaked after release: {}",
            cg_dir.display()
        );

        // ------------------------------------------------------------------
        // Test 4: `allow_guest_root = true` mapped `CLONE_NEWUSER` (guest uid=0 -> host 1000)
        // ------------------------------------------------------------------
        let root_cap_id = CapsuleId::new("cap-containment-userns-root");
        let mut root_spec = CapsuleSpec::minimal_for_test("karyon/probe:v1");
        root_spec.namespace = Namespace::new("sec-test");
        root_spec.security.allow_guest_root = true;
        root_spec.resources.memory_mb = 256;
        root_spec.resources.max_pids = 64;

        let root_handle = adapter
            .acquire(root_cap_id.clone(), &root_spec, &image)
            .await
            .expect("acquire userns root capsule");

        let root_out = adapter
            .exec_isolated(
                &root_handle,
                &root_spec,
                &IsolatedExecRequest {
                    program: "/usr/bin/karyon-probe".to_owned(),
                    args: vec![
                        "--guest-probe".to_owned(),
                        "inspect".to_owned(),
                        host_secret.to_string_lossy().into_owned(),
                    ],
                    cwd: Some("/workspace".to_owned()),
                    env: BTreeMap::new(),
                    image_env: image.image_env.clone(),
                    timeout_ms: Some(10_000),
                    max_output_bytes: None,
                },
            )
            .await
            .expect("exec_isolated userns root");
        assert_eq!(
            root_out.exit_code, 0,
            "userns root inspect failed: stdout={} stderr={}",
            root_out.stdout, root_out.stderr
        );
        let root_inspect: GuestInspectReport =
            serde_json::from_str(root_out.stdout.trim()).expect("parse userns inspect");
        eprintln!("[CONTAINMENT USERNS-ROOT] {root_inspect:?}");
        assert!(root_inspect.pid >= 2 && root_inspect.pid1_present);
        assert_eq!(
            root_inspect.uid, 0,
            "mapped CLONE_NEWUSER guest uid MUST be 0"
        );
        assert_eq!(
            root_inspect.euid, 0,
            "mapped CLONE_NEWUSER guest euid MUST be 0"
        );
        assert_eq!(root_inspect.seccomp_mode, 2);
        assert_eq!(root_inspect.mount_errno, libc::EPERM);
        assert_eq!(root_inspect.bpf_errno, libc::EPERM);
        assert!(!root_inspect.host_secret_visible);

        let root_stage =
            check_persistence(&adapter, &root_handle, &root_spec, &root_inspect, &root).await;
        adapter
            .release(&root_handle)
            .await
            .expect("release userns root capsule");

        // ------------------------------------------------------------------
        // Test 5: Hard `cgroup v2` `pids.max` enforcement (fork hits EAGAIN)
        // ------------------------------------------------------------------
        let pids_cap_id = CapsuleId::new("cap-containment-pids-limit");
        let mut pids_spec = CapsuleSpec::minimal_for_test("karyon/probe:v1");
        pids_spec.namespace = Namespace::new("sec-test");
        pids_spec.resources.memory_mb = 256;
        pids_spec.resources.max_pids = 6;

        let pids_handle = adapter
            .acquire(pids_cap_id.clone(), &pids_spec, &image)
            .await
            .expect("acquire pids-limit capsule");

        let pids_out = adapter
            .exec_isolated(
                &pids_handle,
                &pids_spec,
                &IsolatedExecRequest {
                    program: "/usr/bin/karyon-probe".to_owned(),
                    args: vec![
                        "--guest-probe".to_owned(),
                        "pids-bomb".to_owned(),
                        "24".to_owned(),
                    ],
                    cwd: Some("/workspace".to_owned()),
                    env: BTreeMap::new(),
                    image_env: image.image_env.clone(),
                    timeout_ms: Some(10_000),
                    max_output_bytes: None,
                },
            )
            .await
            .expect("exec_isolated pids-bomb");
        assert_eq!(
            pids_out.exit_code, 0,
            "pids.max=6 did NOT block fork bomb! stdout={} stderr={}",
            pids_out.stdout, pids_out.stderr
        );
        adapter
            .release(&pids_handle)
            .await
            .expect("release pids-limit capsule");

        // ------------------------------------------------------------------
        // Test 6: Hard `cgroup v2` `memory.max` + `memory.swap.max = 0` OOM enforcement
        // ------------------------------------------------------------------
        let mem_cap_id = CapsuleId::new("cap-containment-mem-limit");
        let mut mem_spec = CapsuleSpec::minimal_for_test("karyon/probe:v1");
        mem_spec.namespace = Namespace::new("sec-test");
        mem_spec.resources.memory_mb = 24;
        mem_spec.resources.max_pids = 32;

        let mem_handle = adapter
            .acquire(mem_cap_id.clone(), &mem_spec, &image)
            .await
            .expect("acquire mem-limit capsule");

        let mem_out = adapter
            .exec_isolated(
                &mem_handle,
                &mem_spec,
                &IsolatedExecRequest {
                    program: "/usr/bin/karyon-probe".to_owned(),
                    args: vec![
                        "--guest-probe".to_owned(),
                        "mem-bomb".to_owned(),
                        "64".to_owned(),
                    ],
                    cwd: Some("/workspace".to_owned()),
                    env: BTreeMap::new(),
                    image_env: image.image_env.clone(),
                    timeout_ms: Some(15_000),
                    max_output_bytes: None,
                },
            )
            .await
            .expect("exec_isolated mem-bomb");
        eprintln!(
            "[CONTAINMENT OOM] exit_code={} stdout={} stderr={}",
            mem_out.exit_code, mem_out.stdout, mem_out.stderr
        );
        assert_eq!(
            mem_out.exit_code, 137,
            "64 MiB allocation inside 24 MiB cgroup MUST be OOM-killed with SIGKILL (137), got {}",
            mem_out.exit_code
        );
        adapter
            .release(&mem_handle)
            .await
            .expect("release mem-limit capsule");

        // ------------------------------------------------------------------
        // Test 7: Zero leaked mounts in `/proc/self/mountinfo` and zero leftover cgroups!
        // ------------------------------------------------------------------
        for stage in [&default_stage, &root_stage] {
            assert!(
                !stage.exists(),
                "tools stage survived release: {}",
                stage.display()
            );
        }
        let mountinfo = fs::read_to_string("/proc/self/mountinfo").expect("read mountinfo");
        let root_str = root.to_string_lossy();
        let leaked_mounts: Vec<&str> = mountinfo
            .lines()
            .filter(|line| line.contains(root_str.as_ref()))
            .collect();
        assert!(
            leaked_mounts.is_empty(),
            "leaked mounts under {} after release: {leaked_mounts:#?}",
            root.display()
        );

        for cid in [&cap_id, &root_cap_id, &pids_cap_id, &mem_cap_id] {
            let p = adapter.cgroup().capsule_cgroup_dir(&cid.0);
            assert!(
                !p.exists(),
                "leftover cgroup dir after release: {}",
                p.display()
            );
        }

        eprintln!("ALL linux_containment_isolation TESTS PASSED!");
    }
}

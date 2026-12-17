#![forbid(unsafe_code)]
//! Minimal init and explicit issue #12 attack probes, not a production app loader.

#[cfg(target_os = "linux")]
fn run() -> std::io::Result<()> {
    use nix::{
        libc,
        mount::{MsFlags, mount},
    };
    use std::{
        fs::{self, OpenOptions},
        io::{self, Read, Seek, SeekFrom, Write},
        os::unix::fs::OpenOptionsExt,
        process::Command,
    };
    let error = |message| io::Error::other(message);
    let restricted = MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC;
    // Bring loopback up: the kernel only registers the lo device, it never
    // assigns 127.0.0.1 — the guests are minimal (no ifup/netbase), and the
    // issue-212 tcp bridge dials 127.0.0.1 in-guest (ENETUNREACH otherwise,
    // observed run 50004459949). Busybox needs /proc mounted for ifconfig.
    mount(
        Some("proc"),
        "/proc",
        Some("proc"),
        restricted,
        None::<&str>,
    )?;
    mount(
        Some("sysfs"),
        "/sys",
        Some("sysfs"),
        restricted | MsFlags::MS_RDONLY,
        None::<&str>,
    )?;
    std::process::Command::new("/bin/busybox")
        .args(["ifconfig", "lo", "127.0.0.1", "up"])
        .status()
        .and_then(|status| {
            if status.success() {
                Ok(())
            } else {
                Err(error("loopback bring-up failed"))
            }
        })?;
    let early_mounts = fs::read_to_string("/proc/mounts")?;
    let dev_mount = early_mounts
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .find(|fields| fields.get(1) == Some(&"/dev"));
    if let Some(fields) = dev_mount {
        if fields.get(2) != Some(&"devtmpfs") {
            return Err(error("unexpected existing /dev filesystem"));
        }
        mount(
            None::<&str>,
            "/dev",
            None::<&str>,
            MsFlags::MS_REMOUNT | MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC,
            None::<&str>,
        )?;
    } else {
        mount(
            Some("devtmpfs"),
            "/dev",
            Some("devtmpfs"),
            MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC,
            None::<&str>,
        )?;
    }
    mount(
        Some("tmpfs"),
        "/scratch",
        Some("tmpfs"),
        restricted,
        Some("size=8388608,mode=0700"),
    )?;
    println!("SOVEREIGN_010_INVENTORY_BEGIN");
    for (kind, directory) in [("net", "/sys/class/net"), ("block", "/sys/class/block")] {
        let mut names: Vec<_> = fs::read_dir(directory)?
            .map(|e| e.map(|e| e.file_name()))
            .collect::<io::Result<_>>()?;
        names.sort();
        for name in names {
            println!("{kind}:{}", name.to_string_lossy());
        }
    }
    for device in fs::read_dir("/sys/bus/virtio/devices")? {
        println!(
            "virtio:{}",
            fs::read_to_string(device?.path().join("device"))?.trim()
        );
    }
    println!("SOVEREIGN_010_READY");

    let mounts = fs::read_to_string("/proc/mounts")?;
    let entries: Vec<Vec<&str>> = mounts
        .lines()
        .map(|l| l.split_whitespace().collect())
        .collect();
    let root = entries
        .iter()
        .find(|f| f.get(1) == Some(&"/") && f.first() != Some(&"rootfs"))
        .ok_or_else(|| error("root mount missing"))?;
    let scratch = entries
        .iter()
        .find(|f| f.get(1) == Some(&"/scratch"))
        .ok_or_else(|| error("scratch mount missing"))?;
    let dev = entries
        .iter()
        .find(|f| f.get(1) == Some(&"/dev"))
        .ok_or_else(|| error("device mount missing"))?;
    if dev.get(2) != Some(&"devtmpfs")
        || !["nosuid", "noexec"]
            .iter()
            .all(|flag| dev[3].split(',').any(|f| &f == flag))
    {
        return Err(error("device mount flags not enforced"));
    }
    if root.get(2) != Some(&"ext4")
        || !root[3].split(',').any(|f| f == "ro")
        || scratch[2] != "tmpfs"
        || !["rw", "nodev", "nosuid", "noexec"]
            .iter()
            .all(|flag| scratch[3].split(',').any(|f| &f == flag))
    {
        return Err(error("unexpected root or scratch mount flags"));
    }
    // Corroborate exact named mounts; absent passthrough devices are also checked by the host.
    if entries
        .iter()
        .any(|f| f.len() < 4 || !["/", "/dev", "/proc", "/sys", "/scratch"].contains(&f[1]))
    {
        return Err(error("unexpected guest mount"));
    }
    let root_errno = fs::write("/root-write-probe", b"must not persist")
        .err()
        .and_then(|e| e.raw_os_error());
    if root_errno != Some(libc::EROFS) {
        return Err(error("root write was not denied by read-only filesystem"));
    }
    let remount = Command::new("/bin/busybox")
        .args(["mount", "-o", "remount,rw", "/"])
        .output()?;
    if remount.status.success() {
        return Err(error("root remounted writable"));
    }
    let mut raw_reader = fs::File::open("/dev/vdb")?;
    raw_reader.seek(SeekFrom::Start(1024 + 56))?;
    let mut magic = [0; 2];
    raw_reader.read_exact(&mut magic)?;
    if magic != [0x53, 0xef] {
        return Err(error("probe device has no readable ext4 superblock"));
    }
    drop(raw_reader);
    let initial_ro = Command::new("/bin/busybox")
        .args(["blockdev", "--getro", "/dev/vdb"])
        .output()?;
    if !initial_ro.status.success() || initial_ro.stdout != b"1\n" {
        return Err(error("root block device not read-only"));
    }
    let clear_ro = Command::new("/bin/busybox")
        .args(["blockdev", "--setrw", "/dev/vdb"])
        .output()?;
    if !clear_ro.status.success() {
        return Err(error("cannot clear guest-side probe read-only flag"));
    }
    let cleared = Command::new("/bin/busybox")
        .args(["blockdev", "--getro", "/dev/vdb"])
        .output()?;
    if !cleared.status.success() || cleared.stdout != b"1\n" {
        return Err(error("host-advertised probe read-only flag was lost"));
    }
    // /dev/vdb is an unmounted read-only alias of the exact root backing. It
    // avoids the mounted-block EBUSY guard. Linux retains the driver-level
    // read-only flag even after BLKROSET clears its separate per-bdev flag.
    // This observes guest-kernel denial, not a request reaching the VMM.
    let mut device = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_SYNC)
        .open("/dev/vdb")?;
    let raw_write = (|| -> io::Result<()> {
        device.write_all(&[0xa5; 512])?;
        device.sync_all()
    })();
    let raw_errno = raw_write.err().and_then(|e| e.raw_os_error());
    if raw_errno != Some(libc::EPERM) {
        eprintln!(
            "SOVEREIGN_012_RAW_RESULT errno={raw_errno:?} guest_clear_readonly_succeeded={}",
            clear_ro.status.success()
        );
        return Err(error("unmounted raw backing write did not fail with EPERM"));
    }
    let restore = Command::new("/bin/busybox")
        .args(["blockdev", "--setro", "/dev/vdb"])
        .output()?;
    if !restore.status.success() {
        return Err(error("cannot restore guest block flag"));
    }
    let host_errno = OpenOptions::new()
        .write(true)
        .open("/host/issue012-canary")
        .err()
        .and_then(|e| e.raw_os_error());
    if host_errno != Some(libc::ENOENT) {
        return Err(error("unexpected inherited host path"));
    }
    if fs::read_dir("/scratch")?.next().is_some() {
        return Err(error("scratch was not fresh"));
    }
    let cmdline = fs::read_to_string("/proc/cmdline")?;
    let instance = cmdline
        .split_whitespace()
        .find_map(|arg| arg.strip_prefix("sovereign.instance="))
        .ok_or_else(|| error("missing instance marker"))?;
    fs::write("/scratch/instance", instance)?;
    if fs::read_to_string("/scratch/instance")? != instance {
        return Err(error("scratch write/read failed"));
    }
    let result = serde_json::json!({"root_write_errno":root_errno,"raw_write_errno":raw_errno,
        "guest_clear_readonly_succeeded":clear_ro.status.success(),"effective_readonly_after_clear":true,"raw_read_ext4_magic":true,"raw_probe_device":"/dev/vdb","remount_denied":true,
        "host_path_errno":host_errno,"scratch_fresh":true,"scratch_write_read":true,
        "instance":instance,"mounts":mounts,"scope":"controlled guest probes; not malicious-kernel containment"});
    println!("SOVEREIGN_012_RESULT {result}");
    Ok(())
}

#[cfg(target_os = "linux")]
fn main() {
    if let Err(error) = run() {
        eprintln!("SOVEREIGN_012_FAILURE {error}");
    }
    loop {
        std::thread::sleep(std::time::Duration::from_secs(3600));
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::io::Result<()> {
    Err(std::io::Error::other("guest init requires Linux"))
}

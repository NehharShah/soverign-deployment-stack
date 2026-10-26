use crate::digest;
use serde::Serialize;
use std::{
    collections::BTreeMap,
    fs, io,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Output},
};

const DIRS: &[&str] = &["bin", "dev", "etc", "host", "proc", "scratch", "sys"];
const MARKER: &[u8] = b"sovereign minimal image experiment v1\n";
const EPOCH: &str = "1704067200";
const UUID: &str = "00000000-0000-4000-8000-000000000012";

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Explicit approved bytes. No host directory or environment is copied into a root.
pub struct Inputs {
    busybox: Vec<u8>,
    init: Vec<u8>,
    bridge: Option<Vec<u8>>,
}

impl Inputs {
    /// BusyBox must match its committed upstream pin; init is a separately built
    /// fixture whose source/compiler/output hashes are recorded by preparation.
    pub fn new(busybox: Vec<u8>, init: Vec<u8>) -> io::Result<Self> {
        let pins: serde_json::Value =
            serde_json::from_str(include_str!("../../../tests/kvm/artifacts.json"))?;
        if digest(&busybox) != pins["initramfs"]["busybox_sha256"].as_str().unwrap_or("")
            || !init.starts_with(b"\x7fELF")
            || init.len() > 8 * 1024 * 1024
        {
            return Err(invalid("unapproved BusyBox or invalid init artifact"));
        }
        Ok(Self {
            busybox,
            init,
            bridge: None,
        })
    }

    /// Add only this explicitly supplied executable; never import a host tree.
    pub fn with_bridge(mut self, bridge: Vec<u8>) -> io::Result<Self> {
        if !bridge.starts_with(b"\x7fELF") || bridge.len() > 4 * 1024 * 1024 {
            return Err(invalid("invalid bridge artifact"));
        }
        self.bridge = Some(bridge);
        Ok(self)
    }

    fn files(&self) -> BTreeMap<&str, (&[u8], u32)> {
        let mut files = BTreeMap::from([
            ("bin/busybox", (self.busybox.as_slice(), 0o755)),
            ("init", (self.init.as_slice(), 0o755)),
            ("etc/sovereign-image", (MARKER, 0o444)),
        ]);
        if let Some(bridge) = &self.bridge {
            files.insert("bin/guest-bridge", (bridge, 0o755));
        }
        files
    }
}

/// Create a new closed staging tree; existing destinations are rejected.
pub fn stage(root: &Path, inputs: &Inputs) -> io::Result<()> {
    fs::create_dir(root)?;
    fs::set_permissions(root, fs::Permissions::from_mode(0o755))?;
    for name in DIRS {
        fs::create_dir(root.join(name))?;
        fs::set_permissions(root.join(name), fs::Permissions::from_mode(0o755))?;
    }
    for (name, (data, mode)) in inputs.files() {
        fs::write(root.join(name), data)?;
        fs::set_permissions(root.join(name), fs::Permissions::from_mode(mode))?;
    }
    check_tree(root, inputs)
}

/// Reject every unlisted path, symlink, hard link, special file, changed byte or
/// changed mode. Unexpected files are rejected without reading their contents.
pub fn check_tree(root: &Path, inputs: &Inputs) -> io::Result<()> {
    fn visit(
        root: &Path,
        relative: &Path,
        found: &mut BTreeMap<String, fs::Metadata>,
    ) -> io::Result<()> {
        for entry in fs::read_dir(root.join(relative))? {
            let entry = entry?;
            let name = relative.join(entry.file_name());
            let name_str = name
                .to_str()
                .ok_or_else(|| invalid("non-UTF8 inventory path"))?
                .to_owned();
            let meta = fs::symlink_metadata(entry.path())?;
            if meta.file_type().is_symlink() || !(meta.is_dir() || meta.is_file()) {
                return Err(invalid("unexpected symlink or special file"));
            }
            if meta.is_dir() && !DIRS.contains(&name_str.as_str()) {
                return Err(invalid("unexpected directory in image inventory"));
            }
            if meta.is_dir() {
                visit(root, &name, found)?;
            }
            found.insert(name_str, meta);
        }
        Ok(())
    }
    let root_meta = fs::symlink_metadata(root)?;
    if !root_meta.is_dir() || root_meta.mode() & 0o7777 != 0o755 {
        return Err(invalid("invalid staging root"));
    }
    let mut found = BTreeMap::new();
    visit(root, Path::new(""), &mut found)?;
    if found.len() != DIRS.len() + inputs.files().len() {
        return Err(invalid("unexpected or missing image file"));
    }
    for name in DIRS {
        let meta = found
            .remove(*name)
            .ok_or_else(|| invalid("missing directory"))?;
        if !meta.is_dir() || meta.mode() & 0o7777 != 0o755 {
            return Err(invalid("invalid directory mode"));
        }
    }
    for (name, (expected, mode)) in inputs.files() {
        let meta = found
            .remove(name)
            .ok_or_else(|| invalid("missing approved file"))?;
        if !meta.is_file()
            || meta.nlink() != 1
            || meta.mode() & 0o7777 != mode
            || meta.len() != expected.len() as u64
            || fs::read(root.join(name))? != expected
        {
            return Err(invalid(
                "image file does not match approved bytes/type/mode",
            ));
        }
    }
    if !found.is_empty() {
        return Err(invalid("unexpected image files"));
    }
    Ok(())
}

/// Checksum-pinned e2fsprogs executables/libraries in a caller-owned private path.
pub struct Tools {
    root: PathBuf,
    hashes: BTreeMap<String, String>,
}

fn check_tool_inventory(root: &Path, pins: &serde_json::Value) -> io::Result<()> {
    let mut listed = Vec::new();
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        if entry.file_name() == "lib" && entry.file_type()?.is_dir() {
            for library in fs::read_dir(entry.path())? {
                listed.push(format!("lib/{}", library?.file_name().to_string_lossy()));
            }
        } else {
            listed.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    let expected = pins["files"]
        .as_object()
        .ok_or_else(|| invalid("invalid tool pins"))?;
    if listed.len() != expected.len() || listed.iter().any(|name| !expected.contains_key(name)) {
        return Err(invalid(
            "unexpected tool or dynamic library in builder directory",
        ));
    }
    Ok(())
}

impl Tools {
    /// Validate all executable/library bytes before invoking the pinned tools.
    pub fn new(root: &Path) -> io::Result<Self> {
        let pins: serde_json::Value =
            serde_json::from_str(include_str!("../../../tests/kvm/image-tools.json"))?;
        let mut hashes = BTreeMap::new();
        check_tool_inventory(root, &pins)?;
        for (name, pin) in pins["files"]
            .as_object()
            .ok_or_else(|| invalid("invalid tool pins"))?
        {
            let path = root.join(name);
            if !fs::symlink_metadata(&path)?.is_file() {
                return Err(invalid("tool path must be a regular file"));
            }
            let hash = digest(&fs::read(path)?);
            if Some(hash.as_str()) != pin["sha256"].as_str() {
                return Err(invalid("image tool checksum mismatch"));
            }
            hashes.insert(name.clone(), hash);
        }
        Ok(Self {
            root: root.canonicalize()?,
            hashes,
        })
    }

    fn run(&self, tool: &str, args: &[&std::ffi::OsStr]) -> io::Result<Output> {
        let result = Command::new(self.root.join(tool))
            .args(args)
            .env_clear()
            .env("LD_LIBRARY_PATH", self.root.join("lib"))
            .env("LC_ALL", "C")
            .env("TZ", "UTC")
            .env("E2FSPROGS_FAKE_TIME", EPOCH)
            .env("MKE2FS_CONFIG", "/dev/null")
            .output()?;
        if !result.status.success() {
            return Err(io::Error::other(format!(
                "{tool} failed: {}",
                String::from_utf8_lossy(&result.stderr)
            )));
        }
        Ok(result)
    }

    fn debug(&self, image: &Path, request: &str) -> io::Result<Vec<u8>> {
        Ok(self
            .run(
                "debugfs",
                &["-R".as_ref(), request.as_ref(), image.as_os_str()],
            )?
            .stdout)
    }
}

#[derive(Serialize)]
struct BuildRecord {
    root_sha256: String,
    init_sha256: String,
    bridge_sha256: Option<String>,
    busybox_sha256: String,
    tool_sha256: BTreeMap<String, String>,
    epoch: &'static str,
    root_bytes: u64,
}

/// Build and verify one offline root image in a new output directory. Successful
/// completion publishes a record; partial directories must never be admitted.
pub fn build(output: &Path, tools: &Tools, inputs: &Inputs) -> io::Result<String> {
    fs::create_dir(output)?;
    let tree = output.join("tree");
    stage(&tree, inputs)?;
    let image = output.join("root.ext4");
    fs::File::create(&image)?.set_len(16 * 1024 * 1024)?;
    let options = format!("lazy_itable_init=0,hash_seed={UUID},root_owner=0:0");
    let args: Vec<&std::ffi::OsStr> = [
        "-q",
        "-F",
        "-t",
        "ext4",
        "-b",
        "4096",
        "-I",
        "256",
        "-m",
        "0",
        "-N",
        "256",
        "-U",
        UUID,
        "-O",
        "none,extent,filetype,sparse_super,large_file",
        "-E",
        &options,
        "-d",
    ]
    .into_iter()
    .map(std::ffi::OsStr::new)
    .chain([tree.as_os_str(), image.as_os_str()])
    .collect();
    tools.run("mke2fs", &args)?;
    // All debugfs command paths are compile-time constants, never caller data.
    let mut commands =
        String::from("cd /dev\nmknod console c 5 1\nset_inode_field /dev/console mode 020600\n");
    let paths: Vec<String> = [
        "/".to_owned(),
        "/lost+found".to_owned(),
        "/dev/console".to_owned(),
    ]
    .into_iter()
    .chain(DIRS.iter().map(|name| format!("/{name}")))
    .chain(inputs.files().keys().map(|name| format!("/{name}")))
    .collect();
    for path in paths {
        for (field, value) in [
            ("uid", "0"),
            ("gid", "0"),
            ("atime", "20240101000000"),
            ("mtime", "20240101000000"),
            ("ctime", "20240101000000"),
            ("crtime", "20240101000000"),
        ] {
            commands.push_str(&format!("set_inode_field {path} {field} {value}\n"));
        }
    }
    let script = output.join("normalize.debugfs");
    fs::write(&script, commands)?;
    tools.run(
        "debugfs",
        &[
            "-w".as_ref(),
            "-f".as_ref(),
            script.as_os_str(),
            image.as_os_str(),
        ],
    )?;
    tools.run("e2fsck", &["-f".as_ref(), "-n".as_ref(), image.as_os_str()])?;
    verify_image(&image, tools, inputs)?;
    let hash = digest(&fs::read(&image)?);
    let record = BuildRecord {
        root_sha256: hash.clone(),
        init_sha256: digest(&inputs.init),
        bridge_sha256: inputs.bridge.as_ref().map(|bytes| digest(bytes)),
        busybox_sha256: digest(&inputs.busybox),
        tool_sha256: tools.hashes.clone(),
        epoch: EPOCH,
        root_bytes: fs::metadata(&image)?.len(),
    };
    fs::set_permissions(&image, fs::Permissions::from_mode(0o444))?;
    fs::write(
        output.join("build.json"),
        serde_json::to_vec_pretty(&record)?,
    )?;
    Ok(hash)
}

fn verify_image(image: &Path, tools: &Tools, inputs: &Inputs) -> io::Result<()> {
    let mut actual = BTreeMap::new();
    for dir in [""]
        .into_iter()
        .chain(DIRS.iter().copied())
        .chain(["lost+found"])
    {
        let bytes = tools.debug(image, &format!("ls -p /{dir}"))?;
        let text =
            std::str::from_utf8(&bytes).map_err(|_| invalid("invalid filesystem inventory"))?;
        for line in text.lines().filter(|l| !l.is_empty()) {
            let fields: Vec<_> = line.split('/').collect();
            if fields.len() < 8 || fields[3] != "0" || fields[4] != "0" {
                return Err(invalid("image ownership or inventory malformed"));
            }
            if [".", ".."].contains(&fields[5]) {
                continue;
            }
            // debugfs prints unused lost+found directory slots as inode zero.
            if fields[1] == "0" && fields[2] == "000000" && fields[5].is_empty() && fields[6] == "0"
            {
                continue;
            }
            let path = if dir.is_empty() {
                fields[5].to_owned()
            } else {
                format!("{dir}/{}", fields[5])
            };
            if actual.insert(path, fields[2].to_owned()).is_some() {
                return Err(invalid("duplicate image path"));
            }
        }
    }
    let mut expected: BTreeMap<String, String> = DIRS
        .iter()
        .map(|name| ((*name).to_owned(), "040755".into()))
        .collect();
    expected.insert("lost+found".into(), "040700".into());
    expected.insert("dev/console".into(), "020600".into());
    for (name, (bytes, mode)) in inputs.files() {
        expected.insert(name.into(), format!("{:06o}", 0o100000 | mode));
        if tools.debug(image, &format!("cat /{name}"))? != bytes {
            return Err(invalid("image contents do not match approved inputs"));
        }
    }
    if actual != expected {
        return Err(invalid("unexpected files or modes in built image"));
    }
    for path in [""].into_iter().chain(expected.keys().map(String::as_str)) {
        let stat = tools.debug(image, &format!("stat /{path}"))?;
        let stat = std::str::from_utf8(&stat).map_err(|_| invalid("invalid inode metadata"))?;
        for field in ["atime:", "mtime:", "ctime:", "crtime:"] {
            let value = stat
                .lines()
                .map(str::trim)
                .find(|line| line.starts_with(field))
                .and_then(|line| line.split_whitespace().nth(1));
            if value != Some("0x65920080:00000000") {
                return Err(invalid("inode timestamps were not normalized"));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::symlink,
        sync::atomic::{AtomicU64, Ordering},
    };
    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Fixture {
        parent: PathBuf,
        root: PathBuf,
        inputs: Inputs,
    }
    impl Fixture {
        fn new() -> Self {
            let parent = std::env::temp_dir().join(format!(
                "sv-image-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&parent).unwrap();
            let root = parent.join("tree");
            // Small approved byte fixtures test the inventory validator, not bootability.
            let inputs = Inputs {
                busybox: b"approved busybox bytes".to_vec(),
                init: b"approved init bytes".to_vec(),
                bridge: None,
            };
            stage(&root, &inputs).unwrap();
            Self {
                parent,
                root,
                inputs,
            }
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.parent).unwrap();
        }
    }

    #[test]
    fn exact_inventory_passes_and_unknown_secret_file_fails_without_disclosure() {
        let fixture = Fixture::new();
        check_tree(&fixture.root, &fixture.inputs).unwrap();
        fs::write(
            fixture.root.join("etc/credentials"),
            "synthetic secret value",
        )
        .unwrap();
        let error = check_tree(&fixture.root, &fixture.inputs)
            .unwrap_err()
            .to_string();
        assert!(error.contains("unexpected"));
        assert!(!error.contains("synthetic secret value"));
    }

    #[test]
    fn hidden_credentials_directory_is_rejected() {
        let fixture = Fixture::new();
        fs::create_dir(fixture.root.join(".aws")).unwrap();
        fs::write(fixture.root.join(".aws/credentials"), b"fixture").unwrap();
        assert!(check_tree(&fixture.root, &fixture.inputs).is_err());
    }

    #[test]
    fn changed_bytes_missing_files_and_setuid_modes_fail() {
        let fixture = Fixture::new();
        let init = fixture.root.join("init");
        fs::write(&init, b"unapproved bytes").unwrap();
        assert!(check_tree(&fixture.root, &fixture.inputs).is_err());
        fs::write(&init, &fixture.inputs.init).unwrap();
        fs::set_permissions(&init, fs::Permissions::from_mode(0o4755)).unwrap();
        assert!(check_tree(&fixture.root, &fixture.inputs).is_err());
        fs::remove_file(&init).unwrap();
        assert!(check_tree(&fixture.root, &fixture.inputs).is_err());
    }

    #[test]
    fn symlink_and_external_hardlink_cannot_supply_approved_paths() {
        let fixture = Fixture::new();
        let init = fixture.root.join("init");
        let outside = fixture.parent.join("outside");
        fs::write(&outside, &fixture.inputs.init).unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o755)).unwrap();
        fs::remove_file(&init).unwrap();
        symlink(&outside, &init).unwrap();
        assert!(check_tree(&fixture.root, &fixture.inputs).is_err());
        fs::remove_file(&init).unwrap();
        fs::hard_link(&outside, &init).unwrap();
        assert!(check_tree(&fixture.root, &fixture.inputs).is_err());
    }

    #[test]
    fn optional_bridge_requires_exact_bytes_and_has_no_implicit_inventory_entry() {
        let mut fixture = Fixture::new();
        let bridge = fixture.root.join("bin/guest-bridge");
        fs::write(&bridge, b"\x7fELFfixture").unwrap();
        fs::set_permissions(&bridge, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(check_tree(&fixture.root, &fixture.inputs).is_err());
        fixture.inputs.bridge = Some(b"\x7fELFfixture".to_vec());
        check_tree(&fixture.root, &fixture.inputs).unwrap();
        fs::write(&bridge, b"\x7fELFchanged").unwrap();
        assert!(check_tree(&fixture.root, &fixture.inputs).is_err());
    }

    #[test]
    fn unpinned_upstream_binary_fails_before_staging() {
        assert!(Inputs::new(b"changed busybox".to_vec(), b"\x7fELFfixture".to_vec()).is_err());
    }

    #[test]
    fn unexpected_dynamic_library_fails_before_tool_execution() {
        let fixture = Fixture::new();
        let tools = fixture.parent.join("tools");
        fs::create_dir(&tools).unwrap();
        fs::create_dir(tools.join("lib")).unwrap();
        let pins: serde_json::Value =
            serde_json::from_str(include_str!("../../../tests/kvm/image-tools.json")).unwrap();
        // Test layout independently of the subsequent pinned-byte validation.
        for name in pins["files"].as_object().unwrap().keys() {
            fs::write(tools.join(name), b"layout fixture").unwrap();
        }
        check_tool_inventory(&tools, &pins).unwrap();
        fs::write(tools.join("lib/libc.so.6"), b"unapproved library").unwrap();
        let error = check_tool_inventory(&tools, &pins).unwrap_err().to_string();
        assert!(error.contains("unexpected tool"));
    }
}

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
/// Largest static PHP interpreter accepted (64 MiB), equal to the archive member cap.
const MAX_PHP_BYTES: usize = 64 * 1024 * 1024;

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

const PT_INTERP: u32 = 3;
const PT_DYNAMIC: u32 = 2;

/// Structural answer to the ldd question for a guest import: the image
/// carries no shared libraries and no dynamic loader, so the file must be a
/// little-endian 64-bit x86-64 ELF with no PT_INTERP and no PT_DYNAMIC
/// program header. A dynamically linked binary is refused before any digest
/// is recorded, whichever caller asked.
fn require_static_x86_64_elf(binary: &[u8]) -> io::Result<()> {
    if binary.len() < 64 || &binary[..4] != b"\x7fELF" || binary[4] != 2 || binary[5] != 1 {
        return Err(invalid("import is not a little-endian 64-bit ELF"));
    }
    if u16::from_le_bytes([binary[18], binary[19]]) != 0x3E {
        return Err(invalid("import is not x86-64"));
    }
    let phoff = u64::from_le_bytes(binary[32..40].try_into().unwrap());
    let phentsize = u16::from_le_bytes([binary[54], binary[55]]) as usize;
    let phnum = u16::from_le_bytes([binary[56], binary[57]]) as usize;
    if phentsize < 56 || phnum == 0 {
        return Err(invalid("import has no program headers"));
    }
    if phoff as usize + phentsize * phnum > binary.len() {
        return Err(invalid("import has invalid program headers"));
    }
    for i in 0..phnum {
        let start = phoff as usize + i * phentsize;
        let kind = u32::from_le_bytes(binary[start..start + 4].try_into().unwrap());
        if kind == PT_INTERP {
            return Err(invalid("import requires a dynamic loader (PT_INTERP)"));
        }
        if kind == PT_DYNAMIC {
            return Err(invalid("import is dynamically linked (PT_DYNAMIC)"));
        }
    }
    Ok(())
}

/// Explicit approved bytes. No host directory or environment is copied into a root.
pub struct Inputs {
    busybox: Vec<u8>,
    init: Vec<u8>,
    bridge: Option<Vec<u8>>,
    app: Option<AppFixture>,
    scenario: Option<ScenarioApp>,
}

/// One digest-validated auxiliary file of a scenario application (the #12
/// prepare-digest pattern: the caller supplies the expected SHA-256; the
/// recipe enforces byte identity before anything reaches a staging tree).
pub struct ScenarioFile {
    /// File name under `bin/` — `[a-z0-9._-]{1,64}`, no separator traversal.
    pub name: String,
    /// Expected lowercase SHA-256 of `bytes`.
    pub sha256: String,
    /// The approved bytes.
    pub bytes: Vec<u8>,
}

/// One scenario-scoped importable application (breach-atlas adapter, #208):
/// a pinned static x86-64 interpreter/SAPI binary plus its closed auxiliary
/// file set. The import places digest-validated bytes into the exact
/// inventory and grants the guest no authority beyond that placement
/// (INV-007).
struct ScenarioApp {
    name: String,
    files: BTreeMap<String, Vec<u8>>,
}

/// The deliberately vulnerable PHP application fixture for issue #17: a statically
/// linked interpreter plus its vulnerable and patched scripts. Placed under the
/// existing `bin/` directory so the minimal and bridge images keep their inventory.
struct AppFixture {
    php: Vec<u8>,
    vuln: Vec<u8>,
    safe: Vec<u8>,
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
            app: None,
            scenario: None,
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

    /// Add the issue-017 PHP application fixture. The interpreter is validated
    /// structurally (ELF magic and a generous size bound); its exact upstream
    /// sha256 pin is enforced separately by the preparation script so that an
    /// unverified byte string never reaches a built image. Scripts must be PHP
    /// sources and are placed read-only under `bin/`. The whole guest is untrusted:
    /// this fixture only exists to produce a real in-guest compromise for testing.
    pub fn with_app(mut self, php: Vec<u8>, vuln: Vec<u8>, safe: Vec<u8>) -> io::Result<Self> {
        // Same cap as `member()` in scripts/kvm/prepare.py, which extracts the archive member.
        if !php.starts_with(b"\x7fELF") || php.len() > MAX_PHP_BYTES {
            return Err(invalid("invalid PHP interpreter artifact"));
        }
        for script in [&vuln, &safe] {
            if !script.starts_with(b"<?php") || script.len() > 64 * 1024 {
                return Err(invalid("invalid PHP fixture script"));
            }
        }
        self.app = Some(AppFixture { php, vuln, safe });
        Ok(self)
    }

    /// Add one scenario application: a pinned static x86-64 interpreter/SAPI
    /// binary installed as `bin/<name>` plus its closed auxiliary file set
    /// under `bin/`. Every byte cross-checks the supplied SHA-256 pins (the
    /// #12 prepare-digest pattern); the binary additionally passes the
    /// structural no-loader check (the ldd-digest instrument: the guest has
    /// no shared libraries or dynamic loader, so a dynamically linked
    /// import — "ldd" output with any library row — is refused before any
    /// digest is recorded). Only one application fixture can exist per
    /// image: `with_app` and `with_scenario_app` are exclusive.
    pub fn with_scenario_app(
        mut self,
        name: &str,
        binary: Vec<u8>,
        binary_sha256: &str,
        files: &[ScenarioFile],
    ) -> io::Result<Self> {
        if self.app.is_some() || self.scenario.is_some() {
            return Err(invalid("rejecting conflicting application fixture"));
        }
        if !matches!(name.len(), 1..=32)
            || !name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(invalid("invalid scenario application name"));
        }
        if digest(&binary) != binary_sha256 {
            return Err(invalid("scenario binary does not match its digest pin"));
        }
        require_static_x86_64_elf(&binary)?;
        if binary.len() > MAX_PHP_BYTES {
            return Err(invalid("scenario binary exceeds the interpreter bound"));
        }
        let mut inventory = BTreeMap::new();
        inventory.insert(format!("bin/{name}"), binary);
        for file in files {
            if !matches!(file.name.len(), 1..=64)
                || !file.name.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
                })
                || file.name.starts_with('.')
                || file.name.ends_with('.')
                || file.name.contains("..")
            {
                return Err(invalid("invalid scenario file name"));
            }
            if inventory
                .insert(format!("bin/{}", file.name), file.bytes.clone())
                .is_some()
            {
                return Err(invalid("duplicate scenario file name"));
            }
            if digest(&file.bytes) != file.sha256 {
                return Err(invalid("scenario file does not match its digest pin"));
            }
            if file.bytes.len() > 8 * 1024 * 1024 {
                return Err(invalid("scenario file exceeds the auxiliary bound"));
            }
        }
        self.scenario = Some(ScenarioApp {
            name: name.to_string(),
            files: inventory,
        });
        Ok(self)
    }

    fn scenario_files(&self) -> Option<&BTreeMap<String, Vec<u8>>> {
        self.scenario.as_ref().map(|scenario| &scenario.files)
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
        if let Some(app) = &self.app {
            files.insert("bin/php", (app.php.as_slice(), 0o755));
            files.insert("bin/vuln.php", (app.vuln.as_slice(), 0o444));
            files.insert("bin/safe.php", (app.safe.as_slice(), 0o444));
        }
        if let Some(files_map) = self.scenario_files() {
            for (name, bytes) in files_map {
                let executable = *name == format!("bin/{}", self.scenario_name());
                files.insert(
                    name.as_str(),
                    (bytes.as_slice(), if executable { 0o755 } else { 0o444 }),
                );
            }
        }
        files
    }

    fn scenario_name(&self) -> &str {
        match &self.scenario {
            Some(scenario) => &scenario.name,
            None => "",
        }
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
    // The scenario import's own digest chain (the #12 pattern generalized):
    // every digest-validated importable file, executable binary included.
    scenario_imports: BTreeMap<String, String>,
}

/// Build and verify one offline root image in a new output directory. Successful
/// completion publishes a record; partial directories must never be admitted.
pub fn build(output: &Path, tools: &Tools, inputs: &Inputs) -> io::Result<String> {
    fs::create_dir(output)?;
    let tree = output.join("tree");
    stage(&tree, inputs)?;
    let image = output.join("root.ext4");
    // Non-application images keep their historical fixed 16 MiB size byte-for-byte.
    // When an application fixture is present the image grows deterministically
    // to hold the imported files plus filesystem margin, rounded to a whole MiB.
    let imported_bytes: u64 = match (&inputs.app, inputs.scenario_files()) {
        (Some(app), _) => app.php.len() as u64,
        (None, Some(files)) => files.values().map(|bytes| bytes.len() as u64).sum(),
        (None, None) => 0,
    };
    let image_size: u64 = if imported_bytes == 0 {
        16 * 1024 * 1024
    } else {
        (imported_bytes + 32 * 1024 * 1024).div_ceil(1024 * 1024) * 1024 * 1024
    };
    fs::File::create(&image)?.set_len(image_size)?;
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
    let mut scenario_imports = BTreeMap::new();
    if let Some(files) = inputs.scenario_files() {
        for (name, bytes) in files {
            scenario_imports.insert(name.clone(), digest(bytes));
        }
    }
    let record = BuildRecord {
        root_sha256: hash.clone(),
        init_sha256: digest(&inputs.init),
        bridge_sha256: inputs.bridge.as_ref().map(|bytes| digest(bytes)),
        busybox_sha256: digest(&inputs.busybox),
        tool_sha256: tools.hashes.clone(),
        epoch: EPOCH,
        root_bytes: fs::metadata(&image)?.len(),
        scenario_imports,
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
                app: None,
                scenario: None,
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
    fn php_app_fixture_requires_elf_interpreter_and_php_scripts() {
        let php = b"\x7fELFstatic-php".to_vec();
        let vuln = b"<?php eval($x);".to_vec();
        let safe = b"<?php echo 1;".to_vec();
        // A non-ELF interpreter, or a script without the PHP marker, is rejected.
        let base = || Inputs {
            busybox: b"bb".to_vec(),
            init: b"init".to_vec(),
            bridge: None,
            app: None,
            scenario: None,
        };
        assert!(
            base()
                .with_app(b"not-elf".to_vec(), vuln.clone(), safe.clone())
                .is_err()
        );
        assert!(
            base()
                .with_app(php.clone(), b"eval($x);".to_vec(), safe.clone())
                .is_err()
        );
        // The interpreter cap matches the preparation script's archive member cap.
        let mut oversized = b"\x7fELF".to_vec();
        oversized.resize(MAX_PHP_BYTES + 1, 0);
        assert!(
            base()
                .with_app(oversized.clone(), vuln.clone(), safe.clone())
                .is_err()
        );
        oversized.truncate(MAX_PHP_BYTES);
        assert!(
            base()
                .with_app(oversized, vuln.clone(), safe.clone())
                .is_ok()
        );
        let inputs = base()
            .with_app(php.clone(), vuln.clone(), safe.clone())
            .unwrap();
        // The three application files join the inventory under bin/.
        let files = inputs.files();
        assert_eq!(files[&"bin/php"], (php.as_slice(), 0o755));
        assert_eq!(files[&"bin/vuln.php"], (vuln.as_slice(), 0o444));
        assert_eq!(files[&"bin/safe.php"], (safe.as_slice(), 0o444));
    }

    #[test]
    fn app_fixture_files_stage_and_verify_against_inventory() {
        let fixture = Fixture::new();
        // Re-stage into a fresh tree with the application fixture present.
        let parent = std::env::temp_dir().join(format!(
            "sv-image-app-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&parent).unwrap();
        let root = parent.join("tree");
        let inputs = Inputs {
            busybox: b"approved busybox bytes".to_vec(),
            init: b"approved init bytes".to_vec(),
            bridge: None,
            app: Some(AppFixture {
                php: b"\x7fELFstatic-php".to_vec(),
                vuln: b"<?php eval($x);".to_vec(),
                safe: b"<?php echo 1;".to_vec(),
            }),
            scenario: None,
        };
        stage(&root, &inputs).unwrap();
        check_tree(&root, &inputs).unwrap();
        // A changed script byte is rejected like any other approved file. The staged
        // script is read-only (0o444), so replace it as an attacker with write access
        // to the tree would; the content check must still reject it.
        let script = root.join("bin/vuln.php");
        fs::remove_file(&script).unwrap();
        fs::write(&script, b"<?php echo 2;").unwrap();
        // Keep the approved mode so only the changed bytes can cause the rejection.
        fs::set_permissions(&script, fs::Permissions::from_mode(0o444)).unwrap();
        assert!(check_tree(&root, &inputs).is_err());
        drop(fixture);
        fs::remove_dir_all(&parent).unwrap();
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

    /// A minimal static x86-64 ELF64 image: valid header plus one program
    /// header whose `kind` the caller picks (PT_LOAD by default).
    fn synthetic_static_elf(kind: u32) -> Vec<u8> {
        let mut elf = vec![0u8; 128];
        elf[..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // 64-bit
        elf[5] = 1; // little-endian
        elf[6] = 1; // version
        elf[18] = 0x3E; // x86-64 low byte
        elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        elf[64..68].copy_from_slice(&kind.to_le_bytes()); // p_type
        elf
    }

    fn scenario_app() -> (Vec<u8>, Vec<ScenarioFile>) {
        (
            synthetic_static_elf(1),
            vec![ScenarioFile {
                name: "app.conf".to_string(),
                sha256: digest(b"scenario configuration\n"),
                bytes: b"scenario configuration\n".to_vec(),
            }],
        )
    }

    #[test]
    fn scenario_app_rejects_mismatched_digests_before_staging() {
        let (binary, files) = scenario_app();
        let inputs = Inputs::new(
            b"approved busybox bytes".to_vec(),
            vec![0x7f, b'E', b'L', b'F'],
        )
        .unwrap();
        let wrong = digest(b"other bytes");
        let error = inputs
            .with_scenario_app("php-cgi", binary.clone(), &wrong, &files)
            .err()
            .expect("mismatched binary digest pin must refuse")
            .to_string();
        // The named digest failure must not disclose an unverified byte string
        // or a stale-build fallback: it refuses before anything is staged.
        assert!(error.contains("digest pin"));
    }

    #[test]
    fn scenario_file_digest_pin_is_enforced_per_file() {
        let (binary, mut files) = scenario_app();
        files[0].sha256 = digest(b"tampered");
        let inputs = Inputs::new(
            b"approved busybox bytes".to_vec(),
            vec![0x7f, b'E', b'L', b'F'],
        )
        .unwrap();
        let error = inputs
            .with_scenario_app("php-cgi", binary, &digest(&synthetic_static_elf(1)), &files)
            .err()
            .expect("mismatched scenario-file digest pin must refuse")
            .to_string();
        assert!(error.contains("digest pin"));
    }

    #[test]
    fn dynamic_imports_are_refused_before_their_digest_is_recorded() {
        let (_, files) = scenario_app();
        for kind in [PT_INTERP, PT_DYNAMIC] {
            let linked = synthetic_static_elf(kind);
            let error = Inputs::new(
                b"approved busybox bytes".to_vec(),
                vec![0x7f, b'E', b'L', b'F'],
            )
            .unwrap()
            .with_scenario_app(
                "php-cgi",
                linked,
                &digest(&synthetic_static_elf(PT_INTERP)),
                &files,
            )
            .err()
            .expect("dynamically linked import must refuse")
            .to_string();
            assert!(error.contains("dynamic"), "{kind}: {error}");
        }
    }

    #[test]
    fn scenario_app_stages_into_the_exact_inventory() {
        let (binary, files) = scenario_app();
        let mut inputs = Inputs::new(
            b"approved busybox bytes".to_vec(),
            vec![0x7f, b'E', b'L', b'F'],
        )
        .unwrap();
        inputs = inputs
            .with_scenario_app("php-cgi", binary.clone(), &digest(&binary), &files)
            .unwrap();
        let parent = std::env::temp_dir().join(format!(
            "sv-scenario-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&parent).unwrap();
        let root = parent.join("tree");
        stage(&root, &inputs).unwrap();
        check_tree(&root, &inputs).unwrap();
        // The binary lands executable, auxiliaries read-only, at the exact
        // pinned paths; an INJECTED extra file is rejected without disclosure.
        assert_eq!(fs::read(root.join("bin/php-cgi")).unwrap(), binary);
        let meta = fs::metadata(root.join("bin/php-cgi")).unwrap();
        assert_eq!(meta.permissions().mode() & 0o7777, 0o755);
        assert_eq!(
            fs::read(root.join("bin/app.conf")).unwrap(),
            b"scenario configuration\n"
        );
        fs::write(root.join("bin/extra.so"), b"attacker file").unwrap();
        let error = check_tree(&root, &inputs)
            .err()
            .expect("injected extra file must refuse")
            .to_string();
        assert!(error.contains("unexpected"));
        assert!(!error.contains("attacker file"));
        drop(root.join("bin/extra.so"));
        fs::remove_dir_all(&parent).unwrap();
    }

    #[test]
    fn only_one_application_fixture_can_exist_per_image() {
        let (binary, files) = scenario_app();
        let php = b"\x7fELFstatic-php".to_vec();
        let with_php = Inputs::new(
            b"approved busybox bytes".to_vec(),
            vec![0x7f, b'E', b'L', b'F'],
        )
        .unwrap()
        .with_app(php, b"<?php eval($x);".to_vec(), b"<?php echo 1;".to_vec())
        .unwrap();
        let error = with_php
            .with_scenario_app("php-cgi", binary.clone(), &digest(&binary), &files)
            .err()
            .expect("conflicting application fixture must refuse")
            .to_string();
        assert!(error.contains("conflicting"));
        let plain = Inputs::new(
            b"approved busybox bytes".to_vec(),
            vec![0x7f, b'E', b'L', b'F'],
        )
        .unwrap();
        let with_scenario = plain
            .with_scenario_app("php-cgi", binary.clone(), &digest(&binary), &files)
            .unwrap();
        assert!(
            with_scenario
                .with_scenario_app(
                    "redis-server",
                    binary,
                    &digest(&synthetic_static_elf(1)),
                    &[]
                )
                .is_err()
        );
    }
}

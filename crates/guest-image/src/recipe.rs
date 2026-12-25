use crate::digest;
use serde::Serialize;
use std::{
    collections::BTreeMap,
    fs, io,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Output},
};

/// The fixed top-level inventory. "lib" holds the scenario runtime's
/// checksum-pinned shared libraries (issue #208); each carries an exact byte
/// pin, so the empty directory in library-free images is deterministic.
const DIRS: &[&str] = &["bin", "dev", "etc", "host", "lib", "proc", "scratch", "sys"];
const MARKER: &[u8] = b"sovereign minimal image experiment v1\n";
const EPOCH: &str = "1704067200";
const UUID: &str = "00000000-0000-4000-8000-000000000012";
/// Largest static PHP interpreter accepted (64 MiB), equal to the archive member cap.
const MAX_PHP_BYTES: usize = 64 * 1024 * 1024;

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Explicit approved bytes. No host directory or environment is copied into a root.
#[derive(Debug)]
pub struct Inputs {
    busybox: Vec<u8>,
    init: Vec<u8>,
    bridge: Option<Vec<u8>>,
    app: Option<AppFixture>,
    runtime: Option<RuntimeApp>,
}

/// One pinned shared library for a lane-L2 runtime scenario (issue #208). The
/// bytes are supplied explicitly and their content digest must equal the pin
/// recorded by the artifact probe (the ldd-digest discipline of issue #12).
#[derive(Debug, Clone)]
pub struct RuntimeLib {
    pub bytes: Vec<u8>,
    pub pin: String,
}

/// A pinned interpreter runtime for one historical-CVE scenario: a CGI-SAPI
/// binary plus its exact shared-library set and read-only scenario scripts.
/// Every file crosses the guest boundary through the exact-inventory validator.
#[derive(Debug, Clone)]
pub struct RuntimeApp {
    interpreter: Vec<u8>,
    interpreter_path: String,
    libraries: BTreeMap<String, RuntimeLib>,
    scripts: BTreeMap<String, Vec<u8>>,
    payloads: Vec<(String, (Vec<u8>, u32))>,
}

/// A pinned executable or data file for a lane-L2 scenario service image
/// (issue #212): the httpd/redis-server binaries land under `bin/` with the
/// execute bit; scenario configuration/data files land read-only under `etc/`.
/// Every byte crosses the guest boundary through an exact digest pin.
#[derive(Debug)]
pub struct Payload {
    pub bytes: Vec<u8>,
    pub pin: String,
}

/// Validate one payload destination: a single component directly under `bin/`
/// or `etc/`, no traversal, conservative filename characters (the image
/// inventory has no nested directories; a nested path would need one).
/// Scenario destinations that are reserved for the image's own pinned files
/// (issue #212 review finding): a name on this list can never be claimed by a
/// payload or an interpreter rename, so the exact-inventory files whose bytes
/// `Inputs::new` and the preparation script verify against committed pins —
/// busybox, the bridge, the PHP fixture set, the inventory marker — cannot be
/// silently substituted by a later map insertion.
const RESERVED_DESTINATIONS: &[&str] = &[
    "bin/busybox",
    "bin/guest-bridge",
    "bin/php",
    "bin/php-cgi",
    "bin/scenario.php",
    "bin/vuln.php",
    "bin/safe.php",
    "etc/sovereign-image",
    "init",
];

fn validate_payload_path(destination: &str, root: &str) -> io::Result<()> {
    if RESERVED_DESTINATIONS.contains(&destination) {
        return Err(invalid(
            "payload destination collides with the image's own pinned inventory",
        ));
    }

    validate_scenario_path(destination, root)?;
    // Against a deliberately executable-in-guest boundary the read-only rule
    // keeps data files out of the executable namespace and vice versa.
    Ok(())
}

impl RuntimeApp {
    /// Add one pinned payload file (issue #212). Executables must be ELF-images
    /// placed under `bin/`; everything else is read-only data under `etc/`.
    /// The digest pin is enforced here, before staging.
    pub fn with_payload(mut self, destination: &str, payload: Payload) -> io::Result<Self> {
        if self.interpreter.is_empty() {
            return Err(invalid(
                "payload staged before the scenario runtime itself was validated",
            ));
        }
        if !payload.bytes.starts_with(b"\x7fELF") {
            if !destination.starts_with("etc/") {
                return Err(invalid("payload under bin/ must be an ELF executable"));
            }
            if payload.bytes.len() > 64 * 1024 {
                return Err(invalid("payload data file exceeds the 64 KiB bound"));
            }
        } else if !destination.starts_with("bin/") || payload.bytes.len() > MAX_PHP_BYTES {
            return Err(invalid("payload executable exceeds the size bound"));
        }
        if payload.pin.len() != 64
            || !payload
                .pin
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(invalid("payload pin is missing or unpinned"));
        }
        if digest(&payload.bytes) != payload.pin {
            return Err(invalid("payload bytes do not match the recorded digest"));
        }
        let mode = if destination.starts_with("bin/") {
            0o755u32
        } else {
            0o444
        };
        if self
            .payloads
            .iter()
            .any(|existing| existing.0 == destination)
            || self.scripts.contains_key(destination)
        {
            return Err(invalid("payload destination collides with a staged file"));
        }
        validate_payload_path(
            destination,
            if destination.starts_with("bin/") {
                "bin"
            } else {
                "etc"
            },
        )?;
        self.payloads
            .push((destination.to_owned(), (payload.bytes, mode)));
        Ok(self)
    }

    /// Construct and validate the whole scenario file set at once: interpreter
    /// structure, destination paths, library digest pins and script markers.
    pub fn new(
        interpreter: Vec<u8>,
        libraries: BTreeMap<String, RuntimeLib>,
        scripts: BTreeMap<String, Vec<u8>>,
    ) -> io::Result<Self> {
        if !interpreter.starts_with(b"\x7fELF") || interpreter.len() > MAX_PHP_BYTES {
            return Err(invalid("invalid scenario interpreter artifact"));
        }
        // The library cap bounds one scenario image's staged set. Every
        // entry is still digest-pinned and ELF-validated with this same
        // gate, and the interpreter/size bounds are unchanged; the count
        // grew from 32 to 512 for the P6 samba lane (issue #213, the
        // stretch 4.5.12 lane: ~290 unique names), and to 1024 for the
        // same lane's jessie 4.2.14 re-pin, whose honest closure after
        // soname-link materialization is ~560 unique names (the samba
        // private sonames plus the 26-deb jessie closure) — hand-pruning
        // the distro closure would be the dishonest alternative.
        if libraries.len() > 1024 || scripts.len() > 16 {
            return Err(invalid("scenario file set exceeds the inventory cap"));
        }
        for name in libraries.keys() {
            validate_scenario_path(name, "lib")?;
            // A scenario file under lib/ is a shared library; a path that does
            // not read as one is not accepted as any other artifact kind. The
            // name forms are the loader's: a versioned soname (libX.so.N) or a
            // bare soname without a numeric suffix — libdb-5.3.so and friends
            // (issue #213 P7) are their own DT_NEEDED strings and the loader
            // string-matches them, so the file cannot be renamed; ELF shared
            // object CONTENT is what the rest of this gate checks.
            let file = name.rsplit('/').next().unwrap_or_default();
            let version = file.ends_with(".so")
                || file.rsplit_once(".so.").is_some_and(|(_, t)| {
                    !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit() || b == b'.')
                });
            if !version {
                return Err(invalid(
                    "scenario library must be a shared object under lib/",
                ));
            }
        }
        for destination in scripts.keys() {
            validate_scenario_path(destination, "bin")?;
            if !destination.ends_with(".php") {
                return Err(invalid("scenario scripts must be PHP sources under bin/"));
            }
        }
        for library in libraries.values() {
            if library.pin.len() != 64
                || !library
                    .pin
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err(invalid("scenario library pin is missing or unpinned"));
            }
            if digest(&library.bytes) != library.pin {
                return Err(invalid(
                    "scenario library bytes do not match the recorded digest",
                ));
            }
        }
        Ok(Self {
            interpreter,
            interpreter_path: "bin/php-cgi".to_owned(),
            libraries,
            scripts,
            payloads: Vec::new(),
        })
    }
}

/// Validate a scenario destination path: inside the image relative to the image
/// root, without traversal, and restricted to conservative filename characters.
fn validate_scenario_path(path: &str, root: &str) -> io::Result<()> {
    let prefix = format!("{root}/");
    if !path.starts_with(&prefix) {
        return Err(invalid("scenario destination outside its image directory"));
    }
    let relative = &path[prefix.len()..];
    if relative.starts_with('.') || relative.is_empty() {
        return Err(invalid("invalid scenario destination name"));
    }
    if relative.split('/').count() != 1 {
        // The image inventory has no nested directories beyond the shared
        // top-level ones: every scenario file is a single component directly
        // under its root (a nested path would need a new directory entry).
        return Err(invalid(
            "scenario destination must be directly under the image directory",
        ));
    }
    if !relative
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
    {
        return Err(invalid("invalid character in scenario destination"));
    }
    Ok(())
}

/// The deliberately vulnerable PHP application fixture for issue #17: a statically
/// linked interpreter plus its vulnerable and patched scripts. Placed under the
/// existing `bin/` directory so the minimal and bridge images keep their inventory.
#[derive(Debug)]
struct AppFixture {
    php: Vec<u8>,
    vuln: Vec<u8>,
    safe: Vec<u8>,
}

impl RuntimeApp {
    /// Override the staged interpreter destination (issue #212): the php-cgi
    /// default fits the P1 lane; a service lane names its own binary (for
    /// example `bin/httpd`). Same single-component validation as the payload
    /// paths, with a collision check against every staged scenario file.
    pub fn with_interpreter_path(mut self, destination: &str) -> io::Result<Self> {
        if RESERVED_DESTINATIONS.contains(&destination) && destination != "bin/php-cgi" {
            return Err(invalid(
                "interpreter destination collides with the image's own pinned inventory",
            ));
        }
        validate_scenario_path(destination, "bin")?;
        if destination == "bin/php-cgi" {
            return Ok(self);
        }
        if self.libraries.contains_key(destination)
            || self.scripts.contains_key(destination)
            || self.payloads.iter().any(|(name, _)| name == destination)
        {
            return Err(invalid(
                "interpreter destination collides with a staged file",
            ));
        }
        self.interpreter_path = destination.to_owned();
        Ok(self)
    }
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
            runtime: None,
        })
    }

    /// Add the lane-L2 scenario runtime (issue #208): a pinned interpreter plus
    /// its exact shared-library set and scenario scripts. The issue-017 fixture
    /// and a scenario runtime are mutually exclusive — a root carries one
    /// application story. Every library byte must equal its pinned digest
    /// before staging, so an artifact whose bytes changed after the ldd-digest
    /// inventory was recorded is rejected here, never imported.
    /// Add the lane-L2 scenario runtime (issue #208): a pinned interpreter plus
    /// its exact shared-library set and scenario scripts, all validated by
    /// `RuntimeApp::new`. The issue-017 fixture and a scenario runtime are
    /// mutually exclusive - a root carries one application story.
    pub fn with_runtime_app(mut self, runtime: RuntimeApp) -> io::Result<Self> {
        self.runtime = Some(runtime);
        Ok(self)
    }

    fn scenario_files(&self) -> BTreeMap<String, (Vec<u8>, u32)> {
        let mut files = BTreeMap::new();
        if let Some(runtime) = &self.runtime {
            files.insert(
                runtime.interpreter_path.clone(),
                (runtime.interpreter.clone(), 0o755u32),
            );
            for (destination, library) in &runtime.libraries {
                files.insert(destination.clone(), (library.bytes.clone(), 0o555));
            }
            for (destination, bytes) in &runtime.scripts {
                files.insert(destination.clone(), (bytes.clone(), 0o444));
            }
            for (destination, (bytes, mode)) in &runtime.payloads {
                files.insert(destination.clone(), (bytes.clone(), *mode));
            }
        }
        files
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

    /// The application fixture or scenario runtime carried by these inputs, as
    /// the byte total the image must hold. The issue-017 fixture and a lane-L2
    /// scenario runtime are mutually exclusive; the error is caught here where
    /// builds and host tests reach it, before any staging.
    pub fn application_bytes(&self) -> io::Result<Option<usize>> {
        match (&self.app, &self.runtime) {
            (Some(app), None) => Ok(Some(app.php.len())),
            (Some(_), Some(_)) => Err(invalid(
                "issue-017 fixture and scenario runtime are mutually exclusive",
            )),
            (None, Some(runtime)) => Ok(Some(
                runtime.interpreter.len()
                    + runtime
                        .libraries
                        .values()
                        .map(|library| library.bytes.len())
                        .sum::<usize>()
                    + runtime.scripts.values().map(Vec::len).sum::<usize>()
                    + runtime
                        .payloads
                        .iter()
                        .map(|(_, (bytes, _))| bytes.len())
                        .sum::<usize>(),
            )),
            (None, None) => Ok(None),
        }
    }

    fn files(&self) -> BTreeMap<String, (Vec<u8>, u32)> {
        let mut files = BTreeMap::from([
            ("bin/busybox".to_string(), (self.busybox.clone(), 0o755u32)),
            ("init".to_string(), (self.init.clone(), 0o755)),
            ("etc/sovereign-image".to_string(), (MARKER.to_vec(), 0o444)),
        ]);
        if let Some(bridge) = &self.bridge {
            files.insert("bin/guest-bridge".to_string(), (bridge.clone(), 0o755));
        }
        if let Some(app) = &self.app {
            files.insert("bin/php".to_string(), (app.php.clone(), 0o755));
            files.insert("bin/vuln.php".to_string(), (app.vuln.clone(), 0o444));
            files.insert("bin/safe.php".to_string(), (app.safe.clone(), 0o444));
        }
        for (name, (bytes, mode)) in self.scenario_files() {
            files.insert(name, (bytes, mode));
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
        let path = root.join(&name);
        fs::write(&path, data)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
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
            .remove(&name)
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
    // Non-application images keep their historical fixed 16 MiB size byte-for-byte.
    // When the PHP fixture is present the image grows deterministically to hold the
    // static interpreter plus filesystem margin, rounded to a whole MiB.
    // Non-application images keep their historical fixed 16 MiB size byte-for-byte.
    // When the PHP fixture or a scenario runtime is present the image grows
    // deterministically to hold the interpreter, its libraries and filesystem
    // margin, rounded to a whole MiB.
    let image_size: u64 = match inputs.application_bytes()? {
        None => 16 * 1024 * 1024,
        Some(bytes) => (bytes as u64 + 32 * 1024 * 1024).div_ceil(1024 * 1024) * 1024 * 1024,
    };
    // The inode table scales with the scenario inventory: every staged file
    // is one inode, and the historical fixed 256 would leave no room for the
    // P6 samba closure (~290 unique sonames plus one entry each — run
    // 51006493322 mke2fs "Could not allocate inode"). Below 256 staged files
    // the count stays exactly 256, so every pre-existing image is
    // byte-for-byte unchanged.
    let inode_count = std::cmp::max(
        256,
        (inputs.files().keys().count() + DIRS.len() + 8) as u64 + 64,
    );
    fs::File::create(&image)?.set_len(image_size)?;
    let options = format!("lazy_itable_init=0,hash_seed={UUID},root_owner=0:0");
    let inode_arg = inode_count.to_string();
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
        inode_arg.as_str(),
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
        expected.insert(name.clone(), format!("{:06o}", 0o100000 | mode));
        if tools.debug(image, &format!("cat /{}", name))? != bytes.as_slice() {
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
                runtime: None,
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
            runtime: None,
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
        assert_eq!(files["bin/php"].0.as_slice(), php.as_slice());
        assert_eq!(files["bin/php"].1, 0o755);
        assert_eq!(files["bin/vuln.php"].0.as_slice(), vuln.as_slice());
        assert_eq!(files["bin/vuln.php"].1, 0o444);
        assert_eq!(files["bin/safe.php"].0.as_slice(), safe.as_slice());
        assert_eq!(files["bin/safe.php"].1, 0o444);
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
            runtime: None,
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

    /// `Inputs::new` enforces the committed BusyBox/init pins, so the scenario
    /// tests install synthetic bytes through the struct literal, exactly like
    /// the other inventory-validator fixtures.
    fn scenario_runtime(libraries: BTreeMap<String, RuntimeLib>) -> io::Result<Inputs> {
        let mut scripts = BTreeMap::new();
        scripts.insert("bin/scenario.php".to_string(), b"<?php echo 1;".to_vec());
        let runtime = RuntimeApp::new(b"\x7fELFcgi-sapi".to_vec(), libraries, scripts)?;
        Inputs {
            busybox: b"button".to_vec(),
            init: b"approved init bytes".to_vec(),
            bridge: None,
            app: None,
            runtime: None,
        }
        .with_runtime_app(runtime)
    }

    #[test]
    fn scenario_payload_requires_a_matching_pin_and_absolute_shape() {
        let runtime = RuntimeApp::new(
            b"\x7fELFcgi-sapi".to_vec(),
            BTreeMap::new(),
            BTreeMap::new(),
        )
        .unwrap();
        // A real digest must match the bytes, or the mutable import is refused.
        let error = runtime
            .clone()
            .with_payload(
                "bin/httpd",
                Payload {
                    bytes: b"\x7fELFhttpd".to_vec(),
                    pin: digest(b"different bytes"),
                },
            )
            .unwrap_err();
        assert!(error.to_string().contains("digest"));
        let staged = runtime
            .clone()
            .with_payload(
                "bin/httpd",
                Payload {
                    bytes: b"\x7fELFhttpd".to_vec(),
                    pin: digest(b"\x7fELFhttpd"),
                },
            )
            .unwrap();
        // Executables stay out of etc/ and data files out of bin/.
        assert!(
            runtime
                .clone()
                .with_payload(
                    "etc/httpd",
                    Payload {
                        bytes: b"\x7fELFx".to_vec(),
                        pin: digest(b"\x7fELFx")
                    }
                )
                .is_err()
        );
        assert!(
            runtime
                .clone()
                .with_payload(
                    "bin/conf",
                    Payload {
                        bytes: b"ServerRoot".to_vec(),
                        pin: digest(b"ServerRoot")
                    }
                )
                .is_err()
        );
        // Review finding (issue #212): the image's own pinned inventory cannot
        // be substituted through a payload collision or an interpreter rename.
        assert!(
            runtime
                .clone()
                .with_payload(
                    "bin/busybox",
                    Payload {
                        bytes: b"\x7fELFbusybox-clone".to_vec(),
                        pin: digest(b"\x7fELFbusybox-clone")
                    }
                )
                .is_err()
        );
        assert!(
            runtime
                .clone()
                .with_payload(
                    "etc/sovereign-image",
                    Payload {
                        bytes: b"marker clone".to_vec(),
                        pin: digest(b"marker clone")
                    }
                )
                .is_err()
        );
        assert!(
            runtime
                .clone()
                .with_interpreter_path("bin/guest-bridge")
                .is_err()
        );
        // The php-cgi default and an honest service name stay accepted.
        runtime
            .clone()
            .with_interpreter_path("bin/php-cgi")
            .unwrap();
        assert!(runtime.clone().with_interpreter_path("bin/httpd").is_ok());
        assert!(
            runtime
                .with_payload(
                    "etc/../bin/escape",
                    Payload {
                        bytes: b"data".to_vec(),
                        pin: digest(b"data")
                    }
                )
                .is_err()
        );
        // The staged payload keeps its destination and execute bit.
        let inputs = Inputs {
            busybox: b"button".to_vec(),
            init: b"approved init bytes".to_vec(),
            bridge: None,
            app: None,
            runtime: None,
        }
        .with_runtime_app(staged)
        .unwrap();
        let files = inputs.files();
        assert_eq!(
            files.get("bin/httpd").map(|(_, mode)| *mode),
            Some(0o755u32),
        );
    }

    #[test]
    fn scenario_runtime_stages_with_pinned_libraries_and_scripts() {
        let mut libraries = BTreeMap::new();
        libraries.insert(
            "lib/libc.so.6".to_string(),
            RuntimeLib {
                bytes: b"pinned library bytes".to_vec(),
                pin: digest(b"pinned library bytes"),
            },
        );
        let inputs = scenario_runtime(libraries).unwrap();
        let files = inputs.files();
        assert_eq!(
            files
                .get("bin/php-cgi")
                .map(|(bytes, mode)| (bytes.as_slice(), *mode)),
            Some((b"\x7fELFcgi-sapi".as_slice(), 0o755u32)),
        );
        assert_eq!(
            files
                .get("lib/libc.so.6")
                .map(|(bytes, mode)| (bytes.as_slice(), *mode)),
            Some((b"pinned library bytes".as_slice(), 0o555u32)),
        );
        assert_eq!(
            files
                .get("bin/scenario.php")
                .map(|(bytes, mode)| (bytes.as_slice(), *mode)),
            Some((b"<?php echo 1;".as_slice(), 0o444u32)),
        );
        let root2 = std::env::temp_dir().join(format!(
            "sv-image-scenario-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        stage(&root2, &inputs).unwrap();
        check_tree(&root2, &inputs).unwrap();
        fs::remove_dir_all(&root2).unwrap();
    }

    #[test]
    fn scenario_library_bytes_diverging_from_the_pin_are_rejected_before_staging() {
        let mut libraries = BTreeMap::new();
        libraries.insert(
            "lib/libc.so.6".to_string(),
            RuntimeLib {
                bytes: b"changed library bytes".to_vec(),
                pin: digest(b"pinned library bytes"),
            },
        );
        let inputs = scenario_runtime(libraries);
        let error = inputs.unwrap_err().to_string();
        assert!(error.contains("scenario library"));
    }

    #[test]
    fn scenario_library_without_a_pin_is_a_mutable_reference_and_is_rejected() {
        let mut libraries = BTreeMap::new();
        libraries.insert(
            "lib/libc.so.6".to_string(),
            RuntimeLib {
                bytes: b"pinned library bytes".to_vec(),
                pin: String::new(),
            },
        );
        let error = scenario_runtime(libraries).unwrap_err().to_string();
        assert!(error.contains("unpinned"));
        // A non-digest string (e.g. a mutable tag) is not a pin either.
        let mut libraries = BTreeMap::new();
        libraries.insert(
            "lib/libc.so.6".to_string(),
            RuntimeLib {
                bytes: b"pinned library bytes".to_vec(),
                pin: "latest".to_string(),
            },
        );
        let error = scenario_runtime(libraries).unwrap_err().to_string();
        assert!(error.contains("unpinned"));
    }

    #[test]
    fn scenario_destinations_escape_the_inventory_and_are_rejected() {
        let escaping: [&str; 5] = [
            "lib/../bin/busybox",
            "lib/.ssh/authorized_keys",
            "bin/../init",
            "lib/subdir/libc.so.6",
            "lib/subdir",
        ];
        for &destination in &escaping {
            let mut libraries = BTreeMap::new();
            libraries.insert(
                destination.to_string(),
                RuntimeLib {
                    bytes: b"pinned library bytes".to_vec(),
                    pin: digest(b"pinned library bytes"),
                },
            );
            assert!(
                scenario_runtime(libraries).is_err(),
                "destination {destination} escaped validation"
            );
        }
    }

    #[test]
    fn non_php_scenario_script_is_rejected() {
        let mut scripts = BTreeMap::new();
        scripts.insert("bin/scenario.sh".to_string(), b"#!/bin/sh".to_vec());
        let error = RuntimeApp::new(b"\x7fELFcgi-sapi".to_vec(), BTreeMap::new(), scripts)
            .unwrap_err()
            .to_string();
        assert!(error.contains("PHP sources"));
    }

    #[test]
    fn issue017_fixture_and_scenario_runtime_are_mutually_exclusive() {
        let make_fixture = || Inputs {
            busybox: b"button".to_vec(),
            init: b"approved init bytes".to_vec(),
            bridge: None,
            app: None,
            runtime: None,
        };
        let mut inputs = make_fixture()
            .with_app(
                b"\x7fELFstatic-php".to_vec(),
                b"<?php eval($x);".to_vec(),
                b"<?php echo 1;".to_vec(),
            )
            .unwrap();
        // Install a conflicting runtime directly: only the combination is invalid.
        inputs.runtime = Some(RuntimeApp {
            interpreter_path: "bin/php-cgi".to_owned(),
            payloads: Vec::new(),
            interpreter: b"\x7fELFcgi-sapi".to_vec(),
            libraries: BTreeMap::new(),
            scripts: BTreeMap::new(),
        });
        let error = inputs.application_bytes().unwrap_err().to_string();
        assert!(error.contains("mutually exclusive"));
        // Each half alone is fine.
        assert!(make_fixture().application_bytes().is_ok());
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

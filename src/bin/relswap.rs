#![cfg(feature = "release-tool")]

//! Maintainer-only release metadata tool.
//!
//! The wire formats in this file are deliberately small and boring. Keeping the tool at this
//! boundary means a release job can be built once and used without a second compiler invocation
//! after a private key has been made available.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use ed25519_dalek::SigningKey;
use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};
use tar::Archive as TarArchive;
use zip::ZipArchive;

use relswap::{
    ActivationStrategy, App, ReleaseAsset, ReleaseManifest, Target,
    release::{
        archive as release_archive,
        signature::{self, SignatureEnvelope, TrustedKey, TrustedKeySet},
    },
    sha256_file,
};

const PUBLIC_KEY_ALGORITHM: &str = "ed25519";
const EMPTY_TRUST_ANCHOR: &[u8] = br#"{"schema_version":1,"keys":[]}"#;

type Result<T> = std::result::Result<T, String>;

fn main() {
    if let Err(error) = run() {
        eprintln!("relswap: {error}");
        std::process::exit(2);
    }
}

fn run() -> Result<()> {
    let args = Arguments::parse(env::args().skip(1))?;
    if args.flag("help") {
        print_usage();
        return Ok(());
    }
    if args.command.is_none() {
        print_usage();
        return Ok(());
    }

    match args.command.as_deref() {
        Some("keygen") | Some("generate-key") | Some("rotate") => {
            args.ensure_options(&["id", "private-key", "public-key"], &[])?;
            if !args.positionals.is_empty() {
                return Err("keygen does not accept positional arguments".into());
            }
            generate_key(&args)
        }
        Some("manifest") | Some("generate-manifest") => {
            args.ensure_options(
                &[
                    "name",
                    "launcher-name",
                    "macos-bundle",
                    "version",
                    "output",
                    "artifacts-dir",
                    "archive",
                    "expires-at",
                ],
                &[],
            )?;
            generate_manifest(&args)
        }
        Some("sign") | Some("sign-manifest") => {
            args.ensure_options(
                &[
                    "name",
                    "launcher-name",
                    "macos-bundle",
                    "manifest",
                    "output",
                    "key-id",
                    "private-key",
                ],
                &["append"],
            )?;
            if !args.positionals.is_empty() {
                return Err("sign does not accept positional arguments".into());
            }
            sign_manifest(&args)
        }
        Some("verify") | Some("verify-release") => {
            args.ensure_options(
                &[
                    "name",
                    "launcher-name",
                    "macos-bundle",
                    "manifest",
                    "signatures",
                    "keys",
                    "artifacts-dir",
                ],
                &[],
            )?;
            if !args.positionals.is_empty() {
                return Err("verify does not accept positional arguments".into());
            }
            verify_release(&args)
        }
        Some("trust-check") => {
            args.ensure_options(&["keys"], &[])?;
            if !args.positionals.is_empty() {
                return Err("trust-check does not accept positional arguments".into());
            }
            trust_check(&args)
        }
        Some(other) => Err(format!("unknown command {other:?}; use --help")),
        None => Ok(()),
    }
}

fn print_usage() {
    println!(
        "\
relswap: release metadata and signing helper\n\n\
Commands:\n\
  keygen --id ID --private-key PATH --public-key PATH\n\
      Generate a fresh OS-random Ed25519 key pair. Both output paths are required and\n\
      existing files are never overwritten. Keep PATH to the private key outside the repository.\n\
  rotate --id ID --private-key PATH --public-key PATH\n\
      Generate a rotation key pair suitable for appending to the trust store.\n\
  manifest --name APP [--launcher-name FILE] [--macos-bundle NAME.app]\n\
           --version VERSION --output PATH [--artifacts-dir DIR] [--archive PATH ...]\n\
           [--expires-at RFC3339]\n\
      Inspect completed canonical archives, write {{name}}-release.json, and write adjacent\n\
      .sha256 files from the final archive bytes.\n\
  sign --name APP [--launcher-name FILE] [--macos-bundle NAME.app]\n\
       --manifest PATH --output PATH --key-id ID [--private-key PATH] [--append]\n\
      Sign the exact manifest bytes. The private key is base64 in PATH, or in\n\
      RELSWAP_RELEASE_PRIVATE_KEY when PATH is omitted.\n\
  verify --name APP [--launcher-name FILE] [--macos-bundle NAME.app]\n\
         --manifest PATH --signatures PATH --keys PATH --artifacts-dir DIR\n\
      Verify the rotation envelope, trusted public key, archive layout, payload hashes, sizes,\n\
      and adjacent checksums.\n\
  trust-check --keys PATH\n\
      Validate a committed public-key document and require at least one trusted key.\n\n\
The release workflow intentionally runs trust-check before the signing step. An empty trust\
document is a hard failure; generate and commit release-2026-a before publishing production tags.\n"
    );
}

fn app_from_args(args: &Arguments) -> Result<App> {
    let name: &'static str = Box::leak(args.one("name")?.to_string().into_boxed_str());
    let launcher_name: &'static str = Box::leak(
        args.optional_one("launcher-name")?
            .map(str::to_string)
            .unwrap_or_else(|| format!("{name}-launcher.exe"))
            .into_boxed_str(),
    );
    let macos_bundle: Option<&'static str> = args
        .optional_one("macos-bundle")?
        .map(|value| -> &'static str { Box::leak(value.to_string().into_boxed_str()) });
    Ok(App {
        name,
        version: "0.0.0",
        repository_url: "https://example.invalid/",
        trust_anchor: EMPTY_TRUST_ANCHOR,
        windows_companions: &[],
        macos_bundle,
        activation: ActivationStrategy::WindowsLauncher {
            launcher_name,
            protocol: 1,
        },
        self_test: None,
    })
}

#[derive(Debug, Default)]
struct Arguments {
    command: Option<String>,
    values: BTreeMap<String, Vec<String>>,
    flags: BTreeSet<String>,
    positionals: Vec<String>,
}

impl Arguments {
    fn parse<I>(mut input: I) -> Result<Self>
    where
        I: Iterator<Item = String>,
    {
        let mut result = Self::default();
        let Some(command) = input.next() else {
            return Ok(result);
        };
        if command == "--help" || command == "-h" {
            result.flags.insert("help".into());
            return Ok(result);
        }
        result.command = Some(command);

        let boolean_flags = ["append", "help"];
        let mut after_separator = false;
        while let Some(argument) = input.next() {
            if after_separator || !argument.starts_with('-') || argument == "-" {
                result.positionals.push(argument);
                continue;
            }
            if argument == "--" {
                after_separator = true;
                continue;
            }

            let raw = argument
                .strip_prefix("--")
                .ok_or_else(|| format!("unsupported argument {argument:?}; use long options"))?;
            let (name, inline) = raw
                .split_once('=')
                .map_or((raw, None), |(name, value)| (name, Some(value)));
            if name.is_empty() {
                return Err("empty option name".into());
            }
            if boolean_flags.contains(&name) {
                if inline.is_some() {
                    return Err(format!("--{name} does not take a value"));
                }
                result.flags.insert(name.to_string());
                continue;
            }
            let value = match inline {
                Some(value) if !value.is_empty() => value.to_string(),
                Some(_) => return Err(format!("--{name} requires a non-empty value")),
                None => input
                    .next()
                    .ok_or_else(|| format!("--{name} requires a value"))?,
            };
            if value.starts_with('-') && name != "private-key" {
                return Err(format!("--{name} requires a value, got {value:?}"));
            }
            result
                .values
                .entry(name.to_string())
                .or_default()
                .push(value);
        }
        Ok(result)
    }

    fn flag(&self, name: &str) -> bool {
        self.flags.contains(name)
    }

    fn one(&self, name: &str) -> Result<&str> {
        let values = self
            .values
            .get(name)
            .ok_or_else(|| format!("--{name} is required"))?;
        if values.len() != 1 {
            return Err(format!("--{name} must be supplied exactly once"));
        }
        Ok(values[0].as_str())
    }

    fn optional_one(&self, name: &str) -> Result<Option<&str>> {
        let Some(values) = self.values.get(name) else {
            return Ok(None);
        };
        if values.len() != 1 {
            return Err(format!("--{name} must be supplied at most once"));
        }
        Ok(Some(values[0].as_str()))
    }

    fn many(&self, name: &str) -> &[String] {
        self.values.get(name).map_or(&[], Vec::as_slice)
    }

    fn ensure_options(&self, values: &[&str], flags: &[&str]) -> Result<()> {
        for name in self.values.keys() {
            if !values.contains(&name.as_str()) {
                return Err(format!("unknown option --{name}"));
            }
        }
        for name in &self.flags {
            if name != "help" && !flags.contains(&name.as_str()) {
                return Err(format!("unknown flag --{name}"));
            }
        }
        Ok(())
    }
}

fn generate_key(args: &Arguments) -> Result<()> {
    let id = args.one("id")?;
    let private_path = Path::new(args.one("private-key")?);
    let public_path = Path::new(args.one("public-key")?);
    validate_key_id(id)?;
    if private_path == public_path {
        return Err("--private-key and --public-key must be different paths".into());
    }
    ensure_new_path(private_path, "private key")?;
    ensure_new_path(public_path, "public key")?;
    ensure_parent(private_path)?;
    ensure_parent(public_path)?;

    let mut secret = [0u8; 32];
    getrandom::fill(&mut secret).map_err(|error| format!("OS randomness failed: {error}"))?;
    let signing_key = SigningKey::from_bytes(&secret);

    let private_text = format!("{}\n", BASE64.encode(signing_key.to_bytes()));
    let public_document = TrustedKeySet {
        schema_version: signature::SIGNATURE_SCHEMA_VERSION,
        keys: vec![TrustedKey::ed25519(
            id,
            signing_key.verifying_key().to_bytes(),
        )],
    };
    let mut public_text = serde_json::to_vec_pretty(&public_document)
        .map_err(|error| format!("encode public keys: {error}"))?;
    public_text.push(b'\n');

    // The paths were checked before random generation and create_new is used for the final write,
    // so a maintainer cannot accidentally replace an existing private or trust file.
    write_new(private_path, private_text.as_bytes(), true)?;
    if let Err(error) = write_new(public_path, &public_text, false) {
        let _ = fs::remove_file(private_path);
        return Err(error);
    }
    eprintln!(
        "generated {id}; private key: {}, public document: {}",
        private_path.display(),
        public_path.display()
    );
    Ok(())
}

fn ensure_new_path(path: &Path, label: &str) -> Result<()> {
    if path.as_os_str().is_empty() {
        return Err(format!("{label} path is empty"));
    }
    if path.exists() {
        return Err(format!("refusing to overwrite {label} {}", path.display()));
    }
    Ok(())
}

fn ensure_parent(path: &Path) -> Result<()> {
    // A bare filename yields `Some("")` rather than `None`, so the fallback has to cover the empty
    // path too: `Path::new("").is_dir()` is false, which otherwise rejects `--public-key keys.json`
    // - the most natural way to invoke this - with a message naming no directory at all.
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    if !parent.is_dir() {
        return Err(format!(
            "parent directory {} does not exist",
            parent.display()
        ));
    }
    Ok(())
}

fn write_new(path: &Path, bytes: &[u8], private: bool) -> Result<()> {
    #[cfg(not(unix))]
    let _ = private;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    } else {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o644);
    }
    let mut file = options
        .open(path)
        .map_err(|error| format!("create {}: {error}", path.display()))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|error| format!("write {}: {error}", path.display()))?;
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mut permissions = file
            .metadata()
            .map_err(|error| format!("stat {}: {error}", path.display()))?
            .permissions();
        permissions.set_mode(0o600);
        fs::set_permissions(path, permissions)
            .map_err(|error| format!("protect {}: {error}", path.display()))?;
        let mode = fs::metadata(path)
            .map_err(|error| format!("stat {}: {error}", path.display()))?
            .mode();
        if mode & 0o077 != 0 {
            return Err(format!("private key {} is not mode 0600", path.display()));
        }
    }
    Ok(())
}

#[derive(Clone, Debug)]
struct ArtifactProbe {
    target: String,
    size: u64,
    sha256: String,
    payload: DigestInfo,
    launcher: Option<DigestInfo>,
}

fn generate_manifest(args: &Arguments) -> Result<()> {
    let app = app_from_args(args)?;
    let version = args.one("version")?;
    let parsed_version = Target::parse_version(version).map_err(|error| error.to_string())?;
    let output = Path::new(args.one("output")?);
    let archives = collect_archives(args, &app)?;
    let mut targets = BTreeMap::new();
    for archive in archives {
        let probe = inspect_archive(&app, &archive, version)?;
        let target = Target::from_str(&probe.target).map_err(|error| error.to_string())?;
        let mut asset = ReleaseAsset::new(
            &app,
            &parsed_version,
            target,
            probe.size,
            probe.sha256.clone(),
            probe.payload.size,
            probe.payload.sha256.clone(),
        );
        if target.is_windows() {
            let launcher = probe
                .launcher
                .as_ref()
                .ok_or_else(|| "Windows archive lacks launcher metadata".to_string())?;
            asset = asset.with_launcher(
                &app,
                &parsed_version,
                target,
                target
                    .launcher_protocol(&app)
                    .ok_or_else(|| "Windows target has no launcher protocol".to_string())?,
                launcher.size,
                launcher.sha256.clone(),
            );
        }
        let bytes =
            fs::read(&archive).map_err(|error| format!("read {}: {error}", archive.display()))?;
        release_archive::inspect_archive(&app, &bytes, &asset)
            .map_err(|error| error.to_string())?;
        write_checksum(&archive, &probe.sha256)?;
        if targets.insert(target, asset).is_some() {
            return Err(format!("duplicate release target {target}"));
        }
    }
    let published = Utc::now();
    let published_at = published.to_rfc3339_opts(SecondsFormat::Secs, true);
    let expires_at = match args.optional_one("expires-at")? {
        Some(value) => {
            validate_timestamp(value, "expires_at")?;
            value.to_string()
        }
        None => (published + Duration::days(365)).to_rfc3339_opts(SecondsFormat::Secs, true),
    };
    let release_manifest =
        ReleaseManifest::new(&app, parsed_version, published_at, expires_at, targets)
            .map_err(|error| error.to_string())?;
    let bytes = release_manifest
        .to_bytes(&app)
        .map_err(|error| error.to_string())?;
    fs::write(output, bytes).map_err(|error| format!("write {}: {error}", output.display()))?;
    println!("wrote {}", output.display());
    Ok(())
}

fn collect_archives(args: &Arguments, app: &App) -> Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    if let Some(directory) = args.optional_one("artifacts-dir")? {
        let directory = Path::new(directory);
        let entries = fs::read_dir(directory).map_err(|error| {
            format!("read artifacts directory {}: {error}", directory.display())
        })?;
        for entry in entries {
            let entry = entry.map_err(|error| format!("read artifact entry: {error}"))?;
            let path = entry.path();
            if path.is_file() && is_archive_name(app, &path) {
                paths.push(path);
            }
        }
    }
    paths.extend(args.many("archive").iter().map(PathBuf::from));
    paths.extend(args.positionals.iter().map(PathBuf::from));
    paths.sort();
    paths.dedup();
    if paths.is_empty() {
        return Err("no archives supplied; use --artifacts-dir or --archive".into());
    }
    Ok(paths)
}

fn is_archive_name(app: &App, path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            name.starts_with(&app.archive_prefix())
                && (name.ends_with(".tar.gz") || name.ends_with(".zip"))
        })
}

fn inspect_archive(app: &App, path: &Path, version: &str) -> Result<ArtifactProbe> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| format!("archive path {} is not valid UTF-8", path.display()))?;
    if !is_archive_name(app, path) {
        return Err(format!("non-canonical archive name {name:?}"));
    }
    let prefix = format!("{}{version}-", app.archive_prefix());
    let suffix = if name.ends_with(".zip") {
        ".zip"
    } else {
        ".tar.gz"
    };
    let stem = name
        .strip_suffix(suffix)
        .and_then(|stem| stem.strip_prefix(&prefix))
        .ok_or_else(|| format!("archive {name} does not match version {version}"))?;
    let target = stem.to_string();
    validate_target(&target)?;
    let parsed_target = Target::from_str(&target).map_err(|error| error.to_string())?;
    let parsed_version = Target::parse_version(version).map_err(|error| error.to_string())?;
    let is_windows = target_is_windows(&target);
    if is_windows != (suffix == ".zip") {
        return Err(format!(
            "archive {name} has the wrong format for target {target}"
        ));
    }
    let root = name.strip_suffix(suffix).unwrap_or(name);
    let archive_hash = hash_file(path)?;
    let expected_payload_path = parsed_target.payload_path(app, &parsed_version);
    let expected_launcher_path = if is_windows {
        let expected_launcher = app
            .launcher_name()
            .ok_or_else(|| "app does not configure a Windows launcher".to_string())?;
        format!("{root}/{expected_launcher}")
    } else {
        app.launcher_name()
            .map(|name| format!("{root}/{name}"))
            .unwrap_or_default()
    };
    let contents = if is_windows {
        inspect_zip(path, root, &expected_payload_path, &expected_launcher_path)?
    } else {
        inspect_tar(path, root, &expected_payload_path, &expected_launcher_path)?
    };
    let launcher = contents.launcher;
    if is_windows && launcher.is_none() {
        return Err(format!(
            "Windows archive {name} lacks {}",
            app.launcher_name().unwrap_or_default()
        ));
    }
    if !is_windows && launcher.is_some() {
        return Err(format!("non-Windows archive {name} contains a launcher"));
    }
    Ok(ArtifactProbe {
        target,
        size: archive_hash.size,
        sha256: archive_hash.sha256,
        payload: contents.payload,
        launcher,
    })
}

#[derive(Clone, Debug)]
struct ArchiveContents {
    payload: DigestInfo,
    launcher: Option<DigestInfo>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct DigestInfo {
    size: u64,
    sha256: String,
}

fn inspect_tar(path: &Path, root: &str, payload: &str, launcher: &str) -> Result<ArchiveContents> {
    let file = File::open(path).map_err(|error| format!("open {}: {error}", path.display()))?;
    let decoder = GzDecoder::new(file);
    let mut archive = TarArchive::new(decoder);
    let mut paths = BTreeSet::new();
    let mut root_seen = false;
    let mut payload_digest = None;
    let mut launcher_digest = None;
    let entries = archive
        .entries()
        .map_err(|error| format!("read tar {}: {error}", path.display()))?;
    for entry in entries {
        let mut entry = entry.map_err(|error| format!("read tar entry: {error}"))?;
        let member = entry
            .path()
            .map_err(|error| format!("read tar member: {error}"))?
            .into_owned();
        let member = member
            .to_str()
            .ok_or_else(|| "tar member name is not UTF-8".to_string())?
            .to_string();
        validate_member(&member, root)?;
        if !paths.insert(member.clone()) {
            return Err(format!("archive contains duplicate member {member}"));
        }
        let entry_type = entry.header().entry_type();
        if entry_type.is_symlink() || entry_type.is_hard_link() {
            return Err(format!("archive contains link member {member}"));
        }
        if member.trim_end_matches('/') == root {
            root_seen = true;
        }
        if entry_type.is_file() {
            let digest = hash_reader(&mut entry)?;
            if member == payload {
                if entry.header().mode().unwrap_or(0) & 0o111 == 0 {
                    return Err(format!("payload {member} is not executable"));
                }
                payload_digest = Some(digest);
            } else if !launcher.is_empty() && member == launcher {
                if entry.header().mode().unwrap_or(0) & 0o111 == 0 {
                    return Err(format!("launcher {member} is not executable"));
                }
                launcher_digest = Some(digest);
            }
        }
    }
    if !root_seen {
        return Err(format!("archive has no root directory {root}"));
    }
    Ok(ArchiveContents {
        payload: payload_digest.ok_or_else(|| format!("archive lacks payload {payload}"))?,
        launcher: launcher_digest,
    })
}

fn inspect_zip(path: &Path, root: &str, payload: &str, launcher: &str) -> Result<ArchiveContents> {
    let file = File::open(path).map_err(|error| format!("open {}: {error}", path.display()))?;
    let mut archive = ZipArchive::new(file).map_err(|error| format!("read zip: {error}"))?;
    let mut paths = BTreeSet::new();
    let mut root_seen = false;
    let mut payload_digest = None;
    let mut launcher_digest = None;
    for index in 0..archive.len() {
        let mut entry = archive
            .by_index(index)
            .map_err(|error| format!("read zip entry {index}: {error}"))?;
        let member = entry
            .name()
            .map_err(|error| format!("read zip entry {index} name: {error}"))?
            .into_owned();
        if member.contains('\\') {
            return Err(format!("unsafe archive member {member:?}"));
        }
        validate_member(&member, root)?;
        if !paths.insert(member.clone()) {
            return Err(format!("archive contains duplicate member {member}"));
        }
        if entry.is_dir() {
            if member.trim_end_matches('/') == root {
                root_seen = true;
            }
            continue;
        }
        if member == root {
            return Err(format!("archive root {root} is not a directory"));
        }
        if let Some(mode) = entry.unix_mode()
            && mode & 0o170000 == 0o120000
        {
            return Err(format!("archive contains symlink member {member}"));
        }
        // Deliberately no executable-bit requirement here, unlike the tar path above. ZIP is the
        // Windows archive format, Windows has no Unix permission bits, and executability there
        // comes from the `.exe` extension. A ZIP written on Windows reports its host system as DOS,
        // for which `unix_mode()` synthesizes a mode out of the read-only attribute - never with
        // `0o111` set - so requiring it rejected every Windows archive that could ever be built.
        // The engine's own ZIP verification agrees: it checks member *type*, not permissions.
        let digest = hash_reader(&mut entry)?;
        if member == payload {
            payload_digest = Some(digest);
        } else if member == launcher {
            launcher_digest = Some(digest);
        }
    }
    if !root_seen {
        return Err(format!("archive has no root directory {root}"));
    }
    Ok(ArchiveContents {
        payload: payload_digest.ok_or_else(|| format!("archive lacks payload {payload}"))?,
        launcher: launcher_digest,
    })
}

fn validate_member(member: &str, root: &str) -> Result<()> {
    let normalized = member.trim_end_matches('/');
    if member.contains('\\') || normalized.starts_with('/') || normalized.starts_with("../") {
        return Err(format!("unsafe archive member {member:?}"));
    }
    let path = Path::new(normalized);
    if path.components().any(|component| {
        matches!(
            component,
            Component::ParentDir | Component::CurDir | Component::RootDir
        )
    }) {
        return Err(format!("unsafe archive member {member:?}"));
    }
    let root_prefix = format!("{root}/");
    if normalized != root && !normalized.starts_with(&root_prefix) {
        return Err(format!("archive member {member:?} escapes root {root:?}"));
    }
    Ok(())
}

fn hash_reader(reader: &mut impl Read) -> Result<DigestInfo> {
    let mut hasher = Sha256::new();
    let mut size = 0u64;
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let count = reader
            .read(&mut buffer)
            .map_err(|error| format!("read archive payload: {error}"))?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
        size = size
            .checked_add(count as u64)
            .ok_or_else(|| "archive member is too large".to_string())?;
    }
    Ok(DigestInfo {
        size,
        sha256: hex::encode(hasher.finalize()),
    })
}

fn hash_file(path: &Path) -> Result<DigestInfo> {
    let file = File::open(path).map_err(|error| format!("open {}: {error}", path.display()))?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("stat {}: {error}", path.display()))?;
    if !metadata.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    let sha256 = sha256_file(path).map_err(|error| format!("hash {}: {error}", path.display()))?;
    let after = fs::metadata(path).map_err(|error| format!("stat {}: {error}", path.display()))?;
    if after.len() != metadata.len() {
        return Err(format!("{} changed while hashing", path.display()));
    }
    Ok(DigestInfo {
        size: metadata.len(),
        sha256,
    })
}

fn write_checksum(path: &Path, digest: &str) -> Result<()> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| format!("invalid archive name {}", path.display()))?;
    let checksum = path.with_file_name(format!("{name}.sha256"));
    fs::write(&checksum, format!("{digest}  {name}\n"))
        .map_err(|error| format!("write {}: {error}", checksum.display()))
}

fn sign_manifest(args: &Arguments) -> Result<()> {
    let app = app_from_args(args)?;
    let manifest_path = Path::new(args.one("manifest")?);
    let output = Path::new(args.one("output")?);
    let key_id = args.one("key-id")?;
    validate_key_id(key_id)?;
    let manifest_bytes = fs::read(manifest_path)
        .map_err(|error| format!("read {}: {error}", manifest_path.display()))?;
    let manifest = ReleaseManifest::from_bytes(&app, &manifest_bytes)
        .map_err(|error| format!("parse manifest {}: {error}", manifest_path.display()))?;
    validate_published_at(&manifest.published_at)?;
    validate_timestamp(&manifest.expires_at, "expires_at")?;
    let private = load_private_key(args)?;
    let mut envelope = if args.flag("append") && output.exists() {
        let bytes =
            fs::read(output).map_err(|error| format!("read {}: {error}", output.display()))?;
        SignatureEnvelope::from_bytes(&bytes)
            .map_err(|error| format!("parse {}: {error}", output.display()))?
    } else {
        SignatureEnvelope::new(Vec::new())
    };
    let new_signature = signature::sign_manifest_multi(&manifest_bytes, &[(key_id, &private)]);
    if envelope
        .signatures
        .iter()
        .any(|record| record.key_id == key_id)
    {
        return Err(format!("signature for key {key_id} already exists"));
    }
    envelope.signatures.extend(new_signature.signatures);
    envelope
        .signatures
        .sort_by(|left, right| left.key_id.cmp(&right.key_id));
    fs::write(
        output,
        envelope.to_bytes().map_err(|error| error.to_string())?,
    )
    .map_err(|error| format!("write {}: {error}", output.display()))?;
    println!("signed {}", manifest_path.display());
    Ok(())
}

fn load_private_key(args: &Arguments) -> Result<SigningKey> {
    let encoded = if let Some(path) = args.optional_one("private-key")? {
        let bytes = fs::read(path).map_err(|error| format!("read private key {path}: {error}"))?;
        String::from_utf8(bytes).map_err(|_| "private key is not UTF-8 base64".to_string())?
    } else {
        env::var("RELSWAP_RELEASE_PRIVATE_KEY")
            .map_err(|_| "--private-key or RELSWAP_RELEASE_PRIVATE_KEY is required".to_string())?
    };
    let encoded = encoded.trim();
    if encoded.is_empty() || encoded.chars().any(char::is_whitespace) {
        return Err("private key must be one base64 value".into());
    }
    let bytes = BASE64
        .decode(encoded)
        .map_err(|error| format!("decode private key: {error}"))?;
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "private key must decode to exactly 32 bytes".to_string())?;
    Ok(SigningKey::from_bytes(&bytes))
}

fn verify_release(args: &Arguments) -> Result<()> {
    let app = app_from_args(args)?;
    let manifest_path = Path::new(args.one("manifest")?);
    let signatures_path = Path::new(args.one("signatures")?);
    let keys_path = Path::new(args.one("keys")?);
    let artifacts_dir = Path::new(args.one("artifacts-dir")?);
    let manifest_name = app.metadata_filename();
    let signatures_name = app.signature_filename();
    if manifest_path.file_name().and_then(|name| name.to_str()) != Some(manifest_name.as_str()) {
        return Err(format!("manifest must be named {manifest_name}"));
    }
    if signatures_path.file_name().and_then(|name| name.to_str()) != Some(signatures_name.as_str())
    {
        return Err(format!("signatures must be named {signatures_name}"));
    }
    let manifest_bytes = fs::read(manifest_path)
        .map_err(|error| format!("read {}: {error}", manifest_path.display()))?;
    let manifest = ReleaseManifest::from_bytes(&app, &manifest_bytes)
        .map_err(|error| format!("parse manifest {}: {error}", manifest_path.display()))?;
    validate_published_at(&manifest.published_at)?;
    validate_timestamp(&manifest.expires_at, "expires_at")?;
    let signatures_bytes = fs::read(signatures_path)
        .map_err(|error| format!("read {}: {error}", signatures_path.display()))?;
    let _envelope = SignatureEnvelope::from_bytes(&signatures_bytes)
        .map_err(|error| format!("parse signatures {}: {error}", signatures_path.display()))?;
    let keys = read_keys(keys_path, true)?;
    signature::verify_manifest_with_keys(&manifest_bytes, &signatures_bytes, &keys.keys)
        .map_err(|error| error.to_string())?;
    manifest
        .ensure_not_expired(Utc::now())
        .map_err(|error| error.to_string())?;
    verify_artifacts(&app, &manifest, artifacts_dir)?;
    println!("verified {} ({})", manifest.version, manifest.targets.len());
    Ok(())
}

fn trust_check(args: &Arguments) -> Result<()> {
    let path = Path::new(args.one("keys")?);
    let keys = read_keys(path, true).map_err(|error| {
        format!(
            "{error}; generate and commit release-2026-a before using a production signing secret"
        )
    })?;
    println!(
        "trusted keys: {}",
        keys.keys
            .iter()
            .map(|key| key.id.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    );
    Ok(())
}

fn read_keys(path: &Path, require_nonempty: bool) -> Result<TrustedKeySet> {
    let bytes = fs::read(path).map_err(|error| format!("read {}: {error}", path.display()))?;
    let document = TrustedKeySet::from_bytes(&bytes)
        .map_err(|error| format!("parse public key document {}: {error}", path.display()))?;
    if require_nonempty && !document.has_ed25519_key() {
        return Err(format!(
            "public key document {} contains no trusted keys",
            path.display()
        ));
    }
    for key in &document.keys {
        validate_key_id(&key.id)?;
        if key.algorithm != PUBLIC_KEY_ALGORITHM {
            return Err(format!(
                "key {} uses unsupported algorithm {}",
                key.id, key.algorithm
            ));
        }
    }
    Ok(document)
}

fn verify_artifacts(app: &App, manifest: &ReleaseManifest, directory: &Path) -> Result<()> {
    if !directory.is_dir() {
        return Err(format!(
            "artifacts directory {} does not exist",
            directory.display()
        ));
    }
    let mut expected = BTreeSet::new();
    for (target, expected_asset) in &manifest.targets {
        if !expected.insert(expected_asset.archive.clone()) {
            return Err(format!(
                "manifest repeats archive {}",
                expected_asset.archive
            ));
        }
        let path = directory.join(&expected_asset.archive);
        let bytes = fs::read(&path).map_err(|error| format!("read {}: {error}", path.display()))?;
        release_archive::inspect_archive(app, &bytes, expected_asset)
            .map_err(|error| format!("verify {}: {error}", path.display()))?;
        if bytes.len() as u64 != expected_asset.archive_size {
            return Err(format!(
                "manifest size does not match final archive {} ({target})",
                path.display()
            ));
        }
        verify_checksum_file(&path, &expected_asset.archive_sha256)?;
    }
    let entries = fs::read_dir(directory)
        .map_err(|error| format!("read artifacts directory {}: {error}", directory.display()))?;
    for entry in entries {
        let path = entry
            .map_err(|error| format!("read artifact entry: {error}"))?
            .path();
        if is_archive_name(app, &path) {
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or_else(|| format!("invalid artifact path {}", path.display()))?;
            if !expected.contains(name) {
                return Err(format!("unlisted archive in artifacts directory: {name}"));
            }
        }
    }
    Ok(())
}

fn verify_checksum_file(archive: &Path, expected: &str) -> Result<()> {
    let name = archive
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| format!("invalid archive path {}", archive.display()))?;
    let checksum_path = archive.with_file_name(format!("{name}.sha256"));
    let text = fs::read_to_string(&checksum_path)
        .map_err(|error| format!("read {}: {error}", checksum_path.display()))?;
    let mut fields = text.split_whitespace();
    let actual = fields
        .next()
        .ok_or_else(|| format!("empty checksum {}", checksum_path.display()))?;
    let listed = fields
        .next()
        .ok_or_else(|| format!("malformed checksum {}", checksum_path.display()))?
        .trim_start_matches('*');
    if fields.next().is_some() || !is_lower_hex(actual, 64) || listed != name || actual != expected
    {
        return Err(format!(
            "checksum {} does not match {name}",
            checksum_path.display()
        ));
    }
    let computed = hash_file(archive)?.sha256;
    if computed != expected {
        return Err(format!("archive {name} changed after manifest generation"));
    }
    Ok(())
}

fn validate_target(target: &str) -> Result<()> {
    Target::from_str(target)
        .map(|_| ())
        .map_err(|error| error.to_string())
}

fn validate_published_at(value: &str) -> Result<()> {
    validate_timestamp(value, "published_at")
}

fn validate_timestamp(value: &str, field: &str) -> Result<()> {
    let parsed = DateTime::parse_from_rfc3339(value)
        .map_err(|error| format!("invalid {field} timestamp: {error}"))?;
    let canonical = parsed
        .with_timezone(&Utc)
        .to_rfc3339_opts(SecondsFormat::Secs, true);
    if canonical != value {
        return Err(format!(
            "{field} must be canonical UTC RFC3339 with second precision: {value}"
        ));
    }
    Ok(())
}

fn target_is_windows(target: &str) -> bool {
    Target::from_str(target).is_ok_and(Target::is_windows)
}

fn validate_key_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 64
        || !id.as_bytes()[0].is_ascii_alphanumeric()
        || id.contains("..")
        || id.chars().any(|character| {
            !(character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.'))
        })
    {
        return Err(format!("invalid key id {id:?}"));
    }
    Ok(())
}

fn is_lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_names_reject_wrong_windows_format() {
        let app = App {
            name: "demo",
            version: "0.0.0",
            repository_url: "https://example.invalid/",
            trust_anchor: EMPTY_TRUST_ANCHOR,
            windows_companions: &[],
            macos_bundle: None,
            activation: ActivationStrategy::WindowsLauncher {
                launcher_name: "demo-launcher.exe",
                protocol: 1,
            },
            self_test: None,
        };
        let path = Path::new("demo-1.2.3-x86_64-pc-windows-msvc.tar.gz");
        let error = inspect_archive(&app, path, "1.2.3")
            .expect_err("missing archive should still be rejected by name");
        assert!(error.contains("wrong format") || error.contains("open"));
    }

    /// A Windows ZIP has no Unix permission bits to carry, so requiring an executable one rejected
    /// every Windows archive the release workflow could produce - the payload and launcher had just
    /// been built and packaged correctly, and `manifest` refused them.
    #[test]
    fn windows_zip_members_do_not_need_a_unix_executable_bit() {
        use zip::write::{SimpleFileOptions, ZipWriter};

        let app = App {
            name: "demo",
            version: "0.0.0",
            repository_url: "https://example.invalid/",
            trust_anchor: EMPTY_TRUST_ANCHOR,
            windows_companions: &[],
            macos_bundle: None,
            activation: ActivationStrategy::WindowsLauncher {
                launcher_name: "demo-launcher.exe",
                protocol: 1,
            },
            self_test: None,
        };
        let version = "1.2.3";
        let stem = format!("demo-{version}-x86_64-pc-windows-msvc");
        // Canonical: macOS hands out `/var/folders/...`, a symlink to `/private/var/folders/...`,
        // and the archive inspection resolves paths before comparing them.
        let dir = env::temp_dir()
            .canonicalize()
            .expect("canonical temporary directory")
            .join(format!("relswap-zip-mode-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("{stem}.zip"));

        // 0o644 stands in for what a ZIP written on Windows reports: a readable, writable, plainly
        // non-executable mode. The old check tested exactly this against 0o111 and failed.
        let options = SimpleFileOptions::default().unix_permissions(0o644);
        let mut writer = ZipWriter::new(File::create(&path).unwrap());
        writer.add_directory(format!("{stem}/"), options).unwrap();
        writer
            .start_file(format!("{stem}/demo.exe"), options)
            .unwrap();
        writer.write_all(b"payload").unwrap();
        writer
            .start_file(format!("{stem}/demo-launcher.exe"), options)
            .unwrap();
        writer.write_all(b"launcher").unwrap();
        writer.finish().unwrap();

        inspect_archive(&app, &path, version)
            .expect("a Windows ZIP carries no executable bit to require");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn key_ids_do_not_allow_paths() {
        assert!(validate_key_id("release-2026-a").is_ok());
        assert!(validate_key_id("../private").is_err());
        assert!(validate_key_id("release/a").is_err());
    }

    #[test]
    fn hashes_are_lowercase() {
        assert!(is_lower_hex(&"00".repeat(32), 64));
        assert!(!is_lower_hex(&"AA".repeat(32), 64));
    }

    #[test]
    fn published_at_requires_canonical_utc_seconds() {
        assert!(validate_published_at("2026-08-02T12:34:56Z").is_ok());
        assert!(validate_published_at("2026-08-02T12:34:56+00:00").is_err());
        assert!(validate_published_at("2026-08-02T12:34:56.123Z").is_err());
    }

    #[test]
    fn macos_bundle_archive_is_inspected_at_bundle_payload_path() {
        use flate2::{Compression, write::GzEncoder};
        use std::io::Cursor;
        use tar::Builder;

        let app = App {
            name: "rozi-desktop",
            version: "0.0.0",
            repository_url: "https://example.invalid/",
            trust_anchor: EMPTY_TRUST_ANCHOR,
            windows_companions: &[],
            macos_bundle: Some("rozi.app"),
            activation: ActivationStrategy::UnixSymlink,
            self_test: None,
        };
        let version = "0.5.0";
        let stem = format!("rozi-desktop-{version}-aarch64-apple-darwin");
        let dir = env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("relswap-cli-bundle-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("{stem}.tar.gz"));

        let file = File::create(&path).unwrap();
        let encoder = GzEncoder::new(file, Compression::fast());
        let mut builder = Builder::new(encoder);
        for d in [
            stem.clone(),
            format!("{stem}/rozi.app"),
            format!("{stem}/rozi.app/Contents"),
            format!("{stem}/rozi.app/Contents/MacOS"),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Directory);
            header.set_size(0);
            header.set_mode(0o755);
            header.set_cksum();
            builder
                .append_data(&mut header, d, Cursor::new(&[][..]))
                .unwrap();
        }
        let mut plist_header = tar::Header::new_gnu();
        plist_header.set_entry_type(tar::EntryType::Regular);
        plist_header.set_size(5);
        plist_header.set_mode(0o644);
        plist_header.set_cksum();
        builder
            .append_data(
                &mut plist_header,
                format!("{stem}/rozi.app/Contents/Info.plist"),
                Cursor::new(b"plist"),
            )
            .unwrap();
        let mut exe_header = tar::Header::new_gnu();
        exe_header.set_entry_type(tar::EntryType::Regular);
        exe_header.set_size(7);
        exe_header.set_mode(0o755);
        exe_header.set_cksum();
        builder
            .append_data(
                &mut exe_header,
                format!("{stem}/rozi.app/Contents/MacOS/rozi-desktop"),
                Cursor::new(b"desktop"),
            )
            .unwrap();
        builder.into_inner().unwrap().finish().unwrap();

        let probe = inspect_archive(&app, &path, version).expect("bundle archive inspected");
        assert_eq!(probe.target, "aarch64-apple-darwin");
        assert_eq!(probe.payload.size, 7);
        assert_eq!(probe.payload.sha256, relswap::sha256_bytes(b"desktop"));
        fs::remove_dir_all(&dir).unwrap();
    }
}

//! Install, update, rollback, and the durable activation pipeline.

use super::journal::{launcher_metadata, validate_install_state, validate_version_state};
use super::*;
use crate::release::{ReleaseMetadata, ReleaseTarget};
use std::collections::BTreeMap;
use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

/// Backoff between self-test spawn attempts rejected with `ETXTBSY`.
const SELF_TEST_BUSY_RETRY_DELAY: Duration = Duration::from_millis(25);
/// Combined stdout and stderr retained from a self-test.
const SELF_TEST_OUTPUT_LIMIT: usize = 1024 * 1024;
const SELF_TEST_READ_CHUNK: usize = 8 * 1024;
const SELF_TEST_POLL_INTERVAL: Duration = Duration::from_millis(10);

enum SelfTestOutput {
    Data(usize, Vec<u8>),
    Done(io::Result<()>),
    LimitExceeded,
}

/// Reserve `read` bytes of the shared self-test output budget, or return false when they would
/// exceed it. A hand-written loop rather than `fetch_update`, which newer toolchains deprecate in
/// favor of a `try_update` the supported 1.88 does not have.
fn reserve_output(output_size: &AtomicUsize, read: usize) -> bool {
    let mut current = output_size.load(Ordering::Relaxed);
    loop {
        let Some(total) = current
            .checked_add(read)
            .filter(|total| *total <= SELF_TEST_OUTPUT_LIMIT)
        else {
            return false;
        };
        match output_size.compare_exchange_weak(
            current,
            total,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return true,
            Err(actual) => current = actual,
        }
    }
}

fn spawn_self_test_reader<R>(
    mut reader: R,
    stream: usize,
    output_size: Arc<AtomicUsize>,
    sender: mpsc::SyncSender<SelfTestOutput>,
) where
    R: Read + Send + 'static,
{
    thread::spawn(move || {
        let result = (|| {
            let mut buffer = [0u8; SELF_TEST_READ_CHUNK];
            loop {
                let read = reader.read(&mut buffer)?;
                if read == 0 {
                    return Ok(());
                }
                if !reserve_output(&output_size, read) {
                    let _ = sender.send(SelfTestOutput::LimitExceeded);
                    return Ok(());
                }
                if sender
                    .send(SelfTestOutput::Data(stream, buffer[..read].to_vec()))
                    .is_err()
                {
                    return Ok(());
                }
            }
        })();
        let _ = sender.send(SelfTestOutput::Done(result));
    });
}

struct SelfTestProcessGroup {
    #[cfg(windows)]
    job: Option<windows_sys::Win32::Foundation::HANDLE>,
}

impl SelfTestProcessGroup {
    fn attach(child: &std::process::Child) -> io::Result<Self> {
        #[cfg(windows)]
        {
            use std::mem::{size_of, zeroed};
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::System::JobObjects::{
                AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
                JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
                SetInformationJobObject,
            };

            let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
            if job.is_null() {
                return Err(io::Error::last_os_error());
            }
            // Ownership starts immediately. Any setup return drops `group` and closes the handle.
            let group = Self { job: Some(job) };
            let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let configured = unsafe {
                SetInformationJobObject(
                    job,
                    JobObjectExtendedLimitInformation,
                    (&raw const limits).cast(),
                    size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            };
            if configured == 0 {
                return Err(io::Error::last_os_error());
            }
            let assigned = unsafe { AssignProcessToJobObject(job, child.as_raw_handle() as _) };
            if assigned == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(group)
        }
        #[cfg(not(windows))]
        {
            let _ = child;
            Ok(Self {})
        }
    }

    fn terminate(&self, child_id: u32) {
        #[cfg(unix)]
        unsafe {
            // The child starts a new process group whose id is its pid.
            libc::kill(-(child_id as libc::pid_t), libc::SIGKILL);
        }
        #[cfg(windows)]
        if let Some(job) = self.job {
            let _ = child_id;
            unsafe {
                windows_sys::Win32::System::JobObjects::TerminateJobObject(job, 1);
            }
        }
        #[cfg(not(any(unix, windows)))]
        let _ = child_id;
    }
}

fn resume_self_test(child: &std::process::Child) -> io::Result<()> {
    #[cfg(windows)]
    {
        use std::mem::{size_of, zeroed};
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
        };
        use windows_sys::Win32::System::Threading::{
            OpenThread, ResumeThread, THREAD_SUSPEND_RESUME,
        };

        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
        if snapshot == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let result = (|| {
            let mut entry: THREADENTRY32 = unsafe { zeroed() };
            entry.dwSize = size_of::<THREADENTRY32>() as u32;
            if unsafe { Thread32First(snapshot, &raw mut entry) } == 0 {
                return Err(io::Error::last_os_error());
            }
            loop {
                if entry.th32OwnerProcessID == child.id() {
                    let thread =
                        unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID) };
                    if thread.is_null() {
                        return Err(io::Error::last_os_error());
                    }
                    let resumed = unsafe { ResumeThread(thread) };
                    unsafe {
                        CloseHandle(thread);
                    }
                    if resumed == u32::MAX {
                        return Err(io::Error::last_os_error());
                    }
                    return Ok(());
                }
                if unsafe { Thread32Next(snapshot, &raw mut entry) } == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        "suspended self-test thread was not found",
                    ));
                }
            }
        })();
        unsafe {
            CloseHandle(snapshot);
        }
        result
    }
    #[cfg(not(windows))]
    {
        let _ = child;
        Ok(())
    }
}

#[cfg(windows)]
impl Drop for SelfTestProcessGroup {
    fn drop(&mut self) {
        if let Some(job) = self.job {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(job);
            }
        }
    }
}

fn terminate_self_test(
    mut child: std::process::Child,
    child_id: u32,
    process_group: &SelfTestProcessGroup,
) {
    process_group.terminate(child_id);
    let _ = child.kill();
    // Reaping can wait on OS process teardown. Keep it out of the caller's timeout budget.
    thread::spawn(move || {
        let _ = child.wait();
    });
}

impl<D: Downloader> Installation<D> {
    /// Install the exact package version supplied by [`App::version`].
    pub fn install(&self) -> Result<ActivationResult> {
        let version = Version::parse(self.app.version)
            .map_err(|error| InstallError::Invalid(format!("invalid package version: {error}")))?;
        self.install_version(version)
    }

    /// Descriptive alias for [`Self::install`].
    pub fn install_current(&self) -> Result<ActivationResult> {
        self.install()
    }

    /// Fetch and install one exact signed release version.
    pub fn install_version(&self, version: Version) -> Result<ActivationResult> {
        self.recover_if_managed()?;
        let metadata = self.fetch_exact_metadata(&version)?;
        let target = current_target()?;
        let archive = release::download_archive(self.app, &self.downloader, &metadata, target)?;
        self.activate_download(metadata, archive, version)
    }

    /// Explicit-version spelling for callers that expose an `install --version` command.
    pub fn install_exact(&self, version: Version) -> Result<ActivationResult> {
        self.install_version(version)
    }

    /// Fetch only signed latest metadata and report the authoritative current pointer.
    pub fn check_latest(&self) -> Result<CheckResult> {
        let _ = self.recover_if_managed()?;
        let latest = self.fetch_latest_metadata()?.version;
        let current = if lexists(&self.root)?
            && (self.read_install_state()?.is_some() || self.pointer_path_exists()?)
        {
            self.read_pointer_unlocked()?
        } else {
            None
        };
        let managed = current.is_some() && self.install_state_path().exists();
        Ok(CheckResult {
            current,
            latest,
            managed,
        })
    }

    /// Descriptive alias for [`Self::check_latest`].
    pub fn check(&self) -> Result<CheckResult> {
        self.check_latest()
    }

    /// Update a managed installation to the signed latest release.  Unmanaged installations are
    /// rejected before any download or filesystem mutation.
    pub fn update(&self) -> Result<ActivationResult> {
        self.recover_if_managed()?;
        let current = self.require_managed_current()?;
        let metadata = self.fetch_latest_metadata()?;
        if metadata.version < current {
            return Err(InstallError::Downgrade {
                current,
                requested: metadata.version,
            });
        }
        if metadata.version == current {
            return Ok(ActivationResult {
                version: current,
                changed: false,
            });
        }
        let archive =
            release::download_archive(self.app, &self.downloader, &metadata, current_target()?)?;
        let version = metadata.version.clone();
        self.activate_download(metadata, archive, version)
    }

    /// Explicit latest-update spelling for CLI integrations.
    pub fn update_latest(&self) -> Result<ActivationResult> {
        self.update()
    }

    /// Roll back to `install.json.previous` using the same pending/pointer/install sequence as an
    /// update.  The retained target is fully reverified before a pending journal is written.
    pub fn rollback(&self) -> Result<ActivationResult> {
        self.recover_if_managed()?;
        let current = self.require_managed_current()?;
        let install = self.read_install_state()?.ok_or(InstallError::Unmanaged)?;
        let target = install.previous.clone().ok_or_else(|| {
            InstallError::Invalid("managed installation has no previous version".to_string())
        })?;
        if target >= current {
            return Err(InstallError::Invalid(
                "managed installation previous version is not older than active".to_string(),
            ));
        }
        self.activate_existing(target)
    }

    /// Explicit previous-version spelling for CLI integrations.
    pub fn rollback_previous(&self) -> Result<ActivationResult> {
        self.rollback()
    }

    /// Roll back to a specific retained version.  The normal CLI-facing operation is
    /// [`Self::rollback`], which targets the descriptive previous field.
    pub fn rollback_to(&self, target: Version) -> Result<ActivationResult> {
        self.recover_if_managed()?;
        let current = self.require_managed_current()?;
        if target >= current {
            return Err(InstallError::Invalid(
                "rollback target must be older than active version".to_string(),
            ));
        }
        self.activate_existing(target)
    }

    /// Remove retained version directories that are neither active, previous, nor listed in
    /// `keep`.
    ///
    /// Each removed directory is moved into `.staging/` first so an interrupted removal or a
    /// running process holding a file open on Windows never leaves a half-deleted directory under
    /// `versions/`. Versions that cannot be moved because they are busy/locked are skipped.
    /// Returns the sorted list of removed versions.
    pub fn prune_versions(&self, keep: &[Version]) -> Result<Vec<Version>> {
        if !self.recover_if_managed()? {
            return Ok(Vec::new());
        }
        let lock = self.lock_for_mutation()?;
        let result = self.prune_versions_locked(&lock, keep);
        drop(lock);
        result
    }

    fn prune_versions_locked(&self, _lock: &InstallLock, keep: &[Version]) -> Result<Vec<Version>> {
        let Some(active) = self.read_pointer_unlocked()? else {
            return Ok(Vec::new());
        };
        let Some(install) = self.read_install_state()? else {
            return Ok(Vec::new());
        };
        validate_install_state(&install)?;
        let versions_dir = self.versions_dir();
        if !lexists(&versions_dir)? {
            return Ok(Vec::new());
        }
        let staging = self.staging_dir();
        fs_security::ensure_private_dir(&staging)?;

        let mut protected = vec![active];
        if let Some(previous) = install.previous {
            protected.push(previous);
        }
        protected.extend(keep.iter().cloned());

        let mut removed = Vec::new();
        for version in self.installed_versions()? {
            if protected.contains(&version) {
                continue;
            }
            let dir = self.version_dir(&version);
            let trash = staging.join(format!("{PRUNE_PREFIX}{version}-{}", random_id("prune")?));
            match executable::rename_new(&dir, &trash) {
                Ok(()) => {
                    // Whatever cannot be deleted yet is retried by the next staging cleanup.
                    let _ = fs::remove_dir_all(&trash);
                    removed.push(version);
                }
                Err(error) if in_use(&error) => {
                    // Another process holds this version or a file inside it open; leave the
                    // version directory intact for a later prune.
                }
                Err(error) => return Err(error.into()),
            }
        }
        if !removed.is_empty() {
            executable::sync_dir(&versions_dir)?;
            executable::sync_dir(&staging)?;
        }
        removed.sort();
        Ok(removed)
    }

    fn fetch_exact_metadata(&self, version: &Version) -> Result<ReleaseMetadata> {
        let repository = self.repository_url()?;
        Ok(match &self.trusted_keys {
            Some(keys) => release::fetch_version_metadata_with_keys(
                self.app,
                &self.downloader,
                &repository,
                version,
                keys,
            )?,
            None => {
                release::fetch_exact_metadata(self.app, &self.downloader, &repository, version)?
            }
        })
    }

    fn fetch_latest_metadata(&self) -> Result<ReleaseMetadata> {
        let repository = self.repository_url()?;
        Ok(match &self.trusted_keys {
            Some(keys) => release::fetch_latest_metadata_with_keys(
                self.app,
                &self.downloader,
                &repository,
                keys,
            )?,
            None => release::fetch_latest_metadata(self.app, &self.downloader, &repository)?,
        })
    }

    fn activate_download(
        &self,
        metadata: ReleaseMetadata,
        archive: release::DownloadedArchive,
        version: Version,
    ) -> Result<ActivationResult> {
        let _ = self.recover_if_managed()?;
        if lexists(&self.command_path)?
            && !lexists(&self.install_state_path())?
            && !self.can_adopt_existing_command()?
        {
            return Err(InstallError::Invalid(format!(
                "refusing to replace existing unmanaged command {}",
                self.command_path.display()
            )));
        }
        let lock = self.lock_for_mutation()?;
        let result = self.activate_download_locked(&lock, metadata, archive, version);
        drop(lock);
        result
    }

    pub(super) fn can_adopt_existing_command(&self) -> Result<bool> {
        if self.uses_bundle_activation() {
            return Ok(self.adopt_existing_command && self.is_adoptable_bundle()?);
        }
        #[cfg(windows)]
        {
            if self.prove_retained_launcher_ownership()? {
                return Ok(true);
            }
            if self.adopt_existing_command && self.is_adoptable_windows_launcher()? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(super) fn is_adoptable_bundle(&self) -> Result<bool> {
        if !self.uses_bundle_activation() {
            return Ok(false);
        }
        let metadata = match fs::symlink_metadata(&self.command_path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Ok(false);
        }
        let info_plist = self.command_path.join("Contents").join("Info.plist");
        let payload = self
            .command_path
            .join("Contents")
            .join("MacOS")
            .join(self.app.host_payload_name());
        Ok(executable::ensure_regular_file(&info_plist).is_ok()
            && executable::ensure_regular_file(&payload).is_ok())
    }

    #[cfg(windows)]
    pub(super) fn is_adoptable_windows_launcher(&self) -> Result<bool> {
        let Some(parent) = self.command_path.parent() else {
            return Ok(false);
        };
        if !lexists(parent)? || !lexists(&self.bin_dir())? {
            return Ok(false);
        }
        if !executable::same_directory_object(parent, &self.bin_dir())? {
            return Ok(false);
        }
        Ok(executable::ensure_regular_file(&self.command_path).is_ok())
    }

    fn activate_download_locked(
        &self,
        _lock: &InstallLock,
        metadata: ReleaseMetadata,
        archive: release::DownloadedArchive,
        version: Version,
    ) -> Result<ActivationResult> {
        let target = current_target()?;
        if archive.target != target {
            return Err(InstallError::Invalid(format!(
                "downloaded archive target {} differs from current target {target}",
                archive.target
            )));
        }
        if metadata.version != version {
            return Err(InstallError::Invalid(
                "downloaded metadata version differs from requested version".to_string(),
            ));
        }
        self.verify_metadata(&metadata, target)?;
        let install = self.read_install_state()?;
        if let Some(install) = &install {
            validate_install_state(install)?;
        }
        let from = self.read_pointer_unlocked()?;
        #[cfg(windows)]
        let retained_launcher = if install.is_none() {
            self.retained_launcher_ownership()?
        } else {
            None
        };
        #[cfg(not(windows))]
        let retained_launcher: Option<LauncherOwnership> = None;
        let managed = install.is_some() && from.is_some();
        if managed {
            let active = from.as_ref().expect("managed pointer is present");
            if version <= *active {
                if version == *active {
                    self.verify_final_version(
                        active,
                        install.as_ref().map(|s| s.installation_id.as_str()),
                    )?;
                    if fs::read(self.version_manifest_path(active))? != metadata.manifest_bytes
                        || fs::read(self.version_signature_path(active))?
                            != metadata.signature_bytes
                    {
                        return Err(InstallError::Invalid(
                            "existing final version has different signed metadata".to_string(),
                        ));
                    }
                    self.ensure_command_owned(Some(active), install.as_ref())?;
                    let mut changed =
                        self.complete_legacy_version(active, &metadata, &archive, target)?;
                    // Reinstalling the active version restores a bundle the user removed or
                    // replaced; the version directory still holds the verified copy.
                    if self.uses_bundle_activation() {
                        changed |= self.reconcile_bundle_to_version(active)?;
                    }
                    return Ok(ActivationResult {
                        version: active.clone(),
                        changed,
                    });
                }
                return Err(InstallError::Downgrade {
                    current: active.clone(),
                    requested: version.clone(),
                });
            }
        }

        self.ensure_private_layout()?;
        let installation_id = self.choose_installation_id(&version, install.as_ref())?;
        if from.is_some() || !lexists(&self.command_path)? {
            self.cleanup_staging()?;
        }
        #[cfg(windows)]
        if from.is_none() && install.is_none() {
            self.cleanup_staging()?;
        }
        self.ensure_command_owned(from.as_ref(), install.as_ref())?;
        let already_managed = install.is_some() || retained_launcher.is_some();

        let final_dir = self.version_dir(&version);
        let existing = lexists(&final_dir)?;
        let mut transaction = None;
        if existing {
            let _state = self.verify_final_version(&version, Some(&installation_id))?;
            if fs::read(self.version_manifest_path(&version))? != metadata.manifest_bytes
                || fs::read(self.version_signature_path(&version))? != metadata.signature_bytes
            {
                return Err(InstallError::Invalid(
                    "existing final version has different signed metadata".to_string(),
                ));
            }
            self.complete_legacy_version(&version, &metadata, &archive, target)?;
            if let Some(install) = &install {
                self.verify_installed_launcher(install)?;
            } else {
                #[cfg(windows)]
                {
                    let (launcher_size, launcher_sha256) =
                        if let Some(launcher) = retained_launcher.as_ref() {
                            (launcher.size, launcher.sha256.as_str())
                        } else {
                            let launcher = _state.launcher.as_ref().ok_or_else(|| {
                                InstallError::Invalid(
                                    "Windows version state lacks launcher metadata".into(),
                                )
                            })?;
                            (launcher.size, launcher.sha256.as_str())
                        };
                    executable::ensure_regular_file(&self.command_path)?;
                    // An adopted launcher belongs to another installer and may come from another
                    // release, so a retry after an interrupted adoption must not compare it.
                    if !(self.adopt_existing_command && self.is_adoptable_windows_launcher()?) {
                        verify_file_digest(
                            &self.command_path,
                            launcher_size,
                            launcher_sha256,
                            "installed launcher",
                        )?;
                    }
                }
            }
        } else {
            let tx = self.create_transaction()?;
            transaction = Some(tx.clone());
            self.write_downloaded_version(
                &tx,
                &metadata,
                &archive,
                &installation_id,
                target,
                already_managed,
            )?;
            self.fault(FaultPoint::PayloadWritten)?;
            self.verify_staged_version(&tx, &version, &installation_id)?;
            self.fault(FaultPoint::Verified)?;
            self.sync_staging_transaction(&tx)?;
            self.fault(FaultPoint::StagingSynced)?;

            if lexists(&final_dir)? {
                return Err(InstallError::Invalid(format!(
                    "retained version directory appeared during installation: {}",
                    final_dir.display()
                )));
            }
            executable::rename_new(&tx.version_dir, &final_dir)?;
            self.fault(FaultPoint::VersionRenamed)?;
        }

        self.ensure_command_parent()?;
        let prior_install = match (install, retained_launcher) {
            (Some(install), _) => Some(install),
            (None, Some(launcher)) => Some(InstallState {
                schema_version: STATE_SCHEMA_VERSION,
                active: None,
                previous: None,
                installation_id: installation_id.clone(),
                launcher: Some(launcher),
            }),
            (None, None) => None,
        };
        self.activate_pointer_and_state(
            from,
            version.clone(),
            installation_id,
            prior_install,
            transaction
                .as_ref()
                .map(|transaction| transaction.id.clone()),
            transaction.as_ref(),
        )?;
        Ok(ActivationResult {
            version,
            changed: true,
        })
    }

    fn activate_existing(&self, target: Version) -> Result<ActivationResult> {
        let lock = self.lock_for_mutation()?;
        let result = self.activate_existing_locked(&lock, target);
        drop(lock);
        result
    }

    fn activate_existing_locked(
        &self,
        _lock: &InstallLock,
        target: Version,
    ) -> Result<ActivationResult> {
        let install = self.read_install_state()?.ok_or(InstallError::Unmanaged)?;
        let from = self
            .read_pointer_unlocked()?
            .ok_or(InstallError::Unmanaged)?;
        if target >= from {
            return Err(InstallError::Invalid(
                "retained activation target must be older than active pointer".to_string(),
            ));
        }
        self.ensure_command_owned(Some(&from), Some(&install))?;
        self.verify_final_version(&target, Some(&install.installation_id))?;
        self.verify_installed_launcher(&install)?;
        self.fault(FaultPoint::Verified)?;
        self.ensure_command_parent()?;
        self.activate_pointer_and_state(
            Some(from),
            target,
            install.installation_id.clone(),
            Some(install),
            None,
            None,
        )
    }

    pub(super) fn activate_pointer_and_state(
        &self,
        from: Option<Version>,
        to: Version,
        installation_id: String,
        prior_install: Option<InstallState>,
        transaction_id: Option<String>,
        transaction: Option<&Transaction>,
    ) -> Result<ActivationResult> {
        if let Some(config) = self.app.self_test {
            self.run_self_test(&to, config)?;
        }
        self.fault(FaultPoint::SelfTested)?;
        let pending = PendingActivation {
            schema_version: STATE_SCHEMA_VERSION,
            from: from.clone(),
            to: to.clone(),
            transaction_id: transaction_id.unwrap_or(random_id("transaction")?),
        };
        self.write_pending(&pending)?;
        self.fault(FaultPoint::PendingWritten)?;
        self.switch_pointer(&to)?;
        self.fault(FaultPoint::PointerSwitched)?;

        let launcher = self.launcher_ownership_for(&to, prior_install.as_ref())?;
        let install = InstallState {
            schema_version: STATE_SCHEMA_VERSION,
            active: Some(to.clone()),
            previous: from,
            installation_id,
            launcher,
        };
        self.write_install_state(&install)?;
        self.fault(FaultPoint::InstallWritten)?;
        self.remove_pending()?;
        self.fault(FaultPoint::PendingRemoved)?;
        if let Some(transaction) = transaction {
            self.remove_transaction_after_rename(transaction)?;
        }
        self.sync_affected_parents()?;
        self.fault(FaultPoint::ParentsSynced)?;
        Ok(ActivationResult {
            version: to,
            changed: true,
        })
    }

    /// Run the configured probe against the staged payload for `version`.
    ///
    /// The expected output is derived from `version` - the release about to be activated - so the
    /// check is correct for updates, where the staged payload differs from the running binary.
    fn run_self_test(&self, version: &Version, config: crate::SelfTest) -> Result<()> {
        let started = Instant::now();
        // ETXTBSY is a race, not a verdict on the payload.  A `fork` in any thread of the host
        // process briefly inherits every open descriptor, so a payload we have only just finished
        // writing can be reported busy because an unrelated thread spawned a child in that window -
        // routine in a threaded application, which is exactly what this crate is embedded in.
        // Retry within the caller's timeout budget.
        //
        // Every other spawn failure is reported with its cause: the probe exists to diagnose a
        // payload that cannot run, and a bare "self-test failed" would hide precisely the
        // ENOENT/EACCES/loader errors it was added to surface.
        let mut child = loop {
            let mut command = Command::new(self.payload_path(version));
            command
                .args(config.args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            #[cfg(unix)]
            {
                use std::os::unix::process::CommandExt;
                // A separate process group lets timeout cleanup include descendants which inherited
                // the output pipes. The direct child remains the only process whose status matters.
                command.process_group(0);
            }
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                use windows_sys::Win32::System::Threading::CREATE_SUSPENDED;
                command.creation_flags(CREATE_SUSPENDED);
            }
            match command.spawn() {
                Ok(child) => break child,
                Err(error)
                    if error.kind() == io::ErrorKind::ExecutableFileBusy
                        && started.elapsed() + SELF_TEST_BUSY_RETRY_DELAY < config.timeout =>
                {
                    thread::sleep(SELF_TEST_BUSY_RETRY_DELAY);
                }
                Err(error) => {
                    return Err(InstallError::Invalid(format!(
                        "self-test could not run staged payload: {error}"
                    )));
                }
            }
        };
        let process_group = match SelfTestProcessGroup::attach(&child) {
            Ok(group) => group,
            Err(error) => {
                let child_id = child.id();
                let _ = child.kill();
                thread::spawn(move || {
                    let _ = child.wait();
                });
                return Err(InstallError::Invalid(format!(
                    "self-test process containment failed for child {child_id}: {error}"
                )));
            }
        };
        if let Err(error) = resume_self_test(&child) {
            let child_id = child.id();
            terminate_self_test(child, child_id, &process_group);
            return Err(InstallError::Invalid(format!(
                "could not resume contained self-test child {child_id}: {error}"
            )));
        }
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| InstallError::Invalid("self-test failed".into()))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| InstallError::Invalid("self-test failed".into()))?;
        let child_id = child.id();
        let output_size = Arc::new(AtomicUsize::new(0));
        let (sender, receiver) = mpsc::sync_channel(16);
        spawn_self_test_reader(stdout, 0, Arc::clone(&output_size), sender.clone());
        spawn_self_test_reader(stderr, 1, output_size, sender);

        // `started` is deliberately not reset: `config.timeout` bounds the whole probe, spawn
        // retries included, so a payload that is busy for the full budget cannot also get a fresh
        // budget to run in.
        let mut status = None;
        let mut readers_done = 0;
        let mut output = [Vec::new(), Vec::new()];
        while status.is_none() || readers_done < 2 {
            if status.is_none() {
                status = match child.try_wait() {
                    Ok(status) => status,
                    Err(error) => {
                        terminate_self_test(child, child_id, &process_group);
                        return Err(InstallError::Invalid(format!(
                            "self-test status check failed: {error}"
                        )));
                    }
                };
            }
            if started.elapsed() >= config.timeout {
                terminate_self_test(child, child_id, &process_group);
                return Err(InstallError::Invalid("self-test timed out".into()));
            }
            let wait = config
                .timeout
                .saturating_sub(started.elapsed())
                .min(SELF_TEST_POLL_INTERVAL);
            match receiver.recv_timeout(wait) {
                Ok(SelfTestOutput::Data(stream, bytes)) => output[stream].extend(bytes),
                Ok(SelfTestOutput::Done(Ok(()))) => readers_done += 1,
                Ok(SelfTestOutput::Done(Err(error))) => {
                    terminate_self_test(child, child_id, &process_group);
                    return Err(InstallError::Invalid(format!(
                        "self-test output read failed: {error}"
                    )));
                }
                Ok(SelfTestOutput::LimitExceeded) => {
                    terminate_self_test(child, child_id, &process_group);
                    return Err(InstallError::Invalid(format!(
                        "self-test output exceeds {SELF_TEST_OUTPUT_LIMIT} bytes"
                    )));
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) if readers_done == 2 => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    terminate_self_test(child, child_id, &process_group);
                    return Err(InstallError::Invalid(
                        "self-test output readers stopped unexpectedly".into(),
                    ));
                }
            }
        }
        let status = status.ok_or_else(|| InstallError::Invalid("self-test failed".into()))?;
        if !status.success() {
            return Err(InstallError::Invalid("self-test failed".into()));
        }
        let [mut combined, stderr] = output;
        combined.extend(stderr);
        if !String::from_utf8_lossy(&combined).contains(&version.to_string()) {
            return Err(InstallError::Invalid("self-test output mismatch".into()));
        }
        Ok(())
    }

    fn switch_pointer(&self, version: &Version) -> Result<()> {
        let payload = self.payload_path(version);
        executable::ensure_regular_file(&payload)?;
        if self.uses_bundle_activation() {
            self.swap_bundle_into_command_path(version)?;
            executable::atomic_replace_file(&self.active_path(), version.to_string().as_bytes())?;
            return Ok(());
        }
        #[cfg(unix)]
        {
            executable::atomic_switch_symlink(&self.command_path, &payload)?;
        }
        #[cfg(windows)]
        {
            executable::atomic_replace_file(&self.active_path(), version.to_string().as_bytes())?;
        }
        Ok(())
    }

    pub(super) fn swap_bundle_into_command_path(&self, version: &Version) -> Result<()> {
        let source_bundle = self.bundle_dir(version).ok_or_else(|| {
            InstallError::Invalid("bundle activation requires a configured macOS bundle".into())
        })?;
        let parent = self.command_path.parent().ok_or_else(|| {
            InstallError::Invalid(format!(
                "managed bundle has no parent directory: {}",
                self.command_path.display()
            ))
        })?;
        let bundle_name = self
            .command_path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| InstallError::Invalid("managed bundle path has no filename".into()))?;
        let staged = parent.join(format!(".{bundle_name}.relswap-{}", random_id("bundle")?));
        let copy_result = executable::copy_dir_tree(&source_bundle, &staged);
        if let Err(error) = copy_result {
            let _ = fs::remove_dir_all(&staged);
            return Err(error.into());
        }
        let swap_result = if lexists(&self.command_path)? {
            executable::atomic_swap_dir(&staged, &self.command_path)
        } else {
            executable::rename_new(&staged, &self.command_path)
        };
        if let Err(error) = swap_result {
            let _ = fs::remove_dir_all(&staged);
            return Err(error.into());
        }
        // If we swapped with a prior bundle, `staged` now holds the replaced bundle. Removing it is
        // best-effort: on macOS, a running copy of the old app keeps its open binaries mapped in
        // memory while its directory is unlinked.
        if lexists(&staged)? {
            let _ = fs::remove_dir_all(&staged);
        }
        executable::sync_dir(parent)?;
        Ok(())
    }

    fn create_transaction(&self) -> Result<Transaction> {
        self.ensure_private_layout()?;
        let transaction_id = random_id("transaction")?;
        let transaction_dir = self.staging_dir().join(&transaction_id);
        fs_security::ensure_private_dir(&transaction_dir)?;
        let version_dir = transaction_dir.join("version");
        fs_security::ensure_private_dir(&version_dir)?;
        self.fault(FaultPoint::StagingCreated)?;
        Ok(Transaction {
            id: transaction_id,
            dir: transaction_dir,
            version_dir,
        })
    }

    fn write_downloaded_version(
        &self,
        transaction: &Transaction,
        metadata: &ReleaseMetadata,
        archive: &release::DownloadedArchive,
        installation_id: &str,
        target: ReleaseTarget,
        already_managed: bool,
    ) -> Result<()> {
        #[cfg(not(windows))]
        let _ = already_managed;
        let selected = self.verify_metadata(metadata, target)?;
        let archive_path = transaction.dir.join(&selected.asset.archive);
        executable::create_new_file(&archive_path, &archive.bytes, Some(0o600))?;
        let extracted = release::extract_archive_file(
            self.app,
            &archive_path,
            selected.asset,
            &transaction.version_dir,
        )?;
        if !extracted.companions.is_empty() {
            executable::rename_new(
                &archive_path,
                &transaction.version_dir.join(COMPANION_ARCHIVE),
            )?;
        } else if target.macos_bundle(self.app).is_some() {
            executable::rename_new(&archive_path, &transaction.version_dir.join(BUNDLE_ARCHIVE))?;
        }
        executable::atomic_replace_file_with_mode(
            &transaction.version_dir.join(MANIFEST_FILE),
            &metadata.manifest_bytes,
            Some(0o600),
        )?;
        executable::atomic_replace_file_with_mode(
            &transaction.version_dir.join(SIGNATURE_FILE),
            &metadata.signature_bytes,
            Some(0o600),
        )?;
        let payload = transaction.version_dir.join(self.payload_relative_path());
        executable::set_executable(&payload)?;
        let state = VersionState {
            schema_version: STATE_SCHEMA_VERSION,
            version: metadata.version.clone(),
            target,
            binary_sha256: selected.asset.payload.sha256.clone(),
            size: selected.asset.payload.size,
            installation_id: installation_id.to_string(),
            launcher: selected.launcher().map(launcher_metadata),
        };
        self.write_version_state(&transaction.version_dir, &state)?;

        #[cfg(windows)]
        {
            let launcher = selected.launcher().ok_or_else(|| {
                InstallError::Invalid("Windows release is missing signed launcher metadata".into())
            })?;
            if launcher.protocol != 1 {
                return Err(InstallError::Invalid(
                    "managed Windows installations require launcher protocol 1".into(),
                ));
            }
            let launcher_name = self.app.launcher_name().ok_or_else(|| {
                InstallError::Invalid(
                    "managed Windows installations require a configured launcher name".into(),
                )
            })?;
            let staged_launcher = transaction.version_dir.join(launcher_name);
            executable::ensure_regular_file(&staged_launcher)?;
            verify_file_digest(
                &staged_launcher,
                launcher.size,
                &launcher.sha256,
                "launcher",
            )?;
            if !lexists(&self.command_path)? {
                if already_managed {
                    return Err(InstallError::Invalid(
                        "managed Windows launcher is missing and cannot be recreated by an update"
                            .into(),
                    ));
                }
                self.ensure_command_parent()?;
                executable::atomic_replace_file_with_mode(
                    &transaction.dir.join(LAUNCHER_CREATED_MARKER),
                    launcher.sha256.as_bytes(),
                    Some(0o600),
                )?;
                executable::create_new_file(
                    &self.command_path,
                    &fs::read(&staged_launcher)?,
                    None,
                )?;
            } else if !already_managed {
                if !(self.adopt_existing_command && self.is_adoptable_windows_launcher()?) {
                    return Err(InstallError::Invalid(
                        "existing Windows launcher requires a proven managed owner".into(),
                    ));
                }
            } else if let Some(install) = self.read_install_state()? {
                self.verify_installed_launcher(&install)?;
            } else if !(self.prove_retained_launcher_ownership()?
                || (self.adopt_existing_command && self.is_adoptable_windows_launcher()?))
            {
                return Err(InstallError::Invalid(
                    "existing Windows launcher ownership could not be re-established".into(),
                ));
            }
            fs::remove_file(staged_launcher)?;
        }
        Ok(())
    }

    fn verify_metadata<'a>(
        &self,
        metadata: &'a ReleaseMetadata,
        target: ReleaseTarget,
    ) -> Result<release::SelectedAsset<'a>> {
        if metadata.version != metadata.manifest.version {
            return Err(InstallError::Invalid(
                "release metadata version does not match its manifest".to_string(),
            ));
        }
        if metadata.manifest.version.to_string() != metadata.version.to_string() {
            return Err(InstallError::Invalid(
                "release metadata version is not canonical".to_string(),
            ));
        }
        let verified = match &self.trusted_keys {
            Some(keys) => release::verify_manifest_with_keys(
                &metadata.manifest_bytes,
                &metadata.signature_bytes,
                keys,
            )?,
            None => release::verify_manifest(
                self.app,
                &metadata.manifest_bytes,
                &metadata.signature_bytes,
            )?,
        };
        if verified.key_id != metadata.verified_signature.key_id {
            return Err(InstallError::Invalid(
                "release signature result differs from downloaded metadata".into(),
            ));
        }
        let parsed = release::ReleaseManifest::from_bytes(self.app, &metadata.manifest_bytes)?;
        parsed.ensure_not_expired(chrono::Utc::now())?;
        if parsed != metadata.manifest {
            return Err(InstallError::Invalid(
                "downloaded release metadata changed after verification".into(),
            ));
        }
        Ok(metadata.manifest.asset_for(self.app, target)?)
    }

    fn verify_staged_version(
        &self,
        transaction: &Transaction,
        version: &Version,
        installation_id: &str,
    ) -> Result<VersionState> {
        let state =
            self.verify_version_dir_inner(&transaction.version_dir, Some(installation_id))?;
        if &state.version != version {
            return Err(InstallError::Invalid(
                "staged version state differs from transaction version".to_string(),
            ));
        }
        Ok(state)
    }

    pub(super) fn verify_final_version(
        &self,
        version: &Version,
        installation_id: Option<&str>,
    ) -> Result<VersionState> {
        let state = self.verify_version_dir_inner(&self.version_dir(version), installation_id)?;
        if state.version != *version {
            return Err(InstallError::Invalid(
                "version.json does not match its immutable directory name".into(),
            ));
        }
        Ok(state)
    }

    fn verify_version_dir_inner(
        &self,
        dir: &Path,
        installation_id: Option<&str>,
    ) -> Result<VersionState> {
        fs_security::ensure_private_dir(dir)?;
        let state = super::journal::read_json::<VersionState>(&dir.join(VERSION_FILE))?
            .ok_or_else(|| InstallError::Invalid("version.json is missing".into()))?;
        validate_version_state(self.app, &state)?;
        if let Some(expected) = installation_id
            && state.installation_id != expected
        {
            return Err(InstallError::Invalid(
                "version installation id differs from managed installation".into(),
            ));
        }
        let target = current_target()?;
        if state.target != target {
            return Err(InstallError::Invalid(
                "version target differs from current host target".into(),
            ));
        }
        let manifest_bytes =
            read_regular_limited(&dir.join(MANIFEST_FILE), release::MAX_METADATA_SIZE)?;
        let signature_bytes =
            read_regular_limited(&dir.join(SIGNATURE_FILE), release::MAX_METADATA_SIZE)?;
        let verified = match &self.trusted_keys {
            Some(keys) => {
                release::verify_manifest_with_keys(&manifest_bytes, &signature_bytes, keys)?
            }
            None => release::verify_manifest(self.app, &manifest_bytes, &signature_bytes)?,
        };
        let manifest = release::ReleaseManifest::from_bytes(self.app, &manifest_bytes)?;
        if manifest.version != state.version {
            return Err(InstallError::Invalid(
                "version state does not match signed release version".into(),
            ));
        }
        let selected = manifest.asset_for(self.app, target)?;
        if selected.asset.payload.path != target.payload_path(self.app, &state.version) {
            return Err(InstallError::Invalid(
                "signed payload path is not canonical".into(),
            ));
        }
        if verified.key_id.is_empty() {
            return Err(InstallError::Invalid(
                "release signature key id is empty".into(),
            ));
        }
        if state.binary_sha256 != selected.asset.payload.sha256
            || state.size != selected.asset.payload.size
        {
            return Err(InstallError::Invalid(
                "version state payload digest does not match signed manifest".into(),
            ));
        }
        let payload = dir.join(self.payload_relative_path());
        executable::ensure_regular_file(&payload)?;
        verify_file_digest(&payload, state.size, &state.binary_sha256, "payload")?;
        if let Some(bundle) = target.macos_bundle(self.app) {
            // The manifest signs only the main executable and the archive. The retained archive
            // vouches for everything else in the bundle.
            let archive = read_regular_limited(
                &dir.join(BUNDLE_ARCHIVE),
                release::MAX_ARCHIVE_SIZE as usize,
            )?;
            let signed = release::inspect_archive(self.app, &archive, selected.asset)?;
            if BundleContents::read(&dir.join(bundle))?
                != BundleContents::from_archive(&signed.bundle_files)
            {
                return Err(InstallError::Invalid(
                    "retained macOS app bundle differs from its signed archive".into(),
                ));
            }
        }
        if target.is_windows() {
            let launcher = selected.launcher().ok_or_else(|| {
                InstallError::Invalid("Windows release is missing launcher metadata".into())
            })?;
            super::journal::validate_signed_launcher(self.app, launcher)?;
            if state.launcher.as_ref() != Some(&launcher_metadata(launcher)) {
                return Err(InstallError::Invalid(
                    "version state launcher metadata does not match signed manifest".into(),
                ));
            }
        } else if state.launcher.is_some() || selected.launcher().is_some() {
            return Err(InstallError::Invalid(
                "Unix version contains Windows launcher metadata".into(),
            ));
        }
        let companions = self.verify_version_companions(dir, target, selected.asset)?;
        validate_exact_version_members(
            self.app,
            dir,
            target,
            target.macos_bundle(self.app),
            &companions,
        )?;
        Ok(state)
    }

    /// Older installers only staged the executable. Reinstalling the same signed release
    /// can complete that immutable directory without replacing an executable in use.
    fn complete_legacy_version(
        &self,
        version: &Version,
        metadata: &ReleaseMetadata,
        archive: &release::DownloadedArchive,
        target: ReleaseTarget,
    ) -> Result<bool> {
        let dir = self.version_dir(version);
        let proof = dir.join(COMPANION_ARCHIVE);
        if !target.is_windows() || self.app.windows_companions.is_empty() || lexists(&proof)? {
            return Ok(false);
        }
        let selected = self.verify_metadata(metadata, target)?;
        let extracted = release::inspect_archive(self.app, &archive.bytes, selected.asset)?;
        if extracted.companions.is_empty() {
            return Ok(false);
        }
        // Commit the authenticated source first. Recovery can finish a partial copy after a crash.
        self.add_version_file(&proof, &archive.bytes)?;
        self.verify_version_companions(&dir, target, selected.asset)?;
        Ok(true)
    }

    fn verify_version_companions(
        &self,
        dir: &Path,
        target: ReleaseTarget,
        asset: &release::ReleaseAsset,
    ) -> Result<Vec<release::VerifiedMember>> {
        let proof = dir.join(COMPANION_ARCHIVE);
        if !target.is_windows() || self.app.windows_companions.is_empty() || !lexists(&proof)? {
            return Ok(Vec::new());
        }
        let bytes = read_regular_limited(&proof, release::MAX_ARCHIVE_SIZE as usize)?;
        let mut companions = release::inspect_archive(self.app, &bytes, asset)?.companions;
        if companions.is_empty() {
            return Err(InstallError::Invalid(
                "companion archive has no companions".into(),
            ));
        }
        // Applications can declare runtime dependencies before their loaders. Keep that order
        // when finishing an interrupted install or reinstall.
        companions.sort_by_key(|member| {
            self.app
                .windows_companions
                .iter()
                .position(|name| *name == member.basename())
        });
        for member in &companions {
            let path = dir.join(member.basename());
            if !lexists(&path)? {
                self.add_version_file(&path, &member.data)?;
            }
            verify_file_digest(
                &path,
                member.data.len() as u64,
                &release::sha256_bytes(&member.data),
                member.basename(),
            )?;
        }
        Ok(companions)
    }

    fn add_version_file(&self, path: &Path, bytes: &[u8]) -> Result<()> {
        let staging = self.staging_dir().join(random_id("companion")?);
        fs_security::ensure_private_dir(&staging)?;
        let file = staging.join("member");
        let result = (|| {
            executable::create_new_file(&file, bytes, Some(0o600))?;
            if let Err(error) = executable::rename_new(&file, path)
                && error.kind() != io::ErrorKind::AlreadyExists
            {
                return Err(error);
            }
            if let Some(parent) = path.parent() {
                executable::sync_dir(parent)?;
            }
            Ok(())
        })();
        let cleanup = fs::remove_dir_all(staging);
        result.and(cleanup)?;
        Ok(())
    }

    fn sync_staging_transaction(&self, transaction: &Transaction) -> Result<()> {
        sync_regular_files(&transaction.version_dir)?;
        sync_regular_files(&transaction.dir)?;
        executable::sync_dir(&self.staging_dir())?;
        Ok(())
    }

    fn remove_transaction_after_rename(&self, transaction: &Transaction) -> Result<()> {
        if lexists(&transaction.dir)? {
            fs::remove_dir_all(&transaction.dir)?;
            executable::sync_dir(&self.staging_dir())?;
        }
        Ok(())
    }

    fn require_managed_current(&self) -> Result<Version> {
        let current = self
            .read_pointer_unlocked()?
            .ok_or(InstallError::Unmanaged)?;
        let install = self.read_install_state()?.ok_or(InstallError::Unmanaged)?;
        validate_install_state(&install)?;
        if install.active.as_ref() != Some(&current) {
            return Err(InstallError::Invalid(
                "managed install metadata does not describe the authoritative pointer".into(),
            ));
        }
        self.verify_final_version(&current, Some(&install.installation_id))?;
        self.ensure_command_owned(Some(&current), Some(&install))?;
        Ok(current)
    }

    fn choose_installation_id(
        &self,
        version: &Version,
        install: Option<&InstallState>,
    ) -> Result<String> {
        if let Some(install) = install {
            validate_install_state(install)?;
            return Ok(install.installation_id.clone());
        }
        let final_dir = self.version_dir(version);
        if lexists(&final_dir)? {
            return Ok(self.verify_final_version(version, None)?.installation_id);
        }
        if lexists(&self.versions_dir())? {
            let mut existing_id = None;
            for entry in fs::read_dir(self.versions_dir())? {
                let path = entry?.path();
                let metadata = fs::symlink_metadata(&path)?;
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    return Err(InstallError::Invalid(
                        "versions contains a non-directory entry".into(),
                    ));
                }
                let name = path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .ok_or_else(|| {
                        InstallError::Invalid("version directory is not UTF-8".into())
                    })?;
                let retained = parse_canonical_version(name)?;
                let state = self.verify_final_version(&retained, None)?;
                if let Some(existing) = &existing_id {
                    if existing != &state.installation_id {
                        return Err(InstallError::Invalid(
                            "retained versions belong to different installations".into(),
                        ));
                    }
                } else {
                    existing_id = Some(state.installation_id);
                }
            }
            if let Some(existing_id) = existing_id {
                return Ok(existing_id);
            }
        }
        random_id("installation")
    }

    pub(super) fn ensure_command_owned(
        &self,
        active: Option<&Version>,
        install: Option<&InstallState>,
    ) -> Result<()> {
        let exists = lexists(&self.command_path)?;
        if !exists {
            #[cfg(windows)]
            if active.is_some() && install.is_some() {
                return Err(InstallError::Invalid(
                    "managed Windows launcher is missing and cannot be recreated by an update"
                        .into(),
                ));
            }
            return Ok(());
        }
        let Some(active) = active else {
            if self.can_adopt_existing_command()? {
                return Ok(());
            }
            return Err(InstallError::Invalid(format!(
                "refusing to replace existing unmanaged command {}",
                self.command_path.display()
            )));
        };
        let Some(install) = install else {
            return Err(InstallError::Invalid(
                "existing command has no installation ownership record".into(),
            ));
        };
        if install.active.as_ref() != Some(active) {
            return Err(InstallError::Invalid(
                "existing command ownership does not match the active pointer".into(),
            ));
        }
        let version_state = self.verify_final_version(active, Some(&install.installation_id))?;
        if self.uses_bundle_activation() {
            let metadata = fs::symlink_metadata(&self.command_path)?;
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(InstallError::Invalid(
                    "managed macOS bundle path is not a real directory".into(),
                ));
            }
            let payload = self
                .command_path
                .join("Contents")
                .join("MacOS")
                .join(self.app.host_payload_name());
            executable::ensure_regular_file(&payload)?;
            let _ = version_state;
            return Ok(());
        }
        #[cfg(unix)]
        {
            let Some(pointer) = executable::read_symlink(&self.command_path)? else {
                return Err(InstallError::Invalid(
                    "managed Unix command is missing its symlink".into(),
                ));
            };
            if !pointer.is_absolute() || !same_path(&pointer, &self.payload_path(active)) {
                return Err(InstallError::Invalid(
                    "existing command symlink is not owned by this installation".into(),
                ));
            }
            let _ = version_state;
        }
        #[cfg(windows)]
        {
            self.verify_installed_launcher(install)?;
            let _ = version_state;
        }
        Ok(())
    }

    pub(super) fn launcher_ownership_for(
        &self,
        version: &Version,
        prior: Option<&InstallState>,
    ) -> Result<Option<LauncherOwnership>> {
        #[cfg(unix)]
        {
            let _ = (version, prior);
            Ok(None)
        }
        #[cfg(windows)]
        {
            if let Some(prior) = prior {
                if self.verify_installed_launcher(prior).is_ok() {
                    return Ok(prior.launcher.clone());
                }
                if !self.adopt_existing_command || !self.is_adoptable_windows_launcher()? {
                    self.verify_installed_launcher(prior)?;
                }
            }
            if self.adopt_existing_command && self.is_adoptable_windows_launcher()? {
                let metadata = fs::symlink_metadata(&self.command_path)?;
                let ownership = LauncherOwnership {
                    owned: true,
                    path: self.command_path.to_string_lossy().into_owned(),
                    sha256: release::sha256_file(&self.command_path)?,
                    size: metadata.len(),
                    protocol: 1,
                };
                self.verify_installed_launcher_record(&ownership)?;
                return Ok(Some(ownership));
            }
            let state = self.verify_final_version(version, None)?;
            let launcher = state.launcher.ok_or_else(|| {
                InstallError::Invalid("Windows version has no signed launcher metadata".into())
            })?;
            let ownership = LauncherOwnership {
                owned: true,
                path: self.command_path.to_string_lossy().into_owned(),
                sha256: launcher.sha256,
                size: launcher.size,
                protocol: launcher.protocol,
            };
            self.verify_installed_launcher_record(&ownership)?;
            Ok(Some(ownership))
        }
    }

    pub(super) fn verify_installed_launcher(&self, install: &InstallState) -> Result<()> {
        #[cfg(unix)]
        {
            let _ = install;
            Ok(())
        }
        #[cfg(windows)]
        {
            let launcher = install.launcher.as_ref().ok_or_else(|| {
                InstallError::Invalid(
                    "managed Windows installation lacks launcher ownership".into(),
                )
            })?;
            match self.verify_installed_launcher_record(launcher) {
                Ok(()) => Ok(()),
                Err(_)
                    if self.adopt_existing_command && self.is_adoptable_windows_launcher()? =>
                {
                    Ok(())
                }
                Err(error) => Err(error),
            }
        }
    }

    #[cfg(windows)]
    pub(super) fn verify_installed_launcher_record(
        &self,
        launcher: &LauncherOwnership,
    ) -> Result<()> {
        if !launcher.owned || launcher.protocol != 1 {
            return Err(InstallError::Invalid(
                "Windows launcher ownership/protocol metadata is invalid".into(),
            ));
        }
        if !executable::same_regular_file_object(Path::new(&launcher.path), &self.command_path)? {
            return Err(InstallError::Invalid(
                "Windows launcher ownership path identifies a different file".into(),
            ));
        }
        executable::ensure_regular_file(&self.command_path)?;
        verify_file_digest(
            &self.command_path,
            launcher.size,
            &launcher.sha256,
            "installed launcher",
        )
    }
}

/// An immutable version directory contains exactly the signed payload, its signed metadata, and
/// the local version state.
fn validate_exact_version_members(
    app: &App,
    dir: &Path,
    target: ReleaseTarget,
    macos_bundle: Option<&str>,
    companions: &[release::VerifiedMember],
) -> Result<()> {
    let payload_unix = app.payload_name(false);
    let payload_windows = app.payload_name(true);
    let metadata_members = [MANIFEST_FILE, SIGNATURE_FILE, VERSION_FILE];
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| InstallError::Invalid("version member is not UTF-8".into()))?;
        let allowed = if let Some(bundle) = macos_bundle {
            name == bundle || name == BUNDLE_ARCHIVE || metadata_members.contains(&name)
        } else if target.is_windows() {
            name == payload_windows
                || metadata_members.contains(&name)
                || (!companions.is_empty()
                    && (name == COMPANION_ARCHIVE
                        || companions.iter().any(|member| member.basename() == name)))
        } else {
            name == payload_unix || metadata_members.contains(&name)
        };
        if !allowed {
            return Err(InstallError::Invalid(format!(
                "unexpected immutable version member: {name}"
            )));
        }
    }
    let payload = if let Some(bundle) = macos_bundle {
        bundle
    } else if target.is_windows() {
        payload_windows.as_str()
    } else {
        payload_unix.as_str()
    };
    for name in [payload, MANIFEST_FILE, SIGNATURE_FILE, VERSION_FILE] {
        if !lexists(&dir.join(name))? {
            return Err(InstallError::Invalid(format!(
                "missing immutable version member: {name}"
            )));
        }
    }
    Ok(())
}

/// Every file of an `.app` bundle by relative path, with its digest and whether it is executable.
#[derive(Debug, Eq, PartialEq)]
pub(super) struct BundleContents(BTreeMap<String, (String, bool)>);

impl BundleContents {
    fn from_archive(files: &[release::BundleFile]) -> Self {
        Self(
            files
                .iter()
                .map(|file| {
                    (
                        file.relative_path.clone(),
                        (release::sha256_bytes(&file.data), file.mode & 0o111 != 0),
                    )
                })
                .collect(),
        )
    }

    /// Read a bundle from disk, refusing links and special files.
    pub(super) fn read(bundle: &Path) -> Result<Self> {
        let mut contents = BTreeMap::new();
        Self::read_dir(bundle, "", &mut contents)?;
        Ok(Self(contents))
    }

    fn read_dir(
        dir: &Path,
        prefix: &str,
        contents: &mut BTreeMap<String, (String, bool)>,
    ) -> Result<()> {
        let metadata = fs::symlink_metadata(dir)?;
        if !metadata.is_dir() || executable::is_reparse_point(dir)? {
            return Err(InstallError::Invalid(format!(
                "macOS app bundle path is not a real directory: {}",
                dir.display()
            )));
        }
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_str().ok_or_else(|| {
                InstallError::Invalid("macOS app bundle member is not UTF-8".into())
            })?;
            let path = entry.path();
            let relative = format!("{prefix}{name}");
            if fs::symlink_metadata(&path)?.is_dir() {
                Self::read_dir(&path, &format!("{relative}/"), contents)?;
                continue;
            }
            let mut file = executable::open_regular_file_secure(&path)?;
            #[cfg(unix)]
            let executable = {
                use std::os::unix::fs::PermissionsExt;
                file.metadata()?.permissions().mode() & 0o111 != 0
            };
            #[cfg(not(unix))]
            let executable = false;
            contents.insert(relative, (release::sha256_reader(&mut file)?, executable));
        }
        Ok(())
    }
}

/// Whether a rename failed only because another process is using the path or something inside it.
///
/// Windows reports a running executable or an open file as access denied, but a handle on the
/// directory itself as a sharing violation, which Rust has no `ErrorKind` for.
fn in_use(error: &io::Error) -> bool {
    const ERROR_SHARING_VIOLATION: i32 = 32;
    const ERROR_LOCK_VIOLATION: i32 = 33;
    matches!(
        error.kind(),
        io::ErrorKind::PermissionDenied | io::ErrorKind::ExecutableFileBusy
    ) || (cfg!(windows)
        && matches!(
            error.raw_os_error(),
            Some(ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)
        ))
}

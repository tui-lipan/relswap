//! Crash recovery, journal reconciliation, and staging cleanup.

use super::activation::BundleContents;
#[cfg(windows)]
use super::journal::read_json;
use super::journal::validate_install_state;
use super::journal::validate_pending;
use super::*;

impl<D: Downloader> Installation<D> {
    /// Recover an interrupted activation if the installation root already exists.  An absent root
    /// is the normal unmanaged state and returns `false` without creating any files.
    pub fn recover_if_managed(&self) -> Result<bool> {
        self.validate_configuration()?;
        if !lexists(&self.root)? {
            return Ok(false);
        }
        let has_install = lexists(&self.install_state_path())?;
        let has_pending = lexists(&self.pending_path())?;
        let has_pointer = self.pointer_path_exists()?;
        #[cfg(windows)]
        let has_staging_recovery = self.staging_has_launcher_marker()?;
        #[cfg(not(windows))]
        let has_staging_recovery = false;
        if !has_install && !has_pending && !has_pointer && !has_staging_recovery {
            return Ok(false);
        }
        // Only after the root is known to hold managed state. A directory can exist at this path
        // without this engine having created it - on Windows `%LOCALAPPDATA%\<app>` is an ordinary
        // place for anything to put a folder, and one created by any other means carries the
        // parent's inheritable ACEs rather than a protected `D:P` DACL. Enforcing privacy before
        // establishing ownership turned such a folder into a hard failure for *every* command,
        // including the install that would have created the real layout - and the check the caller
        // is refused by is one about state the caller does not have.
        fs_security::ensure_private_dir(&self.root)?;
        #[cfg(unix)]
        if !self.uses_active_file_pointer() && has_pointer && !has_install && !has_pending {
            // A command symlink is also a perfectly ordinary unmanaged user command.  Only a
            // canonical pointer into this private root is installation evidence; an unrelated
            // symlink must remain untouched and must not make an unmanaged check fail.
            if self.read_pointer_unlocked().is_err() {
                return Ok(false);
            }
        }
        let _lock = self.lock_existing()?;
        self.recover_locked()
    }

    /// Recover an interrupted activation, returning whether managed state was found.
    pub fn recover(&self) -> Result<bool> {
        self.recover_if_managed()
    }

    fn recover_locked(&self) -> Result<bool> {
        self.ensure_private_layout()?;
        let pending = self.read_pending()?;
        let install = self.read_install_state()?;
        if let Some(install) = &install {
            validate_install_state(install)?;
        }
        let mut pointer = self.read_pointer_unlocked()?;
        if let Some(pending) = pending {
            validate_pending(&pending)?;
            // A first bundle install that stopped after placing the bundle but before writing
            // `active` has no earlier version to return to. Finish it: dropping the journal would
            // leave a bundle nothing owns, which a later install has to refuse to replace.
            if self.uses_bundle_activation()
                && pointer.is_none()
                && pending.from.is_none()
                && self
                    .verify_final_version(&pending.to, None)
                    .is_ok_and(|_| self.installed_bundle_matches(&pending.to))
            {
                self.sync_affected_parents()?;
                executable::atomic_replace_file(
                    &self.active_path(),
                    pending.to.to_string().as_bytes(),
                )?;
                pointer = Some(pending.to.clone());
            }
            match pointer {
                Some(pointer) if pointer == pending.to => {
                    let state = self.verify_final_version(
                        &pending.to,
                        install.as_ref().map(|state| state.installation_id.as_str()),
                    )?;
                    if let Some(install) = &install {
                        if install.installation_id != state.installation_id {
                            return Err(InstallError::Invalid(
                                "pending target installation id differs from install.json"
                                    .to_string(),
                            ));
                        }
                        self.verify_installed_launcher(install)?;
                    }
                    let launcher = self.launcher_ownership_for(&pending.to, install.as_ref())?;
                    let repaired = InstallState {
                        schema_version: STATE_SCHEMA_VERSION,
                        active: Some(pending.to.clone()),
                        previous: pending.from.clone(),
                        installation_id: state.installation_id,
                        launcher,
                    };
                    self.write_install_state(&repaired)?;
                    self.fault(FaultPoint::InstallWritten)?;
                    self.remove_pending()?;
                    self.fault(FaultPoint::PendingRemoved)?;
                    self.sync_affected_parents()?;
                    self.fault(FaultPoint::ParentsSynced)?;
                    self.cleanup_staging()?;
                    return Ok(true);
                }
                Some(pointer) if Some(pointer.clone()) == pending.from => {
                    // For macOS bundle activation, a crash between swapping the `.app` directory
                    // and writing `active` leaves `active` pointing at `from` while `command_path`
                    // already holds `to`. Reconcile `command_path` back to `from` before clearing
                    // the journal so the bundle and authoritative pointer always agree.
                    if self.uses_bundle_activation() {
                        let _ = self.reconcile_bundle_to_version(&pointer)?;
                    }
                    self.remove_pending()?;
                    self.fault(FaultPoint::PendingRemoved)?;
                    self.sync_affected_parents()?;
                    self.fault(FaultPoint::ParentsSynced)?;
                    self.cleanup_staging()?;
                    return Ok(install.is_some());
                }
                Some(pointer) => {
                    return Err(InstallError::Invalid(format!(
                        "pending activation pointer is neither from nor to: {pointer}"
                    )));
                }
                None if pending.from.is_none() => {
                    self.remove_pending()?;
                    self.fault(FaultPoint::PendingRemoved)?;
                    self.sync_affected_parents()?;
                    self.fault(FaultPoint::ParentsSynced)?;
                    self.cleanup_staging()?;
                    return Ok(install.is_some());
                }
                None => {
                    return Err(InstallError::Invalid(
                        "pending activation lost its prior pointer".to_string(),
                    ));
                }
            }
        }

        let Some(pointer) = pointer else {
            if install.as_ref().is_some_and(|state| state.active.is_some()) {
                return Err(InstallError::Invalid(
                    "install.json claims an active version but the authoritative pointer is missing"
                    .to_string(),
                ));
            }
            #[cfg(windows)]
            if self.staging_has_launcher_marker()? {
                self.cleanup_staging()?;
            }
            return Ok(false);
        };
        // The pointer is authoritative during reconciliation.  In particular, do not reject a
        // valid pointer merely because a descriptive installation id is stale; regenerate the
        // descriptive document from the pointer below.
        let state = self.verify_final_version(&pointer, None)?;
        let metadata_matches = install.as_ref().is_some_and(|install| {
            state.schema_version == STATE_SCHEMA_VERSION
                && install.active.as_ref() == Some(&pointer)
                && install.installation_id == state.installation_id
        });
        let needs_repair = match &install {
            Some(install) => {
                install.schema_version != STATE_SCHEMA_VERSION
                    || install.active.as_ref() != Some(&pointer)
                    || install.installation_id != state.installation_id
                    || self.launcher_state_disagrees(install, state.launcher.as_ref())
            }
            None => true,
        } || !metadata_matches;
        if needs_repair {
            let previous = install
                .as_ref()
                .and_then(|state| state.previous.clone())
                .filter(|previous| previous != &pointer)
                .filter(|previous| {
                    self.verify_final_version(previous, Some(&state.installation_id))
                        .is_ok()
                });
            let launcher = self.launcher_ownership_for(&pointer, install.as_ref())?;
            let repaired = InstallState {
                schema_version: STATE_SCHEMA_VERSION,
                active: Some(pointer),
                previous,
                installation_id: state.installation_id,
                launcher,
            };
            // Reconciliation is intentionally metadata-only: never switch the authoritative
            // pointer while repairing a descriptive document.
            self.write_install_state(&repaired)?;
            self.sync_affected_parents()?;
        }
        self.cleanup_staging()?;
        Ok(true)
    }

    /// Make the `.app` bundle at the command path match the retained `expected` version, swapping a
    /// fresh copy in when the bundle is missing (moved to the Trash) or holds other bytes (an older
    /// DMG dragged over it). Returns whether the bundle had to be replaced.
    pub(super) fn reconcile_bundle_to_version(&self, expected: &Version) -> Result<bool> {
        self.verify_final_version(expected, None)?;
        let matches = self.installed_bundle_matches(expected);
        if !matches {
            self.swap_bundle_into_command_path(expected)?;
        }
        Ok(!matches)
    }

    /// Whether every file of the bundle at the command path equals the retained `version`, which
    /// the caller has verified. An unreadable bundle does not match.
    fn installed_bundle_matches(&self, version: &Version) -> bool {
        let Some(retained) = self.bundle_dir(version) else {
            return false;
        };
        match (
            BundleContents::read(&retained),
            BundleContents::read(&self.command_path),
        ) {
            (Ok(retained), Ok(installed)) => retained == installed,
            _ => false,
        }
    }

    fn launcher_state_disagrees(
        &self,
        install: &InstallState,
        signed: Option<&LauncherMetadata>,
    ) -> bool {
        #[cfg(unix)]
        {
            let _ = signed;
            install.launcher.is_some()
        }
        #[cfg(windows)]
        {
            let Some(launcher) = install.launcher.as_ref() else {
                return true;
            };
            signed.is_none()
                || !launcher.owned
                || launcher.protocol != 1
                || self.verify_installed_launcher_record(launcher).is_err()
        }
    }

    pub(super) fn cleanup_staging(&self) -> Result<()> {
        let staging = self.staging_dir();
        if !lexists(&staging)? {
            return Ok(());
        }
        fs_security::ensure_private_dir(&staging)?;
        #[cfg(windows)]
        let remove_orphan_launcher =
            self.read_pointer_unlocked()?.is_none() && self.read_install_state()?.is_none();
        for entry in fs::read_dir(&staging)? {
            let entry = entry?;
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path)?;
            if metadata.file_type().is_symlink()
                || !metadata.is_dir()
                || executable::is_reparse_point(&path)?
            {
                return Err(InstallError::Invalid(
                    "staging contains a non-directory entry".into(),
                ));
            }
            #[cfg(windows)]
            if remove_orphan_launcher {
                let marker = path.join(LAUNCHER_CREATED_MARKER);
                if lexists(&marker)? {
                    let expected = std::str::from_utf8(&read_regular_limited(&marker, 128)?)
                        .map_err(|_| {
                            InstallError::Invalid("staging launcher marker is not UTF-8".into())
                        })?
                        .to_string();
                    if !lower_sha256(&expected) {
                        return Err(InstallError::Invalid(
                            "staging launcher marker has an invalid digest".into(),
                        ));
                    }
                    if lexists(&self.command_path)? {
                        executable::ensure_regular_file(&self.command_path)?;
                        let actual = release::sha256_file(&self.command_path)?;
                        if actual != expected {
                            return Err(InstallError::Invalid(
                                "orphaned launcher differs from its transaction marker".into(),
                            ));
                        }
                        if !self.retained_launcher_matches(&expected)? {
                            fs::remove_file(&self.command_path)?;
                        }
                    }
                }
            }
            let pruned = entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with(PRUNE_PREFIX));
            match fs::remove_dir_all(path) {
                // A pruned version can hold files a running process still uses, which Windows
                // refuses to delete. It is only garbage, so it must not block any operation.
                Err(_) if pruned => {}
                result => result?,
            }
        }
        executable::sync_dir(&staging)?;
        if self.uses_bundle_activation() {
            self.cleanup_bundle_staging();
        }
        Ok(())
    }

    fn cleanup_bundle_staging(&self) {
        let Some(parent) = self.command_path.parent() else {
            return;
        };
        let Some(bundle_name) = self.command_path.file_name().and_then(|name| name.to_str()) else {
            return;
        };
        let prefix = format!(".{bundle_name}.relswap-");
        let Ok(entries) = fs::read_dir(parent) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            if name.starts_with(&prefix)
                && fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_dir())
            {
                let _ = fs::remove_dir_all(&path);
            }
        }
    }

    #[cfg(windows)]
    fn retained_launcher_matches(&self, expected: &str) -> Result<bool> {
        let versions = self.versions_dir();
        if !lexists(&versions)? {
            return Ok(false);
        }
        for entry in fs::read_dir(versions)? {
            let path = entry?.path();
            if !fs::symlink_metadata(&path)?.is_dir() {
                continue;
            }
            let Some(state) = read_json::<VersionState>(&path.join(VERSION_FILE))? else {
                continue;
            };
            if state
                .launcher
                .as_ref()
                .is_some_and(|launcher| launcher.sha256 == expected)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    #[cfg(windows)]
    fn staging_has_launcher_marker(&self) -> Result<bool> {
        let staging = self.staging_dir();
        if !lexists(&staging)? {
            return Ok(false);
        }
        for entry in fs::read_dir(staging)? {
            let path = entry?.path();
            if fs::symlink_metadata(&path)?.is_dir()
                && lexists(&path.join(LAUNCHER_CREATED_MARKER))?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    #[cfg(windows)]
    pub(super) fn prove_retained_launcher_ownership(&self) -> Result<bool> {
        Ok(self.retained_launcher_ownership()?.is_some())
    }

    #[cfg(windows)]
    pub(super) fn retained_launcher_ownership(&self) -> Result<Option<LauncherOwnership>> {
        let versions = self.versions_dir();
        if !lexists(&versions)? {
            return Ok(None);
        }
        for entry in fs::read_dir(versions)? {
            let path = entry?.path();
            if !fs::symlink_metadata(&path)?.is_dir() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            let version = parse_canonical_version(name)?;
            let state = self.verify_final_version(&version, None)?;
            if let Some(launcher) = state.launcher
                && lexists(&self.command_path)?
            {
                executable::ensure_regular_file(&self.command_path)?;
                if verify_file_digest(
                    &self.command_path,
                    launcher.size,
                    &launcher.sha256,
                    "installed launcher",
                )
                .is_ok()
                {
                    return Ok(Some(LauncherOwnership {
                        owned: true,
                        path: self.command_path.to_string_lossy().into_owned(),
                        sha256: launcher.sha256,
                        size: launcher.size,
                        protocol: launcher.protocol,
                    }));
                }
            }
        }
        Ok(None)
    }
}

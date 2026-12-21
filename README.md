# relswap

Signed-release install and update engine with immutable version directories, a durable
activation journal, and crash recovery across enumerated fault points.

Consumers supply an [`App`](https://docs.rs/relswap) identity (name, version, repository URL,
trust anchor, activation strategy). `relswap` never embeds a product key or package version.

## Manifest expiry

Signed manifests carry an `expires_at` timestamp and are rejected once it passes, because a
signature alone never goes stale: without an expiry, someone able to withhold responses could pin
clients to an authentic but obsolete manifest indefinitely. The `relswap manifest` tool defaults to
a one-year window.

Two consequences worth planning for:

- **Installing a pinned old version stops working once its manifest expires.** `install_version()`
  fetches and validates that release's manifest like any other, so a year-old release cannot be
  installed fresh until it is re-signed. If you need indefinitely reproducible installs, sign those
  releases with a longer window.
- **Rollback is unaffected.** `rollback()` activates a version already present on disk and never
  touches the network, so recovering from a bad update keeps working offline and after expiry.

The host clock is tolerated to `EXPIRY_CLOCK_SKEW` (12 hours) so an unsynchronised machine
degrades into a late expiry rather than being unable to update at all.

## License

MIT OR Apache-2.0


### Windows companion files

Set `App::windows_companions` to the exact basenames of files to install beside the
Windows payload, in dependency order. Use an empty slice for applications without
companions. The signed archive can supply the full set or omit it for an older
release. Other archive members stay outside the managed install.

relswap keeps the signed archive alongside the installed files so it can verify their
contents on recovery and rollback without changing the release manifest format. An
older updater can install the payload from a new archive. Reinstall that release with
the new installer to add its companions.

### macOS app bundles

Set `App::macos_bundle` to the bundle directory name, such as `Some("rozi.app")`, to install a
whole signed `.app` on macOS instead of one executable. The archive holds
`<root>/<bundle>/Contents/MacOS/<name>` and `Contents/Info.plist`, and the command path is the
bundle itself. relswap keeps each version's bundle under `versions/<version>/`, copies the
version being activated beside the command path, and swaps the two directories atomically, so
the app is never missing. The `active` file records which version the bundle holds.
Reinstalling the active version puts back a bundle that was removed, replaced or damaged.
The signed archive stays beside each retained bundle, so rollback and recovery check every file in
it and not only the main executable.

Pass `--macos-bundle <name>` to `relswap manifest`, `sign` and `verify` for such an app.
A manifest with a bundle asset can only be read by relswap 0.0.15 or later.

### Adopting an existing install

`Installation::with_adopt_existing(true)` lets the first managed install replace something
another installer put at the command path: a `.app` bundle with an `Info.plist` and the payload
executable on macOS, or a launcher in the managed `bin` directory on Windows. Without it, relswap
refuses to replace a command it does not own. An adopted install has no previous version until
the consumer installs one; install the adopted release itself first to keep it for rollback.

### Installer-owned seed on Windows

`relswap::launcher::run_with_seed(payload, seed_dir)` runs the payload from `versions/<active>/`
unless `<seed_dir>/version` names a newer release, in which case it runs `<seed_dir>/<payload>`.
An MSI can own the launcher and the seed directory while relswap updates install into
`versions/`. A rollback below the seed release has no visible effect, because the launcher keeps
starting the newer seed.

### Removing old versions

`Installation::prune_versions(keep)` removes retained versions other than the active one, the
previous one and those in `keep`, such as releases a running process still uses. Each directory
is moved into `.staging/` before it is deleted, and one that cannot be moved because a file in it
is in use stays for a later pass. Files that cannot be deleted yet stay in `.staging/` until a
later operation removes them.

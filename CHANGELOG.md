# Changelog

## 0.1.10

### Internal

- **Renovate alone updates dependencies.** Dependabot opened the same updates beside it.

## 0.1.9

### Internal

- **Only `main` can publish to crates.io.** The publish job runs in a GitHub environment that no other branch may use.

## 0.1.8

### Internal

- **Shared release tasks.** `changelog`, `release` and a new `unreleased` (what is waiting to be released; exit 1 when nothing is) come from radiosilence/repo-tools at a pinned commit, in place of copies that had drifted.
- **Shared tasks from repo-tools' main.** `changelog`, `unreleased`, `release`, `fmt`, `audit` and `setup:hooks` come from radiosilence/repo-tools as a whole directory, so new shared tasks arrive without a change here; a task of the same name here still wins.
- **Pull requests run the checks and build nothing.** The release binaries and the container image are built on `main` alone, where they were already built again after every merge, so a pull request no longer holds the arm64 runners.
- **Dependencies are updated.** Every crate moves to its newest compatible release that is at least three days old.
- **Pull requests skip the security audit.** Pull requests run formatting, lint and tests; the security audit runs on `main`.
- **Git hooks shared from repo-tools.** `hk.pkl` replaces `lefthook.yml` and amends the hooks every Rust repository uses, so a fix to them reaches this one without a pull request. Commits now set unstaged changes aside while formatting, and check staged workflows and scripts with actionlint and shellcheck. Run `mise run setup:hooks` to install them.
- **Dependencies are updated.** `cargo update` moves the lockfile to newer compatible releases, tokio 1.55 among them.
- More cargo bumps

## 0.1.7

### Internal

- **Cargo dependencies updated.** `cargo update` moves 9 crate(s) to their newest releases: `getrandom`, `hyper`, `memchr`, `r-efi`, `rcgen`, `serde_json`, `signal-hook-registry`, `simd_cesu8`, `sync_wrapper`.

## 0.1.6

### Security

- **TLS prefers post-quantum key exchange.** rustls moves to 0.23.48, which always offers the hybrid X25519MLKEM768 group first, so a TLS session with a server that supports it cannot be decrypted later by a quantum computer.

### Internal

- **Cargo dependencies updated.** `cargo update` moves 22 crate(s) to their newest releases: `anstream`, `anstyle`, `anstyle-parse`, `anstyle-query`, `anstyle-wincon`, `cc`, `colorchoice`, `find-msvc-tools`, `h2`, `http`, `ipnet`, `jiff`, `jiff-core`, `jiff-static`, `pin-project-lite`, `rcgen`, `rustc-hash`, `rustls`, `windows-link`, `windows-sys`, `zerocopy`, `zerocopy-derive`.

## 0.1.5

### Changed

- **mimalloc is the global allocator.** It is faster than musl's allocator under concurrent load and returns freed memory to the system.

### Internal

- **Releases publish to crates.io through trusted publishing.** The publish job exchanges its OIDC identity for a short-lived crates.io token, so no registry credential is stored in the repository.

## 0.1.4

### Security

- **CI audits the dependencies for advisories, and `url` is on 2.5.9.** A blocking `cargo audit` runs on every push to main and on pull requests that change a manifest, the lockfile or `.cargo/`; its first run found RUSTSEC-2026-0592, a stack overflow in `url` 2.5.8's `Url::origin()`, fixed by moving to 2.5.9.
- **The image pins the base its CA bundle comes from.** The trust store the relay checks Apple's certificate against was copied from `gcr.io/distroless/static:latest`, so it could change under a rebuild unannounced; it is now pinned by digest, and Dependabot moves the digest in a reviewed PR.

### Fixed

- Package bumps

### Internal

- **Dependabot moves the pinned actions, crates and base image.** Weekly, one grouped PR per ecosystem; the Pulumi package is left out because Dependabot cannot update `aube-lock.yaml`.

## 0.1.3

### Security

- Update tokio and other packages for security

### Changed

- **The Pulumi package installs with aube, and its init image is Alpine 3.24.** The package is built, tested and version-bumped with aube (`aube-lock.yaml` replaces `package-lock.json`); npm only publishes it. Its dependencies move to @pulumi/kubernetes 4.34, @pulumi/pulumi 3.273, zod 4.6 and vitest 5. `initPermissions.image` now defaults to `alpine:3.24`, so a deployment that does not set it pulls a new image for the store permissions init container on its next update.

### Fixed

- **`koan-relay-client` keeps a base URL's path, and the relay stops leaking stopped activities.** `Client::new("https://example.org/relay")` now sends to `/relay/v1/…`; without a trailing slash it used to send to `/v1/…` at the host's root. In the relay, ended Live Activities and gone devices it could not record are forgotten once their handles expire, where the sets used to fill and then let pushes to newly ended activities reach Apple again (`koan_relay_gone` and `koan_relay_ended_activities` report their sizes); a gone device's revocation no longer holds one of `apns.max_in_flight`'s places while it is written; behind a proxy, a forwarded-address line that is not text is refused rather than passed over, which let a caller move the count onto an address it wrote; and an SQLite error reading the revocation table at startup stops the relay rather than being read as zero.

### Internal

- **Workflows are linted.** CI runs actionlint, with shellcheck, over `.github/workflows`, and `just check` runs it locally.
- **Dependencies.** rusqlite 0.41 (bundled SQLite from libsqlite3-sys 0.39), parking_lot 0.13 and tokio 1.54.1, with the lockfile brought up to date.
- **The Pulumi package is linted and formatted with oxc.** oxlint and oxfmt run in its check and `just fmt`, and the pre-commit hook formats staged TypeScript. The schema tests now name the error each refusal should give.
- **Builds use the latest stable Rust.** `rust-version` is removed from the manifests, so dependency resolution targets the toolchain in use instead of holding crates back for an old compiler; mise installs `rust` at `latest`.

## 0.1.2

### Added

- **`koan-relay-client`.** The crate kōan's apps and servers call the relay through: registering devices and Live Activities, revoking, pushes and activity updates, with the relay's answers as errors to act on. It shares the relay's types and version, and is reached over https only. A Live Activity's absent fields are now left out of what Apple is sent, and a field the relay does not know is dropped rather than refused.
- **App Attest.** A registration on the production gateway needs an App Attest assertion, so nothing reaches Apple for it unless it comes from kōan's app on a real device. `/v1/challenge` and `/v1/attest` give the app a key the relay has verified against Apple's root; the client crate gains `challenge`, `attest`, `register_attested` and `client_data`. The relay stays stateless: challenges and keys are sealed, not stored.

## 0.1.1

### Fixed

- **Review of 0.1.0.** The Pulumi component gives the pod the group its key and store need, and names its Service `<prefix>-service` as its deployers route. Live Activity updates count tokens Apple refuses against their device and everyone's, an ended activity is not sent to again, and its 4 KB bound counts JSON escaping. A gone device is retired once, a device whose token is refused once the relay has blamed itself is not retired, five refusals are counted over a ten-minute window, only a push to a proven token may probe a held gateway, a request that reached Apple stays counted against the relay's own rates, and an answer Apple's table does not list is refused as unavailable rather than counted. `BadEnvironmentKeyInToken`, Apple's spelling on the wire, and the 403 certificate answers now stop a gateway. Text keeps zero-width joiners and loses every other format character.

## 0.1.0

### Added

- **Push relay.** Forwards pushes to Apple for kōan servers that do not hold the developer's key. Servers hold sealed handles instead of device tokens, and the relay writes the whole of what Apple is sent, within quotas built around Apple's rules for the developer's account. Live Activities are updated through it too, from structured fields the relay bounds. Ships as the `koan-push-relay` image and the `@radiosilence/koan-relay-pulumi` component.

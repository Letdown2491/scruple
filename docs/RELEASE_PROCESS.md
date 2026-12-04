# Release Process

Scruple releases follow cryptocurrency software engineering best practices: verifiable source tags, locked dependency trees, SHA-256 checksums, GitHub build provenance attestations, and maintainer signatures before publication.

---

## 1. Versioning Policy

Scruple follows [Semantic Versioning](https://semver.org/):

- `0.1.0-alpha.x` / `0.1.0-rc.x` — Pre-mainnet / testnet releases.
- `1.0.0` — Mainnet launch release with frozen consensus rules (`SPEC.md` v1.0).
- `MAJOR` — Breaking protocol or consensus-incompatible changes (avoided by design).
- `MINOR` — Backward-compatible node, P2P, RPC, wallet, or GUI enhancements.
- `PATCH` — Security fixes, bug fixes, and performance improvements.

Both workspace crates (`scruple` and `gui/Cargo.toml`'s `scruple-gui`) share the same version number in lockstep.

---

## 2. Pre-Release Checklist

Before tagging a release:

1. **Consensus & Spec Audit:** Confirm [`SPEC.md`](../SPEC.md), `src/params.rs`, and genesis hashes match the intended release. Verify no unintended consensus changes were introduced.
2. **Version Bump:** Update `version` in `Cargo.toml` and `gui/Cargo.toml`, and update `Cargo.lock` (`cargo check --workspace`).
3. **Changelog:** Move items from `[Unreleased]` in [`CHANGELOG.md`](../CHANGELOG.md) into a dated version section and update comparison links.
4. **Full Verification:**
   ```bash
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets -- -D clippy::correctness
   cargo test --release --workspace
   cargo deny check
   cargo audit
   ```
5. **Clean Working Tree:** Verify `git status` is clean and CI on `master` is green.

---

## 3. Tagging & Automated Draft Release

Create a signed annotated Git tag (GPG or SSH signing key):

```bash
git tag -s v0.1.0-alpha.2 -m "Release v0.1.0-alpha.2"
git push origin master
git push origin v0.1.0-alpha.2
```

Pushing a `v*` tag triggers [`.github/workflows/release.yml`](../.github/workflows/release.yml), which:

1. Builds `scruple` and `scruple-gui` in `--release --locked` mode for supported target platforms.
2. Packages archives containing the binaries, `LICENSE`, `README.md`, and `SPEC.md`.
3. Generates `SHA256SUMS.txt` across all release archives.
4. Generates **GitHub Build Provenance Attestations** (`actions/attest-build-provenance`) cryptographically linking the binaries to the exact source commit and workflow run.
5. Creates a **draft** GitHub Release so maintainers can inspect, sign, and verify before making it public.

---

## 4. Maintainer Signing & Publication

Before publishing the draft release:

1. Download the release archives and `SHA256SUMS.txt` from the draft release.
2. Independently rebuild from the signed Git tag (`git checkout vX.Y.Z && cargo build --release --locked --workspace`) and verify binaries and checksums.
3. Sign `SHA256SUMS.txt` with your offline maintainer key (GPG detached ASCII-armored signature):
   ```bash
   gpg --armor --detach-sign --output SHA256SUMS.txt.asc SHA256SUMS.txt
   ```
4. Upload `SHA256SUMS.txt.asc` to the draft release, review the release notes, and click **Publish release**.

---

## 5. How Users Verify a Release

Users downloading prebuilt binaries should verify both the SHA-256 checksum and the build provenance attestation (and/or maintainer GPG signature):

```bash
# 1. Verify SHA-256 checksum
sha256sum --ignore-missing -c SHA256SUMS.txt

# 2. Verify GitHub Build Provenance Attestation (requires GitHub CLI `gh`)
gh attestation verify scruple-*.tar.gz --repo scruple-money/scruple

# 3. Verify maintainer GPG signature (when SHA256SUMS.txt.asc is present)
gpg --verify SHA256SUMS.txt.asc SHA256SUMS.txt
```

# Flatpak packaging

`money.scruple.wallet.yml` builds the desktop wallet (`scruple-gui`) and the command-line node (`scruple`) into a Flatpak on the Freedesktop 25.08 runtime. The build runs offline: every crate is fetched up front from the sources listed in `cargo-sources.json`.

## Building locally

You need `flatpak-builder` (or the `org.flatpak.Builder` Flatpak) and [uv](https://docs.astral.sh/uv/).

1. Generate the crate sources from `Cargo.lock`. The file is not committed, because it changes with every dependency bump:

   ```bash
   packaging/flatpak/generate-cargo-sources.sh
   ```

   The script downloads flatpak-builder-tools' cargo generator at a pinned commit, checks its SHA-256, and runs it with uv.

2. Build and install it for your user, from the repository root:

   ```bash
   flatpak-builder --user --install-deps-from=flathub --install --force-clean \
     build-dir packaging/flatpak/money.scruple.wallet.yml
   flatpak run money.scruple.wallet
   ```

The command-line node is in the same package:

```bash
flatpak run --command=scruple money.scruple.wallet --help
```

## Sandbox

The app gets the display (Wayland, with X11 as a fallback), GPU access for rendering, and the network for the node and miner. It gets no access to your files or devices.

**Data location.** Wallets and chain data live in `~/.var/app/money.scruple.wallet/data/scruple`, not in `~/.local/share/scruple` where the other Linux builds keep them. To move an existing install over, close both apps and copy the folder:

```bash
mkdir -p ~/.var/app/money.scruple.wallet/data
cp -a ~/.local/share/scruple ~/.var/app/money.scruple.wallet/data/
```

**Camera.** The QR scanner reads webcams directly through `/dev/video*`, and Flatpak can only grant that together with every other device. It is off by default. To turn it on:

```bash
flatpak override --user --device=all money.scruple.wallet
```

## Releases

`release.yml` builds the Flatpak on every `v*` tag and attaches `Scruple-<tag>-x86_64.flatpak` to the draft release. Add a `<release>` entry to `money.scruple.wallet.metainfo.xml` for each version, since software centres show it as the changelog.

Install a downloaded bundle with:

```bash
flatpak install --user Scruple-v0.0.6-x86_64.flatpak
```

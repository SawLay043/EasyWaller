# Easy Waller

A fast, lightweight Windows desktop app written in Rust that adds, toggles, and removes **both Inbound and Outbound** Windows Defender Firewall block rules for programs in one click.

> **Note:** Built for my personal use only — but feel free to use it if you find it handy, and grind it however you like.

## Features

- **One-click Inbound + Outbound blocking**: Select one or multiple `.exe` files (or switch to Outbound Only / Inbound Only if needed).
- **Drag & Drop**: Drop `.exe` files onto the window to block them immediately, or drop a folder to scan and pick executables.
- **Folder Scanner**: Point it at any app install directory to find all `.exe` files (including helpers/updaters) and block them all at once.
- **Live Windows Firewall Sync**: Reads and groups all `[Easy Waller]` rules directly from Windows Defender Firewall—never touches unrelated system rules.
- **Quick Toggle & Cleanup**: Pause/re-block or remove both Inbound and Outbound rules for any program (or all managed programs) in one click.
- **Auto UAC Elevation**: Release builds embed a Windows `requireAdministrator` manifest so double-clicking `easy-waller.exe` automatically prompts for admin rights.

## Build & Run

```powershell
# Build release executable (embeds UAC admin manifest, no console window)
cargo build --release

# Run the built executable
.\target\release\easy-waller.exe
```

For development without requiring an elevated terminal:

```powershell
cargo run
```

(If launched without admin rights, click **Relaunch as Admin** in the top banner.)

## License

This project is licensed under the [GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE).

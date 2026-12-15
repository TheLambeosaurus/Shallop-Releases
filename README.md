# Shallop downloads

Shallop lets nearby devices exchange encrypted messages without a cellular connection or an internet account.

[Browse releases and download files](https://github.com/TheLambeosaurus/Shallop-Releases/releases)

Each release lists the files available for one product. Choose the version and platform you need under **Assets**. The automatic GitHub source archives contain only this repository’s documentation.

## Apps

App releases have tags like `v1.2.0`. A suffix such as `-rc.1` marks a prerelease.

| Device | Download and installation |
| --- | --- |
| Android 10 or later | Open the signed `android.apk` on your phone and approve the installation. An AAB is a store submission package. |
| Android test build | A `test-only.apk` installs separately from the regular app. Each test build has a new key. Back up your identity and data before uninstalling a previous test build. |
| Apple silicon Mac, macOS 14 or later | Open the DMG and drag Shallop into Applications, or extract the ZIP. Ad hoc builds lack Apple notarization and macOS may block them. |
| iPhone or iPad, iOS 16 or later | An IPA labeled `requires-signing` needs Apple provisioning and signing for both the app and the PageExtractor extension before it can be installed. |
| iOS Simulator | On an Apple silicon Mac, extract the Simulator ZIP, start an iPhone Simulator and run `xcrun simctl install booted MeshChat.app` in the extracted folder. |
| Pebble | Open the app and watchface PBW files in the Pebble phone app. Stock watches need only the PBWs. |

## Other products

| Tag prefix | Contents |
| --- | --- |
| `gateway/v` | Linux gateway for x86-64 and ARM64. Extract the archive, install SQLite, libsodium and zlib, then read the included systemd service instructions. |
| `harbor/v` | Harbor server distribution for staging. Extract with `tar -xzf` and read `deploy/README.md`. Requires Java 21. |
| `firmware/v` | Heltec V4 relay and dedicated Outpost S3 and C5 boards. Match the exact board before flashing. Factory images overwrite settings. |
| `pebbleos/v` | Experimental Obelix PVT watch firmware. PBZ files are specific to a hardware revision and firmware slot. Use only with a verified recovery path on a matching development watch. |

## Verify a download

Download `SHA256SUMS.txt` from the same release as the file. Compare its entry to the result of `shasum -a 256 FILE` on macOS, `sha256sum FILE` on Linux or `Get-FileHash FILE -Algorithm SHA256` in PowerShell. If the values differ, discard the download.

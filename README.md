# Shallop downloads

Shallop lets nearby devices exchange encrypted messages without a cellular connection or an internet account.

Read the [Shallop cryptographic protocol specification](PROTOCOL.md) for message formats, key schedules, radio sessions and device transfers.

## Install on Android

Shallop needs **Android 10 or newer**. You don't need a GitHub account or a signing key.

1. On your phone, open [Shallop releases](https://github.com/TheLambeosaurus/Shallop-Releases/releases). Choose the app release marked **Latest**. If you don't see an app release yet, there isn't a stable download available.
2. Tap **Download the signed APK**. Under **Assets**, the same file ends in `-android.apk`.
3. Open the download. If prompted, allow the browser or Files app to install from this source, then tap **Install**. You can turn that permission off afterward. Keep Play Protect enabled.
4. Open Shallop and grant the permissions it requests to find nearby devices.

**Share with a nearby friend.** If you installed the APK, open **Settings → Share Shallop → Send** and choose Quick Share. Your friend can open the file on their Android phone and follow steps 3 and 4. Only accept an installer from someone you trust.

**To update**, open the newer APK and tap **Update**. Keep your existing installation so you keep your local data. If Android reports a signature conflict, back up your identity and messages before removing any old build.

App tags look like `v1.2.0`. A suffix such as `-rc.1` marks a preview. The **Source code** archives contain only documentation. The checksum is optional. There is currently no public iPhone or Mac installer here.

## Other products

| Tag prefix | Contents |
| --- | --- |
| `gateway/v` | Linux gateway for x86-64 and ARM64. Extract the archive, install SQLite, libsodium and zlib, then read the included systemd service instructions. |
| `harbor/v` | Harbor server distribution for staging. Extract with `tar -xzf` and read `deploy/README.md`. Requires Java 21. |
| `firmware/v` | Heltec V4 relay and dedicated Outpost S3 and C5 boards. Match the exact board before flashing. Factory images overwrite settings. |
| `pebbleos/v` | Experimental Obelix PVT watch firmware. PBZ files are specific to a hardware revision and firmware slot. Use only with a verified recovery path on a matching development watch. |

## Verify a download

Download `SHA256SUMS.txt` from the same release as the file. Compare its entry to the result of `shasum -a 256 FILE` on macOS, `sha256sum FILE` on Linux or `Get-FileHash FILE -Algorithm SHA256` in PowerShell. If the values differ, discard the download.

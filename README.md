# File Integrity Checker

A C++17 command-line project for detecting changes to files in a directory using SHA-256. The goal is to compare a directory against a saved baseline so changes to research data, project files or backups are easier to spot.

Use `snapshot` to record a directory's file hashes and `verify` to compare the directory with that baseline. The default v1 manifest is unsigned. Supply a separate key file to create and verify an authenticated v2 manifest. Run `--help` for the command list and `--version` for the application version.

## Build and run on Windows

Use Visual Studio with the **Desktop development with C++** workload, CMake and vcpkg. Run these commands from the repository root in Developer PowerShell for Visual Studio. The first configure installs the dependencies pinned in `vcpkg.json`. Building OpenSSL from source can take several minutes.

```powershell
$vcpkgRoot = Split-Path -Parent (Get-Command vcpkg).Source
cmake -S . -B build/sha256 -A x64 "-DCMAKE_TOOLCHAIN_FILE=$vcpkgRoot/scripts/buildsystems/vcpkg.cmake"
cmake --build build/sha256 --config Debug
```

Running with no arguments prints `File Integrity Checker`. To hash a file, pass its path.

```powershell
.\build\sha256\Debug\file_integrity_checker.exe .\examples\sample.txt
```

The digest covers the exact bytes on disk, including the file's line ending.

To list files recursively, pass a directory to `--list`.

```powershell
.\build\sha256\Debug\file_integrity_checker.exe --list .\examples
```

The example prints `sample.txt`. Paths are sorted and relative to the supplied directory. The scanner skips symbolic links and Windows directory junctions inside the tree and rejects them as scan roots. It reports filesystem errors on standard error and can still list files it found in accessible directories.

## Create a snapshot

```powershell
.\build\sha256\Debug\file_integrity_checker.exe snapshot .\examples --manifest .\build\example.manifest
Get-Content -Encoding UTF8 .\build\example.manifest
```

The command scans and hashes the files before creating the manifest. It requires a new manifest path and leaves an existing manifest intact. A new manifest inside the scanned directory is excluded because it is created after the scan. A scan or hash error stops creation before anything is written. Both `snapshot` and `verify` default to `file_integrity_checker.manifest` in the working directory. Supply `--manifest <file>` after the directory to use a different path.

The manifest starts with `file-integrity-checker-manifest-v1`. Each following line contains a lowercase SHA-256 digest, one tab, and the path relative to the scanned directory. Paths use `/` as the directory separator. Printable ASCII, including spaces, stays as written except for percent signs and literal backslashes. Those characters and all other path bytes, including the UTF-8 bytes of Unicode names, are escaped as `%HH` with uppercase hexadecimal digits. The file uses LF line endings and no byte-order mark. An empty directory produces just the header line.

You can pass Unicode file, directory and manifest paths on Windows. Quote paths that contain spaces.

## Load a snapshot

```powershell
.\build\sha256\Debug\file_integrity_checker.exe --load-snapshot .\build\example.manifest
```

The command reads an existing v1 manifest and prints the number of records. It decodes paths and checks the version, digests, line endings and relative paths. A malformed record or duplicate path reports the line number and exits with code `1`. Loading opens only the manifest.

## Verify against a snapshot

```powershell
.\build\sha256\Debug\file_integrity_checker.exe verify .\examples --manifest .\build\example.manifest
```

Each line contains `UNCHANGED`, `MODIFIED`, `DELETED`, `NEW` or `ERROR` and a path relative to the supplied directory. The results are sorted by path and followed by totals. Verification reads the baseline and skips it if it is inside the scanned directory. If a file or subdirectory cannot be read, verification reports the error and keeps the results it can determine. Baseline files under an unreadable path are reported as `ERROR`. An invalid manifest or a root-level scan failure stops verification.

| Exit code | Meaning |
| --- | --- |
| `0` | The command succeeded. For `verify`, all recorded files matched and no new files were found. |
| `1` | An operation failed, such as opening a manifest, authenticating a baseline or hashing a file. Verification errors take precedence over differences. |
| `2` | The command arguments were invalid. |
| `3` | Verification completed and found added, modified, or deleted files. |

The earlier `--snapshot <directory> <manifest>` and `--compare <directory> <manifest>` commands remain available for v1. `--compare` prints the file statuses and exits with `0` after a completed comparison, including when it finds differences.

## Authenticate a baseline

Use a private directory outside the scanned tree and all Git working copies. This example uses a per-user location under Local AppData. Create the key once, then reuse it for verification. Both `keygen` and `snapshot` require new destination files.

```powershell
$checker = ".\build\sha256\Debug\file_integrity_checker.exe"
$private = Join-Path $env:LOCALAPPDATA "FileIntegrityChecker"
New-Item -ItemType Directory -Path $private -Force | Out-Null
$key = Join-Path $private "example.key"
$manifest = Join-Path $private "example-v2.manifest"
& $checker keygen --key-file $key
& $checker snapshot .\examples --manifest $manifest --key-file $key
& $checker verify .\examples --manifest $manifest --key-file $key
$LASTEXITCODE
```

The v2 manifest uses the same records as v1, with a v2 header and a final `hmac-sha256` line containing a tab and 64 lowercase hex digits. The tag covers the exact bytes from the start of the header through the tab before the tag. V2 manifests are limited to 64 MiB including the trailer.

Keyed verification requires both `--manifest` and `--key-file`. It checks the tag before comparing files and rejects unsigned manifests. A missing key, wrong key or invalid tag returns `1` without file results. A valid tag produces `Baseline authentication: passed (v2)`. File changes can still produce exit `3`. Unkeyed verification accepts v1 and reports `Baseline authentication: unsigned (v1)`. Use keyed verification every time a trusted baseline is required.

The key is a **32-byte unencrypted secret**. Windows key generation requires a filesystem with persistent access controls and creates a protected access list for the current user. Keep the parent directory private and check access on any copied key. Keep keys out of source control, shared folders, logs and the monitored directory. Protect a separate recovery copy if needed. Losing the key prevents verification of its manifests. If it leaks, generate a fresh key and take a new snapshot of known-good data.

Anyone with the key can produce a valid tag. HMAC protects manifest integrity and authenticates a key holder, while filenames and hashes remain readable. It cannot establish which key holder created a baseline or whether it is the latest one. Keep a trusted record of the intended baseline. A scan takes time, so pause edits during creation and verification.

## Run the tests

```powershell
ctest --test-dir build/sha256 -C Debug --output-on-failure
```

The Windows filesystem tests use Windows PowerShell and NTFS. CTest reports symlink cases as skipped if the account lacks permission to create links.

## Continuous integration

[Windows build and tests](.github/workflows/windows.yml) runs on pull requests targeting `main` and pushes to `main`. On the Windows 2025 runner, CMake selects the default Visual Studio generator and uses the x64 vcpkg toolchain to install the dependencies from `vcpkg.json`. The job builds and tests Debug and Release.

Open the **Checks** tab on a pull request to see which step failed. CTest prints failing test output and treats an empty test run as an error. Check the test summary for skipped cases.

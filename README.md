# KernelSU-Next-MuMu-Windows

Port of **KernelSU Next (`v3.4.2` / `33355`)** + **SUSFS (`v2.3.0`)** with stealth hardening for **MuMuPlayer on Windows (`x86_64`, Android 15, Linux `6.1.90-perf+`)**, inspired by [Jordan231111/KernelSU-Emulator](https://github.com/Jordan231111/KernelSU-Emulator).

> **Disclaimer:** Not affiliated with NetEase, KernelSU Next, or SUSFS. Use at your own risk. Modifying emulator system partitions and kernel images should only be done with a backup.

## Features

- **Real KernelSU Next (`v3.4.2` / `33355`, `LKM`):** Replaces MuMu's built-in KernelSU (`v3.2.5`) stub with late-loaded `kernelsu.ko` hooking both 64-bit (`x64_sys_call`) and 32-bit (`ia32_sys_call`) syscall dispatchers so both 64-bit and 32-bit Zygisk/root clients work cleanly.
- **SUSFS (`v2.3.0` + `ksu_susfs`):** Full `x86_64` port of `susfs_guard_lkm.ko` + static `ksu_susfs` client with `kernelsu:`-qualified `ksu_uid_should_umount` and `__ksu_is_allow_uid_for_current` gate resolution (bypassing dead built-in `vmlinux` symbols).
- **Stealth & Hardening:**
  - Restricts `KSU_INSTALL_MAGIC` supercalls, `KSU_IOCTL_GET_INFO*`, and `KSU_IOCTL_CHECK_SAFEMODE` to root, KernelSU Manager, or granted `su` UIDs (`manager_root_or_su`).
  - Hooks 64-bit `__NR_reboot` (`sys_call_table[169]`) and 32-bit `__NR_ia32_reboot` (`ia32_sys_call_table[88]`) directly via the syscall tables instead of registering a `__x64_sys_reboot` kprobe.
  - Strips ` (build-user@build-host)` from `/proc/version` (`vmlinux`) so zero `@` mentions appear in kernel identity strings, and aligns the kernel build timestamp (`Tue Apr 15 09:14:22 UTC 2025`) prior to the ROM security patch (`2025-05-05`); `ksu_susfs set_uname <release> <version>` updates `init_uts_ns` directly so `uname(2)`, `/proc/version`, and `/proc/sys/kernel/{version,osrelease}` all stay in sync.
  - Enables `selinux_hide` (`ID=4`), hooks `sel_enforce_ops->read` so unmounted app UIDs read `/sys/fs/selinux/enforce` as `1`, and enforces AOSP SELinux `netlink_send` denials (`-EACCES`) on `RTM_GETLINK` / `RTM_GETNEIGH` / `RTM_GETNEIGHTBL` for unmounted apps (`untrusted_app`).
  - Spoofs `/system` `overlayfs` (`0x794c7630`) to `ext4` (`0xef53`) via `mumu_overlay`, rewrites `/system` overlay entries in `/proc/mounts` (`show_vfsmnt`) and `/proc/self/mountinfo` (`show_mountinfo`) as read-only `/dev/block/sda6` `ext4`, filters runtime framework Unix domain sockets (`/data/adb/...`, `.teesim-ctl`, `rezygisk`, `zygisk`, etc.) from `/proc/net/unix` (`unix_seq_show`), and spoofs `Seccomp: 2`, `Seccomp_filters: 1`, and `NoNewPrivs: 1` (`/proc/<pid>/status` + `prctl`) for unmounted app UIDs.
  - Boots with `norc=1` (no `allow_shell=1`), `shell_su_adb_only=1` (`ID=6`), `hide_modules=susfs_guard_lkm,kernelsu`, synchronous `on post-fs-data` execution via `/system/etc/init/ksu-emulator.rc`, `chmod 0755` on module shell scripts, and `sus_path` rules on helper paths.

---

## Quick Install (From Release Bundle)

End users on a supported MuMuPlayer Android 15 instance (`6.1.90-perf+`) **do not need WSL2, Clang, or manual patching**.

### Prerequisites
- MuMuPlayer (Windows, Android 15 `x86_64` instance) running with **System disk writable** and **Root enabled temporarily** (in MuMu instance settings) for initial installation.
- Android Platform Tools (`adb.exe` on `PATH` or MuMu's `adb.exe`, auto-detected).

### Steps
1. Extract the release ZIP (`SHA256SUMS.txt` can be verified with `Get-FileHash`).
2. Open PowerShell in the extracted directory and run:
   ```powershell
   .\scripts\install.ps1 -BundleDir .\bundle -Instance 0
   ```
   The installer:
   - Checks `x86_64` architecture, `/proc/version`, and `/dev/block/sda3` kernel hash.
   - Saves an automatic backup of stock `sda3:/kernel` to `backups\instance-0\kernel.stock`.
   - Applies `kernel.kpatch` purely in PowerShell (`.NET` `GZipStream`), verifying the patched SHA-256 before flashing `/dev/block/sda3`.
   - Pushes `kernelsu.ko`, `susfs_guard_lkm.ko`, `ksu_susfs`, `dusk` (`ksud`), `boot.sh`, `/system/etc/init/ksu-emulator.rc` (cleaning up any legacy `powerbtnd.real` wrapper and removing `/system/etc/user_app/KernelSU.apk` so MuMu does not reinstall its stock manager APK on reboot), and installs `KernelSU_Next.apk`.
   - Cold-restarts the VM via `MuMuManager.exe`.
3. Verify the installation and app-level stealth:
   ```powershell
   .\scripts\verify.ps1
   ```
4. Once confirmed working, you may turn **off** MuMu's built-in Root toggle if desired and use KernelSU Next Manager for per-app root control (`adb` shell remains protected by `shell_su_adb_only=1`).

### Uninstall / Restore Stock
```powershell
.\scripts\uninstall.ps1 -Instance 0
```
Restores the backed-up `kernel.stock` to `/dev/block/sda3`, removes `/system/etc/init/ksu-emulator.rc` and installed files (restoring legacy `/system/bin/powerbtnd.real` if present), and restarts the VM.

---

## Building From Source (WSL2 + Windows)

Maintainers or users updating to a new MuMuPlayer kernel release can build every artifact cleanly from source:

### Build Prerequisites
- Windows 10/11 with **WSL2** (`Ubuntu 22.04+`) containing `clang`, `lld`, `llvm-strip`, `make`, `python3`, `lz4`, `gcc`, `flex`, `bison`, `bc`, `libelf-dev`, `libssl-dev`.
- Stock MuMu VM running on ADB (`emulator-5554`) to extract `/dev/block/sda3:/kernel` and `/proc/config.gz`.

### Build & Package
1. In WSL2, run the full source build:
   ```bash
   bash scripts/build/build_all.sh
   ```
   This downloads pinned upstream sources (see `NOTICE.md`), extracts `Module.symvers` + `decoded_kallsyms.txt` directly from the VM's `vmlinux`, dynamically patches `vmlinux` + repacks `kernel.patched`, builds hardened `kernelsu.stripped.ko`, `susfs_guard_lkm.stripped.ko`, and static `ksu_susfs`, and generates `kernel.kpatch` against stock `sda3:/kernel`.
2. In Windows PowerShell, package a distributable release bundle (without redistributing NetEase's proprietary kernel):
   ```powershell
   .\scripts\build\package_release.ps1 -OutDir .\out -DistDir .\dist
   ```

## Notes & Compatibility

- **Key Attestation / TrickyStore:** MuMu's stock Keymaster 4.1 HAL reports software-backed `SecurityLevel`, causing TrickyStore / TrickyStoreOSS to report `teeBroken=false` and fall back to broken hardware mode (`0000...` vbmeta digest mismatch) unless leaf-cert generation (`!`) is explicitly requested. Add `!` after target package names in `/data/adb/tricky_store/target.txt` (for example `com.example.app!`).
- **MuMu Drag-and-Drop / Built-in APK Installer (`error -2`):** MuMu's host installer invokes `su` from `system_server` (`uid=1000`) to mount dynamic shared folders (`new.mount.nemusf`). `install.ps1` automatically grants `Android System` (`android`, `uid=1000`) a KernelSU-Next root profile once on install (when not already customized) so drag-and-drop APK installs keep working; if you installed with `-NoReboot`, grant **Android System** (`Show system apps`) in KernelSU Next Manager or re-run `ksud profile set` manually.

## License

MIT for repository tooling ([LICENSE](LICENSE)); upstream kernel modules and binaries remain under their respective GPL-2.0 / GPL-3.0 / AGPL-3.0 licenses ([NOTICE.md](NOTICE.md)).

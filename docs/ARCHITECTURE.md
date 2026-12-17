# Architecture Notes

## 1. Bypassing MuMu's Built-in KSU Stub (`sda3:/kernel`)
MuMuPlayer's Android 15 `x86_64` kernel (`6.1.90-perf+`) embeds an older KernelSU `v3.2.5` (`32350`) symbol set in `vmlinux` whose `kernelsu_init()` gates initialization on a custom CPU feature bit (`btq $0x33, cpu_caps(%rip)`) checked against `norc` / MuMu launcher configuration.

- `scripts/kernel/patch_mumu_kernel.py` unpacks the x86 `bzImage` LZ4 legacy stream (`\x02\x21\x4c\x18` chunks), locates `kernelsu_init` dynamically via decoded `kallsyms`, rewrites the `btq $0x33` + `jae` check into an unconditional near jump to the clean return path (keeping `kernelsu_init` bypassed so external `kernelsu.ko` owns hooks and supercalls), and verifies relocation/return/retpoline safety tables.
- Simultaneously, `patch_mumu_kernel.py` strips ` (build-user@build-host)` from `linux_proc_banner` and `linux_banner` strings in `vmlinux` without shifting string table addresses, aligns any `2026+` kernel build timestamp (`#1 SMP PREEMPT_DYNAMIC Tue Apr 15 09:14:22 UTC 2025`) in both `linux_banner` and `init_uts_ns.name.version` before the ROM's `2025-05-05` security patch, recompresses modified 8 MB LZ4 chunks (`lz4 -l -12`), updates the trailing `bzImage` CRC-32, and validates a full `lz4 -d` roundtrip against `vmlinux.patched`.

## 2. Synchronous Boot Integration Without Modifying `initrd`
MuMu ships an immutable `initrd` alongside `kernel` on `/dev/block/sda3`, and mounts `/system` before `init` parses `/system/etc/init/*.rc`. Installing `/system/etc/init/ksu-emulator.rc` (`on post-fs-data` -> `exec -- /system/bin/sh /system/etc/ksu-emulator/boot.sh`) runs `boot.sh` synchronously during `post-fs-data` before `zygote-start`, preventing Zygote from launching before `ksud post-fs-data` and Zygisk daemons are ready.

`boot.sh`:
1. Copies `/system/xbin/dusk` to `/data/adb/ksud` (using `/system/xbin/dusk install` to avoid deleting the running `/data/adb/ksud` binary).
2. Loads `kernelsu.ko` with `norc=1` (no automatic shell root grant).
3. Loads `susfs_guard_lkm.ko` with `hide_modules=susfs_guard_lkm,kernelsu`.
4. Persists `selinux_hide` (`ID=4`) and `shell_su_adb_only` (`ID=6`) via `ksud feature set` / `feature save`.
5. Applies `ksu_susfs` rules (`enable_avc_log_spoofing 1`, `hide_sus_mnts_for_non_su_procs 1`, and `add_sus_path` for helper paths including `/system/etc/init/ksu-emulator.rc`).
6. Ensures `/data/adb/modules/*/*.sh` permissions are `0755`, runs `ksud post-fs-data` synchronously, and backgrounds `ksud services` + `ksud boot-completed` watcher.

## 3. KernelSU Next `x86_64` Stealth Hardening (`harden_ksun.py`)
- `supercall/perm.c` + `supercall/dispatch.c` + `supercall/supercall.c`: restricts `KSU_INSTALL_MAGIC` supercalls, `KSU_IOCTL_GET_INFO`, `KSU_IOCTL_GET_INFO_LEGACY`, and `KSU_IOCTL_CHECK_SAFEMODE` to `manager_root_or_su()`, denying unprivileged app probes (`EPERM` / ignored magic).
- `hook/x86_64/syscall_hook.c` + `supercall/supercall.c`: patches both `x64_sys_call` and `ia32_sys_call` dispatchers, installs `ksu_reboot_wrapper` on `sys_call_table[169]` (`__NR_reboot`) and `ksu_ia32_reboot_wrapper` on `ia32_sys_call_table[88]` (`__NR_ia32_reboot`) instead of registering a `__x64_sys_reboot` kprobe, and shares `handle_reboot_args()`. (`susfs_supercall.c` keeps `.nr_compat = 0` so 32-bit `reboot(2)` supercalls from `zygiskd32` or 32-bit binaries route cleanly through `ksu_ia32_reboot_wrapper`.)
- `feature/selinux_hide.c`: adds `hook_selinux_enforce_read()` patching `sel_enforce_ops->read` (`sel_read_enforce`) so unmounted app UIDs read `"1"` from `/sys/fs/selinux/enforce` even when the emulator boots permissive, and hooks `netlink_send` (`selinux_netlink_send`) via `ksu_lsm_hook` to evaluate the live `selinux_state.policy` and return `-EACCES` on `RTM_GETLINK` / `RTM_GETNEIGH` / `RTM_GETNEIGHTBL` when AOSP policy denies `NLMSG_READPRIV` / `NLMSG_GETNEIGH` to the calling SID.

## 4. SUSFS `x86_64` Port & Module Gate Resolution (`port_susfs_x86_64.py`)
- `kallsyms_lookup_name("ksu_uid_should_umount")` resolves `vmlinux` symbols before module symbols. Because MuMu's `vmlinux` still exports the bypassed `v3.2.5` symbols `ksu_uid_should_umount` and `__ksu_is_allow_uid_for_current`, unqualified lookups resolve the dead built-in functions whose uninitialized profile disables hiding.
- `ksu_umount_gate.c` and `ksu_allow_gate.c` therefore use module-qualified lookups (`"kernelsu:ksu_uid_should_umount"` and `"kernelsu:__ksu_is_allow_uid_for_current"`), which `module_kallsyms_lookup_name()` resolves directly inside live `kernelsu.ko`.
- `mumu_overlay.c` (adapted for Android 14-6.1 GKI `ovl_getattr`, `ovl_path_lower`, `ovl_override_creds`, `vfs_statfs`, `ovl_super_operations->statfs`, `ovl_dir_operations->iterate`) presents `/system`'s lower filesystem (`ext4`, `0xef53`) instead of `overlayfs` (`0x794c7630`) for non-root apps, and attaches `kretprobe`s to `show_vfsmnt`, `show_mountinfo`, and `unix_seq_show` to sanitize `/system` overlay lines in `/proc/mounts` / `/proc/self/mountinfo` and hide framework Unix domain sockets (`/data/adb/...`, `.teesim-ctl`, `rezygisk`, `zygisk`, etc.) in `/proc/net/unix` for unmounted app UIDs.

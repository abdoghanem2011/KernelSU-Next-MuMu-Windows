# Third-Party Components & Attribution

Original PowerShell orchestration, kernel ELF/bzImage tooling, and build scripts in this repository are MIT-licensed (`LICENSE`). Kernel module patches and modified upstream code retain their respective upstream licenses.

This project ports and adapts upstream work—originally brought to MuMuPlayer Pro (Apple Silicon) by [Jordan231111/KernelSU-Emulator](https://github.com/Jordan231111/KernelSU-Emulator)—to **MuMuPlayer for Windows (`x86_64`, Android 15)**.

| Component | Upstream Source / Tag | License |
| --- | --- | --- |
| MuMu Emulator KSU/SUSFS architecture reference | [Jordan231111/KernelSU-Emulator](https://github.com/Jordan231111/KernelSU-Emulator) | MIT / GPL-2.0 |
| Android Common Kernel `6.1` headers & build scripts | `android14-6.1-2024-08_r1` / Linux `v6.1.90` | GPL-2.0-only |
| KernelSU Next (`ksud`, Manager APK, LKM kernel source) | [KernelSU-Next v3.4.2](https://github.com/KernelSU-Next/KernelSU-Next/tree/v3.4.2) | GPL-2.0-only / GPL-3.0-or-later |
| Independent SUSFS Guard LKM | [inforcqb/susfs4ksu-for-lkm (`761b930`)](https://github.com/inforcqb/susfs4ksu-for-lkm/tree/761b93083afd846858257221453bf306465042a3) | GPL-2.0-only |
| Universal `ksu_susfs` userspace client | [sidex15/susfs4ksu-binaries (`14b5773`)](https://github.com/sidex15/susfs4ksu-binaries/tree/14b577368caf43c84577918f5d8ba6cae56c8d63) | AGPL-3.0 |

NetEase MuMuPlayer kernels, proprietary drivers, APKs, and VM disk images are **not** redistributed in this repository. Release bundles ship a binary delta patch (`kernel.kpatch`) against stock `sda3:/kernel` rather than redistributing the proprietary NetEase kernel image.

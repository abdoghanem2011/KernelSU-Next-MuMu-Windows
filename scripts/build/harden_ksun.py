#!/usr/bin/env python3
"""Apply x86_64 stealth hardening patches to KernelSU-Next kernel sources."""

import argparse
from pathlib import Path


def edit(root: Path, rel: str, old: str, new: str):
    p = root / rel
    txt = p.read_text(encoding="utf-8")
    if new in txt:
        return
    if old not in txt:
        raise RuntimeError(f"Pattern not found in {rel}:\n{old}")
    p.write_text(txt.replace(old, new, 1), encoding="utf-8")


def apply_hardening(ksun: Path):
    # 0. Keep MuMu permissive upperdir usable and set fallback version metadata when built outside git
    edit(
        ksun,
        "core/init.c",
        """\t\tif (!getenforce()) {
\t\t\tpr_info("Permissive SELinux, enforcing\\n");
\t\t\tsetenforce(true);
\t\t}""",
        "\t\t/* MuMuPlayer keeps Permissive SELinux for unlabeled overlay upperdir; apps see Enforcing via selinux_hide */",
    )

    kbuild_path = ksun / "Kbuild"
    kb = kbuild_path.read_text(encoding="utf-8")
    kb = kb.replace("KSU_VERSION_FALLBACK := 1", "KSU_VERSION_FALLBACK := 33355")
    kb = kb.replace("KSU_VERSION_TAG_FALLBACK := v0.0.1", "KSU_VERSION_TAG_FALLBACK := v3.4.2")
    if "X86_FEATURE_INDIRECT_SAFE=0x33" not in kb:
        kb += "\nccflags-y += -I$(src)/.. -DX86_FEATURE_INDIRECT_SAFE=0x33\n"
    kbuild_path.write_text(kb, encoding="utf-8")

    # 1. Restrict KSU_IOCTL_GET_INFO*, CHECK_SAFEMODE, and KSU_INSTALL_MAGIC to root/manager/su
    edit(
        ksun,
        "supercall/internal.h",
        "bool allowed_for_su(void);",
        "bool allowed_for_su(void);\nbool manager_root_or_su(void);",
    )

    edit(
        ksun,
        "supercall/perm.c",
        "bool allowed_for_su(void)\n{\n    return is_manager() || ksu_is_allow_uid_for_current(current_uid().val);\n}",
        "bool allowed_for_su(void)\n{\n    return is_manager() || ksu_is_allow_uid_for_current(current_uid().val);\n}\n\n"
        "bool manager_root_or_su(void)\n{\n    return current_uid().val == 0 || is_manager() || ksu_is_allow_uid_for_current(current_uid().val);\n}",
    )

    edit(
        ksun,
        "supercall/dispatch.c",
        """    {
        .cmd = KSU_IOCTL_GET_INFO,
        .name = "GET_INFO",
        .handler = do_get_info,
        .perm_check = always_allow
    },
    {
        .cmd = KSU_IOCTL_GET_INFO_LEGACY,
        .name = "GET_INFO_LEGACY",
        .handler = do_get_info_legacy,
        .perm_check = always_allow
    },""",
        """    {
        .cmd = KSU_IOCTL_GET_INFO,
        .name = "GET_INFO",
        .handler = do_get_info,
        .perm_check = manager_root_or_su
    },
    {
        .cmd = KSU_IOCTL_GET_INFO_LEGACY,
        .name = "GET_INFO_LEGACY",
        .handler = do_get_info_legacy,
        .perm_check = manager_root_or_su
    },""",
    )

    edit(
        ksun,
        "supercall/dispatch.c",
        """    {
        .cmd = KSU_IOCTL_CHECK_SAFEMODE,
        .name = "CHECK_SAFEMODE",
        .handler = do_check_safemode,
        .perm_check = always_allow
    },""",
        """    {
        .cmd = KSU_IOCTL_CHECK_SAFEMODE,
        .name = "CHECK_SAFEMODE",
        .handler = do_check_safemode,
        .perm_check = manager_root_or_su
    },""",
    )

    # 2. Gate KSU_INSTALL_MAGIC on manager_root_or_su and hook both x64 and ia32 reboot syscalls cleanly
    edit(
        ksun,
        "hook/syscall_hook.h",
        "extern syscall_fn_t *ksu_syscall_table;",
        "extern syscall_fn_t *ksu_syscall_table;\n#if defined(__x86_64__)\nextern syscall_fn_t *ksu_ia32_syscall_table;\n#endif",
    )

    edit(
        ksun,
        "hook/x86_64/syscall_hook.c",
        "sys_call_ptr_t *ksu_syscall_table = NULL;",
        "sys_call_ptr_t *ksu_syscall_table = NULL;\nsys_call_ptr_t *ksu_ia32_syscall_table = NULL;",
    )

    edit(
        ksun,
        "hook/x86_64/syscall_hook.c",
        """static long my_x64_sys_call(const struct pt_regs *regs, unsigned int nr)
{
    return ksu_syscall_table[nr](regs);
}""",
        """static long my_x64_sys_call(const struct pt_regs *regs, unsigned int nr)
{
    return ksu_syscall_table[nr](regs);
}

static void *ia32_sys_call_patch_addr;
static char ia32_sys_call_patch_orig_insn[14];

static long my_ia32_sys_call(const struct pt_regs *regs, unsigned int nr)
{
    return ksu_ia32_syscall_table[nr](regs);
}""",
    )

    edit(
        ksun,
        "hook/x86_64/syscall_hook.c",
        "    ksu_syscall_table = (sys_call_ptr_t *)ksu_resolve_symbol_for_functable_hook(\"sys_call_table\");\n    pr_info(\"sys_call_table=0x%lx\\n\", (unsigned long)ksu_syscall_table);",
        "    ksu_syscall_table = (sys_call_ptr_t *)ksu_resolve_symbol_for_functable_hook(\"sys_call_table\");\n"
        "    pr_info(\"sys_call_table=0x%lx\\n\", (unsigned long)ksu_syscall_table);\n"
        "    ksu_ia32_syscall_table = (sys_call_ptr_t *)ksu_resolve_symbol_for_functable_hook(\"ia32_sys_call_table\");\n"
        "    pr_info(\"ia32_sys_call_table=0x%lx\\n\", (unsigned long)ksu_ia32_syscall_table);",
    )

    edit(
        ksun,
        "hook/x86_64/syscall_hook.c",
        "    patch_abs_jump(\"x64_sys_call\", &x64_sys_call_patch_addr, my_x64_sys_call, x64_sys_call_patch_orig_insn);",
        "    patch_abs_jump(\"x64_sys_call\", &x64_sys_call_patch_addr, my_x64_sys_call, x64_sys_call_patch_orig_insn);\n"
        "    if (ksu_ia32_syscall_table) {\n"
        "        patch_abs_jump(\"ia32_sys_call\", &ia32_sys_call_patch_addr, my_ia32_sys_call, ia32_sys_call_patch_orig_insn);\n"
        "    }",
    )

    edit(
        ksun,
        "hook/x86_64/syscall_hook.c",
        """    if (x64_sys_call_patch_addr) {
        ret = ksu_patch_text((void *)x64_sys_call_patch_addr, x64_sys_call_patch_orig_insn,
                             sizeof(x64_sys_call_patch_orig_insn), KSU_PATCH_TEXT_FLUSH_ICACHE);
        if (ret) {
            pr_err("restore x64_sys_call err: %d\\n", ret);
        }
    }""",
        """    if (x64_sys_call_patch_addr) {
        ret = ksu_patch_text((void *)x64_sys_call_patch_addr, x64_sys_call_patch_orig_insn,
                             sizeof(x64_sys_call_patch_orig_insn), KSU_PATCH_TEXT_FLUSH_ICACHE);
        if (ret) {
            pr_err("restore x64_sys_call err: %d\\n", ret);
        }
    }
    if (ia32_sys_call_patch_addr) {
        ret = ksu_patch_text((void *)ia32_sys_call_patch_addr, ia32_sys_call_patch_orig_insn,
                             sizeof(ia32_sys_call_patch_orig_insn), KSU_PATCH_TEXT_FLUSH_ICACHE);
        if (ret) {
            pr_err("restore ia32_sys_call err: %d\\n", ret);
        }
    }""",
    )

    edit(
        ksun,
        "supercall/supercall.c",
        '#include "manager/manager_identity.h"',
        '#include "manager/manager_identity.h"\n#include "policy/allowlist.h"\n#if defined(__x86_64__)\n#include "hook/syscall_hook.h"\n#include "hook/patch_memory.h"\n#include <asm/unistd.h>\n#endif',
    )

    edit(
        ksun,
        "supercall/supercall.c",
        """    /* Check if this is a request to install KSU fd */
    if (magic1 == KSU_INSTALL_MAGIC1 && magic2 == KSU_INSTALL_MAGIC2) {
        struct ksu_install_fd_tw *tw;

        tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
        if (!tw)
            return 0;

        tw->outp = (int __user *)arg4;
        tw->cb.func = ksu_install_fd_tw_func;

        if (task_work_add(current, &tw->cb, TWA_RESUME)) {
            kfree(tw);
            pr_warn("install fd add task_work failed\\n");
        }
    }""",
        """    /* Check if this is a request to install KSU fd (restricted to root, manager, or granted su) */
    if (magic1 == KSU_INSTALL_MAGIC1 && magic2 == KSU_INSTALL_MAGIC2) {
        if (!manager_root_or_su())
            return 0;

#if defined(__x86_64__)
        {
            int fd = ksu_install_fd();
            if (fd >= 0 && copy_to_user((int __user *)arg4, &fd, sizeof(fd))) {
                pr_err("install ksu fd reply err\\n");
                ksu_close_fd(fd);
            }
        }
#else
        struct ksu_install_fd_tw *tw;

        tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
        if (!tw)
            return 0;

        tw->outp = (int __user *)arg4;
        tw->cb.func = ksu_install_fd_tw_func;

        if (task_work_add(current, &tw->cb, TWA_RESUME)) {
            kfree(tw);
            pr_warn("install fd add task_work failed\\n");
        }
#endif
    }""",
    )

    edit(
        ksun,
        "supercall/supercall.c",
        """static int reboot_handler_pre(struct kprobe *p, struct pt_regs *regs)
{
    struct pt_regs *real_regs = PT_REAL_REGS(regs);
    int magic1 = (int)PT_REGS_SYSCALL_PARM1(real_regs);
    int magic2 = (int)PT_REGS_PARM2(real_regs);
    unsigned int cmd = (unsigned int)PT_REGS_PARM3(real_regs);
    unsigned long arg4 = (unsigned long)PT_REGS_SYSCALL_PARM4(real_regs);""",
        """static int handle_reboot_args(int magic1, int magic2, unsigned int cmd, unsigned long arg4)
{""",
    )

    edit(
        ksun,
        "supercall/supercall.c",
        """static struct kprobe reboot_kp = {
    .symbol_name = REBOOT_SYMBOL,
    .pre_handler = reboot_handler_pre,
};

void __init ksu_supercalls_init(void)
{
    int rc;

    ksu_supercall_dump_commands();

    rc = register_kprobe(&reboot_kp);
    if (rc) {
        pr_err("reboot kprobe failed: %d\\n", rc);
    } else {
        pr_info("reboot kprobe registered successfully\\n");
    }
}

void __exit ksu_supercalls_exit(void)
{
    unregister_kprobe(&reboot_kp);
    ksu_supercall_cleanup_state();
}""",
        """#if defined(__x86_64__)
#define KSU_IA32_NR_REBOOT 88
static syscall_fn_t ksu_reboot_orig;
static syscall_fn_t ksu_ia32_reboot_orig;

static long __nocfi ksu_reboot_wrapper(const struct pt_regs *regs)
{
    handle_reboot_args((int)PT_REGS_SYSCALL_PARM1(regs), (int)PT_REGS_PARM2(regs),
                       (unsigned int)PT_REGS_PARM3(regs), (unsigned long)PT_REGS_SYSCALL_PARM4(regs));
    return ksu_reboot_orig ? ksu_reboot_orig(regs) : -ENOSYS;
}

static long __nocfi ksu_ia32_reboot_wrapper(const struct pt_regs *regs)
{
    handle_reboot_args((int)(u32)regs->bx, (int)(u32)regs->cx,
                       (unsigned int)(u32)regs->dx, (unsigned long)(u32)regs->si);
    return ksu_ia32_reboot_orig ? ksu_ia32_reboot_orig(regs) : -ENOSYS;
}

void __init ksu_supercalls_init(void)
{
    ksu_supercall_dump_commands();
    ksu_syscall_table_hook(__NR_reboot, ksu_reboot_wrapper, &ksu_reboot_orig);
    if (ksu_ia32_syscall_table) {
        syscall_fn_t fn32 = ksu_ia32_reboot_wrapper;
        ksu_ia32_reboot_orig = READ_ONCE(ksu_ia32_syscall_table[KSU_IA32_NR_REBOOT]);
        if (ksu_patch_text(&ksu_ia32_syscall_table[KSU_IA32_NR_REBOOT], &fn32, sizeof(fn32), KSU_PATCH_TEXT_FLUSH_DCACHE) == 0) {
            pr_info("ia32 reboot hooked via ia32_sys_call_table[%d]\\n", KSU_IA32_NR_REBOOT);
        } else {
            ksu_ia32_reboot_orig = NULL;
        }
    }
    pr_info("reboot hooked via sys_call_table (no kprobe)\\n");
}

void __exit ksu_supercalls_exit(void)
{
    if (ksu_ia32_syscall_table && ksu_ia32_reboot_orig) {
        ksu_patch_text(&ksu_ia32_syscall_table[KSU_IA32_NR_REBOOT], &ksu_ia32_reboot_orig, sizeof(ksu_ia32_reboot_orig), KSU_PATCH_TEXT_FLUSH_DCACHE);
        ksu_ia32_reboot_orig = NULL;
    }
    ksu_syscall_table_unhook(__NR_reboot);
    ksu_supercall_cleanup_state();
}
#else
static int reboot_handler_pre(struct kprobe *p, struct pt_regs *regs)
{
    struct pt_regs *real_regs = PT_REAL_REGS(regs);
    return handle_reboot_args((int)PT_REGS_SYSCALL_PARM1(real_regs), (int)PT_REGS_PARM2(real_regs),
                              (unsigned int)PT_REGS_PARM3(real_regs), (unsigned long)PT_REGS_SYSCALL_PARM4(real_regs));
}

static struct kprobe reboot_kp = {
    .symbol_name = REBOOT_SYMBOL,
    .pre_handler = reboot_handler_pre,
};

void __init ksu_supercalls_init(void)
{
    int rc;

    ksu_supercall_dump_commands();

    rc = register_kprobe(&reboot_kp);
    if (rc) {
        pr_err("reboot kprobe failed: %d\\n", rc);
    } else {
        pr_info("reboot kprobe registered successfully\\n");
    }
}

void __exit ksu_supercalls_exit(void)
{
    unregister_kprobe(&reboot_kp);
    ksu_supercall_cleanup_state();
}
#endif""",
    )

    # 3. Spoof /sys/fs/selinux/enforce -> "1" and enforce netlink RTM_GETLINK/RTM_GETNEIGH denials for non-root umounted apps
    edit(
        ksun,
        "feature/selinux_hide.c",
        '#include "ksu.h"\n#include "policy/feature.h"',
        '#include "ksu.h"\n#include "policy/allowlist.h"\n#include "policy/feature.h"\n'
        '#include <linux/netlink.h>\n#include <linux/rtnetlink.h>\n#include <linux/skbuff.h>\n#include <net/sock.h>',
    )

    edit(
        ksun,
        "feature/selinux_hide.c",
        "static int my_setprocattr(const char *name, void *value, size_t size);\nstruct ksu_lsm_hook selinux_setprocattr_hook = KSU_LSM_HOOK_INIT(setprocattr, \"selinux_setprocattr\", my_setprocattr, 0);",
        "static int my_setprocattr(const char *name, void *value, size_t size);\nstruct ksu_lsm_hook selinux_setprocattr_hook = KSU_LSM_HOOK_INIT(setprocattr, \"selinux_setprocattr\", my_setprocattr, 0);\n\n"
        "typedef int (*netlink_send_fn)(struct sock *sk, struct sk_buff *skb);\n"
        "static int __nocfi my_netlink_send(struct sock *sk, struct sk_buff *skb);\n"
        "static struct ksu_lsm_hook selinux_netlink_send_hook = KSU_LSM_HOOK_INIT(netlink_send, \"selinux_netlink_send\", my_netlink_send, 0);",
    )

    edit(
        ksun,
        "feature/selinux_hide.c",
        "call_orig:\n    return ((setprocattr_fn)selinux_setprocattr_hook.original)(name, value, size);\n}",
        """call_orig:
    return ((setprocattr_fn)selinux_setprocattr_hook.original)(name, value, size);
}

static int __nocfi my_netlink_send(struct sock *sk, struct sk_buff *skb)
{
    if (unlikely(current_uid().val >= 10000 && ksu_selinux_hide_enabled &&
                 ksu_uid_should_umount(current_uid().val) &&
                 sk && skb && sk->sk_family == AF_NETLINK &&
                 sk->sk_protocol == NETLINK_ROUTE && sk->sk_security)) {
        unsigned int data_len = skb->len;
        unsigned char *data = skb->data;
        struct sk_security_struct *sksec = sk->sk_security;
        u32 checked_perm = 0;

        while (data_len >= NLMSG_HDRLEN) {
            struct nlmsghdr *nlh = (struct nlmsghdr *)data;
            unsigned int msg_len;
            u32 need_perm = 0;

            if (nlh->nlmsg_len < NLMSG_HDRLEN || nlh->nlmsg_len > data_len)
                break;

            if (nlh->nlmsg_type == RTM_GETLINK) {
#ifdef NETLINK_ROUTE_SOCKET__NLMSG_READPRIV
                need_perm = NETLINK_ROUTE_SOCKET__NLMSG_READPRIV;
#else
                need_perm = 0x00800000U;
#endif
            } else if (nlh->nlmsg_type == RTM_GETNEIGH || nlh->nlmsg_type == RTM_GETNEIGHTBL) {
#ifdef NETLINK_ROUTE_SOCKET__NLMSG_GETNEIGH
                need_perm = NETLINK_ROUTE_SOCKET__NLMSG_GETNEIGH;
#elif defined(NETLINK_ROUTE_SOCKET__NLMSG_READPRIV)
                need_perm = NETLINK_ROUTE_SOCKET__NLMSG_READPRIV;
#else
                need_perm = 0x01000000U;
#endif
            }

            if (need_perm && !(checked_perm & need_perm)) {
                struct selinux_policy *live_policy;
                u32 mysid = current_sid();
                bool known = false;
                bool allowed = true;

                rcu_read_lock();
                live_policy = rcu_dereference(selinux_state.policy);
                if (live_policy && live_policy->sidtab &&
                    sidtab_search(live_policy->sidtab, mysid) &&
                    sidtab_search(live_policy->sidtab, sksec->sid)) {
                    struct av_decision avd;
                    known = true;
                    security_compute_av_user_with_policy(live_policy, mysid, sksec->sid, sksec->sclass, &avd);
                    allowed = ((avd.allowed & need_perm) == need_perm);
                }
                rcu_read_unlock();

                if (known && !allowed)
                    return -EACCES;
                checked_perm |= need_perm;
            }

            msg_len = NLMSG_ALIGN(nlh->nlmsg_len);
            if (msg_len >= data_len)
                break;
            data_len -= msg_len;
            data += msg_len;
        }
    }
    return ((netlink_send_fn)selinux_netlink_send_hook.original)(sk, skb);
}""",
    )

    edit(
        ksun,
        "feature/selinux_hide.c",
        """    ret = ksu_lsm_hook(&selinux_setprocattr_hook);
    if (ret) {
        pr_err("selinux_hide: init: selinux_setprocattr_hook err: %d\\n", ret);
        goto unhook;
    }""",
        """    ret = ksu_lsm_hook(&selinux_setprocattr_hook);
    if (ret) {
        pr_err("selinux_hide: init: selinux_setprocattr_hook err: %d\\n", ret);
        goto unhook;
    }

    ret = ksu_lsm_hook(&selinux_netlink_send_hook);
    if (ret) {
        pr_warn("selinux_hide: init: selinux_netlink_send_hook err: %d\\n", ret);
    }""",
    )

    edit(
        ksun,
        "feature/selinux_hide.c",
        "    ksu_lsm_unhook(&selinux_setprocattr_hook);",
        "    ksu_lsm_unhook(&selinux_netlink_send_hook);\n    ksu_lsm_unhook(&selinux_setprocattr_hook);",
    )

    edit(
        ksun,
        "feature/selinux_hide.c",
        "static void hook_selinux_status_open();",
        """typedef ssize_t (*sel_read_enforce_fn)(struct file *filp, char __user *buf, size_t count, loff_t *ppos);
static sel_read_enforce_fn orig_sel_read_enforce, *sel_read_enforce_slot;
static ssize_t my_sel_read_enforce(struct file *filp, char __user *buf, size_t count, loff_t *ppos)
{
    if (likely(current_uid().val >= 10000 && ksu_selinux_hide_enabled && ksu_uid_should_umount(current_uid().val))) {
        return simple_read_from_buffer(buf, count, ppos, "1", 1);
    }
    return orig_sel_read_enforce(filp, buf, count, ppos);
}

static void hook_selinux_enforce_read(void)
{
    if (orig_sel_read_enforce)
        return;
    if (!sel_read_enforce_slot) {
        struct file_operations *ops = find_kernel_symbol_exact("sel_enforce_ops");
        if (!ops) {
            pr_err("selinux_hide: sel_enforce_ops not found, enforce read spoof will not work\\n");
            return;
        }
        sel_read_enforce_slot = (sel_read_enforce_fn *)&ops->read;
    }
    sel_read_enforce_fn new_fn = my_sel_read_enforce;
    orig_sel_read_enforce = *sel_read_enforce_slot;
    int ret = ksu_patch_text(sel_read_enforce_slot, &new_fn, sizeof(new_fn), KSU_PATCH_TEXT_FLUSH_DCACHE);
    if (ret) {
        pr_err("selinux_hide: init: patch_text sel_read_enforce err: %d\\n", ret);
        sel_read_enforce_slot = NULL;
        orig_sel_read_enforce = NULL;
    }
}

static void hook_selinux_status_open();""",
    )

    edit(
        ksun,
        "feature/selinux_hide.c",
        "    hook_selinux_status_open();",
        "    hook_selinux_status_open();\n    hook_selinux_enforce_read();",
    )

    edit(
        ksun,
        "feature/selinux_hide.c",
        """    if (sel_open_handle_status_slot && orig_sel_open_handle_status) {
        ret = ksu_patch_text(sel_open_handle_status_slot, &orig_sel_open_handle_status,
                             sizeof(orig_sel_open_handle_status), KSU_PATCH_TEXT_FLUSH_DCACHE);
        orig_sel_open_handle_status = NULL;
        if (ret) {
            pr_err("selinux_hide: exit: patch_text sel_open_handle_status err: %d\\n", ret);
        }
    }""",
        """    if (sel_open_handle_status_slot && orig_sel_open_handle_status) {
        ret = ksu_patch_text(sel_open_handle_status_slot, &orig_sel_open_handle_status,
                             sizeof(orig_sel_open_handle_status), KSU_PATCH_TEXT_FLUSH_DCACHE);
        orig_sel_open_handle_status = NULL;
        if (ret) {
            pr_err("selinux_hide: exit: patch_text sel_open_handle_status err: %d\\n", ret);
        }
    }
    if (sel_read_enforce_slot && orig_sel_read_enforce) {
        ret = ksu_patch_text(sel_read_enforce_slot, &orig_sel_read_enforce,
                             sizeof(orig_sel_read_enforce), KSU_PATCH_TEXT_FLUSH_DCACHE);
        orig_sel_read_enforce = NULL;
        if (ret) {
            pr_err("selinux_hide: exit: patch_text sel_read_enforce err: %d\\n", ret);
        }
    }""",
    )

    edit(
        ksun,
        "feature/selinux_hide.c",
        "    hook_selinux_status_open();\n}",
        "    hook_selinux_status_open();\n    hook_selinux_enforce_read();\n}",
    )


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("ksun_kernel_dir", type=Path, help="Path to KernelSU-Next/kernel directory")
    args = ap.parse_args()
    apply_hardening(args.ksun_kernel_dir)
    print("Applied KernelSU-Next x86_64 hardening cleanly.")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
import argparse
from pathlib import Path

ap = argparse.ArgumentParser(description="Port susfs4ksu-for-lkm kernel sources to MuMu x86_64")
ap.add_argument("susfs_dir", nargs="?", default="/root/ksu_build/susfs_x86_64", type=Path)
ROOT = ap.parse_args().susfs_dir

def edit(rel, old, new, must=True):
    p = ROOT / rel
    txt = p.read_text()
    if old not in txt:
        if must:
            raise RuntimeError(f"Pattern not found in {rel}:\n{old[:200]}")
        return False
    p.write_text(txt.replace(old, new, 1))
    return True

def edit_all(rel, old, new):
    p = ROOT / rel
    txt = p.read_text()
    p.write_text(txt.replace(old, new))

# 1. Create susfs_regs.h
(ROOT / "susfs_regs.h").write_text("""/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __SUSFS_REGS_H
#define __SUSFS_REGS_H

#include <linux/ptrace.h>
#include <linux/sched.h>
#include <asm/syscall.h>

static inline unsigned long susfs_karg(struct pt_regs *regs, unsigned int n)
{
\treturn regs_get_kernel_argument(regs, n);
}

static inline void susfs_karg_set(struct pt_regs *regs, unsigned int n, unsigned long val)
{
#ifdef __x86_64__
\tswitch (n) {
\tcase 0: regs->di = val; break;
\tcase 1: regs->si = val; break;
\tcase 2: regs->dx = val; break;
\tcase 3: regs->cx = val; break;
\tcase 4: regs->r8 = val; break;
\tcase 5: regs->r9 = val; break;
\t}
#else
\tif (n < 8)
\t\tregs->regs[n] = val;
#endif
}

static inline void susfs_kprobe_ret(struct pt_regs *regs, long val)
{
#ifdef __x86_64__
\tregs->ax = (unsigned long)val;
\tregs->ip = *(unsigned long *)regs->sp;
\tregs->sp += sizeof(unsigned long);
#else
\tregs_set_return_value(regs, val);
\tregs->pc = regs->regs[30];
#endif
}

static inline void susfs_set_retval(struct pt_regs *regs, unsigned long val)
{
#ifdef __x86_64__
\tregs->ax = val;
#else
\tregs->regs[0] = val;
#endif
}

static inline unsigned long susfs_sys_arg(const struct pt_regs *regs, unsigned int n)
{
\tunsigned long args[6];

\tif (n >= 6)
\t\treturn 0;
\tsyscall_get_arguments(current, (struct pt_regs *)regs, args);
\treturn args[n];
}

#endif /* __SUSFS_REGS_H */
""")

# 2. Rewrite Makefile without HooKern and kallrecon, add selinux include paths
mk = (ROOT / "Makefile").read_text()
new_mk_lines = []
for line in mk.splitlines():
    if "kallrecon/" in line or "HooKern" in line or "CFLAGS_hk_" in line or "HK_NO_" in line:
        continue
    if "susfs_guard_lkm-objs := susfs_main.o" in line:
        line = line.replace("susfs_main.o", "susfs_main.o mumu_overlay.o")
    if "ccflags-y += -I$(srctree)/fs" in line:
        new_mk_lines.append(line)
        new_mk_lines.append("ccflags-y += -I$(srctree)/security/selinux/include -I$(srctree)/security/selinux -I$(objtree)/security/selinux")
        continue
    new_mk_lines.append(line)
(ROOT / "Makefile").write_text("\n".join(new_mk_lines) + "\n")

# 3. Rewrite symbol_resolver.c for x86_64 using kallsyms_lookup_name + kallsyms_on_each_symbol + kallsyms_lookup
(ROOT / "symbol_resolver.c").write_text("""/* SPDX-License-Identifier: GPL-2.0 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kallsyms.h>
#include <linux/string.h>
#include <linux/version.h>

#include "symbol_resolver.h"
#include "susfs_log.h"

extern unsigned long kallsyms_lookup_name(const char *name);

static int (*sr_on_each_symbol)(int (*fn)(void *, const char *, struct module *, unsigned long),
\t\t\t\tvoid *data);
static const char *(*sr_lookup)(unsigned long addr, unsigned long *symbolsize,
\t\t\t\tunsigned long *offset, char **modname, char *namebuf);
static bool sr_ready;

unsigned long find_kernel_symbol_exact_any(const char *symbol_name)
{
\tif (!symbol_name || !symbol_name[0] || !sr_ready)
\t\treturn 0;
\treturn kallsyms_lookup_name(symbol_name);
}

unsigned long ksu_kallsyms_lookup_name(const char *name)
{
\treturn find_kernel_symbol_exact_any(name);
}

unsigned long find_kernel_symbol_exact(const char *symbol_name)
{
\tunsigned long addr;
\tchar buf[KSYM_SYMBOL_LEN];
\tchar *mod = NULL;

\taddr = find_kernel_symbol_exact_any(symbol_name);
\tif (!addr)
\t\treturn 0;
\tif (!sr_lookup)
\t\treturn addr;
\tif (!sr_lookup(addr, NULL, NULL, &mod, buf))
\t\treturn 0;
\tif (mod) {
\t\tpr_warn("ignore symbol %s of module %s\\n", symbol_name, mod);
\t\treturn 0;
\t}
\treturn addr;
}

void *ksu_resolve_symbol_for_functable_hook(const char *symbol_name)
{
\tunsigned long addr = find_kernel_symbol_exact(symbol_name);
\treturn addr ? (void *)addr : NULL;
}

struct sr_collect {
\tconst char *name;
\tunsigned long *addrs;
\tint max;
\tint n;
};

static int sr_collect_cb(void *data, const char *namebuf, struct module *mod, unsigned long addr)
{
\tstruct sr_collect *c = data;

\tif (mod || !namebuf || strcmp(namebuf, c->name))
\t\treturn 0;
\tif (c->n < c->max)
\t\tc->addrs[c->n++] = addr;
\treturn c->n >= c->max ? 1 : 0;
}

int ksu_find_symbol_all(const char *name, unsigned long *addrs, int max)
{
\tstruct sr_collect c = { .name = name, .addrs = addrs, .max = max, .n = 0 };

\tif (!sr_ready || !name || !name[0] || !addrs || max <= 0)
\t\treturn 0;
\tif (sr_on_each_symbol) {
\t\tsr_on_each_symbol(sr_collect_cb, &c);
\t\treturn c.n;
\t}
\t{
\t\tunsigned long a = find_kernel_symbol_exact(name);
\t\tif (a) {
\t\t\taddrs[0] = a;
\t\t\treturn 1;
\t\t}
\t}
\treturn 0;
}

int ksu_symbol_name_of(unsigned long addr, char *buf, char **module_out)
{
\tchar *mod = NULL;

\tif (module_out)
\t\t*module_out = NULL;
\tif (!buf)
\t\treturn -EINVAL;
\tbuf[0] = '\\0';
\tif (!sr_ready || !addr || !sr_lookup)
\t\treturn -ENOSYS;
\tif (!sr_lookup(addr, NULL, NULL, &mod, buf))
\t\treturn -ENOENT;
\tif (module_out)
\t\t*module_out = mod;
\treturn (int)strlen(buf);
}

int ksu_symbol_is_start(unsigned long addr, const char *name)
{
\tchar buf[KSYM_SYMBOL_LEN];
\tunsigned long off = 0;
\tchar *mod = NULL;

\tif (!sr_ready || !addr || !name || !name[0] || !sr_lookup)
\t\treturn 0;
\tif (!sr_lookup(addr, NULL, &off, &mod, buf))
\t\treturn 0;
\tif (mod || off != 0)
\t\treturn 0;
\treturn !strcmp(buf, name);
}

int ksu_addr_is_named(unsigned long addr, const char *name)
{
\tchar buf[KSYM_SYMBOL_LEN];
\tchar *mod = NULL;

\tif (!sr_ready || !addr || !name || !name[0] || !sr_lookup)
\t\treturn 0;
\tif (!sr_lookup(addr, NULL, NULL, &mod, buf))
\t\treturn 0;
\tif (mod)
\t\treturn 0;
\treturn !strcmp(buf, name);
}

int ksu_init_symbol_resolver(void)
{
\tif (sr_ready)
\t\treturn 0;
\tsr_on_each_symbol = (void *)kallsyms_lookup_name("kallsyms_on_each_symbol");
\tsr_lookup = (void *)kallsyms_lookup_name("kallsyms_lookup");
\tif (!sr_lookup) {
\t\tpr_err("susfs symbol_resolver: kallsyms_lookup missing\\n");
\t\treturn -ENOENT;
\t}
\tsr_ready = true;
\tSUSFS_LOGI("susfs symbol_resolver ready (x86_64 kallsyms)\\n");
\treturn 0;
}
""")

# 4. Rewrite patch_memory.c for x86_64 matching susfs patch_memory.h
(ROOT / "patch_memory.c").write_text("""/* SPDX-License-Identifier: GPL-2.0 */
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/stop_machine.h>
#include <linux/uaccess.h>
#include <linux/cpumask.h>
#include <asm/fixmap.h>
#include <asm/io.h>
#include <asm/pgtable.h>
#include <asm/cacheflush.h>

#include "patch_memory.h"

struct susfs_patch_text_info {
\tvoid *dst;
\tvoid *src;
\tsize_t len;
\tatomic_t cpu_count;
\tint flags;
};

static unsigned long susfs_phys_from_virt(unsigned long addr, int *err)
{
\tstruct page *page = NULL;

\t*err = 0;
\tif (is_vmalloc_or_module_addr((const void *)addr)) {
\t\tpage = vmalloc_to_page((const void *)addr);
\t\tif (!page) {
\t\t\t*err = -EFAULT;
\t\t\treturn 0;
\t\t}
\t\treturn page_to_phys(page) + (addr & ~PAGE_MASK);
\t}
\treturn __pa_symbol(addr);
}

static int ksu_patch_text_nosync(void *dst, void *src, size_t len, int flags)
{
\tunsigned long p = (unsigned long)dst;
\tint phy_err = 0, ret;
\tunsigned long phy = susfs_phys_from_virt(p, &phy_err);
\tvoid *map;

\tif (phy_err)
\t\treturn phy_err;
\tset_fixmap(FIX_BTMAP_BEGIN, phy & PAGE_MASK);
\tmap = (void *)(fix_to_virt(FIX_BTMAP_BEGIN) + (phy & ~PAGE_MASK));
\tret = (int)copy_to_kernel_nofault(map, src, len);
\tclear_fixmap(FIX_BTMAP_BEGIN);
\treturn ret;
}

static int ksu_patch_text_cb(void *arg)
{
\tstruct susfs_patch_text_info *pp = arg;
\tint ret = 0;

\tif (atomic_inc_return(&pp->cpu_count) == num_online_cpus()) {
\t\tret = ksu_patch_text_nosync(pp->dst, pp->src, pp->len, pp->flags);
\t\tatomic_inc(&pp->cpu_count);
\t} else {
\t\twhile (atomic_read(&pp->cpu_count) <= num_online_cpus())
\t\t\tcpu_relax();
\t}
\treturn ret;
}

int ksu_patch_text(void *dst, void *src, size_t len, int flags)
{
\tstruct susfs_patch_text_info info = {
\t\t.dst = dst,
\t\t.src = src,
\t\t.len = len,
\t\t.cpu_count = ATOMIC_INIT(0),
\t\t.flags = flags,
\t};

\treturn stop_machine(ksu_patch_text_cb, &info, cpu_online_mask);
}

int ksu_patch_memory_init(void)
{
\treturn 0;
}
""")

# 5. Update imports_guard.c (replace arm64-specific symbols and addr min)
edit("imports_guard.c", "#include <asm/memory.h>", "#include <asm/page.h>")
edit("imports_guard.c",
     "    IMP(__set_fixmap),\n    IMP_DATA(memstart_addr),\n    IMP_DATA(arm64_use_ng_mappings),",
     "    IMP(native_set_fixmap),\n    IMP(kallsyms_lookup_name),")
edit("imports_guard.c", "#define SUSFS_IMPORT_ADDR_MIN 0xff00000000000000UL", "#define SUSFS_IMPORT_ADDR_MIN 0xffff800000000000UL")

# 6. Update btf_layout.c to return -EOPNOTSUPP when no BTF data exists
edit_all("btf_layout.c", "return -ENOENT;", "return -EOPNOTSUPP;")
edit_all("btf_layout.c", "return -ENODATA;", "return -EOPNOTSUPP;")

# 7. Update susfs_main.c: fallback control SID without BTF + fix warning message
edit("susfs_main.c",
     "#include \"susfs_log.h\"",
     "#include \"susfs_log.h\"\n#ifdef CONFIG_SECURITY_SELINUX\n#include \"objsec.h\"\n#endif")
edit("susfs_main.c",
     """    if (susfs_btf_layout_init())
        return false;
    /* Every Android 5.15 here carries the per-LSM blob allocation even though the split landed
     * upstream later: inode->i_security is then a blob whose SELinux slot starts at
     * selinux_blob_sizes.lbs_inode.  A kernel without that symbol is the older shape, where
     * inode->i_security IS the struct and the base stays 0. */
    blob_sizes = find_kernel_symbol_exact("selinux_blob_sizes");
    if (blob_sizes) {
        if (susfs_btf_member_offset("lsm_blob_sizes", "lbs_inode", "int",
                                    &lbs_inode_off))
            return false;
        sel_off = READ_ONCE(*(int *)((char *)blob_sizes + lbs_inode_off));
        if (sel_off < 0 || sel_off > 4096)
            return false;
        susfs_isec_base_offset = (size_t)sel_off;
    }
    rc = susfs_btf_member_offset("inode_security_struct", "sid", "uint",
                                 &susfs_isec_sid_offset);
    return !rc;""",
     """    blob_sizes = find_kernel_symbol_exact("selinux_blob_sizes");
    if (susfs_btf_layout_init()) {
#ifdef CONFIG_SECURITY_SELINUX
        if (blob_sizes) {
            sel_off = READ_ONCE(*(int *)((char *)blob_sizes + offsetof(struct lsm_blob_sizes, lbs_inode)));
            if (sel_off < 0 || sel_off > 4096)
                return false;
            susfs_isec_base_offset = (size_t)sel_off;
        }
        susfs_isec_sid_offset = offsetof(struct inode_security_struct, sid);
        return true;
#else
        return false;
#endif
    }
    if (blob_sizes) {
        if (susfs_btf_member_offset("lsm_blob_sizes", "lbs_inode", "int",
                                    &lbs_inode_off))
            return false;
        sel_off = READ_ONCE(*(int *)((char *)blob_sizes + lbs_inode_off));
        if (sel_off < 0 || sel_off > 4096)
            return false;
        susfs_isec_base_offset = (size_t)sel_off;
    }
    rc = susfs_btf_member_offset("inode_security_struct", "sid", "uint",
                                 &susfs_isec_sid_offset);
    return !rc;""")
edit_all("susfs_main.c", "__arm64_sys_reboot", "__x64_sys_reboot")
edit("susfs_main.c",
     "    SUSFS_L_SUS_MAP,\n    SUSFS_L_SUS_MOUNT,",
     "    SUSFS_L_SUS_MAP,\n    SUSFS_L_MUMU_OVERLAY,\n    SUSFS_L_SUS_MOUNT,")
edit("susfs_main.c",
     "    { \"sus_map\",\tsusfs_sus_map_init,\t\tsusfs_sus_map_exit,\tfalse, SUSFS_FEAT_SUS_MAP },",
     "    { \"sus_map\",\tsusfs_sus_map_init,\t\tsusfs_sus_map_exit,\tfalse, SUSFS_FEAT_SUS_MAP },\n    { \"mumu_overlay\",\tmumu_overlay_init,\t\tmumu_overlay_exit,\tfalse, -1 },")
edit("susfs_main.c",
     "    { SUSFS_L_SUS_MAP, false },\n    { SUSFS_L_SUS_MOUNT, false },",
     "    { SUSFS_L_SUS_MAP, false },\n    { SUSFS_L_MUMU_OVERLAY, false },\n    { SUSFS_L_SUS_MOUNT, false },")
edit("susfs_main.c",
     "enum susfs_layer_id {",
     "extern int mumu_overlay_init(void);\nextern void mumu_overlay_exit(void);\nenum susfs_layer_id {")

# 21. Create mumu_overlay.c for Linux 6.1 x86_64
(ROOT / "mumu_overlay.c").write_text("""// SPDX-License-Identifier: GPL-2.0-only
#include <linux/module.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/namei.h>
#include <linux/statfs.h>
#include <linux/mount.h>
#include <linux/seq_file.h>
#include <linux/string.h>
#include <linux/magic.h>
#include <linux/cred.h>
#include <linux/kprobes.h>
#include <linux/rcupdate.h>
#include <linux/prctl.h>
#include <asm/unistd.h>
#include "ksu_umount_gate.h"
#include "susfs_fp_hook.h"
#include "symbol_resolver.h"
#include "patch_memory.h"
#include "susfs_kprobe.h"
#include "susfs_regs.h"
#include "susfs_log.h"

static bool overlay_hide = true;
module_param(overlay_hide, bool, 0600);

static void (*ovl_lower_fn)(struct dentry *, struct path *);
static const struct cred *(*ovl_creds_fn)(struct super_block *);
static int (*ovl_real_statfs)(const struct path *, struct kstatfs *);
static int (*ovl_real_getattr)(const struct path *, struct kstat *, u32, unsigned int);
static int (*orig_ovl_statfs)(struct dentry *, struct kstatfs *);
static int (*orig_ovl_getattr)(struct user_namespace *, const struct path *, struct kstat *, u32, unsigned int);
static int (*orig_ovl_iterate)(struct file *, struct dir_context *);

static const struct super_operations *ovl_super_ops;
static const struct file_operations *ovl_dir_ops;
static const struct inode_operations *ovl_inode_ops[4];
static unsigned int patched_inodes;
static bool patched_statfs, patched_iterate, flags_armed, mounts_armed, mountinfo_armed, unix_armed, status_armed;

static bool overlay_filter(void)
{
\treturn READ_ONCE(overlay_hide) && susfs_is_current_proc_umounted_app();
}

static int __nocfi mumu_overlay_statfs(struct dentry *dentry, struct kstatfs *buf)
{
\tstruct path lower = {};

\tif (overlay_filter())
\t\tovl_lower_fn(dentry->d_sb->s_root, &lower);
\tif (lower.dentry && lower.mnt)
\t\treturn ovl_real_statfs(&lower, buf);
\treturn orig_ovl_statfs(dentry, buf);
}

static int __nocfi mumu_overlay_getattr(struct user_namespace *mnt_userns, const struct path *path,
\t\t\t\t\tstruct kstat *stat, u32 request_mask, unsigned int flags)
{
\tstruct path lower = {};
\tint rc;

\tif (!READ_ONCE(overlay_hide))
\t\treturn orig_ovl_getattr(mnt_userns, path, stat, request_mask, flags);

\tif (susfs_is_current_proc_umounted_app()) {
\t\tconst struct cred *saved;

\t\tovl_lower_fn(path->dentry, &lower);
\t\tif (!lower.dentry || !lower.mnt)
\t\t\treturn orig_ovl_getattr(mnt_userns, path, stat, request_mask, flags);
\t\tsaved = ovl_creds_fn(path->dentry->d_sb);
\t\trc = ovl_real_getattr(&lower, stat, request_mask, flags);
\t\tif (saved)
\t\t\trevert_creds(saved);
\t\treturn rc;
\t}

\trc = orig_ovl_getattr(mnt_userns, path, stat, request_mask, flags);
\tif (rc == 0) {
\t\tovl_lower_fn(path->dentry, &lower);
\t\tif (lower.dentry && lower.dentry->d_sb)
\t\t\tstat->dev = lower.dentry->d_sb->s_dev;
\t}
\treturn rc;
}

static int __nocfi mumu_overlay_iterate(struct file *file, struct dir_context *ctx)
{
\tstruct path lower = {};
\tconst struct cred *saved;
\tstruct file *real;
\tint rc;

\tif (overlay_filter())
\t\tovl_lower_fn(file->f_path.dentry, &lower);
\tif (!lower.dentry || !lower.mnt)
\t\treturn orig_ovl_iterate(file, ctx);
\tsaved = ovl_creds_fn(file->f_path.dentry->d_sb);
\treal = dentry_open(&lower, file->f_flags | O_NOATIME, current_cred());
\tif (saved)
\t\trevert_creds(saved);
\tif (IS_ERR(real))
\t\treturn PTR_ERR(real);
\treal->f_pos = ctx->pos;
\trc = iterate_dir(real, ctx);
\tfput(real);
\treturn rc;
}

static unsigned long ovl_lower_flags(struct vfsmount *mnt)
{
\tunsigned long flags = ST_VALID, m = mnt->mnt_flags, s = mnt->mnt_sb->s_flags;

\tif ((m & MNT_READONLY) || (s & SB_RDONLY)) flags |= ST_RDONLY;
\tif (m & MNT_NOSUID) flags |= ST_NOSUID;
\tif (m & MNT_NODEV) flags |= ST_NODEV;
\tif (m & MNT_NOEXEC) flags |= ST_NOEXEC;
\tif (m & MNT_NOATIME) flags |= ST_NOATIME;
\tif (m & MNT_NODIRATIME) flags |= ST_NODIRATIME;
\tif (m & MNT_RELATIME) flags |= ST_RELATIME;
\tif (s & SB_SYNCHRONOUS) flags |= ST_SYNCHRONOUS;
\tif (s & SB_MANDLOCK) flags |= ST_MANDLOCK;
\treturn flags;
}

struct overlay_statfs_call {
\tstruct kstatfs *buf;
\tunsigned long flags;
};

static int __nocfi overlay_flags_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
\tstruct overlay_statfs_call *call = (void *)ri->data;
\tconst struct path *path = (const struct path *)susfs_karg(regs, 0);
\tstruct path lower = {};

\tcall->buf = NULL;
\tif (!overlay_filter() || !path || !path->dentry ||
\t    path->dentry->d_sb->s_magic != OVERLAYFS_SUPER_MAGIC)
\t\treturn 1;
\tovl_lower_fn(path->dentry->d_sb->s_root, &lower);
\tif (!lower.mnt || !lower.dentry)
\t\treturn 1;
\tcall->buf = (struct kstatfs *)susfs_karg(regs, 1);
\tcall->flags = ovl_lower_flags(lower.mnt) | ST_RDONLY;
\treturn 0;
}

static int overlay_flags_return(struct kretprobe_instance *ri, struct pt_regs *regs)
{
\tstruct overlay_statfs_call *call = (void *)ri->data;

\tif (call->buf && regs_return_value(regs) == 0)
\t\tcall->buf->f_flags = call->flags;
\treturn 0;
}

static struct kretprobe overlay_flags_probe = {
\t.kp.symbol_name = "vfs_statfs",
\t.entry_handler = overlay_flags_entry,
\t.handler = overlay_flags_return,
\t.data_size = sizeof(struct overlay_statfs_call),
\t.maxactive = 64,
};

struct overlay_seq_call {
\tstruct seq_file *m;
\tsize_t prev_count;
};

static int __nocfi overlay_seq_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
\tstruct overlay_seq_call *call = (void *)ri->data;
\tstruct seq_file *m = (struct seq_file *)susfs_karg(regs, 0);

\tcall->m = NULL;
\tif (!overlay_filter() || !m)
\t\treturn 1;
\tcall->m = m;
\tcall->prev_count = m->count;
\treturn 0;
}

static int __nocfi proc_unix_seq_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
\tstruct overlay_seq_call *call = (void *)ri->data;
\tstruct seq_file *m = (struct seq_file *)susfs_karg(regs, 0);

\tcall->m = NULL;
\tif (!susfs_is_current_proc_umounted_app() || !m)
\t\treturn 1;
\tcall->m = m;
\tcall->prev_count = m->count;
\treturn 0;
}

static bool unix_socket_line_hidden(const char *p, size_t len)
{
\tstatic const char *const needles[] = {
\t\t"/data/adb/",
\t\t".teesim-ctl",
\t\t"rezygisk",
\t\t"zygisk",
\t\t"lsposed",
\t\t"@lspd",
\t\t"trickystore",
\t\t"shamiko",
\t\t"magisk",
\t\t"riru",
\t};
\tsize_t i;

\tfor (i = 0; i < ARRAY_SIZE(needles); i++) {
\t\tif (strnstr(p, needles[i], len))
\t\t\treturn true;
\t}
\treturn false;
}

static int proc_unix_seq_return(struct kretprobe_instance *ri, struct pt_regs *regs)
{
\tstruct overlay_seq_call *call = (void *)ri->data;
\tstruct seq_file *m = call->m;

\tif (!m || regs_return_value(regs) != 0 || !m->buf ||
\t    m->count <= call->prev_count || m->count >= m->size)
\t\treturn 0;
\tif (unix_socket_line_hidden(m->buf + call->prev_count, m->count - call->prev_count))
\t\tm->count = call->prev_count;
\treturn 0;
}

static int overlay_vfsmnt_return(struct kretprobe_instance *ri, struct pt_regs *regs)
{
\tstatic const char rep[] = "/dev/block/sda6 /system ext4 ro,seclabel,noatime 0 0\\n";
\tstruct overlay_seq_call *call = (void *)ri->data;
\tstruct seq_file *m = call->m;
\tsize_t len;
\tchar *p;

\tif (!m || regs_return_value(regs) != 0 || !m->buf ||
\t    m->count <= call->prev_count || m->count >= m->size)
\t\treturn 0;
\tlen = m->count - call->prev_count;
\tp = m->buf + call->prev_count;
\tif (len > 24 && len >= sizeof(rep) - 1 &&
\t    memcmp(p, "overlay /system overlay ", 24) == 0) {
\t\tmemcpy(p, rep, sizeof(rep) - 1);
\t\tm->count = call->prev_count + sizeof(rep) - 1;
\t}
\treturn 0;
}

static int overlay_mountinfo_return(struct kretprobe_instance *ri, struct pt_regs *regs)
{
\tstatic const char tail[] = " - ext4 /dev/block/sda6 ro,seclabel\\n";
\tstruct overlay_seq_call *call = (void *)ri->data;
\tstruct seq_file *m = call->m;
\tsize_t len, tail_off;
\tchar *p, *sys, *sep, *rw;

\tif (!m || regs_return_value(regs) != 0 || !m->buf ||
\t    m->count <= call->prev_count || m->count >= m->size)
\t\treturn 0;
\tlen = m->count - call->prev_count;
\tp = m->buf + call->prev_count;
\tsys = strnstr(p, " / /system ", len);
\tsep = sys ? strnstr(p, " - overlay overlay ", len) : NULL;
\tif (!sys || !sep || sep <= sys)
\t\treturn 0;
\trw = strnstr(sys, " rw,", (size_t)(sep - sys));
\tif (rw)
\t\tmemcpy(rw, " ro,", 4);
\ttail_off = (size_t)(sep - p);
\tif (len - tail_off >= sizeof(tail) - 1) {
\t\tmemcpy(sep, tail, sizeof(tail) - 1);
\t\tm->count = call->prev_count + tail_off + sizeof(tail) - 1;
\t}
\treturn 0;
}

static struct kretprobe overlay_vfsmnt_probe = {
\t.kp.symbol_name = "show_vfsmnt",
\t.entry_handler = overlay_seq_entry,
\t.handler = overlay_vfsmnt_return,
\t.data_size = sizeof(struct overlay_seq_call),
\t.maxactive = 64,
};

static struct kretprobe overlay_mountinfo_probe = {
\t.kp.symbol_name = "show_mountinfo",
\t.entry_handler = overlay_seq_entry,
\t.handler = overlay_mountinfo_return,
\t.data_size = sizeof(struct overlay_seq_call),
\t.maxactive = 64,
};

static struct kretprobe proc_unix_probe = {
\t.kp.symbol_name = "unix_seq_show",
\t.entry_handler = proc_unix_seq_entry,
\t.handler = proc_unix_seq_return,
\t.data_size = sizeof(struct overlay_seq_call),
\t.maxactive = 64,
};

static void proc_status_flip_zero(char *buf, size_t len, const char *needle, char val)
{
\tsize_t nlen = strlen(needle);
\tsize_t i;

\tif (nlen < 2 || nlen > len)
\t\treturn;
\tfor (i = 0; i <= len - nlen; i++) {
\t\tif (buf[i] == needle[0] && memcmp(buf + i, needle, nlen) == 0) {
\t\t\tbuf[i + nlen - 2] = val;
\t\t\treturn;
\t\t}
\t}
}

static bool proc_status_is_app_uid(const char *buf, size_t len)
{
\tstatic const char key[] = "\\nUid:\\t";
\tsize_t klen = sizeof(key) - 1;
\tsize_t i;

\tif (len <= klen)
\t\treturn false;
\tfor (i = 0; i <= len - klen; i++) {
\t\tif (buf[i] == '\\n' && memcmp(buf + i, key, klen) == 0) {
\t\t\tsize_t pos = i + klen;
\t\t\tunsigned long uid = 0;
\t\t\tbool any = false;

\t\t\twhile (pos < len && buf[pos] >= '0' && buf[pos] <= '9') {
\t\t\t\tuid = uid * 10 + (unsigned long)(buf[pos] - '0');
\t\t\t\tany = true;
\t\t\t\tpos++;
\t\t\t}
\t\t\treturn any && uid >= 10000;
\t\t}
\t}
\treturn false;
}

static int proc_status_seq_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
\tstruct overlay_seq_call *call = (void *)ri->data;
\tstruct seq_file *m = (struct seq_file *)susfs_karg(regs, 0);

\tif (!susfs_is_current_proc_umounted_app() || !m) {
\t\tcall->m = NULL;
\t\treturn 0;
\t}
\tcall->m = m;
\tcall->prev_count = m->count;
\treturn 0;
}

static int proc_status_seq_return(struct kretprobe_instance *ri, struct pt_regs *regs)
{
\tstruct overlay_seq_call *call = (void *)ri->data;
\tstruct seq_file *m = call->m;
\tchar *chunk;
\tsize_t clen;

\tif (!m || regs_return_value(regs) != 0 || !m->buf ||
\t    m->count <= call->prev_count || m->count >= m->size)
\t\treturn 0;
\tchunk = m->buf + call->prev_count;
\tclen = m->count - call->prev_count;
\tif (!proc_status_is_app_uid(chunk, clen))
\t\treturn 0;
\tproc_status_flip_zero(chunk, clen, "\\nNoNewPrivs:\\t0\\n", '1');
\tproc_status_flip_zero(chunk, clen, "\\nSeccomp:\\t0\\n", '2');
\tproc_status_flip_zero(chunk, clen, "\\nSeccomp_filters:\\t0\\n", '1');
\treturn 0;
}

static struct kretprobe proc_status_probe = {
\t.kp.symbol_name = "proc_pid_status",
\t.handler = proc_status_seq_return,
\t.entry_handler = proc_status_seq_entry,
\t.data_size = sizeof(struct overlay_seq_call),
\t.maxactive = 64,
};

static susfs_syscall_fn_t overlay_orig_prctl;
#ifdef CONFIG_IA32_EMULATION
static susfs_syscall_fn_t overlay_orig_prctl_compat;
#define MUMU_IA32_NR_PRCTL 172
#else
#define MUMU_IA32_NR_PRCTL 0
#endif

static __nocfi long overlay_handle_prctl(susfs_syscall_fn_t orig,
\t\t\t\t\t const struct pt_regs *regs)
{
\tunsigned long a[6];
\tlong ret;

\tif (!orig)
\t\treturn -ENOSYS;
\tsyscall_get_arguments(current, (struct pt_regs *)regs, a);
\tret = orig(regs);
\tif (ret == 0 && susfs_is_current_proc_umounted_app()) {
\t\tint option = (int)a[0];

\t\tif (option == PR_GET_SECCOMP)
\t\t\treturn 2;
\t\tif (option == PR_GET_NO_NEW_PRIVS)
\t\t\treturn 1;
\t}
\treturn ret;
}

static __nocfi long overlay_wrap_prctl(const struct pt_regs *regs)
{
\treturn overlay_handle_prctl(READ_ONCE(overlay_orig_prctl), regs);
}

#ifdef CONFIG_IA32_EMULATION
static __nocfi long overlay_wrap_compat_prctl(const struct pt_regs *regs)
{
\treturn overlay_handle_prctl(READ_ONCE(overlay_orig_prctl_compat), regs);
}
#endif

static struct susfs_fp_hook overlay_prctl_hook = {
\t.nr = __NR_prctl,
\t.nr_compat = MUMU_IA32_NR_PRCTL,
\t.name = "mumu_overlay/prctl",
\t.sym = "__x64_sys_prctl",
\t.wrapper = overlay_wrap_prctl,
#ifdef CONFIG_IA32_EMULATION
\t.wrapper_compat = overlay_wrap_compat_prctl,
\t.orig_slot_compat = &overlay_orig_prctl_compat,
#endif
\t.orig_slot = &overlay_orig_prctl,
};

void mumu_overlay_exit(void)
{
\tif (overlay_prctl_hook.installed) {
\t\tsusfs_fp_remove(&overlay_prctl_hook);
\t\tsusfs_fp_drain();
\t}
\tif (status_armed) {
\t\tunregister_kretprobe(&proc_status_probe);
\t\tsusfs_krp_forget_addr(&proc_status_probe);
\t\tstatus_armed = false;
\t}
\tif (unix_armed) {
\t\tunregister_kretprobe(&proc_unix_probe);
\t\tsusfs_krp_forget_addr(&proc_unix_probe);
\t\tunix_armed = false;
\t}
\tif (mountinfo_armed) {
\t\tunregister_kretprobe(&overlay_mountinfo_probe);
\t\tsusfs_krp_forget_addr(&overlay_mountinfo_probe);
\t\tmountinfo_armed = false;
\t}
\tif (mounts_armed) {
\t\tunregister_kretprobe(&overlay_vfsmnt_probe);
\t\tsusfs_krp_forget_addr(&overlay_vfsmnt_probe);
\t\tmounts_armed = false;
\t}
\tif (flags_armed) {
\t\tunregister_kretprobe(&overlay_flags_probe);
\t\tsusfs_krp_forget_addr(&overlay_flags_probe);
\t\tflags_armed = false;
\t}
\tif (patched_iterate) {
\t\tksu_patch_text((void *)&ovl_dir_ops->iterate, &orig_ovl_iterate, sizeof(orig_ovl_iterate), KSU_PATCH_TEXT_FLUSH_DCACHE);
\t\tpatched_iterate = false;
\t}
\tif (patched_statfs) {
\t\tksu_patch_text((void *)&ovl_super_ops->statfs, &orig_ovl_statfs, sizeof(orig_ovl_statfs), KSU_PATCH_TEXT_FLUSH_DCACHE);
\t\tpatched_statfs = false;
\t}
\twhile (patched_inodes) {
\t\tconst struct inode_operations *ops = ovl_inode_ops[--patched_inodes];
\t\tksu_patch_text((void *)&ops->getattr, &orig_ovl_getattr, sizeof(orig_ovl_getattr), KSU_PATCH_TEXT_FLUSH_DCACHE);
\t}
\tsynchronize_rcu();
}

int mumu_overlay_init(void)
{
\tstatic const char *const names[] = {
\t\t"ovl_file_inode_operations",
\t\t"ovl_dir_inode_operations",
\t\t"ovl_symlink_inode_operations",
\t\t"ovl_special_inode_operations",
\t};
\tvoid *getattr_fn = mumu_overlay_getattr;
\tvoid *statfs_fn = mumu_overlay_statfs;
\tvoid *iterate_fn = mumu_overlay_iterate;
\tint rc, i;

\tovl_lower_fn = (void *)find_kernel_symbol_exact("ovl_path_lower");
\tovl_creds_fn = (void *)find_kernel_symbol_exact("ovl_override_creds");
\tovl_real_statfs = (void *)find_kernel_symbol_exact("vfs_statfs");
\tovl_real_getattr = (void *)find_kernel_symbol_exact("vfs_getattr");
\tovl_super_ops = (void *)find_kernel_symbol_exact("ovl_super_operations");
\tovl_dir_ops = (void *)find_kernel_symbol_exact("ovl_dir_operations");
\torig_ovl_getattr = (void *)find_kernel_symbol_exact("ovl_getattr");
\tif (!ovl_lower_fn || !ovl_creds_fn || !ovl_real_statfs || !ovl_real_getattr ||
\t    !ovl_super_ops || !ovl_dir_ops || !orig_ovl_getattr)
\t\treturn -ENOENT;

\tfor (i = 0; i < ARRAY_SIZE(names); i++) {
\t\tovl_inode_ops[i] = (void *)find_kernel_symbol_exact(names[i]);
\t\tif (!ovl_inode_ops[i] || ovl_inode_ops[i]->getattr != orig_ovl_getattr)
\t\t\treturn -EINVAL;
\t}
\torig_ovl_statfs = ovl_super_ops->statfs;
\torig_ovl_iterate = ovl_dir_ops->iterate;
\tfor (i = 0; i < ARRAY_SIZE(names); i++) {
\t\trc = ksu_patch_text((void *)&ovl_inode_ops[i]->getattr, &getattr_fn, sizeof(getattr_fn), KSU_PATCH_TEXT_FLUSH_DCACHE);
\t\tif (rc)
\t\t\tgoto fail;
\t\tpatched_inodes++;
\t}
\trc = ksu_patch_text((void *)&ovl_super_ops->statfs, &statfs_fn, sizeof(statfs_fn), KSU_PATCH_TEXT_FLUSH_DCACHE);
\tif (rc)
\t\tgoto fail;
\tpatched_statfs = true;
\trc = ksu_patch_text((void *)&ovl_dir_ops->iterate, &iterate_fn, sizeof(iterate_fn), KSU_PATCH_TEXT_FLUSH_DCACHE);
\tif (rc)
\t\tgoto fail;
\tpatched_iterate = true;
\trc = register_kretprobe(&overlay_flags_probe);
\tif (rc) {
\t\tsusfs_krp_forget_addr(&overlay_flags_probe);
\t\tgoto fail;
\t}
\tflags_armed = true;
\tif (register_kretprobe(&overlay_vfsmnt_probe) == 0)
\t\tmounts_armed = true;
\telse
\t\tsusfs_krp_forget_addr(&overlay_vfsmnt_probe);
\tif (register_kretprobe(&overlay_mountinfo_probe) == 0)
\t\tmountinfo_armed = true;
\telse
\t\tsusfs_krp_forget_addr(&overlay_mountinfo_probe);
\tif (register_kretprobe(&proc_unix_probe) == 0)
\t\tunix_armed = true;
\telse
\t\tsusfs_krp_forget_addr(&proc_unix_probe);
\tif (register_kretprobe(&proc_status_probe) == 0)
\t\tstatus_armed = true;
\telse
\t\tsusfs_krp_forget_addr(&proc_status_probe);
\tif (susfs_fp_install(&overlay_prctl_hook) != 0)
\t\tSUSFS_LOGI("mumu_overlay: prctl fp hook unavailable\\n");
\tSUSFS_LOGI("mumu_overlay: armed (/system overlay -> lower ext4 view for non-su apps, mounts=%d mountinfo=%d unix=%d status=%d prctl=%d)\\n",
\t\t   mounts_armed, mountinfo_armed, unix_armed, status_armed, overlay_prctl_hook.installed);
\treturn 0;
fail:
\tmumu_overlay_exit();
\treturn rc;
}
""")

# 8. Update susfs_fp_hook.c for x86_64 & ia32_sys_call_table
edit("susfs_fp_hook.c",
     "#ifdef __NR_compat_syscalls\n#define SUSFS_FP_COMPAT_MAX_NR\t__NR_compat_syscalls\n#else\n#define SUSFS_FP_COMPAT_MAX_NR\t__NR_syscalls\n#endif",
     "#ifdef IA32_NR_syscalls\n#define SUSFS_FP_COMPAT_MAX_NR\tIA32_NR_syscalls\n#elif defined(__NR_compat_syscalls)\n#define SUSFS_FP_COMPAT_MAX_NR\t__NR_compat_syscalls\n#else\n#define SUSFS_FP_COMPAT_MAX_NR\t__NR_syscalls\n#endif")
edit("susfs_fp_hook.c",
     "ksu_resolve_symbol_for_functable_hook(\"__arm64_sys_openat\")",
     "ksu_resolve_symbol_for_functable_hook(\"__x64_sys_openat\")")
edit("susfs_fp_hook.c",
     """\tcompat_sys_call_table_ptr =
\t\t(susfs_syscall_fn_t *)find_kernel_symbol_exact("compat_sys_call_table");
\tif (!compat_sys_call_table_ptr)
\t\tcompat_sys_call_table_ptr =
\t\t\t(susfs_syscall_fn_t *)ksu_resolve_symbol_for_functable_hook("compat_sys_call_table");
\tpr_info("susfs_fp: compat_sys_call_table at %px (%s)\\n",
\t\tcompat_sys_call_table_ptr, compat_sys_call_table_ptr ? "ok" : "absent");""",
     """\tcompat_sys_call_table_ptr =
\t\t(susfs_syscall_fn_t *)find_kernel_symbol_exact("ia32_sys_call_table");
\tif (!compat_sys_call_table_ptr)
\t\tcompat_sys_call_table_ptr =
\t\t\t(susfs_syscall_fn_t *)find_kernel_symbol_exact("compat_sys_call_table");
\tif (!compat_sys_call_table_ptr)
\t\tcompat_sys_call_table_ptr =
\t\t\t(susfs_syscall_fn_t *)ksu_resolve_symbol_for_functable_hook("ia32_sys_call_table");
\tpr_info("susfs_fp: ia32_sys_call_table at %px (%s)\\n",
\t\tcompat_sys_call_table_ptr, compat_sys_call_table_ptr ? "ok" : "absent");""")

# 9. Update susfs_hide_syms.c: direct patch on kallsyms_op->show and modules_op->show without HooKern!
edit("susfs_hide_syms.c", "#include \"hk.h\"\n#include \"hk_inline.h\"", "#include \"patch_memory.h\"\n#include \"susfs_regs.h\"")
edit("susfs_hide_syms.c",
     """static hide_syms_show_fn hide_s_orig;
static hide_syms_show_fn hide_m_orig;
static struct hk_inline hide_s_hook;
static struct hk_inline hide_m_hook;
static unsigned long hide_s_addr;
static unsigned long hide_m_addr;""",
     """static hide_syms_show_fn hide_s_orig;
static hide_syms_show_fn hide_m_orig;
static unsigned long hide_s_addr;
static unsigned long hide_m_addr;""")
edit("susfs_hide_syms.c",
     """static unsigned long hide_syms_hk_resolve(const char *name)
{
\tif (!strcmp(name, "hide_syms_s_show_wrap"))
\t\treturn (unsigned long)hide_syms_s_show_wrap;
\tif (!strcmp(name, "hide_syms_m_show_wrap"))
\t\treturn (unsigned long)hide_syms_m_show_wrap;
\tif (hide_s_addr && !strcmp(name, "s_show"))
\t\treturn hide_s_addr;
\tif (hide_m_addr && !strcmp(name, "m_show"))
\t\treturn hide_m_addr;
\treturn find_kernel_symbol_exact(name);
}""",
     """/* unused on x86_64 table pointer hook */""")
edit("susfs_hide_syms.c", "regs->regs[0] = 0;              /* s_show returns 0 */\n\t\tregs->pc = regs->regs[30];      /* skip the line */", "susfs_kprobe_ret(regs, 0);")
edit("susfs_hide_syms.c", "regs->regs[0] = 0;\n\t\tregs->pc = regs->regs[30];", "susfs_kprobe_ret(regs, 0);")
edit("susfs_hide_syms.c", "regs_set_return_value(regs, 0);\t\t/* no output for this entry */\n\tregs->pc = regs->regs[30];", "susfs_kprobe_ret(regs, 0);")
# Simplify hide_syms_resolve_show for x86_64 (no align-4 or bti c check)
edit("susfs_hide_syms.c",
     """\tif (!show || (show & 3))
\t\treturn -EINVAL;

\ttarget = show;
\tif (!ksu_symbol_is_start(show, symbol_name)) {

\t\tpc = show;
\t\tif (copy_from_kernel_nofault(&insn, (void *)pc, sizeof(insn)))
\t\t\treturn -EFAULT;
\t\tif (insn == 0xd503245f) {\t\t/* bti c: the entry stub's landing pad */
\t\t\tpc += sizeof(insn);
\t\t\tif (copy_from_kernel_nofault(&insn, (void *)pc, sizeof(insn)))
\t\t\t\treturn -EFAULT;
\t\t}
\t\tif ((insn & 0xfc000000) != 0x14000000)\t/* not an unconditional branch: no jump to follow */
\t\t\treturn -EINVAL;
\t\ttarget = pc + (long)((s32)(insn << 6) >> 4);
\t\tif (!target || (target & 3) || !ksu_symbol_is_start(target, symbol_name))
\t\t\treturn -EINVAL;
\t\tSUSFS_LOGI("susfs_hide_syms: %s.show=%px is an entry stub - body at %px\\n",
\t\t\t\ttable_name, (void *)show, (void *)target);
\t}

\t/* The indirect call that reaches this function is BTI-checked.  A kprobe
\t * breakpoint placed on the first instruction would overwrite the `bti c`
\t * landing pad and turn every seq_read() of the file into a BTI fault.
\t * Keep the landing pad and probe the instruction after it. */
\tif (!copy_from_kernel_nofault(&insn, (void *)target, sizeof(insn)) &&
\t    insn == 0xd503245f) {
\t\ttarget += sizeof(insn);
\t\tSUSFS_LOGI("susfs_hide_syms: %s.show BTI landing pad kept, probing %px\\n",
\t\t\t\ttable_name, (void *)target);
\t}""",
     """\t(void)pc; (void)insn;
\tif (!show)
\t\treturn -EINVAL;
\ttarget = show;
\tif (!ksu_symbol_is_start(show, symbol_name))
\t\treturn -EINVAL;""")

edit("susfs_hide_syms.c",
     """\tif (rc) {
\t\t/* Identity resolution failed: the table is not there, or its .show is not the body of a
\t\t * function named s_show (see hide_syms_resolve_show()).  Register BY NAME instead of
\t\t * hiding nothing - the name-based path was measured to work on a device where the table
\t\t * check does not.  kallsyms_op_target stays NULL, which is how the handler knows the
\t\t * m->op identity check is off and that hide_syms_iter_plausible() is the only gate; and
\t\t * .addr is cleared explicitly so the two fields are never set at once (that pair is what
\t\t * the kernel refuses with -EINVAL). */
\t\tSUSFS_LOGI("susfs_hide_syms: kallsyms_op.show could not be validated (%d) - arming s_show BY NAME instead: the m->op check is OFF for this probe, so hide_syms_iter_plausible() is the only gate (if the name selects another s_show, that file can lose a line, and kallsyms hiding stays off)\\n",
\t\t\t\trc);
\t\tkp_s_show.addr = NULL;
\t\tkp_s_show.symbol_name = "s_show";
\t}
\t{
\t\tstruct hk_cfg cfg = { .resolve = hide_syms_hk_resolve };

\t\trc = hk_init(&cfg);
\t\tif (rc) {
\t\t\tpr_warn("susfs_hide_syms: HooKern init failed %d - inline hooks not armed\\n", rc);
\t\t\treturn rc;
\t\t}
\t\thide_s_addr = (unsigned long)kp_s_show.addr;
\t\trc = hk_inline_hook(&hide_s_hook, "s_show", "hide_syms_s_show_wrap");
\t\tif (rc) {
\t\t\tpr_warn("susfs_hide_syms: HooKern inline s_show failed %d\\n", rc);
\t\t\thk_exit();
\t\t\treturn rc;
\t\t}
\t\thide_s_orig = (hide_syms_show_fn)hide_s_hook.orig;
\t\thide_registered = true;
\t\tSUSFS_LOGI("susfs_hide_syms: s_show inline at %px (%s)\\n",
\t\t\t\t(void *)hide_s_hook.addr,
\t\t\t\tkallsyms_op_target ? "by table identity" : "BY NAME");
\t}
\t/* Separate probe, separate failure: hiding symbol names and hiding module entries are independent. */
\trc = hide_syms_resolve_show(&kp_m_show, "modules_op", "m_show",
\t\t\t&modules_op_target);
\tif (rc) {
\t\t/* Fail closed: a name-only fallback would arm an unvalidated function and
\t\t * cannot tell /proc/modules' m_show from another same-named callback. */
\t\tsusfs_kp_forget_addr(&kp_m_show);
\t\tmodules_op_target = NULL;
\t\tSUSFS_LOGI("susfs_hide_syms: modules_op.show could not be validated (%d) - NOT arming m_show; /proc/modules keeps listing the hidden modules\\n",
\t\t\t\trc);
\t} else {
\t\thide_m_addr = (unsigned long)kp_m_show.addr;
\t\trc = hk_inline_hook(&hide_m_hook, "m_show", "hide_syms_m_show_wrap");
\t\tif (rc) {
\t\t\tpr_warn("susfs_hide_syms: HooKern inline m_show failed %d\\n", rc);
\t\t} else {
\t\t\thide_m_orig = (hide_syms_show_fn)hide_m_hook.orig;
\t\t\tm_show_registered = true;
\t\t\tSUSFS_LOGI("susfs_hide_syms: m_show inline at %px\\n", (void *)hide_m_hook.addr);
\t\t}
\t}""",
     """\tif (rc || !kallsyms_op_target) {
\t\tSUSFS_LOGI("susfs_hide_syms: kallsyms_op.show validation failed %d\\n", rc);
\t\tsusfs_kp_forget_addr(&kp_s_show);
\t} else {
\t\thide_syms_show_fn wrap_s = hide_syms_s_show_wrap;
\t\thide_s_addr = (unsigned long)kp_s_show.addr;
\t\thide_s_orig = (hide_syms_show_fn)hide_s_addr;
\t\trc = ksu_patch_text((void *)&kallsyms_op_target->show, &wrap_s, sizeof(wrap_s), KSU_PATCH_TEXT_FLUSH_DCACHE);
\t\tif (!rc) {
\t\t\thide_registered = true;
\t\t\tSUSFS_LOGI("susfs_hide_syms: kallsyms_op.show hooked -> %px\\n", (void *)wrap_s);
\t\t} else {
\t\t\thide_s_orig = NULL;
\t\t\tpr_warn("susfs_hide_syms: kallsyms_op.show patch failed %d\\n", rc);
\t\t}
\t}
\trc = hide_syms_resolve_show(&kp_m_show, "modules_op", "m_show",
\t\t\t&modules_op_target);
\tif (rc || !modules_op_target) {
\t\tsusfs_kp_forget_addr(&kp_m_show);
\t\tmodules_op_target = NULL;
\t\tSUSFS_LOGI("susfs_hide_syms: modules_op.show validation failed %d\\n", rc);
\t} else {
\t\thide_syms_show_fn wrap_m = hide_syms_m_show_wrap;
\t\thide_m_addr = (unsigned long)kp_m_show.addr;
\t\thide_m_orig = (hide_m_orig ? hide_m_orig : (hide_syms_show_fn)hide_m_addr);
\t\trc = ksu_patch_text((void *)&modules_op_target->show, &wrap_m, sizeof(wrap_m), KSU_PATCH_TEXT_FLUSH_DCACHE);
\t\tif (!rc) {
\t\t\tm_show_registered = true;
\t\t\tSUSFS_LOGI("susfs_hide_syms: modules_op.show hooked -> %px\\n", (void *)wrap_m);
\t\t} else {
\t\t\thide_m_orig = NULL;
\t\t\tpr_warn("susfs_hide_syms: modules_op.show patch failed %d\\n", rc);
\t\t}
\t}""")

edit("susfs_hide_syms.c",
     """\tif (m_show_registered) {
\t\thk_inline_unhook(&hide_m_hook);
\t\thide_m_orig = NULL;
\t\tm_show_registered = false;
\t}
\tif (hide_registered) {
\t\thk_inline_unhook(&hide_s_hook);
\t\thide_s_orig = NULL;
\t\thide_registered = false;
\t}
\thk_exit();""",
     """\tif (m_show_registered && modules_op_target && hide_m_orig) {
\t\tksu_patch_text((void *)&modules_op_target->show, &hide_m_orig, sizeof(hide_m_orig), KSU_PATCH_TEXT_FLUSH_DCACHE);
\t\tm_show_registered = false;
\t}
\tif (hide_registered && kallsyms_op_target && hide_s_orig) {
\t\tksu_patch_text((void *)&kallsyms_op_target->show, &hide_s_orig, sizeof(hide_s_orig), KSU_PATCH_TEXT_FLUSH_DCACHE);
\t\thide_registered = false;
\t}
\tif (hide_m_orig || hide_s_orig) {
\t\tsynchronize_rcu();
\t\tsusfs_wait_for_readers();
\t\thide_m_orig = NULL;
\t\thide_s_orig = NULL;
\t}""")

# 10. susfs_avc_spoof.c
edit("susfs_avc_spoof.c", "#include \"susfs_kprobe.h\"", "#include \"susfs_kprobe.h\"\n#include \"susfs_regs.h\"")
edit("susfs_avc_spoof.c",
     """\tif ((u32)regs->regs[AVC_SSID_REG] == avc_su_sid) {
\t\tregs->regs[AVC_SSID_REG] = avc_priv_app_sid;
\t\thit = true;
\t}
\tif ((u32)regs->regs[AVC_TSID_REG] == avc_su_sid) {
\t\tregs->regs[AVC_TSID_REG] = avc_priv_app_sid;
\t\thit = true;
\t}""",
     """\tif ((u32)susfs_karg(regs, AVC_SSID_REG) == avc_su_sid) {
\t\tsusfs_karg_set(regs, AVC_SSID_REG, avc_priv_app_sid);
\t\thit = true;
\t}
\tif ((u32)susfs_karg(regs, AVC_TSID_REG) == avc_su_sid) {
\t\tsusfs_karg_set(regs, AVC_TSID_REG, avc_priv_app_sid);
\t\thit = true;
\t}""")

# 11. susfs_supercall.c
edit("susfs_supercall.c", "#include \"susfs_fp_hook.h\"", "#include \"susfs_fp_hook.h\"\n#include \"susfs_regs.h\"")
edit("susfs_supercall.c",
     """\tmagic1 = (int)regs->regs[0];
\tmagic2 = (int)regs->regs[1];
\tcmd = (unsigned int)regs->regs[2];
\tpayload = (void __user *)regs->regs[3];""",
     """\tmagic1 = (int)susfs_sys_arg(regs, 0);
\tmagic2 = (int)susfs_sys_arg(regs, 1);
\tcmd = (unsigned int)susfs_sys_arg(regs, 2);
\tpayload = (void __user *)susfs_sys_arg(regs, 3);""")
edit("susfs_supercall.c",
     "\t.nr = __NR_reboot,\n\t.nr_compat = 0,\n\t.name = \"supercall/reboot\",\n\t.sym = \"__arm64_sys_reboot\",",
     "\t.nr = __NR_reboot,\n\t.nr_compat = 0,\n\t.name = \"supercall/reboot\",\n\t.sym = \"__x64_sys_reboot\",")
edit("susfs_supercall.c",
     """\tstruct pt_regs *real_regs = (struct pt_regs *)regs->regs[0];
\tint magic1, magic2;
\tunsigned int cmd;
\tvoid __user *payload;
\tstruct susfs_tw *tw;

\t/* A prober runs before the callee, so an argument the callee would have checked is
\t * still raw here (see the filename_lookup lesson in sus_path.c). */
\tif (!real_regs)
\t\treturn 0;

\tmagic1 = (int)real_regs->regs[0];
\tmagic2 = (int)real_regs->regs[1];
\tcmd = (unsigned int)real_regs->regs[2];
\tpayload = (void __user *)real_regs->regs[3];""",
     """\tstruct pt_regs *real_regs = (struct pt_regs *)susfs_karg(regs, 0);
\tint magic1, magic2;
\tunsigned int cmd;
\tvoid __user *payload;
\tstruct susfs_tw *tw;

\tif (!real_regs)
\t\treturn 0;

\tmagic1 = (int)susfs_sys_arg(real_regs, 0);
\tmagic2 = (int)susfs_sys_arg(real_regs, 1);
\tcmd = (unsigned int)susfs_sys_arg(real_regs, 2);
\tpayload = (void __user *)susfs_sys_arg(real_regs, 3);""")
edit("susfs_supercall.c",
     "\tregs->pc = regs->regs[30];\n\tregs->regs[0] = 0;",
     "\tsusfs_kprobe_ret(regs, 0);")
edit("susfs_supercall.c",
     ".symbol_name = \"__arm64_sys_reboot\",",
     ".symbol_name = \"__x64_sys_reboot\",")

# 12. susfs_uname.c
edit("susfs_uname.c", "#include \"susfs_kprobe.h\"", "#include \"susfs_kprobe.h\"\n#include <linux/rwsem.h>\n#include \"symbol_resolver.h\"")
edit("susfs_uname.c",
     """struct uname_args {
    struct new_utsname __user *name;
};

static int kr_newuname_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct uname_args *a = (struct uname_args *)ri->data;
    struct pt_regs *user = (struct pt_regs *)regs->regs[0];

    /* this GKI kernel does NOT auto-adjust syscall-wrapper probe regs:
     * regs->regs[0] is the struct pt_regs* argument, not the user arg */
    if (!user)
        return 1;   /* no return handler: ri->data would be left stale */

    a->name = (struct new_utsname __user *)user->regs[0];
    return 0;
}

static int kr_newuname_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct uname_args *a = (struct uname_args *)ri->data;

    if (regs_return_value(regs) != 0)
        return 0;
    if (!uname_spoof_enabled || !a->name)
        return 0;

    if (copy_to_user((char __user *)a->name + offsetof(struct new_utsname, release),
                     fake_release, SUSFS_UNAME_LEN))
        return 0;
    if (copy_to_user((char __user *)a->name + offsetof(struct new_utsname, version),
                     fake_version, SUSFS_UNAME_LEN))
        return 0;
    return 0;
}

static struct kretprobe krp = {
    .kp.symbol_name = "__arm64_sys_newuname",
    .entry_handler = kr_newuname_entry,
    .handler = kr_newuname_ret,
    .data_size = sizeof(struct uname_args),
    .maxactive = 32,
};""",
     """static struct uts_namespace *susfs_init_uts_ns;
static struct rw_semaphore *susfs_uts_sem;
static char orig_release[SUSFS_UNAME_LEN];
static char orig_version[SUSFS_UNAME_LEN];
static bool orig_valid;

static int uname_apply_ns(const char *rel, const char *ver)
{
    if (!susfs_init_uts_ns || !susfs_uts_sem)
        return -ENOENT;
    down_write(susfs_uts_sem);
    if (rel && rel[0])
        strscpy_pad(susfs_init_uts_ns->name.release, rel, SUSFS_UNAME_LEN);
    if (ver && ver[0])
        strscpy_pad(susfs_init_uts_ns->name.version, ver, SUSFS_UNAME_LEN);
    up_write(susfs_uts_sem);
    return 0;
}""")
edit("susfs_uname.c",
     "static int uname_register(void)\n{\n    int rc;",
     "static int uname_register(void)\n{")
edit("susfs_uname.c",
     """    rc = register_kretprobe(&krp);
    if (rc) {
        /* CMD_SUSFS_SET_UNAME can be sent again after a failure, and the address the kernel
         * resolved is already in the struct: without this the retry is refused with -EINVAL
         * and the spoof can never be turned on - see susfs_kprobe.h.  Safe under the lock. */
        susfs_krp_forget_addr(&krp);
        mutex_unlock(&uname_ctl_lock);
        return rc;
    }
    uname_registered = true;""",
     """    if (!susfs_init_uts_ns || !susfs_uts_sem) {
        mutex_unlock(&uname_ctl_lock);
        return -ENOENT;
    }
    uname_registered = true;""")
edit("susfs_uname.c",
     """    unregister_kretprobe(&krp);
    susfs_krp_forget_addr(&krp);
    uname_registered = false;""",
     """    if (orig_valid)
        (void)uname_apply_ns(orig_release, orig_version);
    uname_registered = false;""")
edit("susfs_uname.c",
     """    if (uname_spoof_enabled && fake_release[0] && fake_version[0]) {
        int rc = uname_register();

        if (rc)
            pr_warn("register_kretprobe(newuname) failed %d\\n", rc);
    } else {
        SUSFS_LOGI("uname spoof: disabled (enable via CMD_SUSFS_SET_UNAME)\\n");
    }""",
     """    BUILD_BUG_ON(offsetof(struct uts_namespace, name) != 0);
    susfs_init_uts_ns = (struct uts_namespace *)find_kernel_symbol_exact("init_uts_ns");
    susfs_uts_sem = (struct rw_semaphore *)find_kernel_symbol_exact("uts_sem");
    if (susfs_init_uts_ns && susfs_uts_sem) {
        strscpy_pad(orig_release, susfs_init_uts_ns->name.release, sizeof(orig_release));
        strscpy_pad(orig_version, susfs_init_uts_ns->name.version, sizeof(orig_version));
        orig_valid = true;
    } else {
        pr_warn("susfs_uname: init_uts_ns or uts_sem unresolved\\n");
    }
    if (uname_spoof_enabled && (fake_release[0] || fake_version[0])) {
        int rc = uname_register();

        if (!rc)
            rc = uname_apply_ns(fake_release, fake_version);
        if (rc)
            pr_warn("susfs_uname init apply failed %d\\n", rc);
    } else {
        SUSFS_LOGI("uname spoof: ready (disabled until CMD_SUSFS_SET_UNAME)\\n");
    }""")
edit("susfs_uname.c",
     """    if (!strcmp(info.release, "default"))
        strscpy_pad(fake_release, utsname()->release, sizeof(fake_release));
    else
        strscpy_pad(fake_release, info.release, sizeof(fake_release));
    if (!strcmp(info.version, "default"))
        strscpy_pad(fake_version, utsname()->version, sizeof(fake_version));
    else
        strscpy_pad(fake_version, info.version, sizeof(fake_version));

    uname_spoof_enabled = true;
    rc = uname_register();
    if (rc) {
        info.err = rc;
        goto out;
    }""",
     """    if (!orig_valid) {
        info.err = -ENOENT;
        goto out;
    }
    if (!strcmp(info.release, "default"))
        strscpy_pad(fake_release, orig_release, sizeof(fake_release));
    else
        strscpy_pad(fake_release, info.release, sizeof(fake_release));
    if (!strcmp(info.version, "default"))
        strscpy_pad(fake_version, orig_version, sizeof(fake_version));
    else
        strscpy_pad(fake_version, info.version, sizeof(fake_version));

    uname_spoof_enabled = true;
    rc = uname_register();
    if (!rc)
        rc = uname_apply_ns(fake_release, fake_version);
    if (rc) {
        info.err = rc;
        goto out;
    }""")

# 13. sus_dirent.c
edit("sus_dirent.c", "#include \"symbol_resolver.h\"", "#include \"symbol_resolver.h\"\n#include \"susfs_regs.h\"")
edit("sus_dirent.c",
     """\tunsigned int fd = (unsigned int)regs->regs[0];
\tunsigned int count = (unsigned int)regs->regs[2];
\tstruct sd_buf buf = {};
\tbool pos_locked = false;
\tstruct file *f;
\tlong error;

\tif (!READ_ONCE(prefilter) || !sd_armed || !sd_iterate_dir || !sd_fget)
\t\treturn false;

\tatomic_inc(&n_sd_calls);
\tbuf.ctx.actor = sd_filldir;
\tbuf.ctx.pos = 0;
\tbuf.current_dir = (void __user *)regs->regs[1];""",
     """\tunsigned int fd = (unsigned int)susfs_sys_arg(regs, 0);
\tunsigned int count = (unsigned int)susfs_sys_arg(regs, 2);
\tstruct sd_buf buf = {};
\tbool pos_locked = false;
\tstruct file *f;
\tlong error;

\tif (!READ_ONCE(prefilter) || !sd_armed || !sd_iterate_dir || !sd_fget)
\t\treturn false;

\tatomic_inc(&n_sd_calls);
\tbuf.ctx.actor = sd_filldir;
\tbuf.ctx.pos = 0;
\tbuf.current_dir = (void __user *)susfs_sys_arg(regs, 1);""")

# 14. susfs.h + sus_path.c (IA32 compat getdents numbers & overlayfs inode collision guard)
edit("susfs.h",
     "#define SUS_NR_GETDENTS64_COMPAT 217\n#define SUS_NR_GETDENTS_COMPAT   141",
     "#ifdef __x86_64__\n#define SUS_NR_GETDENTS64_COMPAT 220\n#define SUS_NR_GETDENTS_COMPAT   141\n#else\n#define SUS_NR_GETDENTS64_COMPAT 217\n#define SUS_NR_GETDENTS_COMPAT   141\n#endif")
edit("sus_path.c",
     """            if (e->dev == dev) {
                hit = true;
                identity = true;
            }""",
     """            if (e->dev == dev &&
                (!e->inode || ((e->inode->i_mode & S_IFMT) == (inode->i_mode & S_IFMT) &&
                               !(inode->i_sb && inode->i_sb == e->inode->i_sb &&
                                 strcmp(inode->i_sb->s_type->name, "overlay") == 0 &&
                                 !inode_unhashed(e->inode))))) {
                hit = true;
                identity = true;
            }""")

# 15. susfs_opath.c + susfs_or_entry.h + susfs_or_entry.c
edit("susfs_opath.c", "#include \"susfs_fp_hook.h\"", "#include \"susfs_fp_hook.h\"\n#include \"susfs_regs.h\"")
edit("susfs_opath.c",
     "#define SUSFS_COMPAT_NR_OPENAT\t\t322",
     "#define SUSFS_COMPAT_NR_OPENAT\t\t295")
edit("susfs_opath.c",
     "!(regs->regs[flags_reg] & O_PATH))",
     "!(susfs_sys_arg(regs, flags_reg) & O_PATH))")
edit("susfs_opath.c",
     "if ((flags_reg) >= 0 && !(regs->regs[flags_reg] & O_PATH))",
     "if ((flags_reg) >= 0 && !(susfs_sys_arg(regs, flags_reg) & O_PATH))")
edit("susfs_opath.c",
     """static susfs_syscall_fn_t opath_orig_openat;""",
     """static susfs_syscall_fn_t opath_orig_open;
static susfs_syscall_fn_t opath_orig_openat;""")
edit("susfs_opath.c",
     """SUSFS_OPATH_WRAPPER(susfs_opath_openat, opath_orig_openat, 2, SUSFS_OR_ENTRY_OPENAT)""",
     """SUSFS_OPATH_WRAPPER(susfs_opath_open, opath_orig_open, 1, SUSFS_OR_ENTRY_COMPAT_OPEN)
SUSFS_OPATH_WRAPPER(susfs_opath_openat, opath_orig_openat, 2, SUSFS_OR_ENTRY_OPENAT)""")
edit("susfs_opath.c",
     """\t{
\t\t.nr\t\t= __NR_openat,
\t\t.name\t\t= "opath/openat",
\t\t.sym\t\t= "__arm64_sys_openat",
\t\t.wrapper\t= susfs_opath_openat,
\t\t.orig_slot\t= &opath_orig_openat,
\t},
#ifdef __NR_openat2
\t{
\t\t.nr\t\t= __NR_openat2,
\t\t.name\t\t= "opath/openat2",
\t\t.sym\t\t= "__arm64_sys_openat2",
\t\t.wrapper\t= susfs_opath_openat2,
\t\t.orig_slot\t= &opath_orig_openat2,
\t},
\t/* The 32-bit side of the same syscall is a separate table element - see
\t * SUSFS_COMPAT_NR_OPENAT2 - so it gets a hook of its own rather than an nr_compat on the
\t * one above: the two are independent elements and either can be missing on a kernel of
\t * its own, which is exactly what per-hook install/logging is for. */
\t{
\t\t.nr\t\t= -1,
\t\t.nr_compat\t= SUSFS_COMPAT_NR_OPENAT2,
\t\t.name\t\t= "opath/compat openat2",
\t\t.sym\t\t= "__arm64_sys_openat2",
\t\t.wrapper\t= susfs_opath_compat_openat2,
\t\t.orig_slot_compat = &opath_orig_compat_openat2,
\t},
#endif
\t{
\t\t.nr\t\t= -1,
\t\t.nr_compat\t= SUSFS_COMPAT_NR_OPEN,
\t\t.name\t\t= "opath/compat open",
\t\t.sym\t\t= "__arm64_compat_sys_open",
\t\t.wrapper\t= susfs_opath_compat_open,
\t\t.orig_slot_compat = &opath_orig_compat_open,
\t},
\t{
\t\t.nr\t\t= -1,
\t\t.nr_compat\t= SUSFS_COMPAT_NR_OPENAT,
\t\t.name\t\t= "opath/compat openat",
\t\t.sym\t\t= "__arm64_compat_sys_openat",
\t\t.wrapper\t= susfs_opath_compat_openat,
\t\t.orig_slot_compat = &opath_orig_compat_openat,
\t},""",
     """\t{
\t\t.nr\t\t= __NR_openat,
\t\t.name\t\t= "opath/openat",
\t\t.sym\t\t= "__x64_sys_openat",
\t\t.wrapper\t= susfs_opath_openat,
\t\t.orig_slot\t= &opath_orig_openat,
\t},
#ifdef __NR_openat2
\t{
\t\t.nr\t\t= __NR_openat2,
\t\t.name\t\t= "opath/openat2",
\t\t.sym\t\t= "__x64_sys_openat2",
\t\t.wrapper\t= susfs_opath_openat2,
\t\t.orig_slot\t= &opath_orig_openat2,
\t},
\t{
\t\t.nr\t\t= -1,
\t\t.nr_compat\t= SUSFS_COMPAT_NR_OPENAT2,
\t\t.name\t\t= "opath/compat openat2",
\t\t.sym\t\t= "__ia32_sys_openat2",
\t\t.wrapper\t= susfs_opath_compat_openat2,
\t\t.orig_slot_compat = &opath_orig_compat_openat2,
\t},
#endif
#ifdef __NR_open
\t{
\t\t.nr\t\t= __NR_open,
\t\t.name\t\t= "opath/open",
\t\t.sym\t\t= "__x64_sys_open",
\t\t.wrapper\t= susfs_opath_open,
\t\t.orig_slot\t= &opath_orig_open,
\t},
#endif
\t{
\t\t.nr\t\t= -1,
\t\t.nr_compat\t= SUSFS_COMPAT_NR_OPEN,
\t\t.name\t\t= "opath/compat open",
\t\t.sym\t\t= "__ia32_compat_sys_open",
\t\t.wrapper\t= susfs_opath_compat_open,
\t\t.orig_slot_compat = &opath_orig_compat_open,
\t},
\t{
\t\t.nr\t\t= -1,
\t\t.nr_compat\t= SUSFS_COMPAT_NR_OPENAT,
\t\t.name\t\t= "opath/compat openat",
\t\t.sym\t\t= "__ia32_compat_sys_openat",
\t\t.wrapper\t= susfs_opath_compat_openat,
\t\t.orig_slot_compat = &opath_orig_compat_openat,
\t},""")

edit("susfs_or_entry.c", "#include \"susfs_or_entry.h\"", "#include \"susfs_or_entry.h\"\n#include \"susfs_regs.h\"")
edit("susfs_or_entry.c",
     """\tswitch (kind) {
\tcase SUSFS_OR_ENTRY_OPENAT:
\tcase SUSFS_OR_ENTRY_COMPAT_OPENAT:
\t\tdfd = (int)regs->regs[0];
\t\tuname = (const char __user *)regs->regs[1];
\t\t/* Truncated to what the kernel's own declaration is: these entries take an `int flags`
\t\t * and the syscall wrapper casts the register to it (__SC_CAST), so the upper half of the
\t\t * register is ignored by the kernel.  Keeping it here would make the unknown-bit test
\t\t * below see a "flag the kernel would reject" and hand a call the kernel resolves as a
\t\t * plain open straight back to it - i.e. the redirect would be bypassable with
\t\t * `flags | (1UL << 32)`.  openat2 is the exception and stays 64-bit, because the kernel
\t\t * does not mask how.flags. */
\t\tflags = (unsigned int)regs->regs[2];
\t\tmode = regs->regs[3];
\t\tbreak;
\tcase SUSFS_OR_ENTRY_COMPAT_OPEN:
\t\t/* COMPAT_SYSCALL_DEFINE3: no dirfd, so the arguments shift down by one. */
\t\tuname = (const char __user *)regs->regs[0];
\t\tflags = (unsigned int)regs->regs[1];
\t\tmode = regs->regs[2];
\t\tbreak;
\tcase SUSFS_OR_ENTRY_OPENAT2:
\tcase SUSFS_OR_ENTRY_COMPAT_OPENAT2:
\t\tdfd = (int)regs->regs[0];
\t\tuname = (const char __user *)regs->regs[1];
\t\tusize = regs->regs[3];
\t\t/* The kernel's own rules for this structure: a size below it is EINVAL, a size above it
\t\t * is accepted as long as the bytes this kernel does not know are zero (that is what
\t\t * copy_struct_from_user() checks, through check_zeroed_user()), and anything else is
\t\t * E2BIG.  A call that gets here and is then not redirected still opens the real file, so
\t\t * "we cannot be bothered" is not an option for a size the kernel would have accepted:
\t\t * those go through when the helper is resolvable, and only fall back to the kernel where
\t\t * it is not. */
\t\tif (usize < sizeof(how))
\t\t\treturn SUSFS_OR_ENTRY_PASS;
\t\tif (copy_from_user(&how, (const void __user *)regs->regs[2], sizeof(how)))
\t\t\treturn SUSFS_OR_ENTRY_PASS;
\t\tif (usize > sizeof(how) &&
\t\t    (!or_check_zeroed_user_fn ||
\t\t     or_check_zeroed_user((const void __user *)regs->regs[2] + sizeof(how),
\t\t\t\t\t  usize - sizeof(how)) <= 0))""",
     """\tunsigned long sa[6];
\tsyscall_get_arguments(current, (struct pt_regs *)regs, sa);
\tswitch (kind) {
\tcase SUSFS_OR_ENTRY_OPENAT:
\tcase SUSFS_OR_ENTRY_COMPAT_OPENAT:
\t\tdfd = (int)sa[0];
\t\tuname = (const char __user *)sa[1];
\t\tflags = (unsigned int)sa[2];
\t\tmode = sa[3];
\t\tbreak;
\tcase SUSFS_OR_ENTRY_COMPAT_OPEN:
\t\tuname = (const char __user *)sa[0];
\t\tflags = (unsigned int)sa[1];
\t\tmode = sa[2];
\t\tbreak;
\tcase SUSFS_OR_ENTRY_OPENAT2:
\tcase SUSFS_OR_ENTRY_COMPAT_OPENAT2:
\t\tdfd = (int)sa[0];
\t\tuname = (const char __user *)sa[1];
\t\tusize = sa[3];
\t\tif (usize < sizeof(how))
\t\t\treturn SUSFS_OR_ENTRY_PASS;
\t\tif (copy_from_user(&how, (const void __user *)sa[2], sizeof(how)))
\t\t\treturn SUSFS_OR_ENTRY_PASS;
\t\tif (usize > sizeof(how) &&
\t\t    (!or_check_zeroed_user_fn ||
\t\t     or_check_zeroed_user((const void __user *)sa[2] + sizeof(how),
\t\t\t\t\t  usize - sizeof(how)) <= 0))""")

# 16. susfs_open_redirect.c
edit("susfs_open_redirect.c", "#include \"susfs_or_entry.h\"", "#include \"susfs_or_entry.h\"\n#include \"susfs_regs.h\"")
edit("susfs_open_redirect.c", "const struct path *path = (const struct path *)regs->regs[0];", "const struct path *path = (const struct path *)susfs_karg(regs, 0);")
edit("susfs_open_redirect.c", "const struct path *path = (const struct path *)regs->regs[0];", "const struct path *path = (const struct path *)susfs_karg(regs, 0);")
edit("susfs_open_redirect.c", "a->buf = (char *)regs->regs[1];\n\ta->buflen = (int)regs->regs[2];", "a->buf = (char *)susfs_karg(regs, 1);\n\ta->buflen = (int)susfs_karg(regs, 2);")
edit("susfs_open_redirect.c", "ret = (char *)regs->regs[0];", "ret = (char *)regs_return_value(regs);")
edit("susfs_open_redirect.c", "regs->regs[0] = (unsigned long)a->buf;", "susfs_set_retval(regs, (unsigned long)a->buf);")
edit("susfs_open_redirect.c", "a->buf = (struct kstatfs *)regs->regs[1];", "a->buf = (struct kstatfs *)susfs_karg(regs, 1);")
edit("susfs_open_redirect.c", "(long)regs->regs[0] != 0", "(long)regs_return_value(regs) != 0")
edit("susfs_open_redirect.c", "a->m = (struct seq_file *)regs->regs[0];\n\ta->vma = (struct vm_area_struct *)regs->regs[1];", "a->m = (struct seq_file *)susfs_karg(regs, 0);\n\ta->vma = (struct vm_area_struct *)susfs_karg(regs, 1);")
edit("susfs_open_redirect.c", "*slot = (struct seq_file *)regs->regs[0];", "*slot = (struct seq_file *)susfs_karg(regs, 0);")

# 17. susfs_create_gate.c
edit("susfs_create_gate.c", "#include \"susfs_create_data.h\"", "#include \"susfs_create_data.h\"\n#include \"susfs_regs.h\"")
edit("susfs_create_gate.c",
     "#define COMPAT_MKNODAT_NR\t324\n#define COMPAT_MKDIRAT_NR\t323\n#define COMPAT_SYMLINKAT_NR\t331\n#define COMPAT_LINKAT_NR\t330",
     "#define COMPAT_MKDIRAT_NR\t296\n#define COMPAT_MKNODAT_NR\t297\n#define COMPAT_LINKAT_NR\t303\n#define COMPAT_SYMLINKAT_NR\t304")
edit_all("susfs_create_gate.c", "(int)regs->regs[0]", "(int)susfs_sys_arg(regs, 0)")
edit_all("susfs_create_gate.c", "(const char __user *)regs->regs[1]", "(const char __user *)susfs_sys_arg(regs, 1)")
edit_all("susfs_create_gate.c", "(umode_t)regs->regs[2]", "(umode_t)susfs_sys_arg(regs, 2)")
edit_all("susfs_create_gate.c", "(int)regs->regs[1]", "(int)susfs_sys_arg(regs, 1)")
edit_all("susfs_create_gate.c", "(const char __user *)regs->regs[2]", "(const char __user *)susfs_sys_arg(regs, 2)")
edit_all("susfs_create_gate.c", "(int)regs->regs[2]", "(int)susfs_sys_arg(regs, 2)")
edit_all("susfs_create_gate.c", "(const char __user *)regs->regs[3]", "(const char __user *)susfs_sys_arg(regs, 3)")
edit_all("susfs_create_gate.c", "__arm64_sys_", "__x64_sys_")

# 18. sus_map.c
edit("sus_map.c", "#include \"susfs_kprobe.h\"", "#include \"susfs_kprobe.h\"\n#include \"susfs_regs.h\"")
edit("sus_map.c", "struct vm_area_struct *vma = (struct vm_area_struct *)regs->regs[1];", "struct vm_area_struct *vma = (struct vm_area_struct *)susfs_karg(regs, 1);")
edit_all("sus_map.c", "regs_set_return_value(regs, 0);\n\tregs->pc = regs->regs[30];", "susfs_kprobe_ret(regs, 0);")
edit_all("sus_map.c", "regs_set_return_value(regs, 0);\n    regs->pc = regs->regs[30];", "susfs_kprobe_ret(regs, 0);")
edit("sus_map.c", "const void *ops = (const void *)regs->regs[3];", "const void *ops = (const void *)susfs_karg(regs, 3);")
edit("sus_map.c", "mm = (struct mm_struct *)regs->regs[0];\n    start = (unsigned long)regs->regs[1];", "mm = (struct mm_struct *)susfs_karg(regs, 0);\n    start = (unsigned long)susfs_karg(regs, 1);")
edit("sus_map.c", "const void *ops = (const void *)regs->regs[1];", "const void *ops = (const void *)susfs_karg(regs, 1);")
edit("sus_map.c", "(struct vm_area_struct *)regs->regs[0]", "(struct vm_area_struct *)susfs_karg(regs, 0)")
edit("sus_map.c", "struct mm_struct *mm = (struct mm_struct *)regs->regs[0];\n    unsigned long addr = regs->regs[1];", "struct mm_struct *mm = (struct mm_struct *)susfs_karg(regs, 0);\n    unsigned long addr = susfs_karg(regs, 1);")
edit("sus_map.c", "regs_set_return_value(regs, 0);     /* \"nothing transferred\" */\n    regs->pc = regs->regs[30];          /* skip the call: nothing is pinned */", "susfs_kprobe_ret(regs, 0);")
edit("sus_map.c", "*(unsigned long *)ri->data = regs->regs[1];", "*(unsigned long *)ri->data = susfs_karg(regs, 1);")

# 19. sus_mount.c
edit("sus_mount.c", "#include \"susfs_kprobe.h\"", "#include \"susfs_kprobe.h\"\n#include \"susfs_regs.h\"")
edit("sus_mount.c", "struct super_block *sb = (struct super_block *)regs->regs[0];", "struct super_block *sb = (struct super_block *)susfs_karg(regs, 0);")
edit("sus_mount.c", "st->flags = regs->regs[0];", "st->flags = susfs_karg(regs, 0);")
edit("sus_mount.c", "st->m = (struct mount *)regs->regs[0];", "st->m = (struct mount *)susfs_karg(regs, 0);")
edit("sus_mount.c",
     "st->m = susfs_ptr_plausible((void *)regs->regs[0])\n               ? (struct seq_file *)regs->regs[0] : NULL;",
     "st->m = susfs_ptr_plausible((void *)susfs_karg(regs, 0))\n               ? (struct seq_file *)susfs_karg(regs, 0) : NULL;")
edit("sus_mount.c",
     "const struct pt_regs *uregs = (const struct pt_regs *)regs->regs[0];\n\n    atomic_inc(&n_statx_entry);\n    st->where = 's';\n    st->ubuf = uregs ? (unsigned long)uregs->regs[4] : 0;",
     "const struct pt_regs *uregs = (const struct pt_regs *)susfs_karg(regs, 0);\n\n    atomic_inc(&n_statx_entry);\n    st->where = 's';\n    st->ubuf = uregs ? susfs_sys_arg(uregs, 4) : 0;")
edit("sus_mount.c", "st->ubuf = regs->regs[4];", "st->ubuf = susfs_karg(regs, 4);")
edit_all("sus_mount.c", "__arm64_sys_statx", "__x64_sys_statx")
edit("sus_mount.c", "struct vfsmount *mnt = (struct vfsmount *)regs->regs[1];", "struct vfsmount *mnt = (struct vfsmount *)susfs_karg(regs, 1);")
edit("sus_mount.c", "regs->pc = regs->regs[30];   /* skip this mount line */\n    /* These show_* callbacks return int and x0 still holds seq_file*.\n     * seq_read() treats a negative return as a hard error, so a stray high\n     * bit here would break the whole read; upstream's equivalent site\n     * explicitly returns 0. */\n    regs->regs[0] = 0;", "susfs_kprobe_ret(regs, 0);")

# 20. susfs_kstat.c: x86_64 struct stat, ia32 struct stat64, syscall numbers + __x64 / __ia32 symbols
edit("susfs_kstat.c", "#include \"susfs_kstat_view.h\"", "#include \"susfs_kstat_view.h\"\n#include \"susfs_regs.h\"\n#ifdef CONFIG_IA32_EMULATION\n#include <asm/ia32.h>\n#endif")
edit("susfs_kstat.c",
     """/* arm64 asm-generic struct stat offsets (native 64-bit) */
#define ST_DEV_OFF          0
#define ST_INO_OFF          8
#define ST_NLINK_OFF        20
#define ST_SIZE_OFF         48
#define ST_BLKSIZE_OFF      56
#define ST_BLOCKS_OFF       64
#define ST_ATIME_OFF        72
#define ST_ATIME_NSEC_OFF   80
#define ST_MTIME_OFF        88
#define ST_MTIME_NSEC_OFF   96
#define ST_CTIME_OFF        104
#define ST_CTIME_NSEC_OFF   112""",
     """/* struct stat offsets derived directly from UAPI struct stat */
#define ST_DEV_OFF          ((int)offsetof(struct stat, st_dev))
#define ST_INO_OFF          ((int)offsetof(struct stat, st_ino))
#define ST_NLINK_OFF        ((int)offsetof(struct stat, st_nlink))
#define ST_SIZE_OFF         ((int)offsetof(struct stat, st_size))
#define ST_BLKSIZE_OFF      ((int)offsetof(struct stat, st_blksize))
#define ST_BLOCKS_OFF       ((int)offsetof(struct stat, st_blocks))
#define ST_ATIME_OFF        ((int)offsetof(struct stat, st_atime))
#define ST_ATIME_NSEC_OFF   ((int)offsetof(struct stat, st_atime_nsec))
#define ST_MTIME_OFF        ((int)offsetof(struct stat, st_mtime))
#define ST_MTIME_NSEC_OFF   ((int)offsetof(struct stat, st_mtime_nsec))
#define ST_CTIME_OFF        ((int)offsetof(struct stat, st_ctime))
#define ST_CTIME_NSEC_OFF   ((int)offsetof(struct stat, st_ctime_nsec))""")

edit("susfs_kstat.c",
     "a->m = (struct seq_file *)regs->regs[0];\n\ta->vma = (struct vm_area_struct *)regs->regs[1];",
     "a->m = (struct seq_file *)susfs_karg(regs, 0);\n\ta->vma = (struct vm_area_struct *)susfs_karg(regs, 1);")

edit("susfs_kstat.c",
     """\tif (e->flags & KSTAT_SPOOF_NLINK) {
\t\tv32 = e->spoofed_nlink;
\t\tif (copy_to_user((void __user *)(statbuf + ST_NLINK_OFF), &v32, sizeof(v32))) {""",
     """\tif (e->flags & KSTAT_SPOOF_NLINK) {
\t\t__kernel_ulong_t vnlink = e->spoofed_nlink;
\t\tif (copy_to_user((void __user *)(statbuf + ST_NLINK_OFF), &vnlink, sizeof(((struct stat *)0)->st_nlink))) {""")

edit("susfs_kstat.c",
     """#define STAT64_ST_DEV_OFF       0\t/* compat_u64 */
#define STAT64_ST_BROKEN_INO_OFF 12\t/* compat_ulong_t __st_ino (one of the two ino fields) */
#define STAT64_ST_NLINK_OFF     20\t/* compat_uint_t */
#define STAT64_ST_SIZE_OFF      48\t/* compat_s64 */
#define STAT64_ST_BLKSIZE_OFF   56\t/* compat_ulong_t */
#define STAT64_ST_BLOCKS_OFF    64\t/* compat_u64 */
#define STAT64_ST_ATIME_OFF     72
#define STAT64_ST_ATIME_NSEC_OFF 76
#define STAT64_ST_MTIME_OFF     80
#define STAT64_ST_MTIME_NSEC_OFF 84
#define STAT64_ST_CTIME_OFF     88
#define STAT64_ST_CTIME_NSEC_OFF 92
#define STAT64_ST_INO_OFF       96\t/* compat_u64 st_ino (also written; the KEY is read from +12) */
#define STAT64_ST_SIZE          104""",
     """#ifdef CONFIG_IA32_EMULATION
#define STAT64_ST_DEV_OFF        ((int)offsetof(struct stat64, st_dev))
#define STAT64_ST_BROKEN_INO_OFF ((int)offsetof(struct stat64, __st_ino))
#define STAT64_ST_NLINK_OFF      ((int)offsetof(struct stat64, st_nlink))
#define STAT64_ST_SIZE_OFF       ((int)offsetof(struct stat64, st_size))
#define STAT64_ST_BLKSIZE_OFF    ((int)offsetof(struct stat64, st_blksize))
#define STAT64_ST_BLOCKS_OFF     ((int)offsetof(struct stat64, st_blocks))
#define STAT64_ST_ATIME_OFF      ((int)offsetof(struct stat64, st_atime))
#define STAT64_ST_ATIME_NSEC_OFF ((int)offsetof(struct stat64, st_atime_nsec))
#define STAT64_ST_MTIME_OFF      ((int)offsetof(struct stat64, st_mtime))
#define STAT64_ST_MTIME_NSEC_OFF ((int)offsetof(struct stat64, st_mtime_nsec))
#define STAT64_ST_CTIME_OFF      ((int)offsetof(struct stat64, st_ctime))
#define STAT64_ST_CTIME_NSEC_OFF ((int)offsetof(struct stat64, st_ctime_nsec))
#define STAT64_ST_INO_OFF        ((int)offsetof(struct stat64, st_ino))
#define STAT64_ST_SIZE           ((int)sizeof(struct stat64))
#endif""")

edit("susfs_kstat.c",
     """#define COMPAT_FSTATAT64_NR\t327\t/* fstatat64(dfd, path, statbuf, flag) */
#define COMPAT_STAT64_NR\t195\t/* stat64(path, statbuf) */
#define COMPAT_LSTAT64_NR\t196\t/* lstat64(path, statbuf) */
#define COMPAT_FSTAT64_NR\t197\t/* fstat64(fd, statbuf) */
#define COMPAT_STAT_NR\t\t106\t/* stat(path, struct compat_stat *) */
#define COMPAT_LSTAT_NR\t\t107\t/* lstat(path, struct compat_stat *) */
#define COMPAT_FSTAT_NR\t\t108\t/* fstat(fd, struct compat_stat *) */
#define COMPAT_STATX_NR\t\t397\t/* statx(dfd, path, flags, mask, struct statx *) */""",
     """#define COMPAT_STAT64_NR\t195\t/* stat64(path, statbuf) */
#define COMPAT_LSTAT64_NR\t196\t/* lstat64(path, statbuf) */
#define COMPAT_FSTAT64_NR\t197\t/* fstat64(fd, statbuf) */
#define COMPAT_FSTATAT64_NR\t300\t/* fstatat64(dfd, path, statbuf, flag) */
#define COMPAT_STAT_NR\t\t106\t/* stat(path, struct compat_stat *) */
#define COMPAT_LSTAT_NR\t\t107\t/* lstat(path, struct compat_stat *) */
#define COMPAT_FSTAT_NR\t\t108\t/* fstat(fd, struct compat_stat *) */
#define COMPAT_STATX_NR\t\t383\t/* statx(dfd, path, flags, mask, struct statx *) */""", must=False)
# Fallback in case comment lines sit between COMPAT_FSTAT64_NR and COMPAT_STAT_NR
edit("susfs_kstat.c", "#define COMPAT_FSTATAT64_NR\t327", "#define COMPAT_FSTATAT64_NR\t300", must=False)
edit("susfs_kstat.c", "#define COMPAT_STATX_NR\t\t397", "#define COMPAT_STATX_NR\t\t383", must=False)

# Add native __NR_stat and __NR_lstat support to susfs_kstat.c!
edit("susfs_kstat.c",
     """\t\tcase __NR_fstat:
\t\t\t/* fstat(fd, statbuf): the buffer is args[1], not args[2]. */
\t\t\tc = &cnt_nfstat;
\t\t\tbreak;""",
     """\t\tcase __NR_stat:
\t\tcase __NR_lstat:
\t\tcase __NR_fstat:
\t\t\t/* stat/lstat/fstat(path/fd, statbuf): the buffer is args[1]. */
\t\t\tc = &cnt_nfstat;
\t\t\tbreak;""")
edit("susfs_kstat.c",
     """\tcase __NR_fstat:
\t\t/* The arguments come from the wrapper now - see the note above. */""",
     """\tcase __NR_stat:
\tcase __NR_lstat:
\tcase __NR_fstat:
\t\t/* stat/lstat/fstat: statbuf is args[1] */""")

edit("susfs_kstat.c",
     "static susfs_syscall_fn_t kstat_orig_fstat;",
     "static susfs_syscall_fn_t kstat_orig_stat;\nstatic susfs_syscall_fn_t kstat_orig_lstat;\nstatic susfs_syscall_fn_t kstat_orig_fstat;")
edit("susfs_kstat.c",
     "SUSFS_KSTAT_WRAPPER(kstat_wrap_fstat, kstat_orig_fstat, __NR_fstat, false)",
     "SUSFS_KSTAT_WRAPPER(kstat_wrap_stat, kstat_orig_stat, __NR_stat, false)\nSUSFS_KSTAT_WRAPPER(kstat_wrap_lstat, kstat_orig_lstat, __NR_lstat, false)\nSUSFS_KSTAT_WRAPPER(kstat_wrap_fstat, kstat_orig_fstat, __NR_fstat, false)")

edit("susfs_kstat.c",
     """static struct susfs_fp_hook kstat_hooks[] = {
\t{ .nr = __NR_newfstatat, .nr_compat = 0, .name = "kstat/newfstatat",
\t  .sym = "__arm64_sys_newfstatat",
\t  .wrapper = kstat_wrap_nfstatat, .orig_slot = &kstat_orig_nfstatat },
\t{ .nr = __NR_fstat, .nr_compat = 0, .name = "kstat/fstat",
\t  .sym = "__arm64_sys_fstat",
\t  .wrapper = kstat_wrap_fstat, .orig_slot = &kstat_orig_fstat },
\t{ .nr = __NR_statx, .nr_compat = 0, .name = "kstat/statx",
\t  .sym = "__arm64_sys_statx",
\t  .wrapper = kstat_wrap_statx, .orig_slot = &kstat_orig_statx },
\t{ .nr = __NR_getdents64, .nr_compat = 0, .name = "kstat/getdents64",
\t  .sym = "__arm64_sys_getdents64",
\t  .wrapper = kstat_wrap_getdents64, .orig_slot = &kstat_orig_getdents64 },

\t/* The AArch32 half.  nr stays -1 for every one of them. */
\t{ .nr = -1, .nr_compat = COMPAT_STAT64_NR, .name = "kstat/compat stat64",
\t  .sym = "__arm64_compat_sys_stat64",
\t  .wrapper = kstat_wrap_compat_stat64, .orig_slot_compat = &kstat_orig_compat_stat64 },
\t{ .nr = -1, .nr_compat = COMPAT_LSTAT64_NR, .name = "kstat/compat lstat64",
\t  .sym = "__arm64_compat_sys_lstat64",
\t  .wrapper = kstat_wrap_compat_lstat64, .orig_slot_compat = &kstat_orig_compat_lstat64 },
\t{ .nr = -1, .nr_compat = COMPAT_FSTAT64_NR, .name = "kstat/compat fstat64",
\t  .sym = "__arm64_compat_sys_fstat64",
\t  .wrapper = kstat_wrap_compat_fstat64, .orig_slot_compat = &kstat_orig_compat_fstat64 },
\t{ .nr = -1, .nr_compat = COMPAT_FSTATAT64_NR, .name = "kstat/compat fstatat64",
\t  .sym = "__arm64_compat_sys_fstatat64",
\t  .wrapper = kstat_wrap_compat_fstatat64, .orig_slot_compat = &kstat_orig_compat_fstatat64 },
\t{ .nr = -1, .nr_compat = COMPAT_STAT_NR, .name = "kstat/compat stat",
\t  .sym = "__arm64_compat_sys_newstat",
\t  .wrapper = kstat_wrap_compat_stat, .orig_slot_compat = &kstat_orig_compat_stat },
\t{ .nr = -1, .nr_compat = COMPAT_LSTAT_NR, .name = "kstat/compat lstat",
\t  .sym = "__arm64_compat_sys_newlstat",
\t  .wrapper = kstat_wrap_compat_lstat, .orig_slot_compat = &kstat_orig_compat_lstat },
\t{ .nr = -1, .nr_compat = COMPAT_FSTAT_NR, .name = "kstat/compat fstat",
\t  .sym = "__arm64_compat_sys_newfstat",
\t  .wrapper = kstat_wrap_compat_fstat, .orig_slot_compat = &kstat_orig_compat_fstat },
\t{ .nr = -1, .nr_compat = COMPAT_STATX_NR, .name = "kstat/compat statx",
\t  .sym = "__arm64_compat_sys_statx",
\t  .wrapper = kstat_wrap_compat_statx, .orig_slot_compat = &kstat_orig_compat_statx },
\t{ .nr = -1, .nr_compat = SUS_NR_GETDENTS64_COMPAT, .name = "kstat/compat getdents64",
\t  .sym = "__arm64_compat_sys_getdents64",
\t  .wrapper = kstat_wrap_compat_getdents64, .orig_slot_compat = &kstat_orig_compat_getdents64 },
\t{ .nr = -1, .nr_compat = SUS_NR_GETDENTS_COMPAT, .name = "kstat/compat getdents",
\t  .sym = "__arm64_compat_sys_getdents",
\t  .wrapper = kstat_wrap_compat_getdents, .orig_slot_compat = &kstat_orig_compat_getdents },""",
     """static struct susfs_fp_hook kstat_hooks[] = {
\t{ .nr = __NR_newfstatat, .nr_compat = 0, .name = "kstat/newfstatat",
\t  .sym = "__x64_sys_newfstatat",
\t  .wrapper = kstat_wrap_nfstatat, .orig_slot = &kstat_orig_nfstatat },
\t{ .nr = __NR_stat, .nr_compat = 0, .name = "kstat/stat",
\t  .sym = "__x64_sys_newstat",
\t  .wrapper = kstat_wrap_stat, .orig_slot = &kstat_orig_stat },
\t{ .nr = __NR_lstat, .nr_compat = 0, .name = "kstat/lstat",
\t  .sym = "__x64_sys_newlstat",
\t  .wrapper = kstat_wrap_lstat, .orig_slot = &kstat_orig_lstat },
\t{ .nr = __NR_fstat, .nr_compat = 0, .name = "kstat/fstat",
\t  .sym = "__x64_sys_newfstat",
\t  .wrapper = kstat_wrap_fstat, .orig_slot = &kstat_orig_fstat },
\t{ .nr = __NR_statx, .nr_compat = 0, .name = "kstat/statx",
\t  .sym = "__x64_sys_statx",
\t  .wrapper = kstat_wrap_statx, .orig_slot = &kstat_orig_statx },
\t{ .nr = __NR_getdents64, .nr_compat = 0, .name = "kstat/getdents64",
\t  .sym = "__x64_sys_getdents64",
\t  .wrapper = kstat_wrap_getdents64, .orig_slot = &kstat_orig_getdents64 },

\t/* IA32 32-bit compat entries */
\t{ .nr = -1, .nr_compat = COMPAT_STAT64_NR, .name = "kstat/compat stat64",
\t  .sym = "__ia32_compat_sys_ia32_stat64",
\t  .wrapper = kstat_wrap_compat_stat64, .orig_slot_compat = &kstat_orig_compat_stat64 },
\t{ .nr = -1, .nr_compat = COMPAT_LSTAT64_NR, .name = "kstat/compat lstat64",
\t  .sym = "__ia32_compat_sys_ia32_lstat64",
\t  .wrapper = kstat_wrap_compat_lstat64, .orig_slot_compat = &kstat_orig_compat_lstat64 },
\t{ .nr = -1, .nr_compat = COMPAT_FSTAT64_NR, .name = "kstat/compat fstat64",
\t  .sym = "__ia32_compat_sys_ia32_fstat64",
\t  .wrapper = kstat_wrap_compat_fstat64, .orig_slot_compat = &kstat_orig_compat_fstat64 },
\t{ .nr = -1, .nr_compat = COMPAT_FSTATAT64_NR, .name = "kstat/compat fstatat64",
\t  .sym = "__ia32_compat_sys_ia32_fstatat64",
\t  .wrapper = kstat_wrap_compat_fstatat64, .orig_slot_compat = &kstat_orig_compat_fstatat64 },
\t{ .nr = -1, .nr_compat = COMPAT_STAT_NR, .name = "kstat/compat stat",
\t  .sym = "__ia32_compat_sys_newstat",
\t  .wrapper = kstat_wrap_compat_stat, .orig_slot_compat = &kstat_orig_compat_stat },
\t{ .nr = -1, .nr_compat = COMPAT_LSTAT_NR, .name = "kstat/compat lstat",
\t  .sym = "__ia32_compat_sys_newlstat",
\t  .wrapper = kstat_wrap_compat_lstat, .orig_slot_compat = &kstat_orig_compat_lstat },
\t{ .nr = -1, .nr_compat = COMPAT_FSTAT_NR, .name = "kstat/compat fstat",
\t  .sym = "__ia32_compat_sys_newfstat",
\t  .wrapper = kstat_wrap_compat_fstat, .orig_slot_compat = &kstat_orig_compat_fstat },
\t{ .nr = -1, .nr_compat = COMPAT_STATX_NR, .name = "kstat/compat statx",
\t  .sym = "__ia32_sys_statx",
\t  .wrapper = kstat_wrap_compat_statx, .orig_slot_compat = &kstat_orig_compat_statx },
\t{ .nr = -1, .nr_compat = SUS_NR_GETDENTS64_COMPAT, .name = "kstat/compat getdents64",
\t  .sym = "__ia32_sys_getdents64",
\t  .wrapper = kstat_wrap_compat_getdents64, .orig_slot_compat = &kstat_orig_compat_getdents64 },
\t{ .nr = -1, .nr_compat = SUS_NR_GETDENTS_COMPAT, .name = "kstat/compat getdents",
\t  .sym = "__ia32_compat_sys_getdents",
\t  .wrapper = kstat_wrap_compat_getdents, .orig_slot_compat = &kstat_orig_compat_getdents },""")

edit("ksu_umount_gate.c",
     '#define KSU_UMOUNT_GATE_SYMBOL\t"ksu_uid_should_umount"',
     '#define KSU_UMOUNT_GATE_SYMBOL\t"kernelsu:ksu_uid_should_umount"')

edit("ksu_allow_gate.c",
     """static const char *const ksu_allow_symbols[] = {
\t"__ksu_is_allow_uid_for_current",
\t"ksu_is_allow_uid_for_current",
};""",
     """static const char *const ksu_allow_symbols[] = {
\t"kernelsu:__ksu_is_allow_uid_for_current",
\t"kernelsu:ksu_is_allow_uid_for_current",
};""")

print("All x86_64 edits applied successfully!")

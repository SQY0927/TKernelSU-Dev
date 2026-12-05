#include <linux/cache.h>
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/printk.h>
#include <linux/ptrace.h>
#include <linux/seq_file.h>
#include <linux/string.h>
#include <linux/types.h>

#include "arch.h"
#include "infra/symbol_resolver.h"
#include "klog.h" // IWYU pragma: keep
#include "selinux/selinux.h"

/*
 * Hide mount lines that normal userspace should not see.
 *
 * Both /proc/<pid>/mounts and /proc/<pid>/mountinfo are seq_files. Their
 * per-mount callback is show_vfsmnt() / show_mountinfo(); it renders one
 * complete line into seq_file->buf. A kretprobe records seq_file->count on
 * entry and, on return, drops the new line by rolling count back to the entry
 * offset. This keeps the field count, separators and escaping exactly as the
 * kernel produced them: we either keep the whole line or remove the whole
 * line, never rewrite fields.
 *
 * Filtering is line-based. Both formats include source, mountpoint, fstype
 * and the superblock options (overlay's upperdir=..., etc.), so the shipped
 * patterns match the same mount in both files. Patterns are configurable,
 * because module mount layouts differ between devices.
 *
 * Only non-root readers are filtered. init/root and the ksu domain itself keep
 * the stock view, so boot scripts and su are unaffected.
 */

#define HIDE_MOUNT_MAX_PATTERNS 16
#define HIDE_MOUNT_MAX_ACTIVE 128

static char ksu_hide_mount_patterns_buf[512] =
    "/data/adb/modules,/data/adb/modules_update,/data/adb/ksu,KernelSU,kernelsu";
module_param_string(hide_mount_patterns, ksu_hide_mount_patterns_buf,
                    sizeof(ksu_hide_mount_patterns_buf), 0);

static bool ksu_hide_mount_enabled = true;
module_param_named(hide_mount, ksu_hide_mount_enabled, bool, 0444);

static char *ksu_hide_mount_patterns[HIDE_MOUNT_MAX_PATTERNS];
static int ksu_hide_mount_pattern_count;
static bool ksu_hide_mount_registered;

struct hide_mount_ctx {
    struct seq_file *m;
    size_t start;
};

static bool hide_mount_reader_exempt(void)
{
    if (current_euid().val == 0)
        return true;

    return is_ksu_domain();
}

static bool hide_mount_line_matches(const char *line, size_t len)
{
    int i;

    for (i = 0; i < ksu_hide_mount_pattern_count; i++) {
        if (strnstr(line, ksu_hide_mount_patterns[i], len))
            return true;
    }

    return false;
}

static int hide_mount_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct hide_mount_ctx *ctx = (struct hide_mount_ctx *)ri->data;
    struct seq_file *m;

    /* 个别配置下 kretprobe 可能不带 regs，直接放弃本次记录 */
    if (!regs)
        return 0;

    m = (struct seq_file *)PT_REGS_PARM1(regs);
    ctx->m = m;
    ctx->start = m ? m->count : 0;
    return 0;
}

static int hide_mount_return(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct hide_mount_ctx *ctx = (struct hide_mount_ctx *)ri->data;
    struct seq_file *m = ctx->m;
    size_t len;

    if (!m || m->count <= ctx->start)
        return 0;

    /* Never touch a partially rendered line after an error. */
    if (regs_return_value(regs) != 0)
        return 0;

    if (hide_mount_reader_exempt())
        return 0;

    len = m->count - ctx->start;
    if (hide_mount_line_matches(m->buf + ctx->start, len))
        m->count = ctx->start;

    return 0;
}

static struct kretprobe hide_mount_mounts_krp = {
    .entry_handler = hide_mount_entry,
    .handler = hide_mount_return,
    .data_size = sizeof(struct hide_mount_ctx),
    .maxactive = HIDE_MOUNT_MAX_ACTIVE,
};

static struct kretprobe hide_mount_mountinfo_krp = {
    .entry_handler = hide_mount_entry,
    .handler = hide_mount_return,
    .data_size = sizeof(struct hide_mount_ctx),
    .maxactive = HIDE_MOUNT_MAX_ACTIVE,
};

static int hide_mount_install_one(struct kretprobe *krp, const char *name)
{
    const char *names[1] = { name };
    unsigned long addr = 0;

    if (ksu_lookup_kernel_symbols(names, &addr, 1) || !addr)
        return -ENOENT;

    krp->kp.addr = (kprobe_opcode_t *)addr;
    return register_kretprobe(krp);
}

static void hide_mount_parse_patterns(void)
{
    char *p = ksu_hide_mount_patterns_buf;
    char *token;

    ksu_hide_mount_pattern_count = 0;

    while ((token = strsep(&p, ",")) != NULL) {
        while (*token == ' ' || *token == '\t')
            token++;

        if (!*token)
            continue;

        if (ksu_hide_mount_pattern_count >= HIDE_MOUNT_MAX_PATTERNS) {
            pr_warn("hide_mount: more than %d patterns, extra entries ignored\n",
                    HIDE_MOUNT_MAX_PATTERNS);
            break;
        }

        ksu_hide_mount_patterns[ksu_hide_mount_pattern_count++] = token;
    }
}

void __init ksu_hide_mount_init(void)
{
    int ret;

    if (!ksu_hide_mount_enabled) {
        pr_info("hide_mount: disabled by module parameter\n");
        return;
    }

    hide_mount_parse_patterns();
    if (!ksu_hide_mount_pattern_count) {
        pr_warn("hide_mount: no patterns configured, feature inert\n");
        return;
    }

    ret = hide_mount_install_one(&hide_mount_mounts_krp, "show_vfsmnt");
    if (ret) {
        pr_warn("hide_mount: show_vfsmnt unavailable: %d, feature inert\n", ret);
        return;
    }

    ret = hide_mount_install_one(&hide_mount_mountinfo_krp, "show_mountinfo");
    if (ret) {
        pr_warn("hide_mount: show_mountinfo unavailable: %d, feature inert\n", ret);
        unregister_kretprobe(&hide_mount_mounts_krp);
        return;
    }

    WRITE_ONCE(ksu_hide_mount_registered, true);
    pr_info("hide_mount: active (%d patterns)\n", ksu_hide_mount_pattern_count);
}

void __exit ksu_hide_mount_exit(void)
{
    if (READ_ONCE(ksu_hide_mount_registered)) {
        unregister_kretprobe(&hide_mount_mountinfo_krp);
        unregister_kretprobe(&hide_mount_mounts_krp);
        WRITE_ONCE(ksu_hide_mount_registered, false);
    }
}

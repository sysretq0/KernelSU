/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * KernelSU <-> SUSFS glue.
 *
 * The SUSFS kernel core lives in the kernel tree (fs/susfs/) and exposes a
 * single command dispatcher. KernelSU only owns the sys_reboot magic gate and
 * the few helpers the SUSFS core needs from the KSU domain.
 *
 * Dispatch happens from SYSCALL_DEFINE4(reboot) in process context (hook
 * patch), not from the reboot kprobe: SUSFS handlers sleep, lock and resolve
 * paths, which is unsafe in kprobe/atomic context.
 */
#include <linux/cred.h>
#include <linux/errno.h>

#ifdef CONFIG_KSU_SUSFS
#include <linux/susfs.h>
#include <linux/susfs_def.h>
#include "manager/throne_tracker.h"
#include "policy/allowlist.h"
#include "selinux/selinux.h"
#include "susfs/susfs_glue.h"

int ksu_susfs_reboot(int magic1, int magic2, unsigned int cmd,
                     void __user *arg)
{
    if (magic1 != KSU_INSTALL_MAGIC1 || magic2 != SUSFS_MAGIC)
        return 0;
    if (current_uid().val != 0)
        return 0;

    susfs_handle_cmd(cmd, arg);
    return 1;
}

bool susfs_is_current_ksu_domain(void)
{
    return is_ksu_domain();
}

bool susfs_is_current_allowlisted(void)
{
    return ksu_is_allow_uid(current_uid().val);
}

bool susfs_package_to_uid(const char *pkg, uid_t *uid)
{
    return ksu_package_to_uid(pkg, uid);
}
#endif

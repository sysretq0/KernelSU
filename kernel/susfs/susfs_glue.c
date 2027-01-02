/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * KernelSU <-> SUSFS glue.
 *
 * The SUSFS kernel core lives in the kernel tree (fs/susfs/) and exposes a
 * single command dispatcher. KernelSU only owns the sys_reboot magic gate and
 * the few helpers the SUSFS core needs from the KSU domain.
 */
#include <linux/cred.h>
#include <linux/errno.h>

#ifdef CONFIG_KSU_SUSFS
#include <linux/susfs.h>
#include "selinux/selinux.h"
#include "susfs/susfs_glue.h"

int ksu_susfs_dispatch(unsigned int cmd, unsigned long arg4)
{
    if (current_uid().val != 0)
        return -EPERM;

    return susfs_handle_cmd(cmd, (void __user *)arg4);
}

bool susfs_is_current_ksu_domain(void)
{
    return is_ksu_domain();
}
#endif

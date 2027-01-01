#include <linux/printk.h>
#include <asm/syscall.h>
#include "arch.h"
#include "klog.h" // IWYU pragma: keep
#include "ksu.h"
#include "hook/syscall_hook_manager.h"
#include "hook/tp_marker.h"
#include "feature/sucompat.h"
#include "hook/setuid_hook.h"
#include "hook/syscall_hook.h"
#include "hook/syscall_event_bridge.h"

void __init ksu_syscall_hook_manager_init(void)
{
    pr_info("hook_manager: ksu_hook_manager_init called\n");

    ksu_mark_running_process();
    if (ksu_su_compat_enabled)
        ksu_exec_consumer_set(KSU_EXEC_CONSUMER_SU_COMPAT, true);
    if (!ksu_late_loaded)
        ksu_exec_consumer_set(KSU_EXEC_CONSUMER_BOOT, true);
    ksu_install_setresuid_hook();

    ksu_setuid_hook_init();
    ksu_sucompat_init();
}

void __exit ksu_syscall_hook_manager_exit(void)
{
    pr_info("hook_manager: ksu_hook_manager_exit called\n");

    ksu_exec_consumer_set(KSU_EXEC_CONSUMER_BOOT, false);
    ksu_exec_consumer_set(KSU_EXEC_CONSUMER_ADB_ROOT, false);
    ksu_exec_consumer_set(KSU_EXEC_CONSUMER_SU_COMPAT, false);
    ksu_uninstall_setresuid_hook();
    ksu_syscall_hook_exit();

    ksu_sucompat_exit();
    ksu_setuid_hook_exit();
}

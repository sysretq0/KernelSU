#ifndef __KSU_H_SYSCALL_EVENT_BRIDGE
#define __KSU_H_SYSCALL_EVENT_BRIDGE

#include <asm/syscall.h>
#include <asm/ptrace.h>
#include <linux/types.h>

void ksu_stop_ksud_execve_hook(void);

/*
 * Hook consumers. Hooks are installed on the syscall table only while at least
 * one consumer needs them:
 *  - boot: exec hooks until the first zygote starts
 *  - adb_root: exec hooks while the feature is enabled
 *  - su_compat: exec + stat/faccessat hooks while the feature is enabled
 */
enum ksu_exec_consumer {
    KSU_EXEC_CONSUMER_BOOT = 1 << 0,
    KSU_EXEC_CONSUMER_ADB_ROOT = 1 << 1,
    KSU_EXEC_CONSUMER_SU_COMPAT = 1 << 2,
};

void ksu_exec_consumer_set(enum ksu_exec_consumer consumer, bool enable);
void ksu_sync_exec_hooks(void);

void ksu_install_setresuid_hook(void);
void ksu_uninstall_setresuid_hook(void);

#endif // __KSU_H_SYSCALL_EVENT_BRIDGE

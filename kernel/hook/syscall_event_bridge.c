#include "linux/compiler.h"
#include "linux/cred.h"
#include "linux/jump_label.h"
#include "linux/printk.h"
#include "selinux/selinux.h"
#include <asm/syscall.h>
#include <linux/fcntl.h>
#include <linux/mutex.h>
#include <linux/ptrace.h>
#include <linux/static_key.h>
#include <linux/workqueue.h>

#include "arch.h"
#include "klog.h" // IWYU pragma: keep
#include "hook/tp_marker.h"
#include "feature/sucompat.h"
#include "hook/setuid_hook.h"
#include "policy/app_profile.h"
#include "runtime/ksud.h"
#include "sulog/event.h"
#include "hook/syscall_hook.h"
#include "hook/syscall_event_bridge.h"
#include "feature/adb_root.h"
#include "preinit/preinit.h"

static int ksu_handle_init_mark_tracker(const char __user **filename_user)
{
    char path[64];
    unsigned long addr;
    const char __user *fn;
    long ret;

    if (unlikely(!filename_user))
        return 0;

    addr = untagged_addr((unsigned long)*filename_user);
    fn = (const char __user *)addr;
    ret = strncpy_from_user(path, fn, sizeof(path));
    if (ret < 0)
        return 0;

    path[sizeof(path) - 1] = '\0';
    if (likely(strcmp(path, KSUD_PATH) != 0 && strstr(path, "/app_process") == NULL &&
               strstr(path, "/adbd") == NULL && strstr(path, "/stub_zygote") == NULL)) {
        ksu_unmark_current();
    }

    return 0;
}

DEFINE_STATIC_KEY_TRUE(ksud_execve_key);

static syscall_fn_t orig_execve_fn;
static syscall_fn_t orig_execveat_fn;
static syscall_fn_t orig_newfstatat_fn;
static syscall_fn_t orig_faccessat_fn;
static syscall_fn_t orig_setresuid_fn;
static bool exec_hooks_installed;
static bool sucompat_hooks_installed;
static bool setresuid_hook_installed;
static unsigned int exec_consumers;
static DEFINE_MUTEX(exec_hooks_lock);

static void ksu_exec_cleanup_workfn(struct work_struct *work)
{
    (void)work;
    ksu_sync_exec_hooks();
}
static DECLARE_WORK(ksu_exec_cleanup_work, ksu_exec_cleanup_workfn);

void ksu_stop_ksud_execve_hook()
{
    static_branch_disable(&ksud_execve_key);
    mutex_lock(&exec_hooks_lock);
    exec_consumers &= ~(unsigned int)KSU_EXEC_CONSUMER_BOOT;
    mutex_unlock(&exec_hooks_lock);
    schedule_work(&ksu_exec_cleanup_work);
}

static long __nocfi ksu_hook_execve_common(syscall_fn_t orig_fn, syscall_fn_t orig_execveat_fn,
                                           const struct pt_regs *regs, bool execveat)
{
    const char __user **filename_user =
        execveat ? (const char __user **)&PT_REGS_PARM2(regs) : (const char __user **)&PT_REGS_SYSCALL_PARM1(regs);
    const char __user *const __user *argv_user = execveat ? (const char __user *const __user *)PT_REGS_PARM3(regs) :
                                                            (const char __user *const __user *)PT_REGS_PARM2(regs);
    bool current_is_init = is_init(current_cred());
    struct ksu_sulog_pending_event *pending_root_execve = NULL;
    long ret;

    if (static_branch_unlikely(&ksud_execve_key)) {
        if (execveat) {
            ksu_execveat_hook_ksud(regs);
        } else {
            ksu_execve_hook_ksud(regs);
        }
    }

    /*
     * Newer Android releases' init execs selinux_setup with execveat()
     * rather than execve(). Only an AT_EMPTY_PATH exec of an fd has no
     * path for preinit to swap.
     */
    if (unlikely(current->pid == 1) && (!execveat || !(PT_REGS_PARM5(regs) & AT_EMPTY_PATH)) &&
        ksu_preinit_handle_execve(filename_user, argv_user, orig_fn, (struct pt_regs *)regs, &ret))
        return ret;

    if (current_euid().val == 0)
        pending_root_execve = ksu_sulog_capture_root_execve(*filename_user, argv_user, GFP_KERNEL);

    if (current->pid != 1 && current_is_init) {
        ksu_handle_init_mark_tracker(filename_user);
        ret = execveat ? ksu_adb_root_handle_execveat((struct pt_regs *)regs) :
                         ksu_adb_root_handle_execve((struct pt_regs *)regs);
        if (ret) {
            pr_err("adb root failed: %ld\n", ret);
        }
    } else if (ksu_su_compat_enabled) {
        ret = execveat ? ksu_handle_execveat_sucompat(filename_user, orig_fn, orig_execveat_fn,
                                                      (struct pt_regs *)regs) :
                         ksu_handle_execve_sucompat(filename_user, orig_fn, orig_execveat_fn,
                                                    (struct pt_regs *)regs);
        ksu_sulog_emit_pending(pending_root_execve, ret, GFP_KERNEL);
        return ret;
    }

    if (!orig_fn)
        return -ENOSYS;
    ret = orig_fn(regs);
    ksu_sulog_emit_pending(pending_root_execve, ret, GFP_KERNEL);
    return ret;
}

static bool ksu_direct_exec_needed(void)
{
    unsigned int consumers = READ_ONCE(exec_consumers);

    if (consumers & KSU_EXEC_CONSUMER_SU_COMPAT)
        return true;
    if (consumers & KSU_EXEC_CONSUMER_BOOT)
        return current->pid == 1 || is_init(current_cred()) || is_zygote(current_cred());
    if (consumers & KSU_EXEC_CONSUMER_ADB_ROOT)
        return is_init(current_cred());
    return false;
}

static long __nocfi ksu_execve_direct(const struct pt_regs *regs)
{
    syscall_fn_t orig = READ_ONCE(orig_execve_fn);

    if (!orig)
        return -ENOSYS;
    if (!ksu_direct_exec_needed())
        return orig(regs);
    return ksu_hook_execve_common(orig, READ_ONCE(orig_execveat_fn), regs, false);
}

static long __nocfi ksu_execveat_direct(const struct pt_regs *regs)
{
    syscall_fn_t orig = READ_ONCE(orig_execveat_fn);

    if (!orig)
        return -ENOSYS;
    if (!ksu_direct_exec_needed())
        return orig(regs);
    return ksu_hook_execve_common(orig, orig, regs, true);
}

static long __nocfi ksu_newfstatat_direct(const struct pt_regs *regs)
{
    syscall_fn_t orig = READ_ONCE(orig_newfstatat_fn);

    if (!orig)
        return -ENOSYS;
    if (!READ_ONCE(ksu_su_compat_enabled))
        return orig(regs);
    return ksu_handle_stat_sucompat(orig, (struct pt_regs *)regs);
}

static long __nocfi ksu_faccessat_direct(const struct pt_regs *regs)
{
    syscall_fn_t orig = READ_ONCE(orig_faccessat_fn);

    if (!orig)
        return -ENOSYS;
    if (!READ_ONCE(ksu_su_compat_enabled))
        return orig(regs);
    return ksu_handle_faccessat_sucompat(orig, (struct pt_regs *)regs);
}

static void ksu_apply_exec_hooks_locked(void)
{
    bool want_exec = exec_consumers != 0;
    bool want_sucompat = (exec_consumers & (unsigned int)KSU_EXEC_CONSUMER_SU_COMPAT) != 0;

    if (want_exec && !exec_hooks_installed) {
        if (!ksu_syscall_table)
            return;
        ksu_syscall_table_hook(__NR_execve, (syscall_fn_t)ksu_execve_direct, &orig_execve_fn);
        ksu_syscall_table_hook(__NR_execveat, (syscall_fn_t)ksu_execveat_direct, &orig_execveat_fn);
        exec_hooks_installed = true;
        pr_info("hook_manager: direct exec hooks installed\n");
    } else if (!want_exec && exec_hooks_installed) {
        ksu_syscall_table_unhook(__NR_execve);
        ksu_syscall_table_unhook(__NR_execveat);
        exec_hooks_installed = false;
        pr_info("hook_manager: direct exec hooks removed\n");
    }

    if (want_sucompat && !sucompat_hooks_installed) {
        if (!ksu_syscall_table)
            return;
        ksu_syscall_table_hook(__NR_newfstatat, (syscall_fn_t)ksu_newfstatat_direct, &orig_newfstatat_fn);
        ksu_syscall_table_hook(__NR_faccessat, (syscall_fn_t)ksu_faccessat_direct, &orig_faccessat_fn);
        sucompat_hooks_installed = true;
        pr_info("hook_manager: direct sucompat hooks installed\n");
    } else if (!want_sucompat && sucompat_hooks_installed) {
        ksu_syscall_table_unhook(__NR_newfstatat);
        ksu_syscall_table_unhook(__NR_faccessat);
        sucompat_hooks_installed = false;
        pr_info("hook_manager: direct sucompat hooks removed\n");
    }
}

void ksu_sync_exec_hooks(void)
{
    mutex_lock(&exec_hooks_lock);
    ksu_apply_exec_hooks_locked();
    mutex_unlock(&exec_hooks_lock);
}

void ksu_exec_consumer_set(enum ksu_exec_consumer consumer, bool enable)
{
    mutex_lock(&exec_hooks_lock);
    if (enable)
        exec_consumers |= (unsigned int)consumer;
    else
        exec_consumers &= ~(unsigned int)consumer;
    ksu_apply_exec_hooks_locked();
    mutex_unlock(&exec_hooks_lock);
}

static long __nocfi ksu_setresuid_direct(const struct pt_regs *regs)
{
    uid_t old_uid = current_uid().val;
    syscall_fn_t orig = READ_ONCE(orig_setresuid_fn);
    long ret;

    if (!orig)
        return -ENOSYS;
    ret = orig(regs);
    if (ret >= 0 && ksu_task_marked(current))
        ksu_handle_setresuid(old_uid, current_uid().val);
    return ret;
}

void ksu_install_setresuid_hook(void)
{
    if (setresuid_hook_installed || !ksu_syscall_table)
        return;

    ksu_syscall_table_hook(__NR_setresuid, (syscall_fn_t)ksu_setresuid_direct, &orig_setresuid_fn);
    setresuid_hook_installed = true;
    pr_info("hook_manager: direct setresuid hook installed\n");
}

void ksu_uninstall_setresuid_hook(void)
{
    if (!setresuid_hook_installed)
        return;

    ksu_syscall_table_unhook(__NR_setresuid);
    setresuid_hook_installed = false;
    pr_info("hook_manager: direct setresuid hook removed\n");
}

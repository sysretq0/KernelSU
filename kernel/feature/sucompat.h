#ifndef __KSU_H_SUCOMPAT
#define __KSU_H_SUCOMPAT
#include <asm/ptrace.h>
#include <asm/syscall.h>
#include <linux/types.h>

extern bool ksu_su_compat_enabled;

void ksu_sucompat_init(void);
void ksu_sucompat_exit(void);

// Handler functions exported for hook_manager. orig_fn is the saved original
// handler of the syscall currently being handled; execveat handlers also take
// the saved __NR_execveat handler used for the "su -> ksud" swap.
long ksu_handle_faccessat_sucompat(syscall_fn_t orig_fn, struct pt_regs *regs);
long ksu_handle_stat_sucompat(syscall_fn_t orig_fn, struct pt_regs *regs);
long ksu_handle_execve_sucompat(const char __user **filename_user, syscall_fn_t orig_fn,
                                syscall_fn_t orig_execveat_fn, struct pt_regs *regs);
long ksu_handle_execveat_sucompat(const char __user **filename_user, syscall_fn_t orig_fn,
                                  syscall_fn_t orig_execveat_fn, struct pt_regs *regs);

#endif

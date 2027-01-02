#ifndef __KSU_H_SUSFS_GLUE
#define __KSU_H_SUSFS_GLUE

extern int ksu_susfs_reboot(int magic1, int magic2, unsigned int cmd,
                            void __user *arg);
extern bool susfs_is_current_ksu_domain(void);

#endif

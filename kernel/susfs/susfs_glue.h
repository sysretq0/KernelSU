#ifndef __KSU_H_SUSFS_GLUE
#define __KSU_H_SUSFS_GLUE

#ifndef __KSU_H_SUSFS_GLUE_IMPL
extern int ksu_susfs_dispatch(unsigned int cmd, unsigned long arg4);
extern bool susfs_is_current_ksu_domain(void);
#endif

#endif

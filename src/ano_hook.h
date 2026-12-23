// ano_hook.h — public API
#ifndef ANO_HOOK_H
#define ANO_HOOK_H

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

void install_anosdk_hooks(void);
bool anosdk_hooks_active(void);
void anosdk_reinstall(void);
void anosdk_force_restart(void);

#ifdef __cplusplus
}
#endif

#endif

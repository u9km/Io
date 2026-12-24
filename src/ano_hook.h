// ano_hook.h — public API for ano_hook.mm (v23)
// Matches the extern "C" surface exported by ano_hook.mm.
//
//   install_anosdk_hooks()  — kick off the async install (idempotent)
//   anosdk_reinstall()      — wait for current run, reset flags, re-run
//   anosdk_hooks_active()   — true if the last run did not land in FAILED
//   anosdk_force_restart()  — _exit(0) for forced respawn
//
// The constructor in ano_hook.mm calls install_anosdk_hooks() automatically
// on dylib load — you only need to call these from code that re-triggers
// or inspects state.

#ifndef ANO_HOOK_H
#define ANO_HOOK_H

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

// Kick off the async install. Idempotent — a second call while a run is
// already in flight returns immediately. Runs on a QOS_CLASS_USER_INITIATED
// dispatch queue: discovery → batch inline → call-site → GOT patches.
void install_anosdk_hooks(void);

// Wait for any in-flight run to finish (up to ~6 s), then reset flags
// (disc_anogs / disc_st / batch / callsite / counters / slot done|failed)
// and kick off a fresh install_anosdk_hooks(). If the wait times out
// the call returns without resetting.
void anosdk_reinstall(void);

// True if the last completed install did not end in INSTALL_FAILED.
// Returns true during an in-flight run (state = INSTALL_NONE),
// false only after INSTALL_FAILED.
bool anosdk_hooks_active(void);

// _exit(0). Used when the caller wants to force a clean respawn —
// e.g. after detecting an integrity check that the patches tripped.
void anosdk_force_restart(void);

#ifdef __cplusplus
}
#endif

#endif // ANO_HOOK_H

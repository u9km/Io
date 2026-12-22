// runtime_monitor.mm — polling-based observer (no _dyld_register_func_for_add_image)
// No hooks in this build → no HIT logging (requires hook mode, crashy without
// NULL-safe dobby trampoline). Monitoring: heartbeat, image additions, status.

#import <Foundation/Foundation.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <pthread.h>
#import <dispatch/dispatch.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include "PatchNonJB.h"
#include "log_overlay.h"

static uint32_t g_total_hits = 0;
static uint32_t g_total_alerts = 0;
static uint32_t g_total_patches = 0;
static uint64_t g_start_ms = 0;
static uint32_t g_last_image_count = 0;
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

extern "C" void rm_hit(int id) {
    (void)id;
    g_total_hits++;
}

extern "C" int rm_bind_known(uint64_t rvas[14]) {
    (void)rvas;
    return 0;
}

extern "C" void* rm_cb_for(int id) {
    (void)id;
    return NULL;
}

extern "C" void rm_alert(const char* msg) {
    g_total_alerts++;
    HUDLog(HUD_ALERT, "ALERT %s", msg ? msg : "(null)");
}

extern "C" void rm_set_patch_count(uint32_t n) {
    g_total_patches = n;
    HUDSetStats(g_total_hits, _dyld_image_count(),
                g_total_patches, g_total_alerts);
}

// ============================================================
// Polling — every 1s
// ============================================================
static void poll_images(void) {
    uint32_t cur = _dyld_image_count();
    if (cur > g_last_image_count) {
        for (uint32_t i = g_last_image_count; i < cur; i++) {
            const char* p = _dyld_get_image_name(i);
            if (!p) continue;
            if (strncmp(p, "/usr/lib/", 9) == 0) continue;
            if (strncmp(p, "/System/", 8) == 0) continue;
            const char* base = strrchr(p, '/');
            base = base ? base + 1 : p;
            HUDLog(HUD_DYLIB, "[live] +%s  (images=%u)", base, cur);
        }
        g_last_image_count = cur;
    }
}

static void tick_loop(void) {
    static int counter = 0;
    counter++;

    poll_images();
    HUDSetStats(g_total_hits, _dyld_image_count(),
                g_total_patches, g_total_alerts);

    if (counter % 10 == 0) {
        uint32_t up_s = (uint32_t)((now_ms() - g_start_ms) / 1000ULL);
        HUDLog(HUD_INFO, "heartbeat up=%us hits=%u images=%u",
               up_s, g_total_hits, _dyld_image_count());
    }

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 1000 * NSEC_PER_MSEC),
                   dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        tick_loop();
    });
}

__attribute__((constructor))
static void rm_ctor(void) {
    g_start_ms = now_ms();
    g_last_image_count = _dyld_image_count();
    HUDLog(HUD_INFO, "runtime monitor: arming (%u images)",
           g_last_image_count);
    tick_loop();
}

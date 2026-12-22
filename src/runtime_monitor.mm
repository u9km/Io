// runtime_monitor.mm — dyld observer + callbacks + stats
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

// Forward decls — must appear BEFORE CB macro
extern "C" void rm_hit(int id);
extern "C" void HUDSetStats(uint32_t hits, uint32_t images,
                            uint32_t patches, uint32_t alerts);

// ============================================================
// Known 14 target callbacks — each returns a0 (ret-equivalent)
// ============================================================
#define CB(N) \
    static void* cb_known_##N(void* a0, void* a1, void* a2, void* a3, \
                              void* a4, void* a5, void* a6, void* a7) { \
        (void)a1; (void)a2; (void)a3; (void)a4; \
        (void)a5; (void)a6; (void)a7; \
        rm_hit(N); return a0; \
    }

CB(0) CB(1) CB(2) CB(3) CB(4) CB(5) CB(6) CB(7)
CB(8) CB(9) CB(10) CB(11) CB(12) CB(13)

static void* g_known_cbs[14] = {
    (void*)&cb_known_0,  (void*)&cb_known_1,  (void*)&cb_known_2,  (void*)&cb_known_3,
    (void*)&cb_known_4,  (void*)&cb_known_5,  (void*)&cb_known_6,  (void*)&cb_known_7,
    (void*)&cb_known_8,  (void*)&cb_known_9,  (void*)&cb_known_10, (void*)&cb_known_11,
    (void*)&cb_known_12, (void*)&cb_known_13,
};

extern "C" void* rm_cb_for(int id) {
    if (id < 0 || id >= 14) return NULL;
    return g_known_cbs[id];
}

// ============================================================
// Hit tracking
// ============================================================
struct HitRec {
    uint32_t count;
    uint32_t last_logged_count;
    uint64_t last_log_ms;
    uint64_t first_ms;
};

static HitRec g_hits[14];
static uint64_t g_known_rvas[14] = {0};
static uint32_t g_total_hits = 0;
static uint32_t g_total_alerts = 0;
static uint32_t g_total_patches = 0;
static uint64_t g_start_ms = 0;
static pthread_mutex_t g_hits_lock = PTHREAD_MUTEX_INITIALIZER;

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

extern "C" void rm_hit(int id) {
    if (id < 0 || id >= 14) return;
    HitRec* r = &g_hits[id];

    pthread_mutex_lock(&g_hits_lock);
    uint64_t now = now_ms();
    uint32_t prev = r->count;
    r->count++;
    g_total_hits++;

    bool log_now = false;
    if (prev == 0) {
        r->first_ms = now;
        log_now = true;
    } else if (now - r->last_log_ms > 1000) {
        log_now = true;
    } else if (r->count - r->last_logged_count >= 100) {
        log_now = true;
    }

    uint32_t delta = r->count - r->last_logged_count;
    uint32_t total = r->count;
    if (log_now) {
        r->last_log_ms = now;
        r->last_logged_count = total;
    }
    pthread_mutex_unlock(&g_hits_lock);

    if (log_now) {
        HUDLog(HUD_HIT, "known[%02d] 0x%llx  +%u  total=%u",
               id,
               (unsigned long long)g_known_rvas[id],
               delta, total);
    }

    HUDSetStats(g_total_hits, _dyld_image_count(),
                g_total_patches, g_total_alerts);
}

// ============================================================
// Bind known callbacks on run 2
//   rvas: uint32_t[14] — matches g_known_rvas type in ano_hook.mm
// ============================================================
extern "C" int rm_bind_known(uint32_t rvas[14]) {
    int bound = 0;
    for (int i = 0; i < 14; i++) {
        g_known_rvas[i] = rvas[i];   // uint64_t ← uint32_t (safe)
        void* orig = HookOffset("anogs", (uint64_t)rvas[i], g_known_cbs[i]);
        if (orig) {
            bound++;
            HUDLog(HUD_OK, "bound known[%02d] rva=0x%x orig=%p",
                   i, rvas[i], orig);
        } else {
            HUDLog(HUD_WARN, "bind known[%02d] FAILED rva=0x%x",
                   i, rvas[i]);
        }
    }
    g_total_patches = 14;
    return bound;
}

// ============================================================
// dyld image observer
// ============================================================
static volatile bool g_initial_burst_done = false;

static void on_image_added(const struct mach_header* mh, intptr_t slide) {
    if (!mh) return;

    const char* name = NULL;
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        if (_dyld_get_image_header(i) == (const struct mach_header*)mh) {
            name = _dyld_get_image_name(i);
            break;
        }
    }
    if (!name) return;

    if (strncmp(name, "/usr/lib/", 9) == 0) return;
    if (strncmp(name, "/System/", 8) == 0) return;

    const char* base = strrchr(name, '/');
    base = base ? base + 1 : name;

    if (!g_initial_burst_done) {
        HUDLog(HUD_DYLIB, "[init] %s @ %p slide=0x%lx",
               base, mh, (unsigned long)slide);
    } else {
        HUDLog(HUD_DYLIB, "[live] +%s @ %p slide=0x%lx",
               base, mh, (unsigned long)slide);
    }
    HUDSetStats(g_total_hits, _dyld_image_count(),
                g_total_patches, g_total_alerts);
}

// ============================================================
// Periodic tick
// ============================================================
static void tick_loop(void) {
    static int counter = 0;
    counter++;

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

// ============================================================
// Constructor
// ============================================================
__attribute__((constructor))
static void rm_ctor(void) {
    g_start_ms = now_ms();
    HUDLog(HUD_INFO, "runtime monitor: arming");
    _dyld_register_func_for_add_image(on_image_added);
    g_initial_burst_done = true;
    HUDLog(HUD_INFO, "runtime monitor: watching %u images",
           _dyld_image_count());
    tick_loop();
}

// ============================================================
// Alert helper
// ============================================================
extern "C" void rm_alert(const char* msg) {
    g_total_alerts++;
    HUDLog(HUD_ALERT, "ALERT %s", msg);
    HUDSetStats(g_total_hits, _dyld_image_count(),
                g_total_patches, g_total_alerts);
}

extern "C" void rm_set_patch_count(uint32_t n) {
    g_total_patches = n;
    HUDSetStats(g_total_hits, _dyld_image_count(),
                g_total_patches, g_total_alerts);
}

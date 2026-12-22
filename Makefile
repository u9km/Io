# ============================================================
# Makefile — AnoHook.dylib for iOS arm64
# Builds: PatchNonJB + ano_hook + log_overlay + main
# Auto-generates: src/enc_offsets.h from tools/gen_offsets.py
# ============================================================

.DELETE_ON_ERROR:

# ── SDK detection (evaluated once) ──────────────────────────────
ifndef SDK
  SDK := $(shell ls -d /tmp/sdks/iPhoneOS*.sdk 2>/dev/null | sort -V | tail -1)
endif
ifeq ($(strip $(SDK)),)
  SDK := /opt/theos/sdks/iPhoneOS.sdk
endif

# Fail fast if SDK is missing (skip check for clean)
ifeq ($(filter clean distclean,$(MAKECMDGOALS)),)
  ifeq ($(wildcard $(SDK)),)
    $(error ERROR: iOS SDK not found at '$(SDK)'. Pass SDK=/path/to/iPhoneOS.sdk)
  endif
endif

# ── Build options ───────────────────────────────────────────────
DOBBY_LIB     ?= lib/libdobby.a
TARGET        := arm64-apple-ios14.0
OUT           := build/AnoHook.dylib
DEBUG         ?= 0
ARC           ?= 1
FORCE_OFFSETS ?= 0
V             ?= 0

Q := $(if $(filter 1,$(V)),,@)

SRCS := src/PatchNonJB.mm \
        src/ano_hook.mm \
        src/log_overlay.mm \
        src/main.mm
OBJS := $(patsubst src/%.mm,build/obj/%.o,$(SRCS))
DEPS := $(OBJS:.o=.d)

CC := clang

# ── Compiler & Linker flags ─────────────────────────────────────
OPT_FLAGS := $(if $(filter 1,$(DEBUG)),-O0 -g -DDEBUG=1,-O2 -DNDEBUG)
ARC_FLAGS := $(if $(filter 1,$(ARC)),-fobjc-arc,)

CFLAGS := -target $(TARGET) \
          -isysroot $(SDK) \
          -F$(SDK)/System/Library/Frameworks \
          -I$(SDK)/usr/include \
          -Isrc \
          $(OPT_FLAGS) \
          $(ARC_FLAGS) \
          -fPIC \
          -fno-exceptions -fno-rtti \
          -fvisibility=hidden \
          -Wall -Wextra \
          -Wno-unused-parameter \
          -Wno-deprecated-declarations \
          -std=c++17 \
          -MMD -MP

FRAMEWORKS := -framework Foundation \
              -framework UIKit \
              -framework QuartzCore \
              -framework CoreGraphics

LD_FLAGS := -target $(TARGET) \
            -isysroot $(SDK) \
            -F$(SDK)/System/Library/Frameworks \
            -L$(SDK)/usr/lib \
            -dynamiclib \
            -install_name @rpath/AnoHook.dylib \
            -fuse-ld=lld \
            -lc++ \
            $(if $(filter 0,$(DEBUG)),-Wl,-dead_strip,)

OFFSETS_DEPS := tools/gen_offsets.py
ifeq ($(FORCE_OFFSETS),1)
  OFFSETS_DEPS += FORCE
endif

.PHONY: all clean distclean check-dobby FORCE regen

all: $(OUT)

# ── Generate enc_offsets.h ──────────────────────────────────────
FORCE:

regen:
	@echo "  REGEN src/enc_offsets.h"
	$(Q)rm -f src/enc_offsets.h
	$(Q)$(MAKE) --no-print-directory all

src/enc_offsets.h: $(OFFSETS_DEPS)
	@mkdir -p $(dir $@)
	@echo "  GEN $@"
	$(Q)python3 tools/gen_offsets.py

build/obj/ano_hook.o: src/enc_offsets.h

# ── Dobby sanity check ──────────────────────────────────────────
check-dobby:
	@if [ ! -f "$(DOBBY_LIB)" ]; then \
	  echo "ERROR: $(DOBBY_LIB) not found"; exit 1; \
	fi
	@llvm-nm -g "$(DOBBY_LIB)" 2>/dev/null | grep -iE 'static_inline|instrument_bridge' || \
	 (echo "ERROR: $(DOBBY_LIB) does not contain StaticInlineHook symbols!"; exit 1)

# ── Compile ─────────────────────────────────────────────────────
build/obj/%.o: src/%.mm
	@mkdir -p $(dir $@)
	@echo "  CC  $<"
	$(Q)$(CC) $(CFLAGS) -c $< -o $@

# ── Link ────────────────────────────────────────────────────────
$(OUT): $(OBJS) $(DOBBY_LIB)
	@if ! file "$(DOBBY_LIB)" 2>/dev/null | grep -q 'ar archive'; then \
	  echo "ERROR: $(DOBBY_LIB) is not a static archive"; \
	  file "$(DOBBY_LIB)"; \
	  exit 1; \
	fi
	@mkdir -p $(dir $@)
	@echo "  LD  $@"
	$(Q)$(CC) $(LD_FLAGS) $(OBJS) $(DOBBY_LIB) $(FRAMEWORKS) -o $@
	@echo "  OK  $@ ($$(du -h $@ | cut -f1))"

# ── Clean ───────────────────────────────────────────────────────
clean:
	$(Q)rm -rf build

distclean: clean
	$(Q)rm -f src/enc_offsets.h

-include $(DEPS)

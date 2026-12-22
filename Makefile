# ============================================================
# Makefile — AnoHook.dylib for iOS arm64
# Builds: PatchNonJB + ano_hook (14 known + auto-discovery + AnoSDK + imports)
#         + log_overlay + self_hide + main
# Auto-generates: src/enc_offsets.h from tools/gen_offsets.py
# ============================================================

SDK        ?= $(shell ls -d /tmp/sdks/iPhoneOS*.sdk 2>/dev/null | sort -V | tail -1)
ifeq ($(strip $(SDK)),)
  SDK := /opt/theos/sdks/iPhoneOS.sdk
endif

DOBBY_LIB  ?= lib/libdobby.a
TARGET     := arm64-apple-ios14.0
OUT        := build/AnoHook.dylib

SRCS := src/PatchNonJB.mm \
        src/ano_hook.mm \
        src/runtime_monitor.mm \
        src/log_overlay.mm \
        src/self_hide.mm \
        src/main.mm
OBJS := $(patsubst src/%.mm,build/obj/%.o,$(SRCS))

CC := clang

CFLAGS := -target $(TARGET) \
          -isysroot $(SDK) \
          -F$(SDK)/System/Library/Frameworks \
          -I$(SDK)/usr/include \
          -Isrc \
          -O2 -fPIC \
          -fno-exceptions -fno-rtti \
          -fvisibility=hidden \
          -Wall -Wextra \
          -Wno-unused-parameter \
          -Wno-deprecated-declarations \
          -Wno-format \
          -std=c++17

LD_FLAGS := -target $(TARGET) \
            -isysroot $(SDK) \
            -F$(SDK)/System/Library/Frameworks \
            -L$(SDK)/usr/lib \
            -dynamiclib \
            -install_name @rpath/AnoHook.dylib \
            -fuse-ld=lld \
            -lc++

.PHONY: all clean check-dobby FORCE regen

all: $(OUT)

# ── Rebuild enc_offsets.h whenever the generator runs ───────────
FORCE:

regen:
	@rm -f src/enc_offsets.h

src/enc_offsets.h: tools/gen_offsets.py FORCE
	@mkdir -p src
	@echo "  GEN $@"
	@python3 tools/gen_offsets.py

build/obj/ano_hook.o: src/enc_offsets.h

# ── Dobby sanity check ──────────────────────────────────────────
check-dobby:
	@llvm-nm -g "$(DOBBY_LIB)" 2>/dev/null | grep -iE 'static_inline|instrument_bridge' || \
	 (echo "ERROR: $(DOBBY_LIB) does not contain StaticInlineHook symbols!"; exit 1)

# ── Compile ─────────────────────────────────────────────────────
build/obj/%.o: src/%.mm
	@mkdir -p $(dir $@)
	@echo "  CC  $<"
	@$(CC) $(CFLAGS) -c $< -o $@

# ── Link ────────────────────────────────────────────────────────
$(OUT): $(OBJS)
	@if [ ! -f "$(DOBBY_LIB)" ]; then \
	  echo "ERROR: $(DOBBY_LIB) not found"; \
	  exit 1; \
	fi
	@if ! file "$(DOBBY_LIB)" 2>/dev/null | grep -q 'ar archive'; then \
	  echo "ERROR: $(DOBBY_LIB) is not a static archive"; \
	  file "$(DOBBY_LIB)"; \
	  exit 1; \
	fi
	@mkdir -p $(dir $@)
	@echo "  LD  $@"
	@$(CC) $(LD_FLAGS) $(OBJS) $(DOBBY_LIB) \
	  -framework Foundation \
	  -framework UIKit \
	  -framework QuartzCore \
	  -o $@
	@echo "  OK  $@"

clean:
	@rm -rf build

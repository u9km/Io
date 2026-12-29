# ============================================================
# Makefile — AnoHook.dylib for iOS arm64 [v27.1 Pro Build System]
# Builds: PatchNonJB + ano_hook + log_overlay + crash_diagnostics + litehook + main
# Python Pipeline:
#   tools/gen_offsets.py            -> src/enc_offsets.h            (required)
#   tools/gen_st_offsets.py         -> src/enc_st_offsets.h         (required)
#   tools/gen_anogs_sdk_offsets.py  -> src/enc_anogs_sdk_offsets.h  (optional)
#   tools/analyze_anohook.py        -> build/reports/*.md & *.json
# ============================================================

.DELETE_ON_ERROR:
.DEFAULT_GOAL := all
SHELL := /bin/bash

# ── Goals that do NOT require an iOS SDK ────────────────────────
NO_SDK_GOALS := clean distclean help analyze analyze-strict analyze-all \
                py-check symbolicate inspect check-litehook
NEED_SDK     := $(if $(MAKECMDGOALS),$(if $(filter-out $(NO_SDK_GOALS),$(MAKECMDGOALS)),1,0),1)

# ── SDK detection ───────────────────────────────────────────────
ifndef SDK
  SDK := $(shell ls -d /tmp/sdks/iPhoneOS*.sdk 2>/dev/null | sort -V | tail -1)
endif
ifeq ($(strip $(SDK)),)
  SDK := /opt/theos/sdks/iPhoneOS.sdk
endif

ifeq ($(NEED_SDK),1)
  ifeq ($(wildcard $(SDK)),)
    $(error ERROR: iOS SDK not found at '$(SDK)'. Pass SDK=/path/to/iPhoneOS.sdk)
  endif
endif

# ── Build & Analysis Options ────────────────────────────────────
TARGET        ?= arm64-apple-ios14.0
BUILD_DIR     ?= build
OBJ_DIR       := $(BUILD_DIR)/obj
SYM_DIR       := $(BUILD_DIR)/symbols
REPORT_DIR    ?= $(BUILD_DIR)/reports
LOG_DIR       ?= logs

OUT           := $(BUILD_DIR)/AnoHook.dylib
SYM_OUT       := $(SYM_DIR)/AnoHook.sym.dylib
FLAGS_STAMP   := $(BUILD_DIR)/.flags.stamp

DEBUG         ?= 0
ARC           ?= 1
LTO           ?= 0
STRIP         ?= 1
SIGN          ?= 1
FORCE_OFFSETS ?= 0
V             ?= 0
NO_COLOR      ?= 0

# Python forensics options
PYTHON        ?= python3
ANALYZE_PY    := tools/analyze_anohook.py
LOG           ?=
PRINT         ?= 0
ANALYZE_FLAGS ?= --mem-spike 20 --low-avail 150 --stall-ms 250 --context 6
STRICT_FLAGS  ?= --mem-spike 10 --low-avail 180 --stall-ms 100 --context 10

# ── Host Toolchain Auto-Detection (Linux + macOS) ───────────────
HOST_OS := $(shell uname -s)
ifeq ($(filter-out default undefined,$(origin CC)),)
  CC := clang
endif
STRIP_BIN     := $(or $(shell command -v llvm-strip 2>/dev/null),$(if $(filter Darwin,$(HOST_OS)),$(shell command -v strip 2>/dev/null)))
LDID_BIN      := $(shell command -v ldid 2>/dev/null)
CODESIGN_BIN  := $(if $(filter Darwin,$(HOST_OS)),$(shell command -v codesign 2>/dev/null))
OBJDUMP_BIN   := $(or $(shell command -v llvm-objdump 2>/dev/null),$(if $(filter Darwin,$(HOST_OS)),$(shell command -v otool 2>/dev/null)))
NM_BIN        := $(or $(shell command -v llvm-nm 2>/dev/null),$(if $(filter Darwin,$(HOST_OS)),$(shell command -v nm 2>/dev/null)))
SYMB_BIN      := $(or $(shell command -v llvm-symbolizer 2>/dev/null),$(if $(filter Darwin,$(HOST_OS)),$(shell command -v atos 2>/dev/null)))
GIT_REV       := $(shell git rev-parse --short HEAD 2>/dev/null || echo nogit)

# Auto-detect Darwin compiler-rt (provides __isPlatformVersionAtLeast when present;
# on Linux cross-builds without it, log_overlay.mm provides a weak hidden shim)
CLANG_RES_DIR := $(shell $(CC) -print-resource-dir 2>/dev/null)
CLANG_RT_IOS  := $(wildcard $(CLANG_RES_DIR)/lib/darwin/libclang_rt.ios.a)

# ── Output Formatting ───────────────────────────────────────────
Q := $(if $(filter 1,$(V)),,@)
ifeq ($(NO_COLOR),1)
  C_RESET :=
  C_CYAN  :=
  C_GREEN :=
  C_YEL   :=
  C_MAG   :=
else
  C_RESET := \033[0m
  C_CYAN  := \033[1;36m
  C_GREEN := \033[1;32m
  C_YEL   := \033[1;33m
  C_MAG   := \033[1;35m
endif

define log_step
	@printf "  $(2)%-7s$(C_RESET) %s\n" "$(1)" "$(3)"
endef

# ── Sources ─────────────────────────────────────────────────────
# NOTE: litehook.c is plain C — handled by the .c rule below with CFLAGS_C.
SRCS := src/PatchNonJB.mm \
        src/ano_hook.mm \
        src/log_overlay.mm \
        src/crash_diagnostics.mm \
        src/litehook.c \
        src/main.mm

# Convert src/foo.mm -> $(OBJ_DIR)/foo.o AND src/foo.c -> $(OBJ_DIR)/foo.o
OBJS := $(patsubst src/%.mm,$(OBJ_DIR)/%.o,\
          $(patsubst src/%.c,$(OBJ_DIR)/%.o,$(SRCS)))
DEPS := $(OBJS:.o=.d)

# ── Optional anogs SDK offsets support ──────────────────────────
ifneq ($(wildcard tools/gen_anogs_sdk_offsets.py),)
  PY_ANOGS_OPT     := tools/gen_anogs_sdk_offsets.py
  ANOGS_OPT_HEADER := src/enc_anogs_sdk_offsets.h
else
  PY_ANOGS_OPT     :=
  ANOGS_OPT_HEADER :=
endif

PY_GEN_SCRIPTS := tools/gen_offsets.py tools/gen_st_offsets.py $(PY_ANOGS_OPT)
PY_ALL_SCRIPTS := $(PY_GEN_SCRIPTS) $(ANALYZE_PY)

# ── Compiler & Linker Flags ─────────────────────────────────────
ifeq ($(DEBUG),1)
  OPT_FLAGS := -O0 -g -DDEBUG=1
else
  OPT_FLAGS := -O2 -gline-tables-only -DNDEBUG
endif

ARC_FLAGS := $(if $(filter 1,$(ARC)),-fobjc-arc,)
LTO_FLAGS := $(if $(filter 1,$(LTO)),-flto=thin,)

# ---- Common flags (C + ObjC++ + C++) ----
COMMON_FLAGS := -target $(TARGET) \
                -isysroot $(SDK) \
                -I$(SDK)/usr/include \
                -Isrc \
                $(OPT_FLAGS) \
                $(LTO_FLAGS) \
                -DANO_GIT_REV=\"$(GIT_REV)\" \
                -fPIC \
                -fvisibility=hidden \
                -Wall -Wextra \
                -Wno-unused-parameter \
                -Wno-deprecated-declarations \
                -Wno-format \
                -MMD -MP

# ---- Objective-C++ / C++ flags (.mm only) ----
# WARNING: -std=c++17 is a HARD ERROR on .c files -> keep it OUT of CFLAGS_C
CFLAGS := $(COMMON_FLAGS) \
          -F$(SDK)/System/Library/Frameworks \
          $(ARC_FLAGS) \
          -fno-exceptions -fno-rtti \
          -std=c++17

# ---- Plain C flags (.c only — litehook.c) ----
# No -std=c++17, no -fno-exceptions/-fno-rtti (C++ only), no -fobjc-arc.
CFLAGS_C := $(COMMON_FLAGS) \
            -std=gnu11

FRAMEWORKS := -framework Foundation \
              -framework UIKit \
              -framework QuartzCore \
              -framework CoreGraphics \
              -weak_framework MetricKit

LD_FLAGS := -target $(TARGET) \
            -isysroot $(SDK) \
            -F$(SDK)/System/Library/Frameworks \
            -L$(SDK)/usr/lib \
            -dynamiclib \
            -install_name @rpath/AnoHook.dylib \
            -fuse-ld=lld \
            $(LTO_FLAGS) \
            -lc++ \
            $(CLANG_RT_IOS) \
            $(if $(filter 0,$(DEBUG)),-Wl,-dead_strip,)

FLAGS_SIG := $(TARGET)|$(SDK)|$(DEBUG)|$(ARC)|$(LTO)|$(STRIP)|$(SIGN)|$(CC)|$(GIT_REV)|$(FRAMEWORKS)|$(CLANG_RT_IOS)

# ── Offset Generator Inputs ─────────────────────────────────────
OFFSETS_DEPS    := tools/gen_offsets.py
ST_OFFSETS_DEPS := tools/gen_st_offsets.py
ANOGS_DEPS      := $(PY_ANOGS_OPT)
ifeq ($(FORCE_OFFSETS),1)
  OFFSETS_DEPS    += FORCE
  ST_OFFSETS_DEPS += FORCE
  ANOGS_DEPS      += FORCE
endif

.PHONY: all release debug regen py-check analyze analyze-strict analyze-all \
        inspect symbolicate compdb check-litehook clean distclean help FORCE

# ── Primary Targets ─────────────────────────────────────────────
all: $(OUT)

release:
	$(Q)$(MAKE) --no-print-directory DEBUG=0 STRIP=1 LTO=1 all

debug:
	$(Q)$(MAKE) --no-print-directory DEBUG=1 STRIP=0 LTO=0 all

FORCE:

$(FLAGS_STAMP): FORCE
	@mkdir -p $(dir $@)
	@printf '%s\n' '$(FLAGS_SIG)' | cmp -s - $@ 2>/dev/null || printf '%s\n' '$(FLAGS_SIG)' > $@

regen:
	$(call log_step,REGEN,$(C_YEL),src/enc_offsets.h src/enc_st_offsets.h $(ANOGS_OPT_HEADER))
	$(Q)rm -f src/enc_offsets.h src/enc_st_offsets.h $(ANOGS_OPT_HEADER)
	$(Q)$(MAKE) --no-print-directory all

# ── Litehook presence check (optional sanity) ───────────────────
check-litehook:
	@test -f src/litehook.c && test -f src/litehook.h || { \
	  echo "ERROR: src/litehook.c and src/litehook.h must exist"; exit 1; }
	@echo "  litehook.c / litehook.h present"

# ── Python Offset Header Generation ─────────────────────────────
src/enc_offsets.h: $(OFFSETS_DEPS)
	@mkdir -p $(dir $@)
	$(call log_step,GEN,$(C_MAG),$@)
	$(Q)$(PYTHON) tools/gen_offsets.py

src/enc_st_offsets.h: $(ST_OFFSETS_DEPS)
	@mkdir -p $(dir $@)
	$(call log_step,GEN,$(C_MAG),$@)
	$(Q)$(PYTHON) tools/gen_st_offsets.py

ifneq ($(ANOGS_OPT_HEADER),)
$(ANOGS_OPT_HEADER): $(ANOGS_DEPS)
	@mkdir -p $(dir $@)
	$(call log_step,GEN,$(C_MAG),$@)
	$(Q)$(PYTHON) tools/gen_anogs_sdk_offsets.py
endif

# ── Per-Object Dependencies & Flags ─────────────────────────────
$(OBJ_DIR)/ano_hook.o: src/enc_offsets.h src/enc_st_offsets.h $(ANOGS_OPT_HEADER)
# log_overlay.mm requires ARC always, even if ARC=0 is passed
$(OBJ_DIR)/log_overlay.o: EXTRA_CFLAGS := -fobjc-arc

# ── Compile Rules — .mm (ObjC++) ────────────────────────────────
# Note: $(OBJ_DIR)/%.o: src/%.mm declared FIRST so .mm files match it;
# .c files fall through to the .c rule (their .mm prerequisite does not exist).
$(OBJ_DIR)/%.o: src/%.mm $(FLAGS_STAMP)
	@mkdir -p $(dir $@)
	$(call log_step,CC,$(C_CYAN),$<)
	$(Q)$(CC) $(CFLAGS) $(EXTRA_CFLAGS) -c $< -o $@

# ── Compile Rules — .c (plain C: litehook) ──────────────────────
$(OBJ_DIR)/%.o: src/%.c $(FLAGS_STAMP)
	@mkdir -p $(dir $@)
	$(call log_step,CC,$(C_CYAN),$< [C])
	$(Q)$(CC) $(CFLAGS_C) -c $< -o $@

# ── Link / Symbols / Strip / Sign ───────────────────────────────
$(OUT): $(OBJS) $(FLAGS_STAMP)
	@mkdir -p $(dir $@) $(SYM_DIR)
	$(call log_step,LD,$(C_CYAN),$@)
	$(Q)$(CC) $(LD_FLAGS) $(OBJS) $(FRAMEWORKS) -o $@
	$(Q)cp -f $@ $(SYM_OUT)
ifeq ($(DEBUG),0)
  ifeq ($(STRIP),1)
    ifneq ($(STRIP_BIN),)
	$(call log_step,STRIP,$(C_YEL),$@ (symbols saved -> $(SYM_OUT)))
	$(Q)$(STRIP_BIN) -S -x $@
    else
	$(call log_step,WARN,$(C_YEL),llvm-strip/strip not found — skipping strip)
    endif
  endif
endif
ifeq ($(SIGN),1)
  ifneq ($(LDID_BIN),)
	$(call log_step,SIGN,$(C_MAG),$@ (ldid -S))
	$(Q)$(LDID_BIN) -S $@
  else ifneq ($(CODESIGN_BIN),)
	$(call log_step,SIGN,$(C_MAG),$@ (codesign ad-hoc))
	$(Q)$(CODESIGN_BIN) -f -s - $@ 2>/dev/null
  else
	$(call log_step,WARN,$(C_YEL),ldid/codesign not found — binary left unsigned)
  endif
endif
	$(call log_step,OK,$(C_GREEN),$@ ($$(du -h $@ | cut -f1) | rev=$(GIT_REV) | debug=$(DEBUG) | lto=$(LTO)))

# ── Python Forensics & Validation Targets ───────────────────────
py-check:
	@command -v $(PYTHON) >/dev/null 2>&1 || { echo "ERROR: $(PYTHON) not found"; exit 1; }
	@for s in $(PY_ALL_SCRIPTS); do \
		if [ -f "$$s" ]; then \
			printf "  $(C_MAG)%-7s$(C_RESET) %s\n" "PYCHK" "$$s"; \
			$(PYTHON) -m py_compile "$$s" || exit 1; \
		else \
			printf "  $(C_YEL)%-7s$(C_RESET) %s (missing)\n" "SKIP" "$$s"; \
		fi; \
	done
	$(call log_step,OK,$(C_GREEN),All available Python scripts validated)

analyze: _require_analyzer
	@mkdir -p $(REPORT_DIR)
	@TARGET_LOG="$(LOG)"; \
	if [ -z "$$TARGET_LOG" ]; then \
		TARGET_LOG="$$(ls -t $(LOG_DIR)/anohook_*.jsonl ./anohook_*.jsonl 2>/dev/null | head -1)"; \
	fi; \
	if [ -z "$$TARGET_LOG" ]; then \
		echo "ERROR: No anohook_*.jsonl found in '$(LOG_DIR)/' or '.'. Pass LOG=path/to/file.jsonl"; \
		exit 1; \
	fi; \
	BASE="$$(basename "$$TARGET_LOG" .jsonl)"; \
	MD_OUT="$(REPORT_DIR)/$${BASE}_report.md"; \
	JS_OUT="$(REPORT_DIR)/$${BASE}_summary.json"; \
	printf "  $(C_MAG)%-7s$(C_RESET) %s\n" "ANALYZE" "$$TARGET_LOG"; \
	$(PYTHON) $(ANALYZE_PY) "$$TARGET_LOG" $(ANALYZE_FLAGS) --out "$$MD_OUT" --json-out "$$JS_OUT"; \
	if [ "$(PRINT)" = "1" ]; then cat "$$MD_OUT"; fi; \
	printf "  $(C_GREEN)%-7s$(C_RESET) %s & %s\n" "REPORT" "$$MD_OUT" "$$JS_OUT"

analyze-strict:
	$(Q)$(MAKE) --no-print-directory ANALYZE_FLAGS="$(STRICT_FLAGS)" analyze

analyze-all: _require_analyzer
	@mkdir -p $(REPORT_DIR)
	@FILES="$$(ls -t $(LOG_DIR)/anohook_*.jsonl ./anohook_*.jsonl 2>/dev/null)"; \
	if [ -z "$$FILES" ]; then \
		echo "ERROR: No anohook_*.jsonl files found in '$(LOG_DIR)/' or '.'"; \
		exit 1; \
	fi; \
	MD_OUT="$(REPORT_DIR)/batch_forensics_report.md"; \
	JS_OUT="$(REPORT_DIR)/batch_forensics_summary.json"; \
	printf "  $(C_MAG)%-7s$(C_RESET) batch -> %s\n" "ANALYZE" "$$MD_OUT"; \
	$(PYTHON) $(ANALYZE_PY) $$FILES $(ANALYZE_FLAGS) --out "$$MD_OUT" --json-out "$$JS_OUT"

_require_analyzer:
	@test -f "$(ANALYZE_PY)" || { echo "ERROR: '$(ANALYZE_PY)' not found. Place analyze_anohook.py in tools/"; exit 1; }

# ── Mach-O Audit, Symbolication & IDE Integration ───────────────
inspect:
	@test -f "$(OUT)" || { echo "ERROR: '$(OUT)' not built yet. Run 'make' first."; exit 1; }
	@printf "$(C_CYAN)=== File Info ===$(C_RESET)\n"
	@file $(OUT) && ls -lh $(OUT) $(SYM_OUT) 2>/dev/null || true
	@printf "$(C_CYAN)=== Linked Libraries / Dylib ID ===$(C_RESET)\n"
	@if echo "$(OBJDUMP_BIN)" | grep -q "otool"; then \
		$(OBJDUMP_BIN) -L $(OUT); \
	elif [ -n "$(OBJDUMP_BIN)" ]; then \
		$(OBJDUMP_BIN) --macho --dylibs-used --dylib-id $(OUT); \
	else \
		echo "  (llvm-objdump/otool not found)"; \
	fi
	@printf "$(C_CYAN)=== Exported Symbols (hidden visibility audit) ===$(C_RESET)\n"
	@if [ -n "$(NM_BIN)" ]; then \
		$(NM_BIN) -gU $(OUT) | head -40; \
	else \
		echo "  (llvm-nm/nm not found)"; \
	fi

symbolicate:
	@test -f "$(SYM_OUT)" || { echo "ERROR: '$(SYM_OUT)' not found. Build first."; exit 1; }
	@test -n "$(ADDR)" || { echo "Usage: make symbolicate ADDR=0x1a4c0"; exit 1; }
	@if echo "$(SYMB_BIN)" | grep -q "llvm-symbolizer"; then \
		$(SYMB_BIN) -e $(SYM_OUT) -f -C $(ADDR); \
	elif echo "$(SYMB_BIN)" | grep -q "atos"; then \
		$(SYMB_BIN) -arch arm64 -o $(SYM_OUT) -l 0x0 $(ADDR); \
	else \
		echo "ERROR: Neither llvm-symbolizer nor atos found."; exit 1; \
	fi

compdb:
	$(call log_step,GEN,$(C_MAG),compile_commands.json)
	$(Q)$(PYTHON) -c 'import json, os, shlex; cwd = os.getcwd(); srcs = shlex.split("""$(SRCS)"""); base_mm = ["$(CC)"] + shlex.split("""$(CFLAGS)"""); base_c = ["$(CC)"] + shlex.split("""$(CFLAGS_C)"""); db = [{"directory": cwd, "file": os.path.join(cwd, s), "arguments": (base_c if s.endswith(".c") else base_mm + (["-fobjc-arc"] if s.endswith("log_overlay.mm") else [])) + ["-c", s, "-o", os.path.join("$(OBJ_DIR)", os.path.splitext(os.path.basename(s))[0] + ".o")]} for s in srcs]; \
with open("compile_commands.json", "w", encoding="utf-8") as f: json.dump(db, f, indent=2); f.write("\n")'

# ── Cleanup & Help ──────────────────────────────────────────────
clean:
	$(call log_step,CLEAN,$(C_YEL),$(BUILD_DIR))
	$(Q)rm -rf $(BUILD_DIR)

distclean: clean
	$(call log_step,DISTCLN,$(C_YEL),generated headers + compile_commands.json)
	$(Q)rm -f src/enc_offsets.h src/enc_st_offsets.h $(ANOGS_OPT_HEADER) compile_commands.json

help:
	@printf "$(C_CYAN)AnoHook.dylib Build & Forensics Makefile [v27.1]$(C_RESET)\n"
	@printf "  make [all]             Build dylib (DEBUG=%s ARC=%s LTO=%s STRIP=%s SIGN=%s)\n" "$(DEBUG)" "$(ARC)" "$(LTO)" "$(STRIP)" "$(SIGN)"
	@printf "  make release           Optimized ThinLTO + stripped + signed build (saves symbols)\n"
	@printf "  make debug             Unoptimized -O0 -g build with DEBUG=1\n"
	@printf "  make regen             Force regenerate all offset headers then build\n"
	@printf "  make check-litehook    Verify src/litehook.c + src/litehook.h exist\n"
	@printf "  make py-check          Syntax-check all Python tools (tools/*.py)\n"
	@printf "  make analyze [LOG=..]  Analyze latest/specified anohook_*.jsonl -> build/reports/\n"
	@printf "  make analyze-strict    High-sensitivity spike/stall forensics pass\n"
	@printf "  make analyze-all       Batch-analyze all anohook_*.jsonl logs\n"
	@printf "  make inspect           Audit Mach-O arch, linked frameworks, and exported symbols\n"
	@printf "  make symbolicate ADDR= Resolve crash offset(s) using build/symbols/AnoHook.sym.dylib\n"
	@printf "  make compdb            Generate compile_commands.json for clangd / VS Code\n"
	@printf "  make clean / distclean Remove build artifacts / also remove generated headers\n"
	@printf "\n"
	@printf "Optional anogs SDK offsets (auto-enabled if tools/gen_anogs_sdk_offsets.py exists):\n"
	@printf "  %s\n" "$(if $(ANOGS_OPT_HEADER),YES — $(ANOGS_OPT_HEADER),NO — script missing, v27 mode)"

-include $(DEPS)

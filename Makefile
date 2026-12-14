# hkproc: out-of-tree GNU/Hurd proc server with cross-namespace
# relay hardening.
#
# Built against the x86_64-gnu cross prefix by the hurdkit toolchain
# (`make -C toolchain hkproc` passes CC/CPATH/LIBS the same way as
# the virtio drivers); for a manual host-local build set them the
# same way, plus HURD_PREFIX and HURD_SRC (below) when their
# defaults don't fit.  Artifacts land under build/.

CC ?= cc
CFLAGS ?= -O2 -g -Wall
HURD_PREFIX ?= $(HOME)/opt/x86_64-gnu
HURD_SRC ?= $(abspath ../hurdkit/3p/hurd)
HURD_INCLUDE ?= $(HURD_PREFIX)/include
MIG ?= $(HURD_PREFIX)/bin/mig
MIG_CPP ?= $(HURD_PREFIX)/bin/x86_64-gnu-cpp

BUILD_DIR := build
MIGDIR := $(BUILD_DIR)/mig
TSRCDIR := proc

SRCS = wait.c hash.c host.c info.c main.c mgt.c pgrp.c msg.c \
       cpu-types.c stubs.c dead-name.c
OBJS = $(patsubst %.c,$(BUILD_DIR)/%.o,$(SRCS))

# MIG servers, generated the Hurd way (cpp pass with -DSERVERPREFIX=S_,
# then mig).  Defs inputs: process.defs and libports interrupt/notify
# defs come from the pinned Hurd tree; task_notify.defs and
# proc_exc.defs are proc-local copies (the Hurd tree generates
# task_notify from mach/task_notify.defs via a shim).  process.defs
# includes <hurd/process.defs> pieces from the cross prefix.
MIGCPPFLAGS = -I$(HURD_INCLUDE) -I$(HURD_SRC) -I$(TSRCDIR) \
  -imacros $(TSRCDIR)/mig-mutate.h

DEFS_SRV = process task_notify proc_exc
DEFS_USR = ourmsg proc_exc

SRV_C = $(foreach d,$(DEFS_SRV),$(MIGDIR)/$(d)Server.c)
SRV_H = $(foreach d,$(DEFS_SRV),$(MIGDIR)/$(d)_S.h)
USR_C = $(foreach d,$(DEFS_USR),$(MIGDIR)/$(d)User.c) $(MIGDIR)/gnumachUser.c
USR_H = $(foreach d,$(DEFS_USR),$(MIGDIR)/$(d)_U.h)
MIG_OBJS = $(SRV_C:.c=.o) $(USR_C:.c=.o)

# libports interrupt/notify server headers, included by main.c via
# ../libports/.  Generated from the pinned tree's defs.
LIBPORTS_H = $(MIGDIR)/interrupt_S.h $(MIGDIR)/notify_S.h

# task_notify defs shim: mach/task_notify.defs with our mutate macros.
MIGDIR_DEFS = $(HURD_INCLUDE)/mach/task_notify.defs

LIBS = -lpthread -lhurduser -lmachuser -lports -lihash -lshouldbeinlibc

TARGET = $(BUILD_DIR)/proc

.PHONY: all clean test

all: $(TARGET)

# Host tests for the pure relay predicates.  The .inc snippets
# are regenerated from production sources on every run so the
# tests always exercise production logic, never hand copies.
test: tests/cooldown-pure.inc tests/waiter-pure.inc
	$(HOSTCC) $(HOSTCFLAGS) -Itests -o build/test-cooldown tests/test-cooldown.c
	./build/test-cooldown
	$(HOSTCC) $(HOSTCFLAGS) -Itests -o build/test-waiter tests/test-waiter.c
	./build/test-waiter

tests/cooldown-pure.inc: proc/main.c
	python3 -c "import re;s=open('proc/main.c').read();f=lambda n:re.search(r'\n(?:bool|void)\n'+n+r' \(.*?\{.*?\n\}\n',s,re.S).group(0).strip('\n');open('tests/cooldown-pure.inc','w').write(f('relay_cooldown_admit')+'\n\n'+f('relay_cooldown_resolve')+'\n')"

tests/waiter-pure.inc: proc/proc.h
	python3 -c "import re;s=open('proc/proc.h').read();m=re.search(r'static inline enum relay_wait_verdict.*?^}',s,re.S|re.M);assert m;open('tests/waiter-pure.inc','w').write('enum relay_wait_verdict { RELAY_WAIT_CONTINUE, RELAY_WAIT_DONE, RELAY_WAIT_TIMEOUT };\n'+m.group(0).replace('static inline ','')+'\n')"

HOSTCC ?= cc
HOSTCFLAGS ?= -O2 -g -Wall -Wextra

$(BUILD_DIR)/%.o: $(TSRCDIR)/%.c $(SRV_H) $(USR_H) $(MIGDIR)/gnumach_U.h \
    libports/interrupt_S.h libports/notify_S.h $(MIGDIR)/mutated_ourmsg_U.h $(MIGDIR)/version.h
	@mkdir -p $(BUILD_DIR)
	$(CC) $(CFLAGS) -I$(BUILD_DIR) -I$(MIGDIR) -I$(TSRCDIR) \
	  -I$(HURD_INCLUDE) -I$(HURD_SRC) -I$(HURD_SRC)/include -D_GNU_SOURCE \
	  -D_FILE_OFFSET_BITS=64 -c $< -o $@

$(MIGDIR)/%.o: $(MIGDIR)/%.c
	@mkdir -p $(MIGDIR)
	$(CC) $(CFLAGS) -I$(MIGDIR) -I$(TSRCDIR) -I$(HURD_INCLUDE) \
	  -I$(HURD_SRC) -I$(HURD_SRC)/include -D_GNU_SOURCE -c $< -o $@

$(TARGET): $(OBJS) $(MIG_OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS) $(MIG_OBJS) $(LIBS)

# --- MIG generation (mirrors Makeconf's chained rules) ---

$(MIGDIR)/%.sdefsi: $(TSRCDIR)/%.defs
	@mkdir -p $(MIGDIR)
	cd $(MIGDIR) && $(MIG_CPP) $(MIGCPPFLAGS) -DSERVERPREFIX=S_ \
	  -DHURD_SERVER=1 ../../$< -o $*.sdefsi

$(MIGDIR)/%Server.c $(MIGDIR)/%_S.h: $(MIGDIR)/%.sdefsi
	cd $(MIGDIR) && $(MIG) -sheader $*_S.h -server $*Server.c \
	  -user /dev/null -header /dev/null $*.sdefsi

$(MIGDIR)/%.udefsi: $(TSRCDIR)/%.defs
	@mkdir -p $(MIGDIR)
	cd $(MIGDIR) && $(MIG_CPP) $(MIGCPPFLAGS) ../../$< -o $*.udefsi

$(MIGDIR)/%User.c $(MIGDIR)/%_U.h: $(MIGDIR)/%.udefsi
	cd $(MIGDIR) && $(MIG) -user $*User.c -server /dev/null \
	  -header $*_U.h $*.udefsi

# process.defs lives in the pinned tree (hurd/process.defs).
$(MIGDIR)/process.sdefsi: $(HURD_SRC)/hurd/process.defs
	@mkdir -p $(MIGDIR)
	cd $(MIGDIR) && $(MIG_CPP) $(MIGCPPFLAGS) -DSERVERPREFIX=S_ \
	  -DHURD_SERVER=1 $(HURD_SRC)/hurd/process.defs -o process.sdefsi

# task_notify.defs shim from the cross prefix.
$(MIGDIR)/task_notify.defs: $(MIGDIR_DEFS)
	@mkdir -p $(MIGDIR)
	cp $< $@

$(MIGDIR)/task_notify.sdefsi: $(MIGDIR)/task_notify.defs
	cd $(MIGDIR) && $(MIG_CPP) $(MIGCPPFLAGS) -DSERVERPREFIX=S_ \
	  -DHURD_SERVER=1 task_notify.defs -o task_notify.sdefsi

# libports interrupt/notify headers.
# libports' own mutate macros (port_info payload translation), as
# in its Makefile's MIGSFLAGS; ours (proc/mig-mutate.h) would
# generate plain mach_port_t signatures conflicting with ports.h.
LIBPORTS_MIGCPPFLAGS = -I$(HURD_INCLUDE) -I$(HURD_SRC) \
  -imacros $(HURD_SRC)/libports/mig-mutate.h

$(MIGDIR)/interrupt.sdefsi:
	@mkdir -p $(MIGDIR)
	cd $(MIGDIR) && $(MIG_CPP) $(LIBPORTS_MIGCPPFLAGS) -DSERVERPREFIX=S_ \
	  -DHURD_SERVER=1 $(HURD_SRC)/hurd/interrupt.defs -o interrupt.sdefsi

$(MIGDIR)/notify.sdefsi:
	@mkdir -p $(MIGDIR)
	cd $(MIGDIR) && $(MIG_CPP) $(LIBPORTS_MIGCPPFLAGS) -DSERVERPREFIX=S_ \
	  -DHURD_SERVER=1 $(HURD_INCLUDE)/mach/notify.defs -o notify.sdefsi

# libports builds these with -prefix ports_ (its Makefile), hence
# ports_notify_server_routine / ports_interrupt_server_routine.
$(MIGDIR)/interrupt_S.h: $(MIGDIR)/interrupt.sdefsi
	cd $(MIGDIR) && $(MIG) -prefix ports_ -sheader interrupt_S.h \
	  -server /dev/null -user /dev/null -header /dev/null interrupt.sdefsi

$(MIGDIR)/notify_S.h: $(MIGDIR)/notify.sdefsi
	cd $(MIGDIR) && $(MIG) -prefix ports_ -sheader notify_S.h \
	  -server /dev/null -user /dev/null -header /dev/null notify.sdefsi

# main.c includes ../libports/*_S.h relative to proc/; satisfy that
# with a build-tree shim directory mirroring the layout.
# main.c includes ../libports/*_S.h (relative to proc/): generate
# them into a sibling libports/ build directory (gitignored).
libports/interrupt_S.h libports/notify_S.h: $(LIBPORTS_H)
	@mkdir -p libports
	cp $(MIGDIR)/interrupt_S.h $(MIGDIR)/notify_S.h libports/

# gnumach user stub (main.c includes gnumach_U.h for
# host_processor_set_priv).  Defs shim in the prefix's mach/ dir.
$(MIGDIR)/gnumach.udefsi:
	@mkdir -p $(MIGDIR)
	printf '#include <mach/gnumach.defs>\n' > $(MIGDIR)/gnumach.defs
	cd $(MIGDIR) && $(MIG_CPP) $(MIGCPPFLAGS) gnumach.defs -o gnumach.udefsi

$(MIGDIR)/gnumachUser.c $(MIGDIR)/gnumach_U.h: $(MIGDIR)/gnumach.udefsi
	cd $(MIGDIR) && $(MIG) -user gnumachUser.c -server /dev/null \
	  -header gnumach_U.h gnumach.udefsi

$(MIGDIR)/version.h:
	@mkdir -p $(MIGDIR)
	sed -e 's/^#define HURD_VERSION .*$$/#define HURD_VERSION "0.9.local"/' \
	  $(HURD_SRC)/version.h.in > $@

$(MIGDIR)/mutated_ourmsg_U.h: $(MIGDIR)/ourmsg_U.h
	sed -e 's/_msg_user_/_ourmsg_user_/' < $< > $@

clean:
	rm -rf $(BUILD_DIR)

# hkproc

Out-of-tree GNU/Hurd `proc` server with cross-namespace relay
hardening for nested subhurds, built against the x86_64-gnu cross
prefix by the hurdkit toolchain (`make -C toolchain hkproc` passes
CC/CPATH/LIBS the same way as the virtio drivers); for a manual
build set them the same way.

This repo is the canonical (and only) home for proc patches.
Do not commit proc changes to `hurdkit-4/3p/hurd`; that tree is
read-only input (headers/defs for the build, plus the libports/
libnetfs commits which never moved here).

Layout:

- `proc/` — the proc server sources. First commit is a flat copy of
  pristine `proc/` from Hurd `origin/master` (`881e887b`); the
  following commits are the local patch set (relay watchdog slots,
  caller-side abandonment, audit hardening, cooldown breaker),
  ported in order.
  Rebase by re-copying pristine `proc/` and re-applying the patch
  commits — no attempt is made to track upstream history here.
- `Makefile` — standalone build (MIG stubs generated from the
  pinned Hurd tree's defs; see the Makefile header). `make test`
  runs the host cooldown-predicate test.
- `tests/` — host tests (`test-cooldown.c`; the pure-predicate
  snippet is regenerated from `proc/main.c` by the Makefile).

The patches bound cross-namespace relay RPCs (`task2pid`,
`getprocinfo`, `getsid`, pid translation, the one-way new-task
relay) that otherwise hang forever behind a wedged inner proc:
per-thread bracket slots with one scan watchdog, capped
abandon-worker waits with local fallbacks, lifetime hardening
(port-ref checks, slot recycling, record revalidation), and a
per-namespace cooldown so a wedged census fails fast instead of
one abandon per task.

To deploy, build and install the resulting `proc` binary as
`/hurd/proc` in the guest (file swap, then restart children).

# hkproc

Out-of-tree GNU/Hurd `proc` server with cross-namespace relay
hardening for nested subhurds, built against the x86_64-gnu cross
prefix by the hurdkit toolchain (`make -C toolchain hkproc` passes
CC/CPATH/LIBS the same way as the virtio drivers); for a manual
build set them the same way.

Layout:

- `proc/` — the proc server sources. First commit is a flat copy of
  pristine `proc/` from Hurd `origin/master` (`881e887b`); the
  following commits are the local patch set (relay watchdog slots,
  caller-side abandonment, audit hardening), ported in order.
  Rebase by re-copying pristine `proc/` and re-applying the patch
  commits — no attempt is made to track upstream history here.
- `Makefile` — standalone build (MIG stubs generated from the
  pinned Hurd tree's defs; see the Makefile header).

The patches bound cross-namespace relay RPCs (`task2pid`,
`getprocinfo`, `getsid`, pid translation, the one-way new-task
relay) that otherwise hang forever behind a wedged inner proc:
per-thread bracket slots with one scan watchdog, capped
abandon-worker waits with local fallbacks, and lifetime hardening
(port-ref checks, slot recycling, record revalidation).

To deploy, build and install the resulting `proc` binary as
`/hurd/proc` in the guest (file swap, then restart children).

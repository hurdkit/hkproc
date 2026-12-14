/* Process server definitions
   Copyright (C) 1992,93,94,95,96,99,2000,01,13
     Free Software Foundation, Inc.

This file is part of the GNU Hurd.

The GNU Hurd is free software; you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation; either version 2, or (at your option)
any later version.

The GNU Hurd is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with the GNU Hurd; see the file COPYING.  If not, write to
the Free Software Foundation, 675 Mass Ave, Cambridge, MA 02139, USA.  */

/* Written by Michael I. Bushnell.  */

#ifndef PROC_H_INCLUDED
#define PROC_H_INCLUDED

#include <sys/resource.h>
#include <sys/mman.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <hurd/ports.h>
#include <hurd/ihash.h>
#include <pthread.h>

struct proc
{
  struct port_info p_pi;

  /* List of members of a process group */
  struct proc *p_gnext, **p_gprevp; /* process group */

  /* Hash table pointers that point here */
  hurd_ihash_locp_t p_pidhashloc;		/* by pid */
  hurd_ihash_locp_t p_taskhashloc;		/* by task port */

  /* Identification of this process */
  task_t p_task;
  pid_t p_pid;
  struct login *p_login;
  struct ids *p_id;

  /* Process hierarchy */
  /* Every process is in the process hierarchy except processes
     0 and 1.  Processes which have not had proc_child called
     on their behalf are parented by 1. */
  struct proc *p_parent;	/* parent process */
  struct proc *p_ochild;	/* youngest child */
  struct proc *p_sib, **p_prevsib; /* next youngest sibling */

  /* Process group structure */
  struct pgrp *p_pgrp;

  /* Processes may live in a task namespace identified by the
     notification port registered by proc_make_task_namespace.  */
  mach_port_t p_task_namespace;	/* send right */

  /* Communication */
  mach_port_t p_msgport;	/* send right */

  pthread_cond_t p_wakeup;

  /* Miscellaneous information */
  char *exe;			/* path to binary executable */
  vm_address_t p_argv, p_envp;
  vm_address_t start_code;	/* all executable segments are in this range */
  vm_address_t end_code;
  vm_address_t p_entry;		/* executable entry */
  int p_status;			/* to return via wait */
  int p_sigcode;
  struct rusage p_rusage;	/* my usage if I'm dead, to return via wait */

  /* Accumulates p_rusage of all dead children, including
   * grandchildren and their descendants.  */
  struct rusage p_child_rusage;

  unsigned int p_exec:1;	/* has called proc_mark_exec */
  unsigned int p_stopped:1;	/* has called proc_mark_stop */
  unsigned int p_waited:1;	/* stop has been reported to parent */
  unsigned int p_alert_pending:1; /* parent alert deferred until linked */
  unsigned int p_exiting:1;	/* has called proc_mark_exit */
  unsigned int p_waiting:1;	/* blocked in wait */
  unsigned int p_traced:1;	/* has called proc_mark_traced */
  unsigned int p_nostopcld:1;	/* has called proc_mark_nostopchild */
  unsigned int p_parentset:1;	/* has had a parent set with proc_child */
  unsigned int p_deadmsg:1;	/* hang on requests for a message port */
  unsigned int p_checkmsghangs:1; /* someone is currently hanging on us */
  unsigned int p_msgportwait:1;	/* blocked in getmsgport */
  unsigned int p_loginleader:1;	/* leader of login collection */
  unsigned int p_dead:1;	/* process is dead */
  unsigned int p_important:1;	/* has called proc_mark_important */
  unsigned int p_continued:1;	/* has called proc_mark_cont */
};

typedef struct proc *pstruct_t;

struct pgrp
{
  hurd_ihash_locp_t pg_hashloc;
  struct proc *pg_plist;	/* member processes */
  struct pgrp *pg_next, **pg_prevp; /* list of pgrps in session */
  pid_t pg_pgid;
  struct session *pg_session;
  int pg_orphcnt;		/* number of non-orphaned processes */
};

struct session
{
  hurd_ihash_locp_t s_hashloc;
  pid_t s_sid;
  struct pgrp *s_pgrps;		/* list of member pgrps */
  mach_port_t s_sessionid;	/* receive right */
};

struct login
{
  int l_refcnt;
  char l_name[0];
};

struct ids
{
  int i_refcnt;
  int i_nuids;
  uid_t i_uids[0];
};

/* Structure for an exception port we are listening on.  */
struct exc
{
  struct port_info pi;
  mach_port_t forwardport;	/* Send right to forward msg to.  */
  int flavor;			/* State to restore faulting thread to.  */
  mach_msg_type_number_t statecnt;
  natural_t thread_state[0];
};

extern mach_port_t authserver;
extern struct proc *self_proc;		/* process HURD_PID_PROC (us) */
extern struct proc *init_proc;		/* process 1 (sysvinit) */
extern struct proc *startup_proc;	/* process 2 (hurd/startup) */

extern struct port_bucket *proc_bucket;
extern struct port_class *proc_class;
extern struct port_class *generic_port_class;
extern struct port_class *exc_class;

extern mach_port_t generic_port;	/* messages not related to a specific proc */
extern struct proc *kernel_proc;

extern pthread_mutex_t global_lock;

extern int startup_fallback;	/* (ab)use /hurd/startup's message port */

/* Forward declarations */
void complete_wait (struct proc *, int);
int check_uid (struct proc *, uid_t);
int check_owner (struct proc *, struct proc *);
void addalltasks (void);
void prociterate (void (*)(struct proc *, void *), void *);
void free_process (struct proc *);
void panic (char *);
int valid_task (task_t);
int genpid (void);
void abort_getmsgport (struct proc *);
int zombie_check_pid (pid_t);
void check_message_dying (struct proc *, struct proc *);
int check_msgport_death (struct proc *);
void check_dead_execdata_notify (mach_port_t);

void add_proc_to_hash (struct proc *);
void add_exc_to_hash (struct exc *);
void remove_proc_from_hash (struct proc *);
void add_pgrp_to_hash (struct pgrp *);
void add_session_to_hash (struct session *);
void remove_session_from_hash (struct session *);
void remove_pgrp_from_hash (struct pgrp *);
void remove_exc_from_hash (struct exc *);
struct exc *exc_find (mach_port_t);
struct proc *pid_find (int);
struct proc *pid_find_allow_zombie (int);
struct proc *task_find (task_t);
struct proc *task_find_nocreate (task_t);
struct proc *task_find_allow_zombie (task_t);
struct pgrp *pgrp_find (int);
struct proc *reqport_find (mach_port_t);
struct session *session_find (pid_t);

void exc_clean (void *);

struct proc *add_tasks (task_t);
int pidfree (pid_t);

struct proc *create_init_proc (void);
struct proc *allocate_proc (task_t);
void proc_death_notify (struct proc *);
void complete_proc (struct proc *, pid_t);

void leave_pgrp (struct proc *);
void leave_pgrp_quiet (struct proc *);
void join_pgrp (struct proc *);
void boot_setsid (struct proc *);

/* How long a cross-namespace relay RPC may run before the watchdog
   interrupts it.  The relay target is another proc server (reached
   through boot's forwarder); if it wedges holding its own global
   lock, the unbounded MIG call blocks this relay thread forever.
   The other proc stays responsive (its lock is dropped across the
   RPC), but every ps/top caller of this namespace piles up behind
   one wedged inner server.  5 s is far beyond a healthy relay. */
#define RELAY_TIMEOUT_SECS 5

/* Open a relay bracket on PORT (retain +1).  Returns true iff a
   level was pushed; false on slot exhaustion or depth overflow
   (bracket then runs unbounded and relay_end is a no-op).  The
   return value is the sole authority for pop/no-pop pairing:
   relay_end must not re-derive "was a level pushed?" from slot
   state (the overlayfs void-begin drift this avoids). */
bool relay_begin (mach_port_t port);

/* Close the bracket opened by relay_begin.  If PUSHED, pop the
   level and drop the retained right; return ETIMEDOUT iff the
   raw error is EINTR and this bracket was signalled, else ERR
   unchanged.  A plain EINTR from the client's own signals is
   never reclassified (signalled flag, not the clock, decides). */
error_t relay_end (bool pushed, error_t err);

/* Run statements against NAMESPACE with a watchdog bracket.
   Prefer the statement form: plain C statements with explicit
   error checks, bracketed by RELAY_BEGIN/RELAY_END.  The guard
   struct makes begin/end pairing structural (no comma-expression
   bodies, whose error-guarding was by convention only and broke
   twice: procinfo fixups and the translate loop both continued
   into unwatched RPCs after the one-shot interrupt).  Brackets
   are per-thread (see main.c); past RELAY_MAX_DEPTH (or with no
   slot) they run unbounded.  The watchdog interrupts each bracket
   once; that is best-effort, so callers needing a guarantee
   abandon separately (namespace_translate_pids). */
struct relay_bracket
{
  bool pushed;
};
static inline struct relay_bracket
relay_bracket_open (mach_port_t namespace)
{
  struct relay_bracket b = { relay_begin (namespace) };
  return b;
}
static inline error_t
relay_bracket_close (struct relay_bracket *b, error_t err)
{
  return relay_end (b->pushed, err);
}
#define RELAY_BRACKET(NAMESPACE, ERRVAR, STMTS)				\
  do {									\
    struct relay_bracket relay_b = relay_bracket_open (NAMESPACE);	\
    STMTS;								\
    ERRVAR = relay_bracket_close (&relay_b, ERRVAR);			\
  } while (0)

int namespace_is_subprocess (struct proc *p);
error_t namespace_translate_pids (mach_port_t namespace, pid_t *pids, size_t pids_len,
				  const struct timespec *shared_deadline);
struct proc *namespace_find_root (struct proc *);

/* Shared cap for all caller-side abandon workers (translate,
   getmsgport, ...): each abandoned worker is one leaked thread
   blocked in its RPC, so outstanding workers are capped across
   every abandon site, not per site.  relay_pool_live under
   relay_pool_lock (mgt.c) is the sole owner of the count; the
   pool decrements it when a worker returns. */
#define ABANDON_MAX_WORKERS 8

/* Abandon rendezvous shared by every relay body (see mgt.c).
   The waiter lives inside the driver's heap job, never on a
   helper's stack: after an abandon timeout the pool thread may
   touch it long after the helper returned.  The body runs the
   relay RPCs and stores its verdict in w->err; the trampoline
   then publishes via relay_worker_finish, the waiter copies
   results under w->lock and drops refs to zero, and the
   trampoline runs CLEANUP and frees the job + ARG.

   Wait protocol (the ONLY legal sequence, enforced by
   relay_waiter_try_abandon below):
     worker:  relay_waiter_publish   (done=1, signal; waits refs==0)
     waiter:  relay_waiter_wait_done (with lock held; returns
              WAIT_DONE holding the lock, or WAIT_TIMEOUT with
              refs already dropped to 0 and lock held)
   Callers must not hand-roll done/refs/cond edits: every past
   ownership bug in this file was a site doing exactly that. */
struct relay_waiter
{
  int done;
  int refs;
  pthread_cond_t finished;
  pthread_mutex_t lock;
  error_t err;
};

/* Pure publish/abandon verdicts (host-testable, see tests/):
   given the waiter state observed under w->lock, decide the
   waiter's next step.  WAIT_CONTINUE means keep waiting.
   WAIT_TIMEOUT means abandon: refs drops to 0 (worker owns the
   job) and the caller must broadcast under the held lock. */
enum relay_wait_verdict { RELAY_WAIT_CONTINUE, RELAY_WAIT_DONE,
			  RELAY_WAIT_TIMEOUT };
static inline enum relay_wait_verdict
relay_waiter_verdict (int done, int wait_err)
{
  if (done)
    return RELAY_WAIT_DONE;
  if (wait_err == ETIMEDOUT)
    return RELAY_WAIT_TIMEOUT;
  return RELAY_WAIT_CONTINUE;
}

void relay_waiter_init (struct relay_waiter *w);
void relay_waiter_destroy (struct relay_waiter *w);
/* Worker publish tail: mark done, wake waiter, wait until it
   copies or abandons (refs==0).  Returns with arg exclusively
   the worker's to clean up and free. */
void relay_worker_finish (struct relay_waiter *w);

/* Run BODY(ARG,W) as one abandon-bounded relay leg.  Enters with
   global_lock released, returns with it held.  ARG is caller
   storage already filled (including taken refs); ARG_IS_HEAP
   says the driver may free it after CLEANUP (pool path, inline
   path, and cooldown-refusal path all run CLEANUP exactly once;
   a stack ARG is used only inline, never submitted).
   BODY runs its relay RPCs bracketed by RELAY_BRACKET and must NOT
   free results itself.  ADOPT, when non-NULL, runs under w->lock
   on the done path to copy results out of ARG (zeroing them
   there so CLEANUP cannot double-free).  On abandon the body
   is still running on the pool thread; it owns the job + ARG
   and the trampoline runs CLEANUP there. */
typedef void (*relay_body_fn) (void *arg, struct relay_waiter *w);
typedef void (*relay_adopt_fn) (void *arg);
typedef void (*relay_cleanup_fn) (void *arg);
error_t relay_abandon_run (mach_port_t namespace,
			   relay_body_fn body, void *arg,
			   bool arg_is_heap,
			   relay_adopt_fn adopt,
			   relay_cleanup_fn cleanup,
			   const struct timespec *shared_deadline);

/* Shared "task then one call" chain used by the simple relays:
   resolve TASK to a subpid (cache first), run LEG with it, and
   on ESRCH (stale cache entry) evict, refresh, and re-run once.
   Defined in mgt.c so the proc_task2pid stub stays out of this
   header.  LEG is invoked as leg(namespace, pid_sub, ctx). */
typedef error_t (*relay_leg_fn) (mach_port_t namespace, pid_t pid_sub,
				 void *ctx);
error_t relay_task_then_leg (mach_port_t namespace, mach_port_t task,
			     relay_leg_fn leg, void *ctx, pid_t *pid_sub_out);

/* Abandon-worker pool: threads created lazily on submit up to
   the cap, then kept for the process lifetime (the demux pool
   is unbounded and never shrinks; creating a thread per relay
   leg cost ~0.1 ms each and risked spawn failures under load).
   A pool thread handles one job at a time; a wedged job pins
   that thread until its RPC returns, matching the old
   leaked-thread semantics.  Completed job wrappers are freed
   by relay_cleanup_pending. */
void relay_cleanup_pending (void);

/* Shared absolute deadline for chained relay legs... */
static inline void
relay_deadline_init (struct timespec *dl)
{
  clock_gettime (CLOCK_REALTIME, dl);
  dl->tv_sec += RELAY_TIMEOUT_SECS + 1;
}

static inline void
relay_deadline_pick (const struct timespec *shared,
		     struct timespec *out)
{
  struct timespec fresh;
  relay_deadline_init (&fresh);
  if (shared && (fresh.tv_sec > shared->tv_sec
		 || (fresh.tv_sec == shared->tv_sec
		     && fresh.tv_nsec > shared->tv_nsec)))
    *out = *shared;
  else
    *out = fresh;
}

/* Monotonic millisecond clock shared by the relay brackets
   (main.c) and the subpid cache (mgt.c). */
static inline uint64_t
relay_now_ms (void)
{
  struct timespec ts;
  clock_gettime (CLOCK_MONOTONIC, &ts);
  return (uint64_t) ts.tv_sec * 1000 + (uint64_t) ts.tv_nsec / 1000000;
}

/* Subpid cache: task -> subnamespace pid (plus the task's send ref
   as the cache key).  Eliminates one RPC per relay leg after the
   first: task2pid is a hash lookup in the home proc, but through
   the forwarder it costs a full Mach round trip each time. */
void relay_subpid_evict_task (mach_port_t task);
pid_t relay_subpid_lookup (mach_port_t namespace, mach_port_t task);
void relay_subpid_store (mach_port_t namespace, mach_port_t task, pid_t pid_sub);

/* Resolve TASK to its subnamespace pid: cache hit wins (zero
   RPCs), else the real proc_task2pid stub and a store on success.
   Defined here (static inline) so every relay chain shares it;
   the stub itself is declared by the generated process_U.h in
   each TU that uses it.  A cached hit that the chained leg then
   rejects is the chain's problem: it evicts and retries once
   with a fresh lookup (see the per-site patterns). */
static inline error_t
relay_task2pid (mach_port_t namespace, mach_port_t task, pid_t *pid_out)
{
  pid_t cached = relay_subpid_lookup (namespace, task);
  error_t err;

  if (cached > 0)
    {
      *pid_out = cached;
      return 0;
    }
  err = proc_task2pid (namespace, task, pid_out);
  if (!err && *pid_out > 0)
    relay_subpid_store (namespace, task, *pid_out);
  return err;
}

/* Per-namespace relay cooldown (circuit breaker): a whole census
   fans out into one abandon-bounded relay per task (getprocinfo,
   args/env, ...) against the SAME home proc.  Each leg alone
   times out after RELAY_TIMEOUT_SECS+1, but 200 legs times 6 s is
   still unbounded for the caller (measured: wedged census never
   returns, workers pile to the cap and run inline past it).  So
   the first abandon against a namespace opens a cooldown window:
   further relays to that namespace fail fast with
   RELAY_COOLDOWN_ERR (callers fall back locally) until the
   window expires and one probe leg is let through.  Keyed by the
   namespace port NAME here: rights are per-process, names are
   stable for the namespace's lifetime in this proc, and a dead
   namespace's entries simply expire unused (bounded table). */
#define RELAY_COOLDOWN_SECS 30
#define RELAY_COOLDOWN_ERR ETIMEDOUT
#define RELAY_COOLDOWN_MAX 64

/* Pure cooldown verdicts (host-testable without Mach): given
   NOW_MS, the stored OPEN_UNTIL (0 = closed) and PROBE_IN_FLIGHT,
   decide whether a relay may proceed and the state to store.
   Open and not expired: refuse, state unchanged.  Open and
   expired with no probe out: admit ONE probe (mark in flight).
   Probe resolved ok: close (open_until=0, probe=0).  Probe
   resolved failed: re-open for another window. */
struct relay_cooldown_state
{
  uint64_t open_until_ms;
  int probe_in_flight;
};

bool relay_cooldown_admit (struct relay_cooldown_state *st,
			   uint64_t now_ms);
void relay_cooldown_resolve (struct relay_cooldown_state *st,
			     uint64_t now_ms, bool ok);
bool relay_cooldown_tripped (mach_port_t namespace);
void relay_cooldown_note_timeout (mach_port_t namespace);
/* Resolve the in-flight probe (if any) by a completed leg's
   result: success closes the cooldown, failure re-opens it.
   No-op when no probe is in flight. */
void relay_cooldown_resolve_result (mach_port_t namespace, error_t err);
void relay_cooldown_resolve_success (mach_port_t namespace);

/* Sole waiter-side wait for every abandon protocol: with LOCK
   held, wait until DONE or DEADLINE.  EINTR retries against the
   same absolute deadline, so only a real timeout abandons (never
   a bare wakeup with the worker mid-RPC).  The verdict comes
   from relay_waiter_verdict so the pure logic is host-tested.
   On timeout, drop REFS and broadcast so the worker owns the
   job.  Returns true with LOCK held when done (caller copies
   under it and must drop refs before unlocking), false on
   abandon with LOCK still held. */
static inline bool
relay_waiter_wait_done (int *done, int *refs, pthread_cond_t *finished,
			pthread_mutex_t *lock,
			const struct timespec *deadline)
{
  for (;;)
    {
      enum relay_wait_verdict v =
	relay_waiter_verdict (*done, 0);
      int err;

      if (v == RELAY_WAIT_DONE)
	return true;
      err = pthread_cond_timedwait (finished, lock, deadline);
      v = relay_waiter_verdict (*done, err);
      if (v == RELAY_WAIT_DONE)
	return true;
      if (v == RELAY_WAIT_TIMEOUT)
	{
	  *refs = 0;
	  pthread_cond_broadcast (finished);
	  return false;
	}
    }
}

/* (Worker publish lives in relay_worker_finish, mgt.c: the
   single mirror of relay_waiter_wait_done above.) */

/* Take the worker's own +1 on PORT, or return MACH_PORT_NULL.
   Failure means the name is already dead here (exit path dropped
   the last ref during the relay); storing it would let the worker
   RPC to a recycled name.  NULL fails fast and deallocates safe. */
static inline mach_port_t
abandon_take_ref (mach_port_t port)
{
  if (mach_port_mod_refs (mach_task_self (), port,
			  MACH_PORT_RIGHT_SEND, +1) == 0)
    return port;
  return MACH_PORT_NULL;
}

/* Take the standard (namespace, task) ref pair for a relay arg.
   No partial-failure state: abandon_take_ref maps failure to
   NULL (fail-fast dead name), never NULLs one without the other
   being droppable by cleanup.  cleanup functions deallocate
   both unconditionally (NULL-safe). */
static inline void
relay_take_pair (mach_port_t namespace, mach_port_t task,
		 mach_port_t *ns_out, mach_port_t *task_out)
{
  *ns_out = abandon_take_ref (namespace);
  *task_out = abandon_take_ref (task);
}

/* Drop a taken ref pair (used by every *_cleanup). */
static inline void
relay_drop_pair (mach_port_t namespace, mach_port_t task)
{
  mach_port_deallocate (mach_task_self (), namespace);
  mach_port_deallocate (mach_task_self (), task);
}

/* Legacy true-to-pool-thread entry used by relay_send_bounded
   (mgt.c), whose waiter protocol differs (one-way send, timeout
   returns success).  New relay legs use relay_abandon_run. */
static inline bool
abandon_spawn (void *(*worker) (void *), void *arg, pthread_t *out_worker)
{
  (void) out_worker;
  extern bool relay_pool_submit (void *(*fn) (void *), void *arg);
  return relay_pool_submit (worker, arg);
}
/* Payload-ref guard for unlock-around-wait sites: hold a strong
   ref on a proc record across a drop of global_lock, revalidate
   by pointer identity + hash membership on relock, release
   exactly once.  Pattern:
     struct proc_ref r = proc_ref_take (p);
     unlock; ...wait...; lock;
     p = proc_ref_revalidate (&r, task);   // may be NULL/dead
     proc_ref_release (&r);
   Revalidation is zombie-aware (task_find_allow_zombie): a
   record that completed exit is NULL, a zombie is returned dead
   so callers can still deliver its deferred alert.  The ref
   guarantees a same-pointer hit is the same record. */
struct proc_ref
{
  struct proc *p;
};
static inline struct proc_ref
proc_ref_take (struct proc *p)
{
  struct proc_ref r = { p };
  if (p)
    ports_port_ref (p);
  return r;
}
static inline void
proc_ref_release (struct proc_ref *r)
{
  if (r->p)
    {
      ports_port_deref (r->p);
      r->p = NULL;
    }
}
/* Revalidate after relock: returns the live-or-zombie record for
   TASK iff it is still the took record, else NULL. */
struct proc *task_find_allow_zombie (task_t task);
static inline struct proc *
proc_ref_revalidate (struct proc_ref *r, mach_port_t task)
{
  struct proc *live = task_find_allow_zombie (task);
  return (live && live == r->p) ? live : NULL;
}

/* Unlock → relay CALL → relock → revalidate-or-fallback, for the
   S_proc_* handlers.  CALL is relay_<x>(...) which re-acquires
   global_lock and returns error_t in ERRVAR.  On success the
   handler body (SUCC) runs under the held lock.  On failure
   RECORD is refreshed by REVALIDATE (usually a pid/task re-find;
   must assign RECORD and may return via FALLBACK_NORECORD).  The
   macro owns the unlock/relock pairing so a handler cannot
   forget to relock or revalidate.  FALLBACK is the handler's
   local-fallback tail (runs under lock, RECORD refreshed).
   REVALIDATE runs only on failure; success exits via SUCC. */
#define RELAY_CALL(ERRVAR, CALL, SUCC, REVALIDATE, FALLBACK)		\
  do {									\
    error_t relay_err_;							\
    pthread_mutex_unlock (&global_lock);				\
    relay_err_ = (CALL);						\
    ERRVAR = relay_err_;						\
    if (relay_err_)							\
      { REVALIDATE; FALLBACK; }						\
    else								\
      { SUCC; }								\
  } while (0)

void process_has_exited (struct proc *);
void alert_parent (struct proc *);
void alert_parent_if_pending (struct proc *);
void complete_exit (struct proc *);

void initialize_version_info (void);

void send_signal (mach_port_t, int, int, mach_port_t);


#endif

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

/* Run BODY against NAMESPACE with a watchdog bracket.  BODY must
   be a comma expression whose last term assigns ERRSYM, guarding
   each dependent RPC on the previous error.  Brackets are
   per-thread (see main.c); past RELAY_MAX_DEPTH (or with no slot)
   they run unbounded.  The watchdog interrupts each bracket once;
   that is best-effort, so callers needing a guarantee abandon
   separately (namespace_translate_pids). */
#define RELAY_RPC(NAMESPACE, ERRSYM, BODY)				\
  do {									\
    bool relay_pushed = relay_begin (NAMESPACE);			\
    BODY;								\
    ERRSYM = relay_end (relay_pushed, ERRSYM);				\
  } while (0)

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

/* Abandon rendezvous shared by every relay body (see mgt.c):
   embedded at the head of each per-site arg struct.  The body
   (pool thread, or the caller thread inline) runs the relay
   RPCs and publishes done/err via relay_worker_finish; the
   waiter copies results under w->lock then releases.  On
   abandon the body owns the arg and frees it after its publish
   tail observes refs==0. */
struct relay_waiter
{
  int done;
  int refs;
  pthread_cond_t finished;
  pthread_mutex_t lock;
  error_t err;
  /* Set by relay_abandon_run: the body ran on the caller thread
     (pool at cap / no slot), so the caller still owns ARG and its
     results.  Helpers use it to run their error cleanup exactly
     once (the pool-path body tail already freed). */
  int ran_inline;
};

void relay_waiter_init (struct relay_waiter *w);
void relay_waiter_destroy (struct relay_waiter *w);
/* Worker publish tail: mark done, wake waiter, wait until it
   copies or abandons (refs==0).  Returns with arg exclusively
   the worker's to free. */
void relay_worker_finish (struct relay_waiter *w);
/* Waiter tail: wait for done or DEADLINE; on timeout abandon
   (worker owns the arg).  Returns true when done (results are
   the caller's to copy under w->lock, then relay_waiter_release
   hands ownership back to the worker), false on abandon. */
bool relay_waiter_wait (struct relay_waiter *w,
			const struct timespec *deadline);
void relay_waiter_release (struct relay_waiter *w);

/* Run BODY(ARG,W) as one abandon-bounded relay leg.  Enters with
   global_lock released, returns with it held.  BODY runs on a
   pool thread when a slot is available, inline on the caller
   thread otherwise (pool at cap); the body issues its relay
   RPCs bracketed by RELAY_RPC, exactly as the old per-site
   workers did.  ADOPT, when non-NULL, runs under w->lock on the
   done path to copy results out of ARG (zeroing them there so
   the body's cleanup cannot double-free).  On abandon the body
   is still running on the pool thread and owns ARG. */
typedef void (*relay_body_fn) (void *arg, struct relay_waiter *w);
typedef void (*relay_adopt_fn) (void *arg);
error_t relay_abandon_run (mach_port_t namespace,
			   relay_body_fn body, void *arg,
			   struct relay_waiter *w,
			   relay_adopt_fn adopt,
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

/* Abandon-worker pool: fixed threads, lazily grown to the cap,
   pinned at startup (the demux pool is unbounded and never
   shrinks; creating a thread per relay leg cost ~0.1 ms each and
   risked spawn failures under load).  A pool thread handles one
   job at a time; a wedged job pins that thread until its RPC
   returns, matching the old leaked-thread semantics.  Jobs are
   detected at reap intervals in relay_cleanup_pending. */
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

/* Shared abandon-wait tail for every relay_* helper: with LOCK
   held, wait until *DONE or DEADLINE.  EINTR retries against the
   same absolute deadline, so only a real timeout abandons (never
   a bare wakeup with the worker mid-RPC).  On timeout, drop *REFS
   and broadcast so the worker owns cleanup on return.  Returns
   true with LOCK held when done (caller copies under it), false
   on abandon. */
static inline bool
abandon_wait (int *done, int *refs, pthread_cond_t *finished,
	      pthread_mutex_t *lock, const struct timespec *deadline)
{
  error_t err = 0;
  while (!*done)
    {
      err = pthread_cond_timedwait (finished, lock, deadline);
      if (!*done && err == ETIMEDOUT)
	{
	  *refs = 0;
	  pthread_cond_broadcast (finished);
	  return false;
	}
    }
  return true;
}

/* Worker-side publish tail shared by every abandon worker: mark
   done, wake the waiter, then wait until it copies results or
   abandons (refs drops to 0 under LOCK).  Returns with the arg
   exclusively ours to clean up.  The mirror of abandon_wait. */
static inline void
abandon_worker_finish (int *done, int *refs, pthread_cond_t *finished,
		       pthread_mutex_t *lock)
{
  pthread_mutex_lock (lock);
  *done = 1;
  pthread_cond_signal (finished);
  while (*refs > 0)
    pthread_cond_wait (finished, lock);
  pthread_mutex_unlock (lock);
}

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
void process_has_exited (struct proc *);
void alert_parent (struct proc *);
void alert_parent_if_pending (struct proc *);
void complete_exit (struct proc *);

void initialize_version_info (void);

void send_signal (mach_port_t, int, int, mach_port_t);


#endif

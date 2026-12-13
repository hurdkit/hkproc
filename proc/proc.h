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
   be a comma expression whose last term assigns ERRSYM, and must
   guard each dependent RPC on the previous one's error (a failed
   task2pid must not become a getprocargs on an uninitialized pid).
   All sites test !err and fall back on any error, so relay_end's
   EINTR->ETIMEDOUT remap (only when this bracket was signalled)
   is drop-in.

   Brackets are per-thread (TLS slots, see relay_begin in main.c),
   not global: concurrent relays on different threads are fully
   independent, so no bracket lock is held across BODY and a
   wedged relay blocks only its own thread.  This replaces the
   earlier single-slot + bracket-mutex design, whose lock coupled
   every relay to the slowest wedged one (a translate worker's
   bracket holds no global_lock, so global_lock could not
   serialize).  Nesting to depth RELAY_MAX_DEPTH is safe; brackets
   past it (and threads that cannot claim a slot) run unbounded,
   matching the pre-watchdog status quo.

   One scan watchdog thread (started lazily on first bracket,
   retried on every begin until it spawns) marks overdue brackets
   signalled and spawns one signaller thread per timed-out
   bracket to send interrupt_operation.  Exactly one interrupt
   per bracket: recheck-under-lock with a per-bracket generation
   (seq) makes a stale job unable to hit a younger bracket reusing
   the slot/level/port, deleting the stray-interrupt class.
   Spawn failure of a signaller un-marks the exact generation for
   next-tick retry.

   Interrupt is best-effort: a server whose demuxer thread is
   itself blocked in the wedged handler may not process it, and
   the call then still waits (callers that must bound that case
   abandon their waits separately, see namespace_translate_pids).
   NAMESPACE is held by the caller's own +1 across the bracket;
   relay_begin additionally retains its own +1 for the bracket
   lifetime (dropped in relay_end) so the watchdog can interrupt
   by name safely after the caller's object is dropped.
   relay_slots_lock is a leaf: brief, never across RPCs, never
   nested with global_lock (callers drop global_lock across BODY
   as before).  The deadline covers the whole BODY (multi-RPC
   chains); sequential brackets at one site are additive. */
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
error_t namespace_translate_pids (mach_port_t namespace, pid_t *pids, size_t pids_len);
struct proc *namespace_find_root (struct proc *);

/* Shared cap for all caller-side abandon workers (translate,
   getmsgport, ...): each abandoned worker is one leaked thread
   blocked in its RPC, so outstanding workers are capped across
   every abandon site, not per site.  Defined in mgt.c alongside
   the translate worker that first used the protocol. */
extern pthread_mutex_t translate_workers_lock;
extern int translate_workers_live;
#define ABANDON_MAX_WORKERS 8

/* Shared abandon-wait tail for every relay_* helper: with A_LOCK
   held, wait until *DONE or DEADLINE (RELAY_TIMEOUT_SECS+1 past
   spawn, set by the caller).  EINTR (e.g. hurd_thread_cancel of
   the waiter) retries the timed wait: the absolute deadline is
   unchanged, so only a real timeout abandons, never a bare wakeup
   with the worker mid-RPC (copying then would read worker buffers
   under the writer).  On timeout, drop *REFS and broadcast so the
   worker owns cleanup once its RPC returns; caller unlocks and
   re-locks global_lock.  Returns false on timeout (abandoned),
   true when done.  A_LOCK stays held on true so the caller can
   copy under it; on false it is still held for the broadcast and
   the caller unlocks. */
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

/* Take the worker's own +1 on PORT for an abandon arg, or return
   MACH_PORT_NULL on failure.  Failure means the name is already
   dead in our table (the owning proc's exit path dropped the last
   ref while global_lock was dropped for the relay): storing the
   dead name would let the worker RPC to a recycled port name, and
   the cleanup deallocate would log bogus-port noise.  Recording
   NULL instead makes the worker fail fast on a null destination
   and the cleanup deallocate a harmless null. */
static inline mach_port_t
abandon_take_ref (mach_port_t port)
{
  if (mach_port_mod_refs (mach_task_self (), port,
			  MACH_PORT_RIGHT_SEND, +1) == 0)
    return port;
  return MACH_PORT_NULL;
}

/* Claim one abandon-worker slot under the shared cap and spawn
   WORKER(ARG).  On success the worker is detached and *out_worker
   is set; the worker drops the cap count when it frees ARG.  On
   cap/spawn failure returns false with the count unchanged and
   the caller runs its relay inline (its existing fallback). */
static inline bool
abandon_spawn (void *(*worker) (void *), void *arg, pthread_t *out_worker)
{
  bool spawned = false;
  pthread_mutex_lock (&translate_workers_lock);
  if (translate_workers_live < ABANDON_MAX_WORKERS)
    {
      translate_workers_live++;
      spawned = !pthread_create (out_worker, NULL, worker, arg);
      if (!spawned)
	translate_workers_live--;
    }
  pthread_mutex_unlock (&translate_workers_lock);
  if (spawned)
    pthread_detach (*out_worker);
  return spawned;
}
void process_has_exited (struct proc *);
void alert_parent (struct proc *);
void alert_parent_if_pending (struct proc *);
void complete_exit (struct proc *);

void initialize_version_info (void);

void send_signal (mach_port_t, int, int, mach_port_t);


#endif

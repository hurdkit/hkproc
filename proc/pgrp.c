/* Session and process group manipulation
   Copyright (C) 1992,93,94,95,96,99,2001,02,13 Free Software Foundation, Inc.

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

#include <mach.h>
#include <sys/types.h>
#include <hurd/hurd_types.h>
#include <sys/errno.h>
#include <stdlib.h>
#include <signal.h>
#include <assert-backtrace.h>

#include "proc.h"
#include "process_S.h"
#include "mutated_ourmsg_U.h"

/* Create and return a new process group with pgid PGID in session SESS. */
static inline struct pgrp *
new_pgrp (pid_t pgid,
	  struct session *sess)
{
  struct pgrp *pg;

  pg = malloc (sizeof (struct pgrp));
  if (! pg)
    return NULL;

  pg->pg_plist = 0;
  pg->pg_pgid = pgid;
  pg->pg_orphcnt = 0;

  pg->pg_session = sess;
  pg->pg_next = sess->s_pgrps;
  if (pg->pg_next)
    pg->pg_next->pg_prevp = &pg->pg_next;
  sess->s_pgrps = pg;
  pg->pg_prevp = &sess->s_pgrps;

  add_pgrp_to_hash (pg);
  return pg;
}

/* Create and return a new session with session leader P. */
static inline struct session *
new_session (struct proc *p)
{
  struct session *sess;

  sess = malloc (sizeof (struct session));
  if (! sess)
    return NULL;

  sess->s_sid = p->p_pid;
  sess->s_pgrps = 0;
  sess->s_sessionid = MACH_PORT_NULL;

  add_session_to_hash (sess);

  return sess;
}

/* Free an empty session */
static inline void
free_session (struct session *s)
{
  if (s->s_sessionid)
    {
      error_t err = mach_port_mod_refs (mach_task_self (), s->s_sessionid,
					MACH_PORT_RIGHT_RECEIVE, -1);
      assert_perror_backtrace (err);
    }

  remove_session_from_hash (s);
  free (s);
}

/* Free an empty process group. */
static inline void
free_pgrp (struct pgrp *pg)
{
  *pg->pg_prevp = pg->pg_next;
  if (pg->pg_next)
    pg->pg_next->pg_prevp = pg->pg_prevp;
  if (!pg->pg_session->s_pgrps)
    free_session (pg->pg_session);
  remove_pgrp_from_hash (pg);
  free (pg);
}

/* Implement proc_setsid as described in <hurd/process.defs>. */
kern_return_t
S_proc_setsid (struct proc *p)
{
  struct session *sess;

  if (!p)
    return EOPNOTSUPP;

  if (p->p_pgrp->pg_pgid == p->p_pid || pgrp_find (p->p_pid))
    return EPERM;

  sess = new_session (p);
  if (!sess)
    return errno;

  struct pgrp *pgrp = new_pgrp (p->p_pid, sess);
  if (!pgrp)
    {
      error_t err = errno;
      remove_session_from_hash (sess);
      free (sess);
      return err;
    }

  leave_pgrp (p);
  p->p_pgrp = pgrp;
  join_pgrp (p);

  return 0;
}

/* Used in bootstrapping to set the pgrp of processes 0 and 1. */
void
boot_setsid (struct proc *p)
{
  struct session *sess;

  sess = new_session (p);
  assert_backtrace (sess);
  p->p_pgrp = new_pgrp (p->p_pid, sess);
  assert_backtrace (p->p_pgrp);
  join_pgrp (p);
  return;
}

/* Abandon worker for the getsid cross-namespace relay (first leg
   only; the translate leg after it is already abandon-bounded by
   namespace_translate_pids).  Same protocol as getmsgport_worker
   (msg.c): heap arg owns its +1s, waiter copies or abandons under
   the shared ABANDON_MAX_WORKERS cap, inline fallback at cap. */
struct getsid_arg
{
  mach_port_t namespace;
  mach_port_t task;
  pid_t pid_sub;
  pid_t sid_sub;
  error_t err;
  int done;
  int refs;
  pthread_cond_t finished;
  pthread_mutex_t lock;
};

static void *
getsid_worker (void *argp)
{
  struct getsid_arg *a = argp;
  error_t err = 0;

  RELAY_RPC (a->namespace, err,
	     (err = relay_task2pid (a->namespace, a->task, &a->pid_sub),
	      err = err ? err
		: RELAY_CHAIN_RETRY (a->namespace, a->task, a->pid_sub, err,
				     proc_getsid (a->namespace, a->pid_sub, &a->sid_sub))));
  a->err = err;

  abandon_worker_finish (&a->done, &a->refs,
  			 &a->finished, &a->lock);

  mach_port_deallocate (mach_task_self (), a->namespace);
  mach_port_deallocate (mach_task_self (), a->task);
  pthread_cond_destroy (&a->finished);
  pthread_mutex_destroy (&a->lock);
  free (a);
  return NULL;
}

/* Bounded first leg of the getsid relay.  Enters with global_lock
   released, returns with it LOCKED on every path (the following
   namespace_translate_pids call takes it unlocked and re-locks;
   inline/inline-failure paths mirror that contract).  On success
   *sid_out holds the SUB-namespace sid, still to be translated. */
static error_t
relay_getsid_firstleg (mach_port_t namespace, mach_port_t task,
		       pid_t *sid_out,
		       const struct timespec *shared_deadline)
{
  /* Cooldown circuit breaker: a wedged home proc fails
     fast here instead of one 6s abandon per task. */
  if (relay_cooldown_tripped (namespace))
    {
      pthread_mutex_lock (&global_lock);
      return RELAY_COOLDOWN_ERR;
    }
  struct getsid_arg *a = malloc (sizeof *a);
  struct timespec deadline;
  pthread_t worker;
  int spawned = 0;
  error_t err;

  if (!a)
    {
      pid_t pid_sub = 0, sid_sub = 0;
      RELAY_RPC (namespace, err,
		 (err = relay_task2pid (namespace, task, &pid_sub),
		  err = err ? err : RELAY_CHAIN_RETRY (namespace, task, pid_sub, err,
						       proc_getsid (namespace, pid_sub, &sid_sub))));
      if (!err)
	*sid_out = sid_sub;
      relay_cooldown_resolve_result (namespace, err);
      pthread_mutex_lock (&global_lock);
      return err;
    }

  a->namespace = abandon_take_ref (namespace);
  a->task = abandon_take_ref (task);
  a->pid_sub = 0;
  a->sid_sub = 0;
  a->err = 0;
  a->done = 0;
  a->refs = 1;
  pthread_cond_init (&a->finished, NULL);
  pthread_mutex_init (&a->lock, NULL);

  spawned = abandon_spawn (getsid_worker, a, &worker);

  if (!spawned)
    {
      pid_t pid_sub = 0, sid_sub = 0;
      RELAY_RPC (namespace, err,
		 (err = relay_task2pid (namespace, task, &pid_sub),
		  err = err ? err : RELAY_CHAIN_RETRY (namespace, task, pid_sub, err,
						       proc_getsid (namespace, pid_sub, &sid_sub))));
      if (!err)
	*sid_out = sid_sub;
      mach_port_deallocate (mach_task_self (), a->namespace);
      mach_port_deallocate (mach_task_self (), a->task);
      pthread_cond_destroy (&a->finished);
      pthread_mutex_destroy (&a->lock);
      free (a);
      relay_cooldown_resolve_result (namespace, err);
      pthread_mutex_lock (&global_lock);
      return err;
    }

    relay_deadline_pick (shared_deadline, &deadline);

  pthread_mutex_lock (&a->lock);
  if (!abandon_wait (&a->done, &a->refs, &a->finished,
                        &a->lock, &deadline))
    {
      relay_cooldown_note_timeout (namespace);
      pthread_mutex_unlock (&a->lock);
      pthread_mutex_lock (&global_lock);
      return ETIMEDOUT;
    }
  err = a->err;
  relay_cooldown_resolve_result (namespace, err);
  if (!err)
    *sid_out = a->sid_sub;
  a->refs = 0;
  pthread_cond_broadcast (&a->finished);
  pthread_mutex_unlock (&a->lock);
  pthread_mutex_lock (&global_lock);
  return err;
}

/* Implement proc_getsid as described in <hurd/process.defs>. */
kern_return_t
S_proc_getsid (struct proc *callerp,
	     pid_t pid,
	     pid_t *sid)
{
  struct proc *p = pid_find (pid);
  if (!p)
    return ESRCH;

  /* No need to check CALLERP; we don't use it. */

  if (namespace_is_subprocess (p))
    {
      /* Relay it to the Subhurd's proc server (if any).  First leg
	 (task2pid+getsid) is abandon-bounded; the translate leg is
	 bounded by namespace_translate_pids.  Both re-acquire
	 global_lock, so the err paths below drop it again before
	 translate (which also expects it unlocked). */
      error_t err;
      pid_t sid_sub;
      struct timespec chain_deadline;
      relay_deadline_init (&chain_deadline);

      /* Release global lock while talking to the other proc server.  */
      pthread_mutex_unlock (&global_lock);

      err = relay_getsid_firstleg (p->p_task_namespace, p->p_task,
				   &sid_sub, &chain_deadline);
      if (! err)
	{
	  /* First leg returned with global_lock held; translate
	     expects it unlocked. */
	  pthread_mutex_unlock (&global_lock);
	  err = namespace_translate_pids (p->p_task_namespace, &sid_sub, 1,
					  &chain_deadline);
	  if (! err)
	    {
	      *sid = sid_sub;
	      return 0;
	    }
	  /* Translate failure: lock held again, fall through. */
	}
      /* First-leg failure: helper already re-acquired; fall through. */

      /* Fallback record revalidated under the re-acquired
         global_lock (see the task2proc fallback: the exit
         path may have freed it during the relay). */
      p = pid_find (pid);
      if (!p)
	return ESRCH;
    }

  *sid = p->p_pgrp->pg_session->s_sid;
  return 0;
}

/* Abandon worker for the pid-array relays (WHICH selects the
   RPC).  Worker starts arr=NULL/n=0 (its own fresh buffer; the
   caller's MIG buffer is never touched, so it stays valid for
   the fallback after an abandon).  Waiter adopts or abandons. */
enum pidarray_which { PA_SESSIONPIDS, PA_SESSIONPGIDS, PA_PGRPPIDS };

struct pidarray_arg
{
  mach_port_t namespace;
  mach_port_t task;
  pid_t pid_sub;
  pid_t *arr;
  mach_msg_type_number_t n;
  int which;
  error_t err;
  int done;
  int refs;
  pthread_cond_t finished;
  pthread_mutex_t lock;
};

static void *
pidarray_worker (void *argp)
{
  struct pidarray_arg *a = argp;
  error_t err = 0;

  RELAY_RPC (a->namespace, err,
	     (err = relay_task2pid (a->namespace, a->task, &a->pid_sub),
	      err = err ? err
		: RELAY_CHAIN_RETRY (a->namespace, a->task, a->pid_sub, err,
		  (a->which == PA_SESSIONPIDS
		   ? proc_getsessionpids (a->namespace, a->pid_sub,
					  &a->arr, &a->n)
		   : a->which == PA_SESSIONPGIDS
		     ? proc_getsessionpgids (a->namespace, a->pid_sub,
					     &a->arr, &a->n)
		     : proc_getpgrppids (a->namespace, a->pid_sub,
					 &a->arr, &a->n)))));

  abandon_worker_finish (&a->done, &a->refs,
  			 &a->finished, &a->lock);

  if (a->arr)
    vm_deallocate (mach_task_self (), (vm_address_t) a->arr,
		   a->n * sizeof (pid_t));
  mach_port_deallocate (mach_task_self (), a->namespace);
  mach_port_deallocate (mach_task_self (), a->task);
  pthread_cond_destroy (&a->finished);
  pthread_mutex_destroy (&a->lock);
  free (a);
  return NULL;
}

/* Bounded first leg of a pid-array relay.  Enters with global_lock
   released, returns with it LOCKED on every path.  On success
   *arr_out/*n_out own the worker's freshly allocated array
   (sub-namespace ids, still to be translated by the caller).
   On any failure the caller's own *pids/*npidsp are untouched,
   so the local fallback sees its original buffer. */
static error_t
relay_pidarray (mach_port_t namespace, mach_port_t task, int which,
		pid_t **arr_out, mach_msg_type_number_t *n_out,
		const struct timespec *shared_deadline)
{
  /* Cooldown circuit breaker: a wedged home proc fails
     fast here instead of one 6s abandon per task. */
  if (relay_cooldown_tripped (namespace))
    {
      pthread_mutex_lock (&global_lock);
      return RELAY_COOLDOWN_ERR;
    }
  struct pidarray_arg *a = malloc (sizeof *a);
  struct timespec deadline;
  pthread_t worker;
  int spawned = 0;
  error_t err;

  if (!a)
    {
      /* Inline: hand the stub a scratch NULL/0 pair, adopt only
	 on success (caller buffer stays pristine for fallback). */
      pid_t pid_sub = 0;
      pid_t *arr = NULL;
      mach_msg_type_number_t n = 0;
      RELAY_RPC (namespace, err,
		 (err = relay_task2pid (namespace, task, &pid_sub),
		  err = err ? err
		    : RELAY_CHAIN_RETRY (namespace, task, pid_sub, err,
		      (which == PA_SESSIONPIDS
		       ? proc_getsessionpids (namespace, pid_sub, &arr, &n)
		       : which == PA_SESSIONPGIDS
			 ? proc_getsessionpgids (namespace, pid_sub, &arr, &n)
			 : proc_getpgrppids (namespace, pid_sub, &arr, &n)))));
      if (!err)
	{ *arr_out = arr; *n_out = n; }
      else if (arr)
	vm_deallocate (mach_task_self (), (vm_address_t) arr,
		       n * sizeof (pid_t));
      relay_cooldown_resolve_result (namespace, err);
      pthread_mutex_lock (&global_lock);
      return err;
    }

  a->namespace = abandon_take_ref (namespace);
  a->task = abandon_take_ref (task);
  a->pid_sub = 0;
  a->arr = NULL;
  a->n = 0;
  a->which = which;
  a->err = 0;
  a->done = 0;
  a->refs = 1;
  pthread_cond_init (&a->finished, NULL);
  pthread_mutex_init (&a->lock, NULL);

  spawned = abandon_spawn (pidarray_worker, a, &worker);

  if (!spawned)
    {
      pid_t pid_sub = 0;
      pid_t *arr = NULL;
      mach_msg_type_number_t n = 0;
      RELAY_RPC (namespace, err,
		 (err = relay_task2pid (namespace, task, &pid_sub),
		  err = err ? err
		    : RELAY_CHAIN_RETRY (namespace, task, pid_sub, err,
		      (which == PA_SESSIONPIDS
		       ? proc_getsessionpids (namespace, pid_sub, &arr, &n)
		       : which == PA_SESSIONPGIDS
			 ? proc_getsessionpgids (namespace, pid_sub, &arr, &n)
			 : proc_getpgrppids (namespace, pid_sub, &arr, &n)))));
      if (!err)
	{ *arr_out = arr; *n_out = n; }
      else if (arr)
	vm_deallocate (mach_task_self (), (vm_address_t) arr,
		       n * sizeof (pid_t));
      mach_port_deallocate (mach_task_self (), a->namespace);
      mach_port_deallocate (mach_task_self (), a->task);
      pthread_cond_destroy (&a->finished);
      pthread_mutex_destroy (&a->lock);
      free (a);
      relay_cooldown_resolve_result (namespace, err);
      pthread_mutex_lock (&global_lock);
      return err;
    }

    relay_deadline_pick (shared_deadline, &deadline);

  pthread_mutex_lock (&a->lock);
  if (!abandon_wait (&a->done, &a->refs, &a->finished,
                        &a->lock, &deadline))
    {
      relay_cooldown_note_timeout (namespace);
      pthread_mutex_unlock (&a->lock);
      pthread_mutex_lock (&global_lock);
      return ETIMEDOUT;
    }
  err = a->err;
  relay_cooldown_resolve_result (namespace, err);
  if (!err)
    {
      *arr_out = a->arr;
      *n_out = a->n;
      a->arr = NULL;
      a->n = 0;
    }
  a->refs = 0;
  pthread_cond_broadcast (&a->finished);
  pthread_mutex_unlock (&a->lock);
  pthread_mutex_lock (&global_lock);
  return err;
}

/* Implement proc_getsessionpids as described in <hurd/process.defs>. */
kern_return_t
S_proc_getsessionpids (struct proc *callerp,
		       pid_t sid,
		       pid_t **pids,
		       mach_msg_type_number_t *npidsp)
{
  size_t count;
  struct pgrp *pg;
  struct proc *p;
  struct session *s;
  pid_t *pp = *pids;
  size_t npids = *npidsp;

  /* No need to check CALLERP; we don't use it. */

  p = pid_find (sid);
  if (namespace_is_subprocess (p))
    {
      /* Relay it (abandon-bounded first leg; translate after it
	 is already bounded).  Helper re-acquires global_lock. */
      error_t err;
      pid_t *relay_arr = NULL;
      mach_msg_type_number_t relay_n = 0;

      struct timespec chain_deadline;
      relay_deadline_init (&chain_deadline);
      pthread_mutex_unlock (&global_lock);
      err = relay_pidarray (p->p_task_namespace, p->p_task,
			    PA_SESSIONPIDS, &relay_arr, &relay_n, &chain_deadline);
      if (! err)
	{
	  pthread_mutex_unlock (&global_lock);
	  err = namespace_translate_pids (p->p_task_namespace,
					  relay_arr, relay_n, &chain_deadline);
	}
      if (! err)
	{
	  *pids = relay_arr;
	  *npidsp = relay_n;
	  return 0;
	}
      if (relay_arr)
	vm_deallocate (mach_task_self (), (vm_address_t) relay_arr,
		       relay_n * sizeof (pid_t));

      /* Fallback (global_lock held; caller buffer untouched).  */
    }

  s = session_find (sid);
  if (!s)
    return ESRCH;

  count = 0;
  for (pg = s->s_pgrps; pg; pg = pg->pg_next)
    for (p = pg->pg_plist; p; p = p->p_gnext)
      {
	if (++count <= npids)
	  *pp++ = p->p_pid;
      }

  if (count > npids)
    /* They didn't all fit */
    {
      *pids = mmap (0, count * sizeof (pid_t), PROT_READ|PROT_WRITE,
		    MAP_ANON, 0, 0);
      if (*pids == MAP_FAILED)
	return errno;

      pp = *pids;
      for (pg = s->s_pgrps; pg; pg = pg->pg_next)
	for (p = pg->pg_plist; p; p = p->p_gnext)
	  *pp++ = p->p_pid;
    }

  *npidsp = count;
  return 0;
}

/* Implement proc_getsessionpgids as described in <hurd/process.defs>. */
kern_return_t
S_proc_getsessionpgids (struct proc *callerp,
			pid_t sid,
			pid_t **pgids,
			mach_msg_type_number_t *npgidsp)
{
  size_t count;
  struct proc *p;
  struct pgrp *pg;
  struct session *s;
  pid_t *pp = *pgids;
  size_t npgids = *npgidsp;

  /* No need to check CALLERP; we don't use it. */

  p = pid_find (sid);
  if (namespace_is_subprocess (p))
    {
      /* Relay it (abandon-bounded first leg; see getsessionpids). */
      error_t err;
      pid_t *relay_arr = NULL;
      mach_msg_type_number_t relay_n = 0;

      struct timespec chain_deadline;
      relay_deadline_init (&chain_deadline);
      pthread_mutex_unlock (&global_lock);
      err = relay_pidarray (p->p_task_namespace, p->p_task,
			    PA_SESSIONPGIDS, &relay_arr, &relay_n, &chain_deadline);
      if (! err)
	{
	  pthread_mutex_unlock (&global_lock);
	  err = namespace_translate_pids (p->p_task_namespace,
					  relay_arr, relay_n, &chain_deadline);
	}
      if (! err)
	{
	  *pgids = relay_arr;
	  *npgidsp = relay_n;
	  return 0;
	}
      if (relay_arr)
	vm_deallocate (mach_task_self (), (vm_address_t) relay_arr,
		       relay_n * sizeof (pid_t));

      /* Fallback (global_lock held; caller buffer untouched).  */
    }

  s = session_find (sid);
  if (!s)
    return ESRCH;
  count = 0;

  for (pg = s->s_pgrps; pg; pg = pg->pg_next)
    if (++count <= npgids)
      *pp++ = pg->pg_pgid;

  if (count > npgids)
    /* They didn't all fit. */
    {
      *pgids = mmap (0, count * sizeof (pid_t), PROT_READ|PROT_WRITE,
		     MAP_ANON, 0, 0);
      if (*pgids == MAP_FAILED)
	return errno;

      pp = *pgids;
      for (pg = s->s_pgrps; pg; pg = pg->pg_next)
	*pp++ = pg->pg_pgid;
    }
  *npgidsp = count;
  return 0;
}

/* Implement proc_getpgrppids as described in <hurd/process.defs>. */
kern_return_t
S_proc_getpgrppids (struct proc *callerp,
		    pid_t pgid,
		    pid_t **pids,
		    mach_msg_type_number_t *npidsp)
{

  struct proc *p;
  struct pgrp *pg;
  pid_t *pp = *pids;
  unsigned int npids = *npidsp, count;

  /* No need to check CALLERP; we don't use it. */

  p = pid_find (pgid);
  if (namespace_is_subprocess (p))
    {
      /* Relay it (abandon-bounded first leg; see getsessionpids). */
      error_t err;
      pid_t *relay_arr = NULL;
      mach_msg_type_number_t relay_n = 0;

      struct timespec chain_deadline;
      relay_deadline_init (&chain_deadline);
      pthread_mutex_unlock (&global_lock);
      err = relay_pidarray (p->p_task_namespace, p->p_task,
			    PA_PGRPPIDS, &relay_arr, &relay_n, &chain_deadline);
      if (! err)
	{
	  pthread_mutex_unlock (&global_lock);
	  err = namespace_translate_pids (p->p_task_namespace,
					  relay_arr, relay_n, &chain_deadline);
	}
      if (! err)
	{
	  *pids = relay_arr;
	  *npidsp = relay_n;
	  return 0;
	}
      if (relay_arr)
	vm_deallocate (mach_task_self (), (vm_address_t) relay_arr,
		       relay_n * sizeof (pid_t));

      /* Fallback (global_lock held; caller buffer untouched).  */
    }

  if (pgid == 0)
    pg = callerp->p_pgrp;
  else
    {
      pg = pgrp_find (pgid);
      if (!pg)
	return ESRCH;
    }

  count = 0;
  for (p = pg->pg_plist; p; p = p->p_gnext)
    if (!p->p_important && ++count <= npids)
      *pp++ = p->p_pid;

  if (count > npids)
    /* They didn't all fit. */
    {
      *pids = mmap (0, count * sizeof (pid_t), PROT_READ|PROT_WRITE,
		    MAP_ANON, 0, 0);
      if (*pids == MAP_FAILED)
	return errno;

      pp = *pids;
      for (p = pg->pg_plist; p; p = p->p_gnext)
	if (!p->p_important)
	  *pp++ = p->p_pid;
    }
  *npidsp = count;
  return 0;
}

/* Implement proc_getsidport as described in <hurd/process.defs>. */
kern_return_t
S_proc_getsidport (struct proc *p,
		   mach_port_t *sessport, mach_msg_type_name_t *sessport_type)
{
  error_t err = 0;

  if (!p)
    return EOPNOTSUPP;

  if (!p->p_pgrp)
    *sessport = MACH_PORT_NULL;
  else
    {
      if (p->p_pgrp->pg_session->s_sessionid == MACH_PORT_NULL)
	err = mach_port_allocate (mach_task_self (), MACH_PORT_RIGHT_RECEIVE,
				  &p->p_pgrp->pg_session->s_sessionid);
      *sessport = p->p_pgrp->pg_session->s_sessionid;
    }
  *sessport_type = MACH_MSG_TYPE_MAKE_SEND;
  return err;
}

/* Implement proc_setpgrp as described in <hurd/process.defs>. */
kern_return_t
S_proc_setpgrp (struct proc *callerp,
	      pid_t pid,
	      pid_t pgid)
{
  struct proc *p;
  struct pgrp *pg;

  if (!callerp)
    return EOPNOTSUPP;

  p = pid ? pid_find (pid) : callerp;

  if (!p || (p != callerp && p->p_parent != callerp))
    return ESRCH;

  if (p->p_parent == callerp && p->p_exec)
    return EACCES;

  if (!pgid)
    pgid = p->p_pid;
  pg = pgrp_find (pgid);

  if (p->p_pgrp->pg_session->s_sid == p->p_pid
      || p->p_pgrp->pg_session != callerp->p_pgrp->pg_session
      || ((pgid != p->p_pid
	   && (!pg || pg->pg_session != callerp->p_pgrp->pg_session))))
    return EPERM;

  if (p->p_pgrp != pg)
    {
      /* If we have to create a new pgrp, we have to do this before
	 leaving the current one.  p->p_pgrp is deallocated if p is
	 the last process in that group.  Likewise, if p->p_pgrp was
	 the last group in p->p_pgrp->pg_session, the session is
	 deallocated.  */
      struct pgrp *new;
      if (pg)
	new = pg;
      else
	{
	  new = new_pgrp (pgid, p->p_pgrp->pg_session);
	  if (!new)
	    return errno;
	}

      leave_pgrp (p);
      p->p_pgrp = new;
      join_pgrp (p);
    }
  else
    nowait_msg_proc_newids (p->p_msgport, p->p_task, p->p_parent->p_pid,
			    pg->pg_pgid, !pg->pg_orphcnt);

  return 0;
}

/* Implement proc_getpgrp as described in <hurd/process.defs>. */
kern_return_t
S_proc_getpgrp (struct proc *callerp,
	      pid_t pid,
	      pid_t *pgid)
{
  struct proc *p = pid_find (pid);

  /* No need to check CALLERP; we don't use it. */

  if (!p)
    return ESRCH;

  if (p->p_pgrp)
    *pgid = p->p_pgrp->pg_pgid;

  return 0;
}

/* Implement proc_mark_exec as described in <hurd/process.defs>. */
kern_return_t
S_proc_mark_exec (struct proc *p)
{
  if (!p)
    return EOPNOTSUPP;
  p->p_exec = 1;
  return 0;
}

/* Make process P no longer a member of its process group.
   Note that every process is always a member of some process group;
   this must be followed by setting P->p_pgrp and then calling
   join_pgrp. */
static void
leave_pgrp_internal (struct proc *p, int quiet)
{
  struct pgrp *pg = p->p_pgrp;

  *p->p_gprevp = p->p_gnext;
  if (p->p_gnext)
    p->p_gnext->p_gprevp = p->p_gprevp;

  /* If we were the last member of our pgrp, free it */
  if (!pg->pg_plist)
    free_pgrp (pg);
  else if (p->p_parent->p_pgrp != pg
	   && p->p_parent->p_pgrp->pg_session == pg->pg_session
	   && !--pg->pg_orphcnt)
    {
      /* We were the last process keeping this from being
	 an orphaned process group -- do the orphaning gook.
	 In quiet mode (rollback of a just-created record) keep
	 the newids notifications but suppress SIGHUP/SIGCONT:
	 the departing record never really lived in the group.  */
      struct proc *ip;
      int dosignal = 0;

      for (ip = pg->pg_plist; ip; ip = ip->p_gnext)
	{
	  if (!quiet && ip->p_stopped)
	    dosignal = 1;
	  if (ip->p_msgport != MACH_PORT_NULL)
	    nowait_msg_proc_newids (ip->p_msgport, ip->p_task, ip->p_parent->p_pid,
				ip->p_pid, 1);
	}
      if (dosignal)
	for (ip = pg->pg_plist; ip; ip = ip->p_gnext)
	  {
	    send_signal (ip->p_msgport, SIGHUP, 0, ip->p_task);
	    send_signal (ip->p_msgport, SIGCONT, 0, ip->p_task);
	  }
    }
}

void
leave_pgrp (struct proc *p)
{
  leave_pgrp_internal (p, 0);
}

/* As leave_pgrp(), but without SIGHUP/SIGCONT to stopped members
   when the group becomes orphaned.  Used when rolling back a proc
   record that was just created by new_proc() in the new-task relay
   and never really lived in the group. */
void
leave_pgrp_quiet (struct proc *p)
{
  leave_pgrp_internal (p, 1);
}

/* Cause process P to join its process group. */
void
join_pgrp (struct proc *p)
{
  struct pgrp *pg = p->p_pgrp;
  struct proc *tp;
  int origorphcnt;

  p->p_gnext = pg->pg_plist;
  p->p_gprevp = &pg->pg_plist;
  if (pg->pg_plist)
    pg->pg_plist->p_gprevp = &p->p_gnext;
  pg->pg_plist = p;

  origorphcnt = !!pg->pg_orphcnt;
  if (p->p_parent->p_pgrp != pg
      && p->p_parent->p_pgrp->pg_session == pg->pg_session)
    pg->pg_orphcnt++;
  if (origorphcnt != !!pg->pg_orphcnt)
    {
      /* Tell all the processes that their status has changed */
      for (tp = pg->pg_plist; tp; tp = tp->p_gnext)
	if (tp->p_msgport != MACH_PORT_NULL)
	  nowait_msg_proc_newids (tp->p_msgport, tp->p_task,
				  tp->p_parent->p_pid, pg->pg_pgid,
				  !pg->pg_orphcnt);
    }
  else if (p->p_msgport != MACH_PORT_NULL)
    /* Always notify process P, because its pgrp has changed. */
    nowait_msg_proc_newids (p->p_msgport, p->p_task,
			p->p_parent->p_pid, pg->pg_pgid, !pg->pg_orphcnt);
}

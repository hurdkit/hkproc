/* Message port manipulations
   Copyright (C) 1994, 1995, 1996, 1999, 2001 Free Software Foundation

   This program is free software; you can redistribute it and/or
   modify it under the terms of the GNU General Public License as
   published by the Free Software Foundation; either version 2, or (at
   your option) any later version.

   This program is distributed in the hope that it will be useful, but
   WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
   General Public License for more details.

   You should have received a copy of the GNU General Public License
   along with this program; if not, write to the Free Software
   Foundation, Inc., 675 Mass Ave, Cambridge, MA 02139, USA. */

#include <mach.h>
#include <hurd.h>
#include "proc.h"
#include <hurd/startup.h>
#include <assert-backtrace.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>

/* How long S_proc_getmsgport waits for a process whose msgport died to
   actually die before reporting failure.  Such processes are usually
   exiting, but they can linger forever, e.g. when a debugger stops them
   after their msgport went away; waiting unboundedly then hangs every
   caller, and ps(1) fetches the msgport of every process it lists, so a
   single lingering process used to wedge ps entirely.  */
#define MSGPORT_DEATH_WAIT_SECS 5

/* Check to see if process P is blocked trying to get the message
   port of process AVAILP; if so, return its call.  */
void
check_message_return (struct proc *p, void *availpaddr)
{
  if (p->p_msgportwait)
    {
      pthread_cond_broadcast (&p->p_wakeup);
      p->p_msgportwait = 0;
    }
}

/* Register ourselves with startup. */
static void *
tickle_startup (void *startupport)
{
  pthread_setname_np (pthread_self (), "startup");

  startup_essential_task ((mach_port_t) (uintptr_t) startupport,
			  mach_task_self (), MACH_PORT_NULL,
			  "proc", _hurd_host_priv);
  return NULL;
}

error_t
S_proc_setmsgport (struct proc *p,
		   mach_port_t reply, mach_msg_type_name_t replytype,
		   mach_port_t msgport,
		   mach_port_t *oldmsgport,
		   mach_msg_type_name_t *oldmsgport_type)
{
  if (!p)
    return EOPNOTSUPP;

  *oldmsgport = p->p_msgport;
  *oldmsgport_type = MACH_MSG_TYPE_MOVE_SEND;

  p->p_msgport = msgport;
  p->p_deadmsg = 0;
  if (p->p_checkmsghangs)
    prociterate (check_message_return, p);
  p->p_checkmsghangs = 0;

  if (p == startup_proc && startup_fallback)
    {
    /* Statup is single threaded, so we can't delay our reply for
       the essential task RPC; spawn a thread to do it. */
      pthread_t thread;
      error_t err;
      err = pthread_create (&thread, NULL, tickle_startup,
			    (void*) (uintptr_t) msgport);
      if (!err)
	pthread_detach (thread);
      else
	{
	  errno = err;
	  perror ("pthread_create");
	}
    }

  return 0;
}

/* Check to see if process P is blocked trying to get the message port of 
   process DYINGP; if so, wake it up. */
void
check_message_dying (struct proc *p, struct proc *dyingp)
{
  if (p->p_msgportwait)
    {
      pthread_cond_broadcast (&p->p_wakeup);
      p->p_msgportwait = 0;
    }
}

/* Check if the message port of process P has died.  Return nonzero if
   this has indeed happened.  */
int
check_msgport_death (struct proc *p)
{
  /* Only check if the message port passed away, if we know that it
     was ever alive.  */
  if (p->p_msgport != MACH_PORT_NULL)
    {
      mach_port_type_t type;
      error_t err;

      err = mach_port_type (mach_task_self (), p->p_msgport, &type);
      if (err || (type & MACH_PORT_TYPE_DEAD_NAME))
	{
	  /* The port appears to be dead; throw it away. */
	  mach_port_deallocate (mach_task_self (), p->p_msgport);
	  p->p_msgport = MACH_PORT_NULL;
	  p->p_deadmsg = 1;
	  return 1;
	}
    }

  return 0;
}

/* Abandon worker for the getmsgport cross-namespace relay:
   runs task2pid -> getmsgport on a detached thread so the caller
   can bound its wait.  Mirrors translate_worker (mgt.c): heap arg
   owns its +1s on namespace and task (caller's rights may die at
   abandon; the task right must survive until task2pid consumes
   or the worker drops it), waiter holds refs=1 until copied or
   abandoned, worker frees only at refs==0.  On the copied path the
   waiter zeroes a->msgport after taking it so cleanup does not
   deallocate twice.  Cap is the shared ABANDON_MAX_WORKERS. */
struct getmsgport_arg
{
  mach_port_t namespace;
  mach_port_t task;
  pid_t pid_sub;
  mach_port_t msgport;
  error_t err;
  int done;
  int refs;
  pthread_cond_t finished;
  pthread_mutex_t lock;
};

static void *
getmsgport_worker (void *argp)
{
  struct getmsgport_arg *a = argp;
  error_t err = 0;

  /* One bracket for the whole chain: task2pid then getmsgport. */
  RELAY_RPC (a->namespace, err,
	     (err = proc_task2pid (a->namespace, a->task, &a->pid_sub),
	      err = err ? err
		: proc_getmsgport (a->namespace, a->pid_sub, &a->msgport)));
  a->err = err;

  pthread_mutex_lock (&a->lock);
  a->done = 1;
  pthread_cond_signal (&a->finished);
  while (a->refs > 0)
    pthread_cond_wait (&a->finished, &a->lock);
  pthread_mutex_unlock (&a->lock);

  if (MACH_PORT_VALID (a->msgport))
    mach_port_deallocate (mach_task_self (), a->msgport);
  mach_port_deallocate (mach_task_self (), a->namespace);
  mach_port_deallocate (mach_task_self (), a->task);
  pthread_cond_destroy (&a->finished);
  pthread_mutex_destroy (&a->lock);
  free (a);
  pthread_mutex_lock (&translate_workers_lock);
  translate_workers_live--;
  pthread_mutex_unlock (&translate_workers_lock);
  return NULL;
}

/* Run the getmsgport relay with a caller-side bound: spawn the
   worker under the shared cap and wait just past the watchdog's
   first interrupt (RELAY_TIMEOUT_SECS+1, as translate does).
   Returns 0 with *msgport_out valid (caller owns it), the relay
   error, or ETIMEDOUT on abandon (worker owns cleanup; caller
   falls back).  At cap or on spawn failure, runs inline
   (interrupt-bounded only, the pre-abandon behavior).  Enters
   with global_lock released, returns with it held (both paths). */
static error_t
relay_getmsgport (mach_port_t namespace, mach_port_t task,
		  mach_port_t *msgport_out)
{
  struct getmsgport_arg *a = malloc (sizeof *a);
  struct timespec deadline;
  pthread_t worker;
  int spawned = 0;
  error_t err;

  if (!a)
    {
      /* No heap: run inline (interrupt-bounded only). */
      pid_t pid_sub = 0;
      mach_port_t mp = MACH_PORT_NULL;
      RELAY_RPC (namespace, err,
		 (err = proc_task2pid (namespace, task, &pid_sub),
		  err = err ? err : proc_getmsgport (namespace, pid_sub, &mp)));
      if (!err)
	*msgport_out = mp;
      else if (MACH_PORT_VALID (mp))
	mach_port_deallocate (mach_task_self (), mp);
      pthread_mutex_lock (&global_lock);
      return err;
    }

  a->namespace = namespace;
  mach_port_mod_refs (mach_task_self (), namespace, MACH_PORT_RIGHT_SEND, +1);
  a->task = task;
  mach_port_mod_refs (mach_task_self (), task, MACH_PORT_RIGHT_SEND, +1);
  a->pid_sub = 0;
  a->msgport = MACH_PORT_NULL;
  a->err = 0;
  a->done = 0;
  a->refs = 1;
  pthread_cond_init (&a->finished, NULL);
  pthread_mutex_init (&a->lock, NULL);

  pthread_mutex_lock (&translate_workers_lock);
  if (translate_workers_live < ABANDON_MAX_WORKERS)
    {
      translate_workers_live++;
      spawned = !pthread_create (&worker, NULL, getmsgport_worker, a);
      if (!spawned)
	translate_workers_live--;
    }
  pthread_mutex_unlock (&translate_workers_lock);

  if (!spawned)
    {
      pid_t pid_sub = 0;
      mach_port_t mp = MACH_PORT_NULL;
      RELAY_RPC (namespace, err,
		 (err = proc_task2pid (namespace, task, &pid_sub),
		  err = err ? err : proc_getmsgport (namespace, pid_sub, &mp)));
      if (!err)
	*msgport_out = mp;
      else if (MACH_PORT_VALID (mp))
	mach_port_deallocate (mach_task_self (), mp);
      mach_port_deallocate (mach_task_self (), a->namespace);
      mach_port_deallocate (mach_task_self (), a->task);
      pthread_cond_destroy (&a->finished);
      pthread_mutex_destroy (&a->lock);
      free (a);
      pthread_mutex_lock (&global_lock);
      return err;
    }

  pthread_detach (worker);

  clock_gettime (CLOCK_REALTIME, &deadline);
  deadline.tv_sec += RELAY_TIMEOUT_SECS + 1;

  pthread_mutex_lock (&a->lock);
  while (!a->done)
    {
      err = pthread_cond_timedwait (&a->finished, &a->lock, &deadline);
      if (!a->done && (err == ETIMEDOUT || err == EINTR))
	{
	  a->refs = 0;
	  pthread_cond_broadcast (&a->finished);
	  pthread_mutex_unlock (&a->lock);
	  pthread_mutex_lock (&global_lock);
	  return ETIMEDOUT;
	}
    }
  /* Done: copy results while refs pins the arg; zero msgport so
     worker cleanup does not deallocate the handed-out right. */
  err = a->err;
  if (!err)
    {
      *msgport_out = a->msgport;
      a->msgport = MACH_PORT_NULL;
    }
  a->refs = 0;
  pthread_cond_broadcast (&a->finished);
  pthread_mutex_unlock (&a->lock);
  pthread_mutex_lock (&global_lock);
  return err;
}

error_t
S_proc_getmsgport (struct proc *callerp,
		   mach_port_t reply_port,
		   mach_msg_type_name_t reply_port_type,
		   pid_t pid,
		   mach_port_t *msgport,
                   mach_msg_type_name_t *msgport_type)
{
  error_t err;
  struct proc *p;
  struct timespec deadline;

  if (!callerp)
    return EOPNOTSUPP;

  p = pid_find_allow_zombie (pid);

  if (namespace_is_subprocess (p))
    {
      /* Relay it to the Subhurd's proc server (if any), abandon-
	 bounded: a stopped inner proc never processes the watchdog
	 interrupt, so the task2pid leg needs the caller-side bound
	 (worker + wait, as in namespace_translate_pids).  On timeout
	 or relay error, fall through to the local fallback below.
	 relay_getmsgport re-acquires global_lock on every path. */
      mach_port_t relay_msgport = MACH_PORT_NULL;
      error_t rerr;

      /* Release global lock while talking to the other proc server.  */
      pthread_mutex_unlock (&global_lock);

      rerr = relay_getmsgport (p->p_task_namespace, p->p_task,
			       &relay_msgport);
      err = rerr;

      if (! err)
	{
	  *msgport = relay_msgport;
	  *msgport_type = MACH_MSG_TYPE_MOVE_SEND;
	  return 0;
	}
      if (MACH_PORT_VALID (relay_msgport))
	mach_port_deallocate (mach_task_self (), relay_msgport);

      /* Fallback (global_lock held again).  */
    }

  /* Bound the wait loop below so a process that never dies after its
     msgport did cannot hang our caller forever.  */
  clock_gettime (CLOCK_REALTIME, &deadline);
  deadline.tv_sec += MSGPORT_DEATH_WAIT_SECS;

 restart:
  while (p && p->p_deadmsg && !p->p_dead)
    {
      callerp->p_msgportwait = 1;
      p->p_checkmsghangs = 1;
      err = pthread_hurd_cond_timedwait_np (&callerp->p_wakeup,
					    &global_lock, &deadline);
      if (callerp->p_dead)
	return EOPNOTSUPP;
      if (err == ETIMEDOUT)
	/* The process is not dying on its own; report the msgport as
	   unavailable instead of hanging the caller forever.  */
	return EIO;
      if (err)
	/* EINTR from hurd_thread_cancel, or an unexpected error.  */
	return err;

      /* Refetch P in case it went away while we were waiting.  */
      p = pid_find_allow_zombie (pid);
    }

  if (!p)
    return ESRCH;

  if (check_msgport_death (p))
    goto restart;

  *msgport_type = MACH_MSG_TYPE_COPY_SEND;
  *msgport = p->p_msgport;

  return 0;
}

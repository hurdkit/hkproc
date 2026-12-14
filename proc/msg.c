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

/* Abandon worker for the getmsgport relay (task2pid ->
   getmsgport).  Heap arg owns its +1s, since the caller's rights
   may die at abandon; waiter adopts msgport (zeroing its copy so
   cleanup cannot deallocate twice) or abandons. */
struct getmsgport_arg
{
  mach_port_t namespace;
  mach_port_t task;
  pid_t pid_sub;
  mach_port_t msgport;
  mach_port_t *msgport_out;
};

static error_t
getmsgport_leg (mach_port_t namespace, pid_t pid_sub, void *ctx)
{
  struct getmsgport_arg *a = ctx;
  return proc_getmsgport (namespace, pid_sub, &a->msgport);
}

static void
getmsgport_body (void *argp, struct relay_waiter *w)
{
  struct getmsgport_arg *a = argp;
  error_t err;

  /* One bracket for the whole chain: task2pid then getmsgport. */
  RELAY_RPC (a->namespace, err,
	     err = relay_task_then_leg (a->namespace, a->task,
					getmsgport_leg, a, &a->pid_sub));
  w->err = err;
}

static void
getmsgport_adopt (void *argp)
{
  struct getmsgport_arg *a = argp;
  *a->msgport_out = a->msgport;
  a->msgport = MACH_PORT_NULL;
}

static void
getmsgport_cleanup (void *argp)
{
  struct getmsgport_arg *a = argp;
  if (MACH_PORT_VALID (a->msgport))
    mach_port_deallocate (mach_task_self (), a->msgport);
  mach_port_deallocate (mach_task_self (), a->namespace);
  mach_port_deallocate (mach_task_self (), a->task);
}

/* Bounded getmsgport relay.  Enters unlocked, returns with
   global_lock held.  On success *msgport_out is ours. */
static error_t
relay_getmsgport (mach_port_t namespace, mach_port_t task,
		  mach_port_t *msgport_out)
{
  struct getmsgport_arg *a = malloc (sizeof *a);
  struct getmsgport_arg stack_a;
  bool heap = a != NULL;
  error_t err;

  if (!a)
    a = &stack_a;
  a->namespace = abandon_take_ref (namespace);
  a->task = abandon_take_ref (task);
  a->pid_sub = 0;
  a->msgport = MACH_PORT_NULL;
  a->msgport_out = msgport_out;

  err = relay_abandon_run (namespace, getmsgport_body, a, heap,
			   getmsgport_adopt, getmsgport_cleanup, NULL);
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

      /* Fallback record revalidated under the re-acquired
         global_lock (see the task2proc fallback: the exit
         path may have freed it during the relay). */
      p = pid_find_allow_zombie (pid);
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

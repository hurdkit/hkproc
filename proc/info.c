/* Process information queries
   Copyright (C) 1992,93,94,95,96,99,2000,01,02,21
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

#include <mach.h>
#include <sys/types.h>
#include <sys/mman.h>
#include <hurd/hurd_types.h>
#include <stdlib.h>
#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <sys/resource.h>
#include <assert-backtrace.h>
#include <hurd/msg.h>

#include "proc.h"
#include "process_S.h"

/* Returns true if PROC1 has `owner' privileges over PROC2 (and can thus get its
   task port &c).  In the usual case, this checks that PROC1 already has all
   UID's that PROC2 has, meaning PROC1 would not gain access to any new UID's
   this way.  The reason the check is performed using PROC1's both effective and
   available UID's and not just its effective UID's is that POSIX requires
   kill(2) to work when "the real or effective user ID of the sending process
   shall match the real or saved set-user-ID of the receiving process".  */
int
check_owner (struct proc *proc1, struct proc *proc2)
{
  /* Anyone can access themselves.  */
  if (proc1 == proc2)
    return 1;

  /* If PROC1 is unowned, it cannot access anyone else.  */
  if (!proc1->p_id || !proc1->p_id->i_nuids)
    return 0;

  /* Root can always access anyone.  */
  if (check_uid (proc1, 0))
    return 1;

  /* Nobody (except root) can access an unowned process.  */
  if (!proc2->p_id || !proc2->p_id->i_nuids)
    return 0;

  /* Verify that PROC1 has all UIDs that PROC2 has.  */
  for (size_t i = 0; i < proc2->p_id->i_nuids; i++)
    if (!check_uid (proc1, proc2->p_id->i_uids[i]))
      return 0;

  return 1;
}

/* Implement S_proc_pid2task as described in <hurd/process.defs>. */
kern_return_t
S_proc_pid2task (struct proc *callerp,
	         pid_t pid,
	         task_t *t)
{
  struct proc *p;

  if (!callerp)
    return EOPNOTSUPP;

  p = pid_find_allow_zombie (pid);
  if (!p)
    return ESRCH;

  if (p->p_dead)
    {
      *t = MACH_PORT_NULL;
      return 0;
    }

  if (! check_owner (callerp, p))
    return EPERM;

  assert_backtrace (MACH_PORT_VALID (p->p_task));
  *t = p->p_task;

  return 0;
}

/* Implement proc_task2pid as described in <hurd/process.defs>. */
kern_return_t
S_proc_task2pid (struct proc *callerp,
	         task_t t,
	         pid_t *pid)
{
  struct proc *p = task_find (t);

  /* No need to check CALLERP here; we don't use it. */

  if (!p)
    return ESRCH;

  *pid = p->p_pid;
  mach_port_deallocate (mach_task_self (), t);
  return 0;
}

/* Abandon worker for the task2proc/pid2proc relays: one
   proc_task2proc RPC, one MOVE_SEND outproc.  Heap arg owns its
   +1s; waiter copies or abandons (see msg.c workers).  The task
   +1 here is ours only: callers keep their own ownership. */
struct task2proc_arg
{
  mach_port_t namespace;
  mach_port_t task;
  mach_port_t outproc;
  error_t err;
  int done;
  int refs;
  pthread_cond_t finished;
  pthread_mutex_t lock;
};

static void *
task2proc_worker (void *argp)
{
  struct task2proc_arg *a = argp;
  error_t err = 0;

  RELAY_RPC (a->namespace, err,
	     err = proc_task2proc (a->namespace, a->task, &a->outproc));
  a->err = err;

  abandon_worker_finish (&a->done, &a->refs,
  			 &a->finished, &a->lock);

  if (MACH_PORT_VALID (a->outproc))
    mach_port_deallocate (mach_task_self (), a->outproc);
  mach_port_deallocate (mach_task_self (), a->namespace);
  mach_port_deallocate (mach_task_self (), a->task);
  pthread_cond_destroy (&a->finished);
  pthread_mutex_destroy (&a->lock);
  free (a);
  return NULL;
}

/* One bounded proc_task2proc relay.  Enters with global_lock
   released, returns with it held on every path.  On success
   *outproc_out owns the relayed send right (MOVE_SEND semantics
   as at the inline sites). */
static error_t
relay_task2proc (mach_port_t namespace, mach_port_t task,
		 mach_port_t *outproc_out)
{
  /* Cooldown circuit breaker: a wedged home proc fails
     fast here instead of one 6s abandon per task. */
  if (relay_cooldown_tripped (namespace))
    {
      pthread_mutex_lock (&global_lock);
      return RELAY_COOLDOWN_ERR;
    }
  struct task2proc_arg *a = malloc (sizeof *a);
  struct timespec deadline;
  pthread_t worker;
  int spawned = 0;
  error_t err;

  if (!a)
    {
      mach_port_t op = MACH_PORT_NULL;
      RELAY_RPC (namespace, err,
		 err = proc_task2proc (namespace, task, &op));
      if (!err)
	*outproc_out = op;
      else if (MACH_PORT_VALID (op))
	mach_port_deallocate (mach_task_self (), op);
      relay_cooldown_resolve_result (namespace, err);
      pthread_mutex_lock (&global_lock);
      return err;
    }

  a->namespace = abandon_take_ref (namespace);
  a->task = abandon_take_ref (task);
  a->outproc = MACH_PORT_NULL;
  a->err = 0;
  a->done = 0;
  a->refs = 1;
  pthread_cond_init (&a->finished, NULL);
  pthread_mutex_init (&a->lock, NULL);

  spawned = abandon_spawn (task2proc_worker, a, &worker);

  if (!spawned)
    {
      mach_port_t op = MACH_PORT_NULL;
      RELAY_RPC (namespace, err,
		 err = proc_task2proc (namespace, task, &op));
      if (!err)
	*outproc_out = op;
      else if (MACH_PORT_VALID (op))
	mach_port_deallocate (mach_task_self (), op);
      mach_port_deallocate (mach_task_self (), a->namespace);
      mach_port_deallocate (mach_task_self (), a->task);
      pthread_cond_destroy (&a->finished);
      pthread_mutex_destroy (&a->lock);
      free (a);
      relay_cooldown_resolve_result (namespace, err);
      pthread_mutex_lock (&global_lock);
      return err;
    }

  clock_gettime (CLOCK_REALTIME, &deadline);
  deadline.tv_sec += RELAY_TIMEOUT_SECS + 1;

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
      *outproc_out = a->outproc;
      a->outproc = MACH_PORT_NULL;
    }
  a->refs = 0;
  pthread_cond_broadcast (&a->finished);
  pthread_mutex_unlock (&a->lock);
  pthread_mutex_lock (&global_lock);
  return err;
}

/* Implement proc_task2proc as described in <hurd/process.defs>. */
kern_return_t
S_proc_task2proc (struct proc *callerp,
		  task_t t,
		  mach_port_t *outproc,
		  mach_msg_type_name_t *outproc_type)
{
  struct proc *p = task_find (t);

  /* No need to check CALLERP here; we don't use it. */

  if (!p)
    return ESRCH;

  if (namespace_is_subprocess (p))
    {
      /* Relay it to the Subhurd's proc server (if any),
	 abandon-bounded (see relay_task2proc; re-acquires lock). */
      error_t err;
      mach_port_t relay_out = MACH_PORT_NULL;

      /* Release global lock while talking to the other proc server.  */
      pthread_mutex_unlock (&global_lock);

      err = relay_task2proc (p->p_task_namespace, t, &relay_out);

      if (! err)
	{
	  *outproc = relay_out;
	  *outproc_type = MACH_MSG_TYPE_MOVE_SEND;
	  mach_port_deallocate (mach_task_self (), t);
	  return 0;
	}
      if (MACH_PORT_VALID (relay_out))
	mach_port_deallocate (mach_task_self (), relay_out);

      /* Fallback (global_lock held).  Revalidate the record under the re-acquired global_lock: it was
	looked up before the lock was dropped for the relay, and the
	exit path (complete_exit, also under global_lock) may have
	removed and freed it meanwhile.  Re-find returns NULL for a
	gone record; a recycled pid answers for its new holder,
	which is the correct pid-keyed semantics. */
      p = task_find_nocreate (t);
      if (!p)
	return ESRCH;
    }

  *outproc = ports_get_right (p);
  *outproc_type = MACH_MSG_TYPE_MAKE_SEND;
  mach_port_deallocate (mach_task_self (), t);
  return 0;
}

/* Implement proc_proc2task as described in <hurd/process.defs>. */
kern_return_t
S_proc_proc2task (struct proc *p,
		  task_t *t)
{
  if (!p)
    return EOPNOTSUPP;
  *t = p->p_task;
  return 0;
}

/* Implement proc_pid2proc as described in <hurd/process.defs>. */
kern_return_t
S_proc_pid2proc (struct proc *callerp,
	         pid_t pid,
	         mach_port_t *outproc,
		 mach_msg_type_name_t *outproc_type)
{
  struct proc *p;

  if (!callerp)
    return EOPNOTSUPP;

  p = pid_find_allow_zombie (pid);
  if (!p)
    return ESRCH;

  if (p->p_dead)
    {
      *outproc = MACH_PORT_NULL;
      return 0;
    }

  if (! check_owner (callerp, p))
    return EPERM;

  if (namespace_is_subprocess (p))
    {
      /* Relay it to the Subhurd's proc server (if any),
	 abandon-bounded (see relay_task2proc; re-acquires lock). */
      error_t err;
      mach_port_t relay_out = MACH_PORT_NULL;

      /* Release global lock while talking to the other proc server.  */
      pthread_mutex_unlock (&global_lock);

      err = relay_task2proc (p->p_task_namespace, p->p_task, &relay_out);

      if (! err)
	{
	  *outproc = relay_out;
	  *outproc_type = MACH_MSG_TYPE_MOVE_SEND;
	  return 0;
	}
      if (MACH_PORT_VALID (relay_out))
	mach_port_deallocate (mach_task_self (), relay_out);

      /* Fallback record revalidated under the re-acquired
         global_lock (see the task2proc fallback: the exit
         path may have freed it during the relay). */
      p = pid_find_allow_zombie (pid);
      if (!p)
	return ESRCH;
    }

  *outproc = ports_get_right (p);
  *outproc_type = MACH_MSG_TYPE_MAKE_SEND;
  return 0;
}

/* Read a string starting at address ADDR in task T; set *STR to point at
   newly malloced storage holding it, and *LEN to its length with null.  */
static error_t
get_string (task_t t,
	    vm_address_t addr,
	    char **str, size_t *len)
{
  /* This version assumes that a string is never more than one
     page in length.  */

  vm_address_t readaddr;
  vm_address_t data;
  mach_msg_type_number_t readlen;
  error_t err;
  char *c;

  readaddr = trunc_page (addr);
  err = vm_read (t, readaddr, vm_page_size * 2, &data, &readlen);
  if (err == KERN_INVALID_ADDRESS)
    err = vm_read (t, readaddr, vm_page_size, &data, &readlen);
  if (err == MACH_SEND_INVALID_DEST)
    err = ESRCH;
  if (err)
    return err;

  /* Scan for a null.  */
  c = memchr ((char *) (data + (addr - readaddr)), '\0',
	      readlen - (addr - readaddr));
  if (c == NULL)
    err = KERN_INVALID_ADDRESS;
  else
    {
      c++;			/* Include the null.  */
      *len = c - (char *) (data + (addr - readaddr));
      *str = malloc (*len);
      if (*str == NULL)
	err = ENOMEM;
      else
	memcpy (*str, (char *) data + (addr - readaddr), *len);
    }

  munmap ((caddr_t) data, readlen);
  return err;
}

/* Read a vector of addresses (stored as are argv and envp) from task TASK
   found at address ADDR.  Set *VEC to point to newly malloced storage holding
   the addresses. */
static error_t
get_vector (task_t task,
	    vm_address_t addr,
	    vm_address_t **vec)
{
  vm_address_t readaddr;
  vm_size_t readsize;
  vm_address_t scanned;
  error_t err;

  *vec = NULL;
  readaddr = trunc_page (addr);
  readsize = 0;
  scanned = addr;
  do
    {
      vm_address_t data;
      mach_msg_type_number_t readlen = 0;
      vm_address_t *t;

      readsize += vm_page_size;
      err = vm_read (task, readaddr, readsize, &data, &readlen);
      if (err == MACH_SEND_INVALID_DEST)
	err = ESRCH;
      if (err)
	return err;

      /* Scan for a null.  */
      for (t = (vm_address_t *) (data + (scanned - readaddr));
	   t < (vm_address_t *) (data + readlen);
	   ++t)
	if (*t == 0)
	  {
	    ++t;		/* Include the null.  */
	    *vec = malloc ((char *)t - (char *)(data + (addr - readaddr)));
	    if (*vec == NULL)
	      err = ENOMEM;
	    else
	      memcpy (*vec, (char *)(data + (addr - readaddr)),
		     (char *)t - (char *)(data + (addr - readaddr)));
	    break;
	  }

      /* If we didn't find the null terminator, then we will loop
	 to read an additional page.  */
      scanned = readaddr + readlen;
      munmap ((caddr_t) data, readlen);
    } while (!err && *vec == NULL);

  return err;
}

/* Fetch an array of strings at address LOC in task T into
   BUF of size BUFLEN. */
static error_t
get_string_array (task_t t,
		  vm_address_t loc,
		  vm_address_t *buf,
		  mach_msg_type_number_t *buflen)
{
  char *bp;
  vm_address_t *vector, *vp;
  error_t err;
  vm_address_t origbuf = *buf;

  err = get_vector (t, loc, &vector);
  if (err)
    return err;

  bp = (char *) *buf;
  for (vp = vector; *vp; ++vp)
    {
      char *string;
      size_t len;

      err = get_string (t, *vp, &string, &len);
      if (err)
	{
	  free (vector);
	  if (*buf != origbuf)
	    munmap ((caddr_t) *buf, *buflen);
	  return err;
	}

      if (len > (char *) *buf + *buflen - bp)
	{
	  char *newbuf;
	  vm_size_t prev_len = bp - (char *) *buf;
	  vm_size_t newsize = *buflen * 2;

	  if (newsize < prev_len + len)
	    /* Since we will mmap whole pages anyway,
	       notice how much space we really have.  */
	    newsize = round_page (prev_len + len);

	  newbuf = mmap (0, newsize, PROT_READ|PROT_WRITE, MAP_ANON, 0, 0);
	  if (newbuf == MAP_FAILED)
	    {
	      err = errno;
	      free (string);
	      free (vector);
	      if (*buf != origbuf)
		munmap ((caddr_t) *buf, *buflen);
	      return err;
	    }

	  memcpy (newbuf, (char *) *buf, prev_len);
	  bp = newbuf + prev_len;
	  if (*buf != origbuf)
	    munmap ((caddr_t) *buf, *buflen);

	  *buf = (vm_address_t) newbuf;
	  *buflen = newsize;
	}

      memcpy (bp, string, len);
      bp += len;
      free (string);
    }

  free (vector);
  *buflen = bp - (char *) *buf;
  return 0;
}

/* Abandon worker for the getprocargs/getprocenv relays (WHICH
   selects).  Same buffer rule as pidarray (pgrp.c): worker
   starts from buf=NULL/len=0 and owns what the stub allocates;
   the caller's MIG buffer is never touched by the worker, so
   the local get_string_array fallback sees it pristine. */
struct strarray_arg
{
  mach_port_t namespace;
  mach_port_t task;
  pid_t pid_sub;
  data_t buf;
  mach_msg_type_number_t len;
  int which;	/* 0=args, 1=env */
  error_t err;
  int done;
  int refs;
  pthread_cond_t finished;
  pthread_mutex_t lock;
};

static void *
strarray_worker (void *argp)
{
  struct strarray_arg *a = argp;
  error_t err = 0;

  RELAY_RPC (a->namespace, err,
	     (err = relay_task2pid (a->namespace, a->task, &a->pid_sub),
	      err = err ? err
		: ({ error_t e2 = (a->which == 0
		   ? proc_getprocargs (a->namespace, a->pid_sub,
				       &a->buf, &a->len)
		   : proc_getprocenv (a->namespace, a->pid_sub,
				      &a->buf, &a->len));
		      if (e2 == ESRCH)
			{
			  relay_subpid_evict_task (a->task);
			  e2 = proc_task2pid (a->namespace, a->task, &a->pid_sub);
			  if (!e2)
			    {
			      relay_subpid_store (a->namespace, a->task, a->pid_sub);
			      e2 = (a->which == 0
		   ? proc_getprocargs (a->namespace, a->pid_sub,
				       &a->buf, &a->len)
		   : proc_getprocenv (a->namespace, a->pid_sub,
				      &a->buf, &a->len));
			    }
			}
		      e2; })));
  a->err = err;

  abandon_worker_finish (&a->done, &a->refs,
  			 &a->finished, &a->lock);

  if (a->buf)
    vm_deallocate (mach_task_self (), (vm_address_t) a->buf, a->len);
  mach_port_deallocate (mach_task_self (), a->namespace);
  mach_port_deallocate (mach_task_self (), a->task);
  pthread_cond_destroy (&a->finished);
  pthread_mutex_destroy (&a->lock);
  free (a);
  return NULL;
}

/* Bounded first leg (the whole relay; no translate follows).
   Enters with global_lock released, returns with it LOCKED. */
static error_t
relay_strarray (mach_port_t namespace, mach_port_t task, int which,
		data_t *buf_out, mach_msg_type_number_t *len_out)
{
  /* Cooldown circuit breaker: a wedged home proc fails
     fast here instead of one 6s abandon per task. */
  if (relay_cooldown_tripped (namespace))
    {
      pthread_mutex_lock (&global_lock);
      return RELAY_COOLDOWN_ERR;
    }
  struct strarray_arg *a = malloc (sizeof *a);
  struct timespec deadline;
  pthread_t worker;
  int spawned = 0;
  error_t err;

  if (!a)
    {
      pid_t pid_sub = 0;
      data_t buf = NULL;
      mach_msg_type_number_t len = 0;
      RELAY_RPC (namespace, err,
		 (err = relay_task2pid (namespace, task, &pid_sub),
		  err = err ? err
		    : ({ error_t e2 = (which == 0
		       ? proc_getprocargs (namespace, pid_sub, &buf, &len)
		       : proc_getprocenv (namespace, pid_sub, &buf, &len));
			  if (e2 == ESRCH)
			    {
			      relay_subpid_evict_task (task);
			      e2 = proc_task2pid (namespace, task, &pid_sub);
			      if (!e2)
				{
				  relay_subpid_store (namespace, task, pid_sub);
				  e2 = (which == 0
		       ? proc_getprocargs (namespace, pid_sub, &buf, &len)
		       : proc_getprocenv (namespace, pid_sub, &buf, &len));
				}
			    }
			  e2; })));
      if (!err)
	{ *buf_out = buf; *len_out = len; }
      else if (buf)
	vm_deallocate (mach_task_self (), (vm_address_t) buf, len);
      relay_cooldown_resolve_result (namespace, err);
      pthread_mutex_lock (&global_lock);
      return err;
    }

  a->namespace = abandon_take_ref (namespace);
  a->task = abandon_take_ref (task);
  a->pid_sub = 0;
  a->buf = NULL;
  a->len = 0;
  a->which = which;
  a->err = 0;
  a->done = 0;
  a->refs = 1;
  pthread_cond_init (&a->finished, NULL);
  pthread_mutex_init (&a->lock, NULL);

  spawned = abandon_spawn (strarray_worker, a, &worker);

  if (!spawned)
    {
      pid_t pid_sub = 0;
      data_t buf = NULL;
      mach_msg_type_number_t len = 0;
      RELAY_RPC (namespace, err,
		 (err = relay_task2pid (namespace, task, &pid_sub),
		  err = err ? err
		    : ({ error_t e2 = (which == 0
		       ? proc_getprocargs (namespace, pid_sub, &buf, &len)
		       : proc_getprocenv (namespace, pid_sub, &buf, &len));
			  if (e2 == ESRCH)
			    {
			      relay_subpid_evict_task (task);
			      e2 = proc_task2pid (namespace, task, &pid_sub);
			      if (!e2)
				{
				  relay_subpid_store (namespace, task, pid_sub);
				  e2 = (which == 0
		       ? proc_getprocargs (namespace, pid_sub, &buf, &len)
		       : proc_getprocenv (namespace, pid_sub, &buf, &len));
				}
			    }
			  e2; })));
      if (!err)
	{ *buf_out = buf; *len_out = len; }
      else if (buf)
	vm_deallocate (mach_task_self (), (vm_address_t) buf, len);
      mach_port_deallocate (mach_task_self (), a->namespace);
      mach_port_deallocate (mach_task_self (), a->task);
      pthread_cond_destroy (&a->finished);
      pthread_mutex_destroy (&a->lock);
      free (a);
      relay_cooldown_resolve_result (namespace, err);
      pthread_mutex_lock (&global_lock);
      return err;
    }

  clock_gettime (CLOCK_REALTIME, &deadline);
  deadline.tv_sec += RELAY_TIMEOUT_SECS + 1;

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
      *buf_out = a->buf;
      *len_out = a->len;
      a->buf = NULL;
      a->len = 0;
    }
  a->refs = 0;
  pthread_cond_broadcast (&a->finished);
  pthread_mutex_unlock (&a->lock);
  pthread_mutex_lock (&global_lock);
  return err;
}

/* Implement proc_getprocargs as described in <hurd/process.defs>. */
kern_return_t
S_proc_getprocargs (struct proc *callerp,
		    pid_t pid,
		    data_t *buf,
		    mach_msg_type_number_t *buflen)
{
  struct proc *p = pid_find (pid);

  /* No need to check CALLERP here; we don't use it. */

  if (!p)
    return ESRCH;

  if (namespace_is_subprocess (p))
    {
      /* Relay it (abandon-bounded; helper re-acquires lock).  On
	 failure the caller buffer is untouched for the fallback. */
      error_t err;
      data_t relay_buf = NULL;
      mach_msg_type_number_t relay_len = 0;

      pthread_mutex_unlock (&global_lock);
      err = relay_strarray (p->p_task_namespace, p->p_task, 0,
			    &relay_buf, &relay_len);
      if (! err)
	{
	  *buf = relay_buf;
	  *buflen = relay_len;
	  return 0;
	}
      if (relay_buf)
	vm_deallocate (mach_task_self (), (vm_address_t) relay_buf, relay_len);

      /* Fallback record revalidated under the re-acquired
         global_lock (see the task2proc fallback: the exit
         path may have freed it during the relay). */
      p = pid_find (pid);
      if (!p)
	return ESRCH;
    }

  return get_string_array (p->p_task, p->p_argv, (vm_address_t *) buf, buflen);
}

/* Implement proc_getprocenv as described in <hurd/process.defs>. */
kern_return_t
S_proc_getprocenv (struct proc *callerp,
		   pid_t pid,
		   data_t *buf,
		   mach_msg_type_number_t *buflen)
{
  struct proc *p = pid_find (pid);

  /* No need to check CALLERP here; we don't use it. */

  if (!p)
    return ESRCH;

  if (namespace_is_subprocess (p))
    {
      /* Relay it (abandon-bounded; helper re-acquires lock).  On
	 failure the caller buffer is untouched for the fallback. */
      error_t err;
      data_t relay_buf = NULL;
      mach_msg_type_number_t relay_len = 0;

      pthread_mutex_unlock (&global_lock);
      err = relay_strarray (p->p_task_namespace, p->p_task, 1,
			    &relay_buf, &relay_len);
      if (! err)
	{
	  *buf = relay_buf;
	  *buflen = relay_len;
	  return 0;
	}
      if (relay_buf)
	vm_deallocate (mach_task_self (), (vm_address_t) relay_buf, relay_len);

      /* Fallback record revalidated under the re-acquired
         global_lock (see the task2proc fallback: the exit
         path may have freed it during the relay). */
      p = pid_find (pid);
      if (!p)
	return ESRCH;
    }

  return get_string_array (p->p_task, p->p_envp, (vm_address_t *)buf, buflen);
}

/* Handy abbreviation for all the various thread details.  */
#define PI_FETCH_THREAD_DETAILS  \
  (PI_FETCH_THREAD_SCHED | PI_FETCH_THREAD_BASIC | PI_FETCH_THREAD_WAITS)

/* Abandon worker for the getprocinfo relay: pid2task fixups stay
   inside the bracket.  Worker owns scratch buffers (NULL/0 start)
   and the four fixup rights; waiter adopts them (zeroing its
   pointers) or abandons for worker cleanup. */
struct procinfo_arg
{
  mach_port_t namespace;
  mach_port_t task;
  pid_t pid_sub;
  int flags;
  int *piarray;
  mach_msg_type_number_t piarraylen;
  data_t waits;
  mach_msg_type_number_t waits_len;
  task_t t_ppid, t_pgrp, t_session, t_logincollection;
  error_t err;
  int done;
  int refs;
  pthread_cond_t finished;
  pthread_mutex_t lock;
};

static void *
procinfo_worker (void *argp)
{
  struct procinfo_arg *a = argp;
  error_t err = 0;
  struct procinfo *pi = NULL;

  /* The pid2task fixups stay inside the bracket: each is a relay
     RPC to the same namespace and could wedge the same way.  A
     cached subpid rejected with ESRCH means the entry is stale
     (pid recycle under us): evict and retry the miss path once. */
  RELAY_RPC (a->namespace, err,
	     (err = relay_task2pid (a->namespace, a->task, &a->pid_sub),
	      err = err ? err
		: ({ error_t e2 = proc_getprocinfo (a->namespace, a->pid_sub, &a->flags,
				    &a->piarray, &a->piarraylen,
				    &a->waits, &a->waits_len);
		      if (e2 == ESRCH)
			{
			  relay_subpid_evict_task (a->task);
			  e2 = proc_task2pid (a->namespace, a->task, &a->pid_sub);
			  if (!e2)
			    {
			      relay_subpid_store (a->namespace, a->task, a->pid_sub);
			      e2 = proc_getprocinfo (a->namespace, a->pid_sub, &a->flags,
				    &a->piarray, &a->piarraylen,
				    &a->waits, &a->waits_len);
			    }
			}
		      e2; }),
	      !err && a->piarray
		&& a->piarraylen * sizeof (int) >= sizeof *pi
		? (pi = (struct procinfo *) a->piarray,
		   pi->ppid != a->pid_sub
		     ? proc_pid2task (a->namespace, pi->ppid, &a->t_ppid)
		     : 0,
		   proc_pid2task (a->namespace, pi->pgrp, &a->t_pgrp),
		   proc_pid2task (a->namespace, pi->session, &a->t_session),
		   proc_pid2task (a->namespace, pi->logincollection,
				  &a->t_logincollection))
		: 0));
  a->err = err;

  abandon_worker_finish (&a->done, &a->refs,
  			 &a->finished, &a->lock);

  if (MACH_PORT_VALID (a->t_ppid))
    mach_port_deallocate (mach_task_self (), a->t_ppid);
  if (MACH_PORT_VALID (a->t_pgrp))
    mach_port_deallocate (mach_task_self (), a->t_pgrp);
  if (MACH_PORT_VALID (a->t_session))
    mach_port_deallocate (mach_task_self (), a->t_session);
  if (MACH_PORT_VALID (a->t_logincollection))
    mach_port_deallocate (mach_task_self (), a->t_logincollection);
  if (a->piarray)
    munmap ((void *) a->piarray, a->piarraylen * sizeof (int));
  if (a->waits)
    munmap ((void *) a->waits, a->waits_len);
  mach_port_deallocate (mach_task_self (), a->namespace);
  mach_port_deallocate (mach_task_self (), a->task);
  pthread_cond_destroy (&a->finished);
  pthread_mutex_destroy (&a->lock);
  free (a);
  return NULL;
}

/* Bounded relay.  Enters with global_lock released, returns with
   it LOCKED on every path.  On success *out owns piarray/waits
   and the four task rights (caller fixups/deallocates them, zero
   MACH_PORT_NULL for un-fetched).  *flags_io carries flags both
   ways (worker copy adopted).  On failure nothing is adopted. */
static error_t
relay_procinfo (mach_port_t namespace, mach_port_t task, int *flags_io,
		int **piarray_out, mach_msg_type_number_t *piarraylen_out,
		data_t *waits_out, mach_msg_type_number_t *waits_len_out,
		task_t *t_ppid_out, task_t *t_pgrp_out,
		task_t *t_session_out, task_t *t_logincollection_out)
{
  /* Cooldown circuit breaker: a wedged home proc fails
     fast here instead of one 6s abandon per task. */
  if (relay_cooldown_tripped (namespace))
    {
      pthread_mutex_lock (&global_lock);
      return RELAY_COOLDOWN_ERR;
    }
  struct procinfo_arg *a = malloc (sizeof *a);
  struct timespec deadline;
  pthread_t worker;
  int spawned = 0;
  error_t err;

  if (!a)
    {
      pid_t pid_sub = 0;
      int *pia = NULL;
      mach_msg_type_number_t pian = 0;
      data_t w = NULL;
      mach_msg_type_number_t wl = 0;
      task_t tpp = MACH_PORT_NULL, tpg = MACH_PORT_NULL;
      task_t tps = MACH_PORT_NULL, tlc = MACH_PORT_NULL;
      struct procinfo *pi = NULL;
      RELAY_RPC (namespace, err,
		 (err = relay_task2pid (namespace, task, &pid_sub),
		  err = err ? err
		    : ({ error_t e2 = proc_getprocinfo (namespace, pid_sub, flags_io,
					&pia, &pian, &w, &wl);
			  if (e2 == ESRCH)
			    {
			      relay_subpid_evict_task (task);
			      e2 = proc_task2pid (namespace, task, &pid_sub);
			      if (!e2)
				{
				  relay_subpid_store (namespace, task, pid_sub);
				  e2 = proc_getprocinfo (namespace, pid_sub, flags_io,
					&pia, &pian, &w, &wl);
				}
			    }
			  e2; }),
		  !err && pia && pian * sizeof (int) >= sizeof *pi
		    ? (pi = (struct procinfo *) pia,
		       pi->ppid != pid_sub
			 ? proc_pid2task (namespace, pi->ppid, &tpp) : 0,
		       proc_pid2task (namespace, pi->pgrp, &tpg),
		       proc_pid2task (namespace, pi->session, &tps),
		       proc_pid2task (namespace, pi->logincollection, &tlc))
		    : 0));
      if (!err)
	{
	  *piarray_out = pia; *piarraylen_out = pian;
	  *waits_out = w; *waits_len_out = wl;
	  *t_ppid_out = tpp; *t_pgrp_out = tpg;
	  *t_session_out = tps; *t_logincollection_out = tlc;
	}
      else
	{
	  if (MACH_PORT_VALID (tpp)) mach_port_deallocate (mach_task_self (), tpp);
	  if (MACH_PORT_VALID (tpg)) mach_port_deallocate (mach_task_self (), tpg);
	  if (MACH_PORT_VALID (tps)) mach_port_deallocate (mach_task_self (), tps);
	  if (MACH_PORT_VALID (tlc)) mach_port_deallocate (mach_task_self (), tlc);
	  if (pia) munmap ((void *) pia, pian * sizeof (int));
	  if (w) munmap ((void *) w, wl);
	}
      relay_cooldown_resolve_result (namespace, err);
      pthread_mutex_lock (&global_lock);
      return err;
    }

  a->namespace = abandon_take_ref (namespace);
  a->task = abandon_take_ref (task);
  a->pid_sub = 0;
  a->flags = *flags_io;
  a->piarray = NULL;
  a->piarraylen = 0;
  a->waits = NULL;
  a->waits_len = 0;
  a->t_ppid = a->t_pgrp = a->t_session = a->t_logincollection
    = MACH_PORT_NULL;
  a->err = 0;
  a->done = 0;
  a->refs = 1;
  pthread_cond_init (&a->finished, NULL);
  pthread_mutex_init (&a->lock, NULL);

  spawned = abandon_spawn (procinfo_worker, a, &worker);

  if (!spawned)
    {
      pid_t pid_sub = 0;
      int *pia = NULL;
      mach_msg_type_number_t pian = 0;
      data_t w = NULL;
      mach_msg_type_number_t wl = 0;
      task_t tpp = MACH_PORT_NULL, tpg = MACH_PORT_NULL;
      task_t tps = MACH_PORT_NULL, tlc = MACH_PORT_NULL;
      struct procinfo *pi = NULL;
      RELAY_RPC (namespace, err,
		 (err = relay_task2pid (namespace, task, &pid_sub),
		  err = err ? err
		    : ({ error_t e2 = proc_getprocinfo (namespace, pid_sub, &a->flags,
					&pia, &pian, &w, &wl);
			  if (e2 == ESRCH)
			    {
			      relay_subpid_evict_task (task);
			      e2 = proc_task2pid (namespace, task, &pid_sub);
			      if (!e2)
				{
				  relay_subpid_store (namespace, task, pid_sub);
				  e2 = proc_getprocinfo (namespace, pid_sub, &a->flags,
					&pia, &pian, &w, &wl);
				}
			    }
			  e2; }),
		  !err && pia && pian * sizeof (int) >= sizeof *pi
		    ? (pi = (struct procinfo *) pia,
		       pi->ppid != pid_sub
			 ? proc_pid2task (namespace, pi->ppid, &tpp) : 0,
		       proc_pid2task (namespace, pi->pgrp, &tpg),
		       proc_pid2task (namespace, pi->session, &tps),
		       proc_pid2task (namespace, pi->logincollection, &tlc))
		    : 0));
      if (!err)
	{
	  *flags_io = a->flags;
	  *piarray_out = pia; *piarraylen_out = pian;
	  *waits_out = w; *waits_len_out = wl;
	  *t_ppid_out = tpp; *t_pgrp_out = tpg;
	  *t_session_out = tps; *t_logincollection_out = tlc;
	}
      else
	{
	  if (MACH_PORT_VALID (tpp)) mach_port_deallocate (mach_task_self (), tpp);
	  if (MACH_PORT_VALID (tpg)) mach_port_deallocate (mach_task_self (), tpg);
	  if (MACH_PORT_VALID (tps)) mach_port_deallocate (mach_task_self (), tps);
	  if (MACH_PORT_VALID (tlc)) mach_port_deallocate (mach_task_self (), tlc);
	  if (pia) munmap ((void *) pia, pian * sizeof (int));
	  if (w) munmap ((void *) w, wl);
	}
      mach_port_deallocate (mach_task_self (), a->namespace);
      mach_port_deallocate (mach_task_self (), a->task);
      pthread_cond_destroy (&a->finished);
      pthread_mutex_destroy (&a->lock);
      free (a);
      pthread_mutex_lock (&global_lock);
      return err;
    }

  clock_gettime (CLOCK_REALTIME, &deadline);
  deadline.tv_sec += RELAY_TIMEOUT_SECS + 1;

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
      *flags_io = a->flags;
      *piarray_out = a->piarray;
      *piarraylen_out = a->piarraylen;
      *waits_out = a->waits;
      *waits_len_out = a->waits_len;
      *t_ppid_out = a->t_ppid;
      *t_pgrp_out = a->t_pgrp;
      *t_session_out = a->t_session;
      *t_logincollection_out = a->t_logincollection;
      a->piarray = NULL; a->piarraylen = 0;
      a->waits = NULL; a->waits_len = 0;
      a->t_ppid = a->t_pgrp = a->t_session = a->t_logincollection
	= MACH_PORT_NULL;
    }
  a->refs = 0;
  pthread_cond_broadcast (&a->finished);
  pthread_mutex_unlock (&a->lock);
  pthread_mutex_lock (&global_lock);
  return err;
}

/* Implement proc_getprocinfo as described in <hurd/process.defs>. */
kern_return_t
S_proc_getprocinfo (struct proc *callerp,
		    pid_t pid,
		    int *flags,
		    int **piarray,
		    mach_msg_type_number_t *piarraylen,
		    data_t *waits, mach_msg_type_number_t *waits_len)
{
  struct proc *p = pid_find (pid);
  struct procinfo *pi;
  mach_msg_type_number_t nthreads;
  thread_t *thds;
  error_t err = 0;
  size_t structsize;
  int i;
  int pi_alloced = 0, waits_alloced = 0;
  /* The amount of WAITS we've filled in so far.  */
  mach_msg_type_number_t waits_used = 0;
  mach_msg_type_number_t tkcount, thcount;
  struct proc *tp;
  task_t task;			/* P's task port.  */
  mach_port_t msgport;		/* P's msgport, or MACH_PORT_NULL if none.  */
  int owned;

  /* No need to check CALLERP here; we don't use it. */

  if (!p)
    return ESRCH;

  if (namespace_is_subprocess (p))
    {
      /* Relay it (abandon-bounded; helper re-acquires lock).
	 Fixups below are unchanged: they consume the adopted
	 task rights under global_lock exactly as before. */
      error_t err;
      task_t t_ppid = MACH_PORT_NULL;
      task_t t_pgrp = MACH_PORT_NULL;
      task_t t_session = MACH_PORT_NULL;
      task_t t_logincollection = MACH_PORT_NULL;
      int *relay_pia = NULL;
      mach_msg_type_number_t relay_pian = 0;
      data_t relay_waits = NULL;
      mach_msg_type_number_t relay_waits_len = 0;

      /* Release global lock while talking to the other proc server.  */
      pthread_mutex_unlock (&global_lock);

      err = relay_procinfo (p->p_task_namespace, p->p_task, flags,
			    &relay_pia, &relay_pian,
			    &relay_waits, &relay_waits_len,
			    &t_ppid, &t_pgrp, &t_session, &t_logincollection);
      if (! err)
	{
	  *piarray = relay_pia;
	  *piarraylen = relay_pian;
	  *waits = relay_waits;
	  *waits_len = relay_waits_len;
	}

      if (! err && *piarray && *piarraylen * sizeof (int) >= sizeof *pi)
	{
	  /* Fixup the PIDs to refer to this Hurd's processes.  */
	  pi = (struct procinfo *) *piarray;

	  /* Global lock is already held (helper re-acquired it);
	     the hash lookups below run under it as before. */

	  if (MACH_PORT_VALID (t_ppid))
	    {
	      struct proc *q = task_find (t_ppid);
	      pi->ppid = q ? q->p_pid : (pid_t) -1;
	      mach_port_deallocate (mach_task_self (), t_ppid);
	    }
	  else
	    {
	      /* Either the pid2task lookup failed, or this process is
		 a root of a process hierarchy in the Subhurd.  Either
		 way, we attach it to the creator of the task
		 namespace.  */
	      pi->ppid = namespace_find_root (p)->p_pid;
	    }
	  if (MACH_PORT_VALID (t_pgrp))
	    {
	      struct proc *q = task_find (t_pgrp);
	      pi->pgrp = q ? q->p_pid : (pid_t) -1;
	      mach_port_deallocate (mach_task_self (), t_pgrp);
	    }
	  if (MACH_PORT_VALID (t_session))
	    {
	      struct proc *q = task_find (t_session);
	      pi->session = q ? q->p_pid : (pid_t) -1;
	      mach_port_deallocate (mach_task_self (), t_session);
	    }
	  if (MACH_PORT_VALID (t_logincollection))
	    {
	      struct proc *q = task_find (t_logincollection);
	      pi->logincollection = q ? q->p_pid : (pid_t) -1;
	      mach_port_deallocate (mach_task_self (), t_logincollection);
	    }

	  return 0;
	}

      /* Relay failed or returned short info: drop any task rights
	 the fixups fetched, or they leak on every failed relay. */
      if (MACH_PORT_VALID (t_ppid))
	mach_port_deallocate (mach_task_self (), t_ppid);
      if (MACH_PORT_VALID (t_pgrp))
	mach_port_deallocate (mach_task_self (), t_pgrp);
      if (MACH_PORT_VALID (t_session))
	mach_port_deallocate (mach_task_self (), t_session);
      if (MACH_PORT_VALID (t_logincollection))
	mach_port_deallocate (mach_task_self (), t_logincollection);
      /* A successful getprocinfo that returned unusable info leaves
	 an allocated piarray and waits buffers the fallback path must
	 not inherit: the local path below reuses them. */
      if (! err && *piarray)
	{
	  munmap ((void *) *piarray, *piarraylen * sizeof (int));
	  *piarray = NULL;
	  *piarraylen = 0;
	}
      if (! err && *waits && *waits_len)
	{
	  munmap ((void *) *waits, *waits_len);
	  *waits = NULL;
	  *waits_len = 0;
	}

      /* Fallback record revalidated under the re-acquired
         global_lock (see the task2proc fallback: the exit
         path may have freed it during the relay). */
      p = pid_find (pid);
      if (!p)
	return ESRCH;
    }

  task = p->p_task;

  check_msgport_death (p);
  msgport = p->p_msgport;

  if (*flags & PI_FETCH_THREAD_DETAILS)
    *flags |= PI_FETCH_THREADS;

  if (*flags & PI_FETCH_THREADS)
    {
      err = task_threads (p->p_task, &thds, &nthreads);
      if (err == MACH_SEND_INVALID_DEST)
	err = ESRCH;
      if (err)
	return err;
    }
  else
    nthreads = 0;

  structsize = sizeof (struct procinfo);
  if (*flags & PI_FETCH_THREAD_DETAILS)
    structsize += nthreads * sizeof (pi->threadinfos[0]);

  if (structsize / sizeof (int) > *piarraylen)
    {
      *piarray = mmap (0, structsize, PROT_READ|PROT_WRITE, MAP_ANON, 0, 0);
      if (*piarray == MAP_FAILED)
	{
	  err = errno;
	  if (*flags & PI_FETCH_THREADS)
	    {
	      for (i = 0; i < nthreads; i++)
		mach_port_deallocate (mach_task_self (), thds[i]);
	      munmap (thds, nthreads * sizeof (thread_t));
	    }
	  return err;
	}
      pi_alloced = 1;
    }
  *piarraylen = structsize / sizeof (int);
  pi = (struct procinfo *) *piarray;

  owned = p->p_id && p->p_id->i_nuids;

  pi->state =
    ((p->p_stopped ? PI_STOPPED : 0)
     | (p->p_exec ? PI_EXECED : 0)
     | (p->p_waiting ? PI_WAITING : 0)
     | (!p->p_pgrp->pg_orphcnt ? PI_ORPHAN : 0)
     | (p->p_msgport == MACH_PORT_NULL ? PI_NOMSG : 0)
     | (p->p_pgrp->pg_session->s_sid == p->p_pid ? PI_SESSLD : 0)
     | (owned ? 0 : PI_NOTOWNED)
     | (!p->p_parentset ? PI_NOPARENT : 0)
     | (p->p_traced ? PI_TRACED : 0)
     | (p->p_msgportwait ? PI_GETMSG : 0)
     | (p->p_loginleader ? PI_LOGINLD : 0));
  pi->owner = owned ? p->p_id->i_uids[0] : 0;
  pi->ppid = p->p_parent->p_pid;
  pi->pgrp = p->p_pgrp->pg_pgid;
  pi->session = p->p_pgrp->pg_session->s_sid;
  for (tp = p; !tp->p_loginleader; tp = tp->p_parent)
    assert_backtrace (tp);
  pi->logincollection = tp->p_pid;
  if (p->p_dead || p->p_stopped)
    {
      pi->exitstatus = p->p_status;
      pi->sigcode = p->p_sigcode;
    }
  else
    pi->exitstatus = pi->sigcode = 0;

  pi->nthreads = nthreads;

  /* Release GLOBAL_LOCK around time consuming bits, and more importatantly,
     potential calls to P's msgport, which can block.  */
  pthread_mutex_unlock (&global_lock);

  if (*flags & PI_FETCH_TASKINFO)
    {
      tkcount = TASK_BASIC_INFO_COUNT;
      err = task_info (task, TASK_BASIC_INFO,
		       (task_info_t) &pi->taskinfo, &tkcount);
      if (err == MACH_SEND_INVALID_DEST)
	err = ESRCH;
#ifdef TASK_SCHED_TIMESHARE_INFO
      if (!err)
	{
	  tkcount = TASK_SCHED_TIMESHARE_INFO_COUNT;
	  err = task_info (task, TASK_SCHED_TIMESHARE_INFO,
			   (int *)&pi->timeshare_base_info, &tkcount);
	  if (err == KERN_INVALID_POLICY)
	    {
	      pi->timeshare_base_info.base_priority = -1;
	      err = 0;
	    }
	}
#endif
    }
  if (*flags & PI_FETCH_TASKEVENTS)
    {
      tkcount = TASK_EVENTS_INFO_COUNT;
      err = task_info (task, TASK_EVENTS_INFO,
		       (task_info_t) &pi->taskevents, &tkcount);
      if (err == MACH_SEND_INVALID_DEST)
	err = ESRCH;
      if (err)
	{
	  /* Something screwy, give up on this bit of info.  */
	  *flags &= ~PI_FETCH_TASKEVENTS;
	  err = 0;
	}
    }

  for (i = 0; i < nthreads; i++)
    {
      if (*flags & PI_FETCH_THREAD_DETAILS)
	pi->threadinfos[i].died = 0;
      if (*flags & PI_FETCH_THREAD_BASIC)
	{
	  thcount = THREAD_BASIC_INFO_COUNT;
	  err = thread_info (thds[i], THREAD_BASIC_INFO,
			     (thread_info_t) &pi->threadinfos[i].pis_bi,
			     &thcount);
	  if (err == MACH_SEND_INVALID_DEST)
	    {
	      pi->threadinfos[i].died = 1;
	      err = 0;
	      continue;
	    }
	  else if (err)
	    /* Something screwy, give up on this bit of info.  */
	    {
	      *flags &= ~PI_FETCH_THREAD_BASIC;
	      err = 0;
	    }
	}

      if (*flags & PI_FETCH_THREAD_SCHED)
	{
	  thcount = THREAD_SCHED_INFO_COUNT;
	  err = thread_info (thds[i], THREAD_SCHED_INFO,
			     (thread_info_t) &pi->threadinfos[i].pis_si,
			     &thcount);

#ifdef HAVE_STRUCT_THREAD_SCHED_INFO_LAST_PROCESSOR
	  if (err == 0)
	    /* If the structure read doesn't include last_processor field, assume
	       CPU 0.  */
	    if (thcount < 8)
	      pi->threadinfos[i].pis_si.last_processor = 0;
#endif

	  if (err == MACH_SEND_INVALID_DEST)
	    {
	      pi->threadinfos[i].died = 1;
	      err = 0;
	      continue;
	    }
	  if (err)
	    /* Something screwy, give up on this bit of info.  */
	    {
	      *flags &= ~PI_FETCH_THREAD_SCHED;
	      err = 0;
	    }

	}

      /* Note that there are thread wait entries only for those threads
         not marked dead.  */

      if (*flags & PI_FETCH_THREAD_WAITS)
	{
	  /* See what thread I is waiting on.  */
	  if (msgport == MACH_PORT_NULL)
	    *flags &= ~PI_FETCH_THREAD_WAITS; /* Can't return much... */
	  else
	    {
	      string_t desc;
	      size_t desc_len;

	      if (msg_report_wait (msgport, thds[i],
				   desc, &pi->threadinfos[i].rpc_block))
		desc[0] = '\0'; /* Don't know.  */

	      /* See how long DESC is, being sure not to barf if it's
		 unterminated (string_t's are fixed length).  */
	      desc_len = strnlen (desc, sizeof desc);

	      if (waits_used + desc_len + 1 > *waits_len)
		/* Not enough room in WAITS, we must allocate more.  */
		{
		  char *new_waits = 0;
		  mach_msg_type_number_t new_len =
		    round_page (waits_used + desc_len + 1);

		  new_waits = mmap (0, new_len, PROT_READ|PROT_WRITE,
				    MAP_ANON, 0, 0);
		  err = (new_waits == MAP_FAILED) ? errno : 0;
		  if (err)
		    /* Just don't return any more waits information.  */
		    *flags &= ~PI_FETCH_THREAD_WAITS;
		  else
		    {
		      if (waits_used > 0)
			memcpy (new_waits, *waits, waits_used);
		      if (*waits_len > 0 && waits_alloced)
			munmap (*waits, *waits_len);
		      *waits = new_waits;
		      *waits_len = new_len;
		      waits_alloced = 1;
		    }
		}

	      if (waits_used + desc_len + 1 <= *waits_len)
		/* Append DESC to WAITS.  */
		{
		  memcpy (*waits + waits_used, desc, desc_len);
		  waits_used += desc_len;
		  (*waits)[waits_used++] = '\0';
		}
	    }
	}

      mach_port_deallocate (mach_task_self (), thds[i]);
    }

  if (*flags & PI_FETCH_THREADS)
    munmap (thds, nthreads * sizeof (thread_t));
  if (err && pi_alloced)
    munmap (*piarray, structsize);
  if (err && waits_alloced)
    munmap (*waits, *waits_len);
  else
    *waits_len = waits_used;

  /* Reacquire GLOBAL_LOCK to make the central locking code happy.  */
  pthread_mutex_lock (&global_lock);

  return err;
}

/* Implement proc_make_login_coll as described in <hurd/process.defs>. */
kern_return_t
S_proc_make_login_coll (struct proc *p)
{
  if (!p)
    return EOPNOTSUPP;
  p->p_loginleader = 1;
  return 0;
}

/* Abandon workers for the login relays (getloginid mirrors
   getsid's first leg in pgrp.c; getloginpids mirrors pidarray).
   Same protocol and buffer rules as the earlier workers. */
struct loginid_arg
{
  mach_port_t namespace;
  mach_port_t task;
  pid_t pid_sub;
  pid_t leader_sub;
  error_t err;
  int done;
  int refs;
  pthread_cond_t finished;
  pthread_mutex_t lock;
};

static void *
loginid_worker (void *argp)
{
  struct loginid_arg *a = argp;
  error_t err = 0;

  RELAY_RPC (a->namespace, err,
	     (err = relay_task2pid (a->namespace, a->task, &a->pid_sub),
	      err = err ? err
		: RELAY_CHAIN_RETRY (a->namespace, a->task, a->pid_sub, err,
				     proc_getloginid (a->namespace, a->pid_sub, &a->leader_sub))));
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

struct loginpids_arg
{
  mach_port_t namespace;
  mach_port_t task;
  pid_t pid_sub;
  pid_t *arr;
  mach_msg_type_number_t n;
  error_t err;
  int done;
  int refs;
  pthread_cond_t finished;
  pthread_mutex_t lock;
};

static void *
loginpids_worker (void *argp)
{
  struct loginpids_arg *a = argp;
  error_t err = 0;

  RELAY_RPC (a->namespace, err,
	     (err = relay_task2pid (a->namespace, a->task, &a->pid_sub),
	      err = err ? err
		: RELAY_CHAIN_RETRY (a->namespace, a->task, a->pid_sub, err,
				     proc_getloginpids (a->namespace, a->pid_sub,
				     &a->arr, &a->n))));
  a->err = err;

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

/* Bounded first legs.  Both enter unlocked, return LOCKED. */
static error_t
relay_loginid_firstleg (mach_port_t namespace, mach_port_t task,
			pid_t *leader_out,
			const struct timespec *shared_deadline)
{
  /* Cooldown circuit breaker: a wedged home proc fails
     fast here instead of one 6s abandon per task. */
  if (relay_cooldown_tripped (namespace))
    {
      pthread_mutex_lock (&global_lock);
      return RELAY_COOLDOWN_ERR;
    }
  struct loginid_arg *a = malloc (sizeof *a);
  struct timespec deadline;
  pthread_t worker;
  int spawned = 0;
  error_t err;

  if (!a)
    {
      pid_t pid_sub = 0, leader_sub = 0;
      RELAY_RPC (namespace, err,
		 (err = relay_task2pid (namespace, task, &pid_sub),
		  err = err ? err : RELAY_CHAIN_RETRY (namespace, task, pid_sub, err,
						       proc_getloginid (namespace, pid_sub, &leader_sub))));
      if (!err)
	*leader_out = leader_sub;
      relay_cooldown_resolve_result (namespace, err);
      pthread_mutex_lock (&global_lock);
      return err;
    }
  a->namespace = abandon_take_ref (namespace);
  a->task = abandon_take_ref (task);
  a->pid_sub = 0;
  a->leader_sub = 0;
  a->err = 0;
  a->done = 0;
  a->refs = 1;
  pthread_cond_init (&a->finished, NULL);
  pthread_mutex_init (&a->lock, NULL);
  spawned = abandon_spawn (loginid_worker, a, &worker);
  if (!spawned)
    {
      pid_t pid_sub = 0, leader_sub = 0;
      RELAY_RPC (namespace, err,
		 (err = relay_task2pid (namespace, task, &pid_sub),
		  err = err ? err : RELAY_CHAIN_RETRY (namespace, task, pid_sub, err,
						       proc_getloginid (namespace, pid_sub, &leader_sub))));
      if (!err)
	*leader_out = leader_sub;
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
    *leader_out = a->leader_sub;
  a->refs = 0;
  pthread_cond_broadcast (&a->finished);
  pthread_mutex_unlock (&a->lock);
  pthread_mutex_lock (&global_lock);
  return err;
}

static error_t
relay_loginpids_firstleg (mach_port_t namespace, mach_port_t task,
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
  struct loginpids_arg *a = malloc (sizeof *a);
  struct timespec deadline;
  pthread_t worker;
  int spawned = 0;
  error_t err;

  if (!a)
    {
      pid_t pid_sub = 0;
      pid_t *arr = NULL;
      mach_msg_type_number_t n = 0;
      RELAY_RPC (namespace, err,
		 (err = relay_task2pid (namespace, task, &pid_sub),
		  err = err ? err : RELAY_CHAIN_RETRY (namespace, task, pid_sub, err,
						       proc_getloginpids (namespace, pid_sub, &arr, &n))));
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
  a->err = 0;
  a->done = 0;
  a->refs = 1;
  pthread_cond_init (&a->finished, NULL);
  pthread_mutex_init (&a->lock, NULL);
  spawned = abandon_spawn (loginpids_worker, a, &worker);
  if (!spawned)
    {
      pid_t pid_sub = 0;
      pid_t *arr = NULL;
      mach_msg_type_number_t n = 0;
      RELAY_RPC (namespace, err,
		 (err = relay_task2pid (namespace, task, &pid_sub),
		  err = err ? err : RELAY_CHAIN_RETRY (namespace, task, pid_sub, err,
						       proc_getloginpids (namespace, pid_sub, &arr, &n))));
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

/* Implement proc_getloginid as described in <hurd/process.defs>. */
kern_return_t
S_proc_getloginid (struct proc *callerp,
		   pid_t pid,
		   pid_t *leader)
{
  struct proc *proc = pid_find (pid);
  struct proc *p = proc;

  /* No need to check CALLERP here; we don't use it. */

  if (!proc)
    return ESRCH;

  if (namespace_is_subprocess (p))
    {
      /* Relay it (abandon-bounded first leg; helper re-acquires). */
      error_t err;
      pid_t leader_sub;
      struct timespec chain_deadline;
      relay_deadline_init (&chain_deadline);

      pthread_mutex_unlock (&global_lock);
      err = relay_loginid_firstleg (p->p_task_namespace, p->p_task,
				    &leader_sub, &chain_deadline);
      if (! err)
	{
	  pthread_mutex_unlock (&global_lock);
	  err = namespace_translate_pids (p->p_task_namespace,
					  &leader_sub, 1, &chain_deadline);
	  if (! err)
	    {
	      *leader = leader_sub;
	      return 0;
	    }
	}

      /* Fallback record revalidated under the re-acquired
         global_lock (see the task2proc fallback: the exit
         path may have freed it during the relay). */
      proc = pid_find (pid);
      if (!proc)
	return ESRCH;
    }

  for (p = proc; !p->p_loginleader; p = p->p_parent)
    assert_backtrace (p);

  *leader = p->p_pid;
  return 0;
}

/* Implement proc_getloginpids as described in <hurd/process.defs>. */
kern_return_t
S_proc_getloginpids (struct proc *callerp,
		     pid_t id,
		     pid_t **pids,
		     mach_msg_type_number_t *npids)
{
  error_t err = 0;
  struct proc *l = pid_find (id);
  struct proc *p;
  struct proc **tail, **new, **parray;
  int parraysize;
  int i;

  /* No need to check CALLERP here; we don't use it. */

  if (!l)
    return ESRCH;

  if (namespace_is_subprocess (l))
    {
      /* Relay it (abandon-bounded first leg; helper re-acquires). */
      error_t err;
      pid_t *relay_arr = NULL;
      mach_msg_type_number_t relay_n = 0;

      struct timespec chain_deadline;
      relay_deadline_init (&chain_deadline);
      pthread_mutex_unlock (&global_lock);
      err = relay_loginpids_firstleg (l->p_task_namespace, l->p_task,
				      &relay_arr, &relay_n, &chain_deadline);
      if (! err)
	{
	  pthread_mutex_unlock (&global_lock);
	  err = namespace_translate_pids (l->p_task_namespace,
					  relay_arr, relay_n, &chain_deadline);
	}
      if (! err)
	{
	  *pids = relay_arr;
	  *npids = relay_n;
	  return 0;
	}
      if (relay_arr)
	vm_deallocate (mach_task_self (), (vm_address_t) relay_arr,
		       relay_n * sizeof (pid_t));

      /* Fallback record revalidated under the re-acquired
         global_lock (see the task2proc fallback: the exit
         path may have freed it during the relay). */
      l = pid_find (id);
    }

  if (!l || !l->p_loginleader)
    return ESRCH;

  /* Simple breadth first search of the children of L. */
  parraysize = 50;
  parray = malloc (sizeof (struct proc *) * parraysize);
  if (! parray)
    return ENOMEM;

  parray[0] = l;
  for (tail = parray, new = &parray[1]; tail != new; tail++)
    {
      for (p = (*tail)->p_ochild; p; p = p->p_sib)
	if (!p->p_loginleader)
	  {
	    /* Add P to the list at NEW */
	    if (new - parray > parraysize)
	      {
		struct proc **newparray;
		ptrdiff_t tail_offset = tail - parray;
		ptrdiff_t new_offset = new - parray;
		newparray = realloc (parray, ((parraysize *= 2)
					      * sizeof (struct proc *)));
		if (! newparray)
		  {
		    free (parray);
		    return ENOMEM;
		  }

		tail = newparray + tail_offset;
		new = newparray + new_offset;
		parray = newparray;
	      }
	    *new++ = p;
	  }
    }

  if (*npids < new - parray)
    {
      *pids = mmap (0, (new - parray) * sizeof (pid_t), PROT_READ|PROT_WRITE,
		    MAP_ANON, 0, 0);
      if (*pids == MAP_FAILED)
        err = errno;
    }

  if (! err)
    {
      *npids = new - parray;
      for (i = 0; i < *npids; i++)
        (*pids)[i] = parray[i]->p_pid;
    }

  free (parray);
  return err;
}

/* Implement proc_setlogin as described in <hurd/process.defs>. */
kern_return_t
S_proc_setlogin (struct proc *p,
	         const_string_t login)
{
  struct login *l;

  if (!p)
    return EOPNOTSUPP;

  if (!check_uid (p, 0))
    return EPERM;

  l = malloc (sizeof (struct login) + strlen (login) + 1);
  if (! l)
    return ENOMEM;

  l->l_refcnt = 1;
  strcpy (l->l_name, login);
  if (!--p->p_login->l_refcnt)
    free (p->p_login);
  p->p_login = l;
  return 0;
}

/* Implement proc_getlogin as described in <hurd/process.defs>. */
kern_return_t
S_proc_getlogin (struct proc *p,
	         string_t login)
{
  if (!p)
    return EOPNOTSUPP;
  strcpy (login, p->p_login->l_name);
  return 0;
}

/* Implement proc_get_tty as described in <hurd/process.defs>. */
kern_return_t
S_proc_get_tty (struct proc *p, pid_t pid,
		mach_port_t *tty, mach_msg_type_name_t *tty_type)
{
  return EOPNOTSUPP;		/* XXX */
}

/* Implement proc_getnports as described in <hurd/process.defs>. */
kern_return_t
S_proc_getnports (struct proc *callerp,
		    pid_t pid,
		    mach_msg_type_number_t *nports)
{
  struct proc *p = pid_find (pid);
  mach_port_array_t names;
  mach_msg_type_number_t ncount;
  mach_port_type_array_t types;
  mach_msg_type_number_t tcount;
  error_t err = 0;

  /* No need to check CALLERP here; we don't use it. */

  if (!p)
    return ESRCH;

  err = mach_port_names (p->p_task, &names, &ncount, &types, &tcount);
  if (err == KERN_INVALID_TASK)
    err = ESRCH;

  if (!err) {
    *nports = ncount;

    munmap (names, ncount * sizeof (mach_port_t));
    munmap (types, tcount * sizeof (mach_port_type_t));
  }

  return err;
}

/* Implement proc_set_path as described in <hurd/process.defs>. */
kern_return_t
S_proc_set_exe (struct proc *p,
	        const_string_t path)
{
  char *copy;

  if (!p)
    return EOPNOTSUPP;

  copy = strdup(path);
  if (! copy)
    return ENOMEM;

  free(p->exe);
  p->exe = copy;
  return 0;
}

/* Implement proc_get_path as described in <hurd/process.defs>. */
kern_return_t
S_proc_get_exe (struct proc *callerp,
		pid_t pid,
		string_t path)
{
  struct proc *p = pid_find (pid);

  /* No need to check CALLERP here; we don't use it. */

  if (!p)
    return ESRCH;

  if (p->exe)
    snprintf (path, 1024 /* XXX */, "%s", p->exe);
  else
    path[0] = 0;
  return 0;
}

kern_return_t
S_proc_getchildren_rusage (struct proc *p, struct rusage *ru)
{
  if (!p)
    return EOPNOTSUPP;
  *ru = p->p_child_rusage;
  return 0;
}

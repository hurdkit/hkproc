/* Process management
   Copyright (C) 1992,93,94,95,96,99,2000,01,02,13,14,21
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
#include <mach/task_notify.h>
#include <sys/types.h>
#include <sys/mman.h>
#include <errno.h>
#include <hurd/hurd_types.h>
#include <stdlib.h>
#include <string.h>
#include <mach/notify.h>
#include <sys/wait.h>
#include <mach/mig_errors.h>
#include <sys/resource.h>
#include <hurd/auth.h>
#include <assert-backtrace.h>
#include <error.h>
#include <pids.h>

#include "proc.h"
#include "process_S.h"
#include "mutated_ourmsg_U.h"
#include "proc_exc_S.h"
#include "proc_exc_U.h"
#include "task_notify_S.h"
#include <hurd/signal.h>

extern mach_msg_return_t
mach_msg_receive (mach_msg_header_t *msg);

/* Create a new id structure with the given genuine uids. */
static inline struct ids *
make_ids (const uid_t *eff_uids, size_t n_eff_uids,
          const uid_t *avail_uids, size_t n_avail_uids)
{
  struct ids *i;

  i = malloc (sizeof (struct ids) + sizeof (uid_t) * (n_eff_uids + n_avail_uids));
  if (! i)
    return NULL;

  i->i_nuids = n_eff_uids + n_avail_uids;
  i->i_refcnt = 1;

  memcpy (&i->i_uids[0], eff_uids, sizeof (uid_t) * n_eff_uids);
  memcpy (&i->i_uids[n_eff_uids], avail_uids, sizeof (uid_t) * n_avail_uids);
  return i;
}

static inline void
ids_ref (struct ids *i)
{
  i->i_refcnt ++;
}

/* Free an id structure. */
static inline void
ids_rele (struct ids *i)
{
  i->i_refcnt --;
  if (i->i_refcnt == 0)
    free (i);
}

/* Tell if process P has uid UID, or has root.  */
int
check_uid (struct proc *p, uid_t uid)
{
  int i;
  for (i = 0; i < p->p_id->i_nuids; i++)
    if (p->p_id->i_uids[i] == uid || p->p_id->i_uids[i] == 0)
      return 1;
  return 0;
}

/* Implement proc_reathenticate as described in <hurd/process.defs>. */
kern_return_t
S_proc_reauthenticate (struct proc *p, mach_port_t rendport)
{
  error_t err;
  mach_port_t new_proc_port, prev;
  mach_msg_header_t msg;
  struct ids *new_ids;
  uid_t gubuf[50], aubuf[50], ggbuf[50], agbuf[50];
  uid_t *gen_uids, *aux_uids, *gen_gids, *aux_gids;
  mach_msg_type_number_t ngen_uids, naux_uids, ngen_gids, naux_gids;

  if (!p)
    return EOPNOTSUPP;

  gen_uids = gubuf;
  aux_uids = aubuf;
  gen_gids = ggbuf;
  aux_gids = agbuf;

  ngen_uids = sizeof (gubuf) / sizeof (uid_t);
  naux_uids = sizeof (aubuf) / sizeof (uid_t);
  ngen_gids = sizeof (ggbuf) / sizeof (uid_t);
  naux_gids = sizeof (agbuf) / sizeof (uid_t);

  new_proc_port = mach_reply_port ();
  /* Ask to be told if the new port dies.  We receive the notification
     on the same port, and as it's not a proc_reauthenticate_complete ()
     call, consider it an error.  */
  err = mach_port_request_notification (mach_task_self (), new_proc_port,
                                        MACH_NOTIFY_NO_SENDERS, 1,
                                        new_proc_port,
                                        MACH_MSG_TYPE_MAKE_SEND_ONCE,
                                        &prev);
  assert_perror_backtrace (err);
  assert_backtrace (prev == MACH_PORT_NULL);

  /* Release the global lock while blocking on the auth server and client.  */
  pthread_mutex_unlock (&global_lock);

  do
    err = auth_server_authenticate (authserver,
                                    rendport, MACH_MSG_TYPE_COPY_SEND,
                                    new_proc_port, MACH_MSG_TYPE_MAKE_SEND,
                                    &gen_uids, &ngen_uids,
                                    &aux_uids, &naux_uids,
                                    &gen_gids, &ngen_gids,
                                    &aux_gids, &naux_gids);
  while (err == EINTR);

  /* Wait for a proc_reauthenticate_complete () call
     on the new port before proceeding.  */
  if (!err)
    {
      msg.msgh_size = sizeof (mach_msg_header_t);
      msg.msgh_local_port = new_proc_port;
      err = mach_msg_receive (&msg);
    }

  pthread_mutex_lock (&global_lock);

  if (err)
    goto out;

  /* Check if what we have received was indeed a
     proc_reauthenticate_complete () call.  */
  if (msg.msgh_id != 24064)
    err = EINVAL;
  mach_msg_destroy (&msg);
  if (err)
    goto out;

  if (p->p_dead)
    {
      /* The process died while we had the lock released.
         Its p_id field is no longer valid and we shouldn't touch it.  */
      err = EAGAIN;
      goto out;
    }

  new_ids = make_ids (gen_uids, ngen_uids, aux_uids, naux_uids);
  if (!new_ids)
    {
      err = errno;
      goto out;
    }

  /* From here on, nothing can go wrong.  */

  mach_port_deallocate (mach_task_self (), rendport);

  ids_rele (p->p_id);
  p->p_id = new_ids;

  ports_reallocate_from_external (p, new_proc_port);

 out:
  if (gen_uids != gubuf)
    munmap (gen_uids, ngen_uids * sizeof (uid_t));
  if (aux_uids != aubuf)
    munmap (aux_uids, naux_uids * sizeof (uid_t));
  if (gen_gids != ggbuf)
    munmap (gen_gids, ngen_gids * sizeof (uid_t));
  if (aux_gids != agbuf)
    munmap (aux_gids, naux_gids * sizeof (uid_t));

  if (err)
    mach_port_mod_refs (mach_task_self (), new_proc_port,
                        MACH_PORT_RIGHT_RECEIVE, -1);
  return err;
}

/* Implement proc_child as described in <hurd/process.defs>. */
kern_return_t
S_proc_child (struct proc *parentp,
	      task_t childt)
{
  struct proc *childp;

  if (!parentp)
    return EOPNOTSUPP;

  /* task_find rejects zombies; allow a pending dead child
     through so its deferred alert reaches the true parent. */
  childp = task_find (childt);
  if (!childp)
    {
      childp = task_find_allow_zombie (childt);
      if (!childp || !childp->p_alert_pending)
	return ESRCH;
    }

  if (childp->p_parentset)
    return EBUSY;

  /* Report EBUSY instead of aborting if already linked elsewhere:
     a concurrent proc_child may already have linked this child
     (direct callers in startup/libdiskfs/glibc fork race the
     new-task relay), and proc is an essential server that must
     not die on that race.  Checked before any mutation so the
     child is left exactly as found.  Callers hold global_lock,
     so parent cannot change between here and the relink below.  */
  if (childp->p_parent != init_proc)
    return EBUSY;

  int allocate_exe = 0;
  if (!childp->exe && parentp->exe)
    {
      childp->exe = strdup (parentp->exe);
      if (!childp->exe)
	return errno;

      allocate_exe = 1;
    }

  if (MACH_PORT_VALID (parentp->p_task_namespace))
    {
      error_t err = mach_port_mod_refs (mach_task_self (),
					parentp->p_task_namespace,
					MACH_PORT_RIGHT_SEND, +1);
      if (err)
	{
	  if (allocate_exe)
	    {
	      free (childp->exe);
	      childp->exe = NULL;
	    }

	  return err;
	}

      childp->p_task_namespace = parentp->p_task_namespace;
    }

  mach_port_deallocate (mach_task_self (), childt);

  /* Process identification.
     Leave p_task and p_pid alone; all the rest comes from the
     new parent. */

  if (!--childp->p_login->l_refcnt)
    free (childp->p_login);
  childp->p_login = parentp->p_login;
  childp->p_login->l_refcnt++;

  ids_rele (childp->p_id);
  ids_ref (parentp->p_id);
  childp->p_id = parentp->p_id;

  /* Process hierarchy.  Remove from our current location
     and place us under our new parent.  (Parent==init_proc was
     verified before any mutation above; see entry check.)  */

  if (childp->p_sib)
    childp->p_sib->p_prevsib = childp->p_prevsib;
  *childp->p_prevsib = childp->p_sib;

  childp->p_parent = parentp;
  childp->p_sib = parentp->p_ochild;
  childp->p_prevsib = &parentp->p_ochild;
  if (parentp->p_ochild)
    parentp->p_ochild->p_prevsib = &childp->p_sib;
  parentp->p_ochild = childp;

  /* Process group structure. */
  if (childp->p_pgrp != parentp->p_pgrp)
    {
      leave_pgrp (childp);
      childp->p_pgrp = parentp->p_pgrp;
      join_pgrp (childp);
      /* Not necessary to call newids ourself because join_pgrp does
	 it for us. */
    }
  else if (childp->p_msgport != MACH_PORT_NULL)
    nowait_msg_proc_newids (childp->p_msgport, childp->p_task,
			    childp->p_parent->p_pid, childp->p_pgrp->pg_pgid,
			    !childp->p_pgrp->pg_orphcnt);
  childp->p_parentset = 1;

  /* Deliver any alert deferred while parked under init. */
  alert_parent_if_pending (childp);

  /* If these are not set in the child, it was probably fork(2)ed.  If
     so, it inherits the values of its parent.  */
  if (! childp->start_code && ! childp->end_code)
    {
      childp->start_code = parentp->start_code;
      childp->end_code = parentp->end_code;
    }

  return 0;
}

/* Implement proc_reassign as described in <hurd/process.defs>. */
kern_return_t
S_proc_reassign (struct proc *p,
		 task_t newt)
{
  struct proc *stubp;

  if (!p)
    return EOPNOTSUPP;

  stubp = task_find (newt);
  if (!stubp)
    return ESRCH;

  if (stubp == p)
    return EINVAL;

  mach_port_deallocate (mach_task_self (), newt);

  remove_proc_from_hash (p);

  task_terminate (p->p_task);
  mach_port_deallocate (mach_task_self (), p->p_task);
  p->p_task = stubp->p_task;

  /* For security, we need to use the request port from STUBP */
  ports_transfer_right (p, stubp);

  /* Enqueued messages might refer to the old task port, so
     destroy them. */
  if (p->p_msgport != MACH_PORT_NULL)
    {
      mach_port_deallocate (mach_task_self (), p->p_msgport);
      p->p_msgport = MACH_PORT_NULL;
      p->p_deadmsg = 1;
    }

  /* These two are image dependent. */
  p->p_argv = stubp->p_argv;
  p->p_envp = stubp->p_envp;

  /* Destroy stubp */
  stubp->p_task = MACH_PORT_NULL;/* block deallocation */
  process_has_exited (stubp);
  stubp->p_waited = 1;		/* fake out complete_exit */
  complete_exit (stubp);

  add_proc_to_hash (p);

  return 0;
}

/* Implement proc_reauthenticate_reassign
   as described in <hurd/process.defs>.  */
kern_return_t
S_proc_reauthenticate_reassign (struct proc *p,
                                mach_port_t rendezvous,
                                task_t new_task)
{
  error_t err;
  mach_port_t new_proc_port, prev;
  mach_msg_header_t msg;
  struct proc *stubp;
  struct ids *new_ids;
  uid_t gubuf[50], aubuf[50], ggbuf[50], agbuf[50];
  uid_t *gen_uids, *aux_uids, *gen_gids, *aux_gids;
  mach_msg_type_number_t ngen_uids, naux_uids, ngen_gids, naux_gids;

  if (!p)
    return EOPNOTSUPP;

  if (!MACH_PORT_VALID (rendezvous))
    return EINVAL;

  stubp = task_find (new_task);
  if (!stubp)
    return ESRCH;
  if (stubp == p)
    return EINVAL;
  ports_port_ref (stubp);

  gen_uids = gubuf;
  aux_uids = aubuf;
  gen_gids = ggbuf;
  aux_gids = agbuf;

  ngen_uids = sizeof (gubuf) / sizeof (uid_t);
  naux_uids = sizeof (aubuf) / sizeof (uid_t);
  ngen_gids = sizeof (ggbuf) / sizeof (uid_t);
  naux_gids = sizeof (agbuf) / sizeof (uid_t);

  new_proc_port = mach_reply_port ();
  /* Ask to be told if the new port dies.  We receive the notification
     on the same port, and as it's not a proc_reauthenticate_complete ()
     call, consider it an error.  */
  err = mach_port_request_notification (mach_task_self (), new_proc_port,
                                        MACH_NOTIFY_NO_SENDERS, 1,
                                        new_proc_port,
                                        MACH_MSG_TYPE_MAKE_SEND_ONCE,
                                        &prev);
  assert_perror_backtrace (err);
  assert_backtrace (prev == MACH_PORT_NULL);

  /* Communicate with the auth server before doing
     *any changes* to these two processes.  */

  /* Release the lock while talking to the auth server.  */
  pthread_mutex_unlock (&global_lock);

  do
    err = auth_server_authenticate (authserver,
                                    rendezvous,
                                    MACH_MSG_TYPE_COPY_SEND,
                                    new_proc_port,
                                    MACH_MSG_TYPE_MAKE_SEND,
                                    &gen_uids, &ngen_uids,
                                    &aux_uids, &naux_uids,
                                    &gen_gids, &ngen_gids,
                                    &aux_gids, &naux_gids);
  while (err == EINTR);

  /* Wait for a proc_reauthenticate_complete () call
     on the new port before proceeding.  */
  if (!err)
    {
      msg.msgh_size = sizeof (mach_msg_header_t);
      msg.msgh_local_port = new_proc_port;
      err = mach_msg_receive (&msg);
    }

  pthread_mutex_lock (&global_lock);

  if (err)
    goto out;

  /* Check if what we have received was indeed a
     proc_reauthenticate_complete () call.  */
  if (msg.msgh_id != 24064)
    err = EINVAL;
  mach_msg_destroy (&msg);
  if (err)
    goto out;

  /* If any task has died, or the process referring to the new task
     has itself been reassigned in the meantime, abort.  */
  if (p->p_dead || stubp->p_dead || stubp->p_task != new_task)
    {
      err = EAGAIN;
      goto out;
    }

  /* Copy in the new ids.  */
  new_ids = make_ids (gen_uids, ngen_uids, aux_uids, naux_uids);
  if (!new_ids)
    {
      err = errno;
      goto out;
    }
  ids_rele (p->p_id);
  p->p_id = new_ids;

  /* From here on, nothing can go wrong.  */

  mach_port_deallocate (mach_task_self (), new_task);
  mach_port_deallocate (mach_task_self (), rendezvous);

  remove_proc_from_hash (p);

  task_terminate (p->p_task);
  mach_port_deallocate (mach_task_self (), p->p_task);

  p->p_task = stubp->p_task;
  stubp->p_task = MACH_PORT_NULL;
  ports_destroy_right (stubp);
  ports_reallocate_from_external (p, new_proc_port);

  if (MACH_PORT_VALID (p->p_msgport))
    {
      mach_port_deallocate (mach_task_self (), p->p_msgport);
      p->p_msgport = MACH_PORT_NULL;
      p->p_deadmsg = 1;
    }

  /* These two are image dependent.  */
  p->p_argv = stubp->p_argv;
  p->p_envp = stubp->p_envp;

  /* Destroy stubp.  */
  process_has_exited (stubp);
  stubp->p_waited = 1; /* fake out complete_exit */
  complete_exit (stubp);

  add_proc_to_hash (p);
  err = 0;

 out:
  if (gen_uids != gubuf)
    munmap (gen_uids, ngen_uids * sizeof (uid_t));
  if (aux_uids != aubuf)
    munmap (aux_uids, naux_uids * sizeof (uid_t));
  if (gen_gids != ggbuf)
    munmap (gen_gids, ngen_gids * sizeof (uid_t));
  if (aux_gids != agbuf)
    munmap (aux_gids, naux_gids * sizeof (uid_t));

  if (err)
    mach_port_mod_refs (mach_task_self (), new_proc_port,
                        MACH_PORT_RIGHT_RECEIVE, -1);

  ports_port_deref (stubp);

  return err;
}

kern_return_t
S_proc_setowner (struct proc *p,
                 uid_t owner,
                 int clear)
{
  /* No longer does anything, kept for compatibility.  */
  return EOPNOTSUPP;
}

kern_return_t
S_proc_reauthenticate_complete (struct proc *p)
{
  /* Regular calls of this routine always fail.  */
  return EOPNOTSUPP;
}

/* Implement proc_getpids as described in <hurd/process.defs>. */
kern_return_t
S_proc_getpids (struct proc *p,
		pid_t *pid,
		pid_t *ppid,
		int *orphaned)
{
  if (!p)
    return EOPNOTSUPP;
  *pid = p->p_pid;
  *ppid = p->p_parent->p_pid;
  *orphaned = !p->p_pgrp->pg_orphcnt;
  return 0;
}

/* Implement proc_set_arg_locations as described in <hurd/process.defs>. */
kern_return_t
S_proc_set_arg_locations (struct proc *p,
			  vm_address_t argv,
			  vm_address_t envp)
{
  if (!p)
    return EOPNOTSUPP;
  p->p_argv = argv;
  p->p_envp = envp;
  return 0;
}

/* Implement proc_get_arg_locations as described in <hurd/process.defs>. */
kern_return_t
S_proc_get_arg_locations (struct proc *p,
			  vm_address_t *argv,
			  vm_address_t *envp)
{
  *argv = p->p_argv;
  *envp = p->p_envp;
  return 0;
}

/* Implement proc_set_entry as described in <hurd/process.defs>. */
kern_return_t
S_proc_set_entry (struct proc *p, vm_address_t entry)
{
  if (!p)
    return EOPNOTSUPP;
  p->p_entry = entry;
  return 0;
}

/* Implement proc_get_entry as described in <hurd/process.defs>. */
kern_return_t
S_proc_get_entry (struct proc *p, vm_address_t *entry)
{
  *entry = p->p_entry;
  return 0;
}

/* Implement proc_dostop as described in <hurd/process.defs>. */
kern_return_t
S_proc_dostop (struct proc *p,
	       thread_t contthread)
{
  thread_t threadbuf[2], *threads = threadbuf;
  mach_msg_type_number_t nthreads = sizeof (threadbuf) / sizeof (thread_t);
  int i;
  error_t err;

  if (!p)
    return EOPNOTSUPP;

  err = task_suspend (p->p_task);
  if (err)
    return err;
  err = task_threads (p->p_task, &threads, &nthreads);
  if (err)
    {
      task_resume (p->p_task);
      return err;
    }
  /* We can not compare the thread ports with CONTTHREAD, as CONTTHREAD
     might be a proxy port (for example in rpctrace).  For this reason
     we suspend all threads and then resume  CONTTHREAD.  */
  for (i = 0; i < nthreads; i++)
    {
      if (threads[i] != contthread)
	thread_suspend (threads[i]);
      mach_port_deallocate (mach_task_self (), threads[i]);
    }
  if (threads != threadbuf)
    munmap (threads, nthreads * sizeof (thread_t));
  err = task_resume (p->p_task);
  if (err)
    return err;

  mach_port_deallocate (mach_task_self (), contthread);
  return 0;
}

/* Clean state of E before it is deallocated */
void
exc_clean (void *arg)
{
  struct exc *e = arg;
  mach_port_deallocate (mach_task_self (), e->forwardport);
}

/* Implement proc_handle_exceptions as described in <hurd/process.defs>. */
kern_return_t
S_proc_handle_exceptions (struct proc *p,
			  mach_port_t msgport,
			  mach_port_t forwardport,
			  int flavor,
			  thread_state_t new_state,
			  mach_msg_type_number_t statecnt)
{
  struct exc *e;
  error_t err;

  /* No need to check P here; we don't use it. */

  err = ports_import_port (exc_class, proc_bucket, msgport,
			   (sizeof (struct exc)
			    + (statecnt * sizeof (natural_t))), &e);
  if (err)
    return err;

  e->forwardport = forwardport;
  e->flavor = flavor;
  e->statecnt = statecnt;
  memcpy (e->thread_state, new_state, statecnt * sizeof (natural_t));
  ports_port_deref (e);
  return 0;
}

/* Called on exception ports provided to proc_handle_exceptions.  Do
   the thread_set_state requested by proc_handle_exceptions and then
   send an exception_raise message as requested. */
kern_return_t
S_proc_exception_raise (struct exc *e,
			mach_port_t reply,
			mach_msg_type_name_t reply_type,
			mach_port_t thread,
			mach_port_t task,
			integer_t exception,
			integer_t code,
			long_integer_t subcode)
{
  error_t err;
  struct proc *p;
  if (!e || e->pi.bucket != proc_bucket || e->pi.class != exc_class)
    return EOPNOTSUPP;

  p = task_find (task);
  if (! p)
    {
      /* Bogus RPC.  */
      return EINVAL;
    }

  /* Try to forward the message.  */
  err = proc_exception_raise (e->forwardport,
			      reply, reply_type, MACH_SEND_NOTIFY,
			      thread, task, exception, code, subcode);

  switch (err)
    {
      struct hurd_signal_detail hsd;
      int signo;

    case 0:
      /* We have successfully forwarded the exception message.  Now reset
	 the faulting thread's state to run its recovery code, which should
	 dequeue that message.  */
      err = thread_set_state (thread, e->flavor, e->thread_state, e->statecnt);
      if (err)
	return err;
      mach_port_deallocate (mach_task_self (), thread);
      mach_port_deallocate (mach_task_self (), task);
      return MIG_NO_REPLY;

    default:
      /* Some unexpected error in forwarding the message.  */
      /* FALLTHROUGH */

    case MACH_SEND_NOTIFY_IN_PROGRESS:
      /* The port's queue is full; this means the thread didn't receive
	 the exception message we forwarded last time it faulted.
	 Declare that signal thread hopeless and the task crashed.  */

      /* Translate the exception code into a signal number
	 and mark the process as having died that way.  */
      hsd.exc = exception;
      hsd.exc_code = code;
      hsd.exc_subcode = subcode;
      _hurd_exception2signal (&hsd, &signo);
      p->p_exiting = 1;
      p->p_status = W_EXITCODE (0, signo);
      p->p_sigcode = hsd.code;

      /* Nuke the task; we will get a notification message and report that
	 it died with SIGNO.  */
      task_terminate (task);

      /* In the MACH_SEND_NOTIFY_IN_PROGRESS case, the kernel did a
	 pseudo-receive of the RPC request message that may have added user
	 refs to these send rights.  But we have lost track because the MiG
	 stub did not save the message buffer that was modified by the
	 pseudo-receive.

	 Fortunately, we can be sure that we don't need the THREAD send
	 right for anything since this task is now dead; there would be a
	 potential race here with another exception_raise message arriving
	 with the same thread, but we expect that this won't happen since
	 the thread will still be waiting for our reply.  XXX We have no
	 secure knowledge that this is really from the kernel, so a
	 malicious user could confuse us and induce a race where we clobber
	 another port put on the THREAD name after the destroy; also, a
	 user just doing thread_set_state et al could arrange that we get a
	 second legitimate exception_raise for the same thread and have the
	 first race mentioned above!

	 There are all manner of race problems if we destroy the TASK
	 right.  Fortunately, since we've terminated the task we know that
	 we will shortly be getting a dead-name notifiction and that will
	 call mach_port_destroy in TASK when it is safe to do so.  */

      mach_port_destroy (mach_task_self (), thread);

      return MIG_NO_REPLY;
    }

}

/* This function is used as callback in S_proc_getallpids.  */
static void
count_up (struct proc *p, void *counter)
{
  ++*(int *)counter;
}

/* This function is used as callback in S_proc_getallpids.  */
static void
store_pid (struct proc *p, void *loc)
{
  *(*(pid_t **)loc)++ = p->p_pid;
}

/* Implement proc_getallpids as described in <hurd/process.defs>. */
kern_return_t
S_proc_getallpids (struct proc *p,
		   pid_t **pids,
		   mach_msg_type_number_t *pidslen)
{
  int nprocs;
  pid_t *loc;

  /* No need to check P here; we don't use it. */

  add_tasks (0);

  nprocs = 0;
  prociterate (count_up, &nprocs);

  if (nprocs > *pidslen)
    {
      *pids = mmap (0, nprocs * sizeof (pid_t), PROT_READ|PROT_WRITE,
		    MAP_ANON, 0, 0);
      if (*pids == MAP_FAILED)
        return ENOMEM;
    }

  loc = *pids;
  prociterate (store_pid, &loc);

  *pidslen = nprocs;
  return 0;
}

/* Create a process for TASK, which is not otherwise known to us.
   The PID/parentage/job-control fields are not yet filled in,
   and the proc is not entered into any hash table.  */
struct proc *
allocate_proc (task_t task)
{
  error_t err;
  struct proc *p;

  /* Pid 0 is us; pid 1 is init.  We handle those here specially;
     all other processes inherit from init here (though proc_child
     will move them to their actual parent usually).  */

  err = ports_create_port (proc_class, proc_bucket, sizeof (struct proc), &p);
  if (err)
    {
      errno = err;
      return NULL;
    }

  memset (&p->p_pi + 1, 0, sizeof *p - sizeof p->p_pi);
  p->p_task = task;
  p->p_task_namespace = MACH_PORT_NULL;
  p->p_msgport = MACH_PORT_NULL;

  pthread_cond_init (&p->p_wakeup, NULL);

  return p;
}

/* Allocate and initialize the proc structure for init (PID 1),
   the original parent of all other procs.  */
struct proc *
create_init_proc (void)
{
  static const uid_t zero;
  struct proc *p;
  const char *rootsname = "root";

  p = allocate_proc (MACH_PORT_NULL);
  assert_backtrace (p);

  p->p_pid = HURD_PID_INIT;

  p->p_parent = p;
  p->p_sib = 0;
  p->p_prevsib = &p->p_ochild;
  p->p_ochild = p;
  p->p_parentset = 1;

  p->p_deadmsg = 1;		/* Force initial "re-"fetch of msgport.  */

  p->p_important = 1;

  p->p_id = make_ids (&zero, 1, &zero, 0);
  assert_backtrace (p->p_id);

  p->p_loginleader = 1;
  p->p_login = malloc (sizeof (struct login) + strlen (rootsname) + 1);
  assert_backtrace (p->p_login);

  p->p_login->l_refcnt = 1;
  strcpy (p->p_login->l_name, rootsname);

  boot_setsid (p);

  return p;
}

/* Request a dead-name notification for P's task port.  */

void
proc_death_notify (struct proc *p)
{
  error_t err;

  err = ports_request_dead_name_notification (p, p->p_task, NULL);
  assert_perror_backtrace (err);
}

/* Complete a new process that has been allocated but not entirely initialized.
   This gets called for every process except init_proc (PID 1).  */
void
complete_proc (struct proc *p, pid_t pid)
{
  /* Because these have a reference count of one before starting,
     they can never be freed, so we're safe. */
  static struct login *nulllogin;
  static struct ids nullids = { i_refcnt : 1, i_nuids : 0};
  const char nullsname [] = "<none>";

  if (!nulllogin)
    {
      nulllogin = malloc (sizeof (struct login) + sizeof (nullsname) + 1);
      assert_backtrace (nulllogin);
      nulllogin->l_refcnt = 1;
      strcpy (nulllogin->l_name, nullsname);
    }

  p->p_pid = pid;

  if (pid == HURD_PID_STARTUP)
    {
      /* Equip HURD_PID_STARTUP with the same credentials as
         HURD_PID_INIT.  */
      static const uid_t zero;
      p->p_id = make_ids (&zero, 1, &zero, 0);
      assert_backtrace (p->p_id);
    }
  else
    {
      ids_ref (&nullids);
      p->p_id = &nullids;
    }

  p->p_login = nulllogin;
  p->p_login->l_refcnt++;

  /* Our parent is init for now.  */
  p->p_parent = init_proc;

  p->p_sib = init_proc->p_ochild;
  p->p_prevsib = &init_proc->p_ochild;
  if (p->p_sib)
    p->p_sib->p_prevsib = &p->p_sib;
  init_proc->p_ochild = p;
  p->p_loginleader = 0;
  p->p_ochild = 0;
  p->p_parentset = 0;

  p->p_pgrp = init_proc->p_pgrp;

  /* At this point, we do not know the task of the startup process,
     defer registering death notifications and adding it to the hash
     tables.  */
  if (pid != HURD_PID_STARTUP)
    add_proc_to_hash (p);
  join_pgrp (p);
  if (pid != HURD_PID_STARTUP)
    proc_death_notify (p);
}


/* Create a process for TASK, which is not otherwise known to us
   and initialize it in the usual ways.  */
static struct proc *
new_proc (task_t task)
{
  struct proc *p;

  p = allocate_proc (task);
  if (p)
    complete_proc (p, genpid ());
  return p;
}



/* Task namespace support.  */

/* Check if a given process is part of a task namespace but is not the
   root.  The root is managed by us, while all other tasks are managed
   by the root itself.  */
int
namespace_is_subprocess (struct proc *p)
{
  return (p
          && MACH_PORT_VALID (p->p_task_namespace)
          && p->p_parent
          && MACH_PORT_VALID (p->p_parent->p_task_namespace));
}

/* Translate PIDs valid in NAMESPACE into PIDs valid in our own
   process space.

   Conditions: global_lock is unlocked before calling, and is locked
   afterwards.  */
/* Worker for namespace_translate_pids: pid2task batch on a
   detached thread.  All buffers live in the heap arg (caller's
   pids may be a dying stack variable at abandon) with its own
   +1 on the namespace.  Past the shared ABANDON_MAX_WORKERS cap
   the caller runs inline instead of leaking another thread. */

/* --- abandon-worker pool (see proc.h) --- */

struct relay_job;
typedef void *(*relay_worker_fn) (void *);

struct relay_job
{
  relay_worker_fn fn;
  void *arg;
  struct relay_job *next;
  int completed;
  int detached;
  struct relay_job *reap_next;
};

static pthread_mutex_t relay_pool_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t relay_pool_cond = PTHREAD_COND_INITIALIZER;
static struct relay_job *relay_pool_queue_head;
static struct relay_job *relay_pool_queue_tail;
static struct relay_job *relay_pool_done_head;
static int relay_pool_threads;
static int relay_pool_spawn_failures;
static int relay_pool_live;

static void *
relay_pool_thread (void *unused)
{
  (void) unused;
  for (;;)
    {
      struct relay_job *j;
      void *(*fn) (void *);
      void *arg;
      /* Wait for a queued job. */
      pthread_mutex_lock (&relay_pool_lock);
      while (!relay_pool_queue_head)
	pthread_cond_wait (&relay_pool_cond, &relay_pool_lock);
      j = relay_pool_queue_head;
      relay_pool_queue_head = j->next;
      if (!relay_pool_queue_head)
	relay_pool_queue_tail = NULL;
      fn = j->fn;
      arg = j->arg;
      pthread_mutex_unlock (&relay_pool_lock);
      fn (arg);
      pthread_mutex_lock (&relay_pool_lock);
      j->completed = 1;
      relay_pool_live--;
      j->reap_next = relay_pool_done_head;
      relay_pool_done_head = j;
      pthread_mutex_unlock (&relay_pool_lock);
    }
  return NULL;
}

/* Submit a job to the pool, growing it if needed.  Returns false
   when the pool is at cap, the job allocation failed, or no
   thread could be created and none exists... the caller then
   runs inline (existing fallback).  relay_pool_live (submitted
   minus completed, under relay_pool_lock) is the sole cap count;
   the pool thread decrements it when a worker returns, before
   the job is reaped (freed) by relay_cleanup_pending. */
bool
relay_pool_submit (void *(*fn) (void *), void *arg)
{
  struct relay_job *j;
  bool queued = false;

  /* Opportunistic reap: completed wrappers are normally freed by
     the watchdog tick, but bounding their accumulation must not
     depend on that thread (it can fail to spawn).  One lock +
     list walk per submit; empty when idle. */
  relay_cleanup_pending ();

  /* Cap check first (under the pool lock): past the cap the
     caller runs inline, exactly as the old per-job spawn did.
     Checking before malloc/allocation avoids consuming the
     queue slot for a job that will be refused.  The count is
     pool_live (submitted minus completed), decremented by the
     pool thread when a worker returns. */
  pthread_mutex_lock (&relay_pool_lock);
  if (relay_pool_live >= ABANDON_MAX_WORKERS)
    {
      pthread_mutex_unlock (&relay_pool_lock);
      return false;
    }
  pthread_mutex_unlock (&relay_pool_lock);

  j = malloc (sizeof *j);
  if (!j)
    return false;
  j->fn = fn;
  j->arg = arg;
  j->completed = 0;
  j->detached = 0;
  j->reap_next = NULL;

  pthread_mutex_lock (&relay_pool_lock);
  /* Re-check under the lock (a concurrent submit may have taken
     the last slot while we allocated). */
  if (relay_pool_live >= ABANDON_MAX_WORKERS)
    {
      pthread_mutex_unlock (&relay_pool_lock);
      free (j);
      return false;
    }
  if (relay_pool_queue_tail)
    {
      relay_pool_queue_tail->next = j;
      relay_pool_queue_tail = j;
    }
  else
    {
      relay_pool_queue_head = relay_pool_queue_tail = j;
    }
  j->next = NULL;
  /* Grow if no idle thread is obviously waiting... we count
     threads vs live jobs: if every thread is busy (live ==
     threads) and we are below cap, spawn one more.  A fresh
     thread will drain the queue. */
  if (relay_pool_live >= relay_pool_threads
      && relay_pool_threads < ABANDON_MAX_WORKERS)
    {
      pthread_t th;
      if (pthread_create (&th, NULL, relay_pool_thread, NULL) == 0)
	{
	  pthread_detach (th);
	  relay_pool_threads++;
	  queued = true;
	}
      else
	{
	  unsigned long n = ++relay_pool_spawn_failures;
	  if (n == 1 || n % 100 == 0)
	    error (0, 0, "proc: relay pool spawn failed (%lu)", n);
	}
    }
  else
    queued = true;
  if (!queued && relay_pool_threads == 0)
    {
      /* No thread can ever run this job: unlink, free, tell the
	 caller to run inline (existing fallback) rather than
	 waiting out the abandon deadline for a worker that does
	 not exist.  Unlink by predecessor walk so a queued tail
	 job with predecessors cannot orphan the chain. */
      struct relay_job **link = &relay_pool_queue_head;
      while (*link && *link != j)
	link = &(*link)->next;
      if (*link == j)
	{
	  *link = j->next;
	  if (relay_pool_queue_tail == j)
	    {
	      relay_pool_queue_tail = NULL;
	      for (struct relay_job *q = relay_pool_queue_head; q; q = q->next)
		if (!q->next)
		  relay_pool_queue_tail = q;
	    }
	}
      pthread_mutex_unlock (&relay_pool_lock);
      free (j);
      return false;
    }
  /* Spawn failed but threads exist: an idle/busy thread will
     drain the queue; report true so the caller waits (bounded by
     its abandon deadline) rather than running a wedged RPC
     inline on the caller thread. */
  relay_pool_live++;
  pthread_cond_signal (&relay_pool_cond);
  pthread_mutex_unlock (&relay_pool_lock);
  return true;
}

/* Reap completed jobs (free).  Pool growth lives only in submit:
   a cleanup-time spawn would grow threads nobody asked for. */
void
relay_cleanup_pending (void)
{
  struct relay_job *j;

  pthread_mutex_lock (&relay_pool_lock);
  while ((j = relay_pool_done_head) != NULL)
    {
      relay_pool_done_head = j->reap_next;
      pthread_mutex_unlock (&relay_pool_lock);
      free (j);
      pthread_mutex_lock (&relay_pool_lock);
    }
  pthread_mutex_unlock (&relay_pool_lock);
}

/* --- abandon driver (see proc.h) --- */

void
relay_waiter_init (struct relay_waiter *w)
{
  w->done = 0;
  w->refs = 1;
  w->err = 0;
  pthread_cond_init (&w->finished, NULL);
  pthread_mutex_init (&w->lock, NULL);
}

void
relay_waiter_destroy (struct relay_waiter *w)
{
  pthread_cond_destroy (&w->finished);
  pthread_mutex_destroy (&w->lock);
}

void
relay_worker_finish (struct relay_waiter *w)
{
  pthread_mutex_lock (&w->lock);
  w->done = 1;
  pthread_cond_signal (&w->finished);
  while (w->refs > 0)
    pthread_cond_wait (&w->finished, &w->lock);
  pthread_mutex_unlock (&w->lock);
}

/* Pool-thread trampoline: the job owns ARG + waiter outright.
   BODY only runs RPCs and stores w->err; this trampoline owns
   publish, CLEANUP, and freeing.  Splitting cleanup out of the
   bodies is what makes the inline path adopt-safe: adopt runs
   before CLEANUP on every path. */
struct relay_run_job
{
  struct relay_waiter w;
  relay_body_fn body;
  void *arg;
  bool arg_is_heap;
  relay_cleanup_fn cleanup;
};

static void *
relay_run_thread (void *argp)
{
  struct relay_run_job *j = argp;
  j->body (j->arg, &j->w);
  relay_worker_finish (&j->w);
  if (j->cleanup)
    j->cleanup (j->arg);
  if (j->arg_is_heap)
    free (j->arg);
  relay_waiter_destroy (&j->w);
  free (j);
  return NULL;
}

error_t
relay_abandon_run (mach_port_t namespace,
		   relay_body_fn body, void *arg,
		   bool arg_is_heap,
		   relay_adopt_fn adopt,
		   relay_cleanup_fn cleanup,
		   const struct timespec *shared_deadline)
{
  struct relay_run_job *j;
  struct timespec deadline;
  error_t err;

  /* Circuit breaker first (see proc.h cooldown): fail fast
     instead of one abandon per task against a wedged home proc.
     CLEANUP runs here too: ARG's taken refs must not leak on the
     refusal path. */
  if (relay_cooldown_tripped (namespace))
    {
      if (cleanup)
	cleanup (arg);
      if (arg_is_heap)
	free (arg);
      pthread_mutex_lock (&global_lock);
      return RELAY_COOLDOWN_ERR;
    }

  j = malloc (sizeof *j);
  if (j)
    {
      relay_waiter_init (&j->w);
      j->body = body;
      j->arg = arg;
      j->arg_is_heap = arg_is_heap;
      j->cleanup = cleanup;
      if (relay_pool_submit (relay_run_thread, j))
	{
	  relay_deadline_pick (shared_deadline, &deadline);
	  pthread_mutex_lock (&j->w.lock);
	  if (!abandon_wait (&j->w.done, &j->w.refs, &j->w.finished,
			     &j->w.lock, &deadline))
	    {
	      /* abandon_wait already dropped refs to 0 and
		 broadcast: the pool thread owns job+ARG now. */
	      relay_cooldown_note_timeout (namespace);
	      pthread_mutex_unlock (&j->w.lock);
	      pthread_mutex_lock (&global_lock);
	      return ETIMEDOUT;
	    }
	  err = j->w.err;
	  relay_cooldown_resolve_result (namespace, err);
	  if (!err && adopt)
	    adopt (arg);
	  /* Still holding w->lock (abandon_wait contract): drop
	     refs and broadcast inline; relocking deadlocks. */
	  j->w.refs = 0;
	  pthread_cond_broadcast (&j->w.finished);
	  pthread_mutex_unlock (&j->w.lock);
	  pthread_mutex_lock (&global_lock);
	  return err;
	}
      relay_waiter_destroy (&j->w);
      free (j);
    }

  /* Inline (no heap for the job, or pool at cap): body runs on
     this thread with a stack waiter whose refs is preset to 0.
     ARG may be heap (helpers pass heap args so submission is
     possible at all): adopt-then-cleanup order matches the pool
     path, and a heap ARG is freed here exactly once. */
  {
    struct relay_waiter w;
    relay_waiter_init (&w);
    w.refs = 0;
    body (arg, &w);
    err = w.err;
    relay_cooldown_resolve_result (namespace, err);
    if (!err && adopt)
      adopt (arg);
    if (cleanup)
      cleanup (arg);
    relay_waiter_destroy (&w);
  }
  if (arg_is_heap)
    free (arg);
  pthread_mutex_lock (&global_lock);
  return err;
}

/* "task then one call" chain (see proc.h): cache-first task2pid,
   LEG, stale-entry evict+refresh+rerun once on ESRCH. */
error_t
relay_task_then_leg (mach_port_t namespace, mach_port_t task,
		     relay_leg_fn leg, void *ctx, pid_t *pid_sub_out)
{
  error_t err;

  err = relay_task2pid (namespace, task, pid_sub_out);
  if (err)
    return err;
  err = leg (namespace, *pid_sub_out, ctx);
  if (err == ESRCH)
    {
      relay_subpid_evict_task (task);
      err = proc_task2pid (namespace, task, pid_sub_out);
      if (!err && *pid_sub_out > 0)
	{
	  relay_subpid_store (namespace, task, *pid_sub_out);
	  err = leg (namespace, *pid_sub_out, ctx);
	}
    }
  return err;
}

/* --- subpid cache (see proc.h) --- */

#define RELAY_SUBPID_CACHE_MAX 256
#define RELAY_SUBPID_TTL_MS 60000

struct relay_subpid_entry
{
  mach_port_t namespace;	/* send ref owned by cache */
  mach_port_t task;		/* send ref owned by cache */
  pid_t pid_sub;
  uint64_t ts_ms;
  uint64_t last_seen_ms;
};

static struct relay_subpid_entry relay_subpid_cache[RELAY_SUBPID_CACHE_MAX];
static pthread_mutex_t relay_subpid_lock = PTHREAD_MUTEX_INITIALIZER;

pid_t
relay_subpid_lookup (mach_port_t namespace, mach_port_t task)
{
  struct relay_subpid_entry *e;
  unsigned i;
  uint64_t now;

  if (!MACH_PORT_VALID (task) || !MACH_PORT_VALID (namespace))
    return 0;
  now = relay_now_ms ();
  pthread_mutex_lock (&relay_subpid_lock);
  for (i = 0; i < RELAY_SUBPID_CACHE_MAX; i++)
    {
      e = &relay_subpid_cache[i];
      if (e->task == task && e->namespace == namespace)
	{
	  pid_t r = 0;
	  if (now - e->ts_ms < RELAY_SUBPID_TTL_MS)
	    {
	      e->last_seen_ms = now;
	      r = e->pid_sub;
	    }
	  pthread_mutex_unlock (&relay_subpid_lock);
	  return r;
	}
    }
  pthread_mutex_unlock (&relay_subpid_lock);
  return 0;
}

void
relay_subpid_store (mach_port_t namespace, mach_port_t task, pid_t pid_sub)
{
  struct relay_subpid_entry *slot = NULL;
  unsigned i;
  uint64_t now;

  if (!MACH_PORT_VALID (task) || !MACH_PORT_VALID (namespace)
      || pid_sub <= 0)
    return;
  /* Hold both names: the task ref keeps the task key from
     recycling, the namespace ref keeps the namespace key from
     recycling under a stale entry.  Namespace first so a
     failure leaves nothing taken. */
  if (mach_port_mod_refs (mach_task_self (), namespace,
			  MACH_PORT_RIGHT_SEND, +1) != 0)
    return;
  if (mach_port_mod_refs (mach_task_self (), task,
			  MACH_PORT_RIGHT_SEND, +1) != 0)
    {
      mach_port_deallocate (mach_task_self (), namespace);
      return;
    }
  now = relay_now_ms ();
  pthread_mutex_lock (&relay_subpid_lock);
  /* Existing entry for this key? */
  for (i = 0; i < RELAY_SUBPID_CACHE_MAX; i++)
    if (relay_subpid_cache[i].task == task
	&& relay_subpid_cache[i].namespace == namespace)
      {
	slot = &relay_subpid_cache[i];
	break;
      }
  if (!slot)
    {
      for (i = 0; i < RELAY_SUBPID_CACHE_MAX; i++)
	if (relay_subpid_cache[i].task == MACH_PORT_NULL)
	  {
	    slot = &relay_subpid_cache[i];
	    break;
	  }
    }
  if (!slot)
    {
      uint64_t oldest = UINT64_MAX;
      for (i = 0; i < RELAY_SUBPID_CACHE_MAX; i++)
	if (relay_subpid_cache[i].last_seen_ms < oldest)
	  {
	    oldest = relay_subpid_cache[i].last_seen_ms;
	    slot = &relay_subpid_cache[i];
	  }
    }
  if (slot->task != task || slot->namespace != namespace)
    {
      if (MACH_PORT_VALID (slot->task))
	mach_port_deallocate (mach_task_self (), slot->task);
      if (MACH_PORT_VALID (slot->namespace))
	mach_port_deallocate (mach_task_self (), slot->namespace);
      slot->namespace = namespace;
      slot->task = task;
    }
  else
    {
      mach_port_deallocate (mach_task_self (), task);
      mach_port_deallocate (mach_task_self (), namespace);
    }
  slot->pid_sub = pid_sub;
  slot->ts_ms = now;
  slot->last_seen_ms = now;
  pthread_mutex_unlock (&relay_subpid_lock);
}

void
relay_subpid_evict_task (mach_port_t task)
{
  unsigned i;
  pthread_mutex_lock (&relay_subpid_lock);
  for (i = 0; i < RELAY_SUBPID_CACHE_MAX; i++)
    if (relay_subpid_cache[i].task == task)
      {
	/* Drop the cache's own send refs: the entry owned a +1 on
	   each at store time, and clearing the key without
	   deallocating leaked one right per evicted task (exit
	   path churn). */
	if (MACH_PORT_VALID (relay_subpid_cache[i].task))
	  mach_port_deallocate (mach_task_self (),
				relay_subpid_cache[i].task);
	if (MACH_PORT_VALID (relay_subpid_cache[i].namespace))
	  mach_port_deallocate (mach_task_self (),
				relay_subpid_cache[i].namespace);
	relay_subpid_cache[i].task = MACH_PORT_NULL;
	relay_subpid_cache[i].namespace = MACH_PORT_NULL;
	relay_subpid_cache[i].pid_sub = 0;
      }
  pthread_mutex_unlock (&relay_subpid_lock);
}

struct translate_arg
{
  mach_port_t namespace;
  pid_t *sub_pids;
  task_t *tasks;
  size_t len;
  error_t err;	/* first pid2task failure (0 = all resolved) */
  int done;
  int refs;
  pthread_cond_t finished;
  pthread_mutex_t lock;
};

static void *
translate_worker (void *argp)
{
  struct translate_arg *a = argp;
  size_t i;
  error_t err = 0;

  /* One bracket for the whole batch: each pid2task is a relay RPC
     to the same namespace, so a single watchdog guards them all
     instead of one thread per pid.  The watchdog interrupt usually
     cancels the wedged call promptly; the caller's abandonment is
     the backstop for a namespace proc that never processes it
     (stopped task, wedged forwarder).  Stop at the first error:
     the one-shot watchdog interrupt is spent, and continuing into
     the next pid2task would block unwatched (all remaining slots
     stay NULL and map to -1 by the waiter). */
  RELAY_RPC (a->namespace, err,
	     ({ for (i = 0; i < a->len && !err; i++)
		  err = proc_pid2task (a->namespace, a->sub_pids[i],
				       &a->tasks[i]);
		err; }));
  a->err = err;

  abandon_worker_finish (&a->done, &a->refs,
  			 &a->finished, &a->lock);

  /* Abandoned (or finished and copied-from): release any task
     rights the loop obtained that the waiter did not consume.
     On the copied path the waiter cleared tasks[] entries it took
     by deallocating them itself and zeroing the slots first. */
  for (i = 0; i < a->len; i++)
    if (MACH_PORT_VALID (a->tasks[i]))
      mach_port_deallocate (mach_task_self (), a->tasks[i]);
  mach_port_deallocate (mach_task_self (), a->namespace);
  free (a->sub_pids);
  free (a->tasks);
  pthread_cond_destroy (&a->finished);
  pthread_mutex_destroy (&a->lock);
  free (a);
  return NULL;
}

error_t
namespace_translate_pids (mach_port_t namespace, pid_t *pids, size_t pids_len,
			  const struct timespec *shared_deadline)
{
  /* Cooldown circuit breaker (see proc.h). */
  if (relay_cooldown_tripped (namespace))
    {
      pthread_mutex_lock (&global_lock);
      return RELAY_COOLDOWN_ERR;
    }
  struct translate_arg *a = malloc (sizeof *a);
  struct timespec deadline;
  pthread_t worker;
  error_t err = 0;

  if (a == NULL)
    {
      pthread_mutex_lock (&global_lock);
      return ENOMEM;
    }
  a->tasks = calloc (pids_len, sizeof *a->tasks);
  a->sub_pids = malloc (pids_len * sizeof *a->sub_pids);
  if (a->tasks == NULL || a->sub_pids == NULL)
    {
      free (a->tasks);
      free (a->sub_pids);
      free (a);
      pthread_mutex_lock (&global_lock);
      return ENOMEM;
    }
  memcpy (a->sub_pids, pids, pids_len * sizeof *a->sub_pids);
  /* The worker's own right: the name must stay valid while it runs,
     including after this caller has timed out and returned.  Null
     on failure (name already dead): the worker then fails fast
     instead of RPCing to a recycled name. */
  a->namespace = abandon_take_ref (namespace);
  a->len = pids_len;
  a->err = 0;
  a->done = 0;
  a->refs = 1;
  pthread_cond_init (&a->finished, NULL);
  pthread_mutex_init (&a->lock, NULL);

  /* Claim a worker slot under the cap; at the cap (or on spawn
     failure) run inline below instead of leaking another thread
     against a wedged namespace. */
  int spawned = abandon_spawn (translate_worker, a, &worker);
  if (! spawned)
    {
      /* At cap or spawn failure: fall back to running inline
	 (interrupt-bounded only, as before abandonment existed)
	 rather than failing the call.  Stop at the first error for
	 the same one-shot-interrupt reason as the worker. */
      size_t i;
      error_t werr = 0;

      RELAY_RPC (namespace, werr,
		 ({ for (i = 0; i < pids_len && !werr; i++)
		      werr = proc_pid2task (namespace, pids[i],
					    &a->tasks[i]);
		    werr; }));
      a->err = werr;
      relay_cooldown_resolve_result (namespace, werr);
    }
  else
    {
      /* Bound the wait just past the watchdog's first interrupt
	 (RELAY_TIMEOUT_SECS), so the common case still completes
	 through the interrupt path with results in hand. */
      /* Shared deadline: a chained caller (first leg + translate)
	 bounds the whole chain by one window, not one per leg. */
      relay_deadline_pick (shared_deadline, &deadline);

      pthread_mutex_lock (&a->lock);
      if (!abandon_wait (&a->done, &a->refs, &a->finished,
			 &a->lock, &deadline))
	{
	  /* Abandon: the worker owns the arg from here; it releases
	     any rights it eventually obtains (including the namespace
	     ref).  Report a timeout so callers take their fallback
	     path. */
	  relay_cooldown_note_timeout (namespace);
	  pthread_mutex_unlock (&a->lock);
	  pthread_mutex_lock (&global_lock);
	  return ETIMEDOUT;
	}
      /* Done: results are ours to copy while refs still pins the
	 arg; zero each consumed slot so the worker's cleanup does
	 not deallocate a second time.  a->err carries the first
	 pid2task failure (ETIMEDOUT when the watchdog fired): read
	 it under a->lock (the worker cannot rewrite it after
	 publish, but the lock makes that ordering explicit).  The
	 shared tail below maps the resolved prefix, fills the rest
	 with -1, and returns ETIMEDOUT so chained callers take
	 their fallback instead of trusting a partial batch. */
      err = a->err;
      pthread_mutex_unlock (&a->lock);
      relay_cooldown_resolve_result (namespace, err);
    }

  pthread_mutex_lock (&global_lock);

  {
    size_t i;

    for (i = 0; i < pids_len; i++)
      if (MACH_PORT_VALID (a->tasks[i]))
	{
	  struct proc *p = task_find_nocreate (a->tasks[i]);
	  mach_port_deallocate (mach_task_self (), a->tasks[i]);
	  a->tasks[i] = MACH_PORT_NULL;
	  pids[i] = p ? p->p_pid : (pid_t) -1;
	}
      else
	pids[i] = (pid_t) -1;
  }
  /* Capture before release: a spawned worker frees a as soon as
     it observes refs==0 below. */
  if (!spawned)
    err = a->err;

  /* Release the waiter's ref; a spawned worker frees the arg once
     it observes refs==0 (after done, it is only waiting for this). */
  pthread_mutex_lock (&a->lock);
  a->refs = 0;
  pthread_cond_broadcast (&a->finished);
  pthread_mutex_unlock (&a->lock);
  if (! spawned)
    {
      /* Inline fallback ran the loop itself: no worker exists to
	 free the arg, so do it here.  Drop the arg's taken ref
	 (null when abandon_take_ref failed: the caller's own ref
	 in NAMESPACE must survive untouched). */
      mach_port_deallocate (mach_task_self (), a->namespace);
      free (a->sub_pids);
      free (a->tasks);
      pthread_cond_destroy (&a->finished);
      pthread_mutex_destroy (&a->lock);
      free (a);
    }
  return err == ETIMEDOUT ? ETIMEDOUT : 0;
}

/* Find the creator of the task namespace that P is in.  */
struct proc *
namespace_find_root (struct proc *p)
{
  for (;
       MACH_PORT_VALID (p->p_parent->p_task_namespace);
       p = p->p_parent)
    {
      /* Walk up the process hierarchy until we find the creator of
         the task namespace.  The last process we encounter that has a
         valid task_namespace must be the creator.  */
    }

  return p;
}

/* Used with prociterate to terminate all tasks in a task
   namespace.  */
static void
namespace_terminate (struct proc *p, void *cookie)
{
  mach_port_t *namespacep = cookie;
  if (p->p_task_namespace == *namespacep)
    task_terminate (p->p_task);
}



/* The task associated with process P has died.  Drop most state,
   and then record us as dead.  Our parent will eventually complete the
   deallocation. */
void
process_has_exited (struct proc *p)
{
  /* We have already died; this can happen since both proc_reassign
     and dead-name notifications could result in two calls to this
     routine for the same process.  */
  if (p->p_dead)
    return;

  p->p_waited = 0;
  if (p->p_task != MACH_PORT_NULL)
    alert_parent (p);

  if (p->p_msgport)
    mach_port_deallocate (mach_task_self (), p->p_msgport);
  p->p_msgport = MACH_PORT_NULL;

  /* Subpid cache: the task is dying, its subnamespace pid must
     not be reused by a later cached lookup. */
  if (MACH_PORT_VALID (p->p_task))
    relay_subpid_evict_task (p->p_task);

  prociterate ((void (*) (struct proc *, void *))check_message_dying, p);

  /* Nuke external send rights and the (possible) associated reference.  */
  ports_destroy_right (p);

  if (!--p->p_login->l_refcnt)
    free (p->p_login);
  free (p->exe);
  p->exe = NULL;

  ids_rele (p->p_id);

  /* Reparent our children to init by attaching the head and tail of
     our list onto init's.  If the process is part of a task
     namespace, reparent to the process that created the namespace
     instead.  */
  if (p->p_ochild)
    {
      struct proc *reparent_to = init_proc;
      struct proc *tp;		/* will point to the last one.  */
      int isdead = 0;

      if (MACH_PORT_VALID (p->p_task_namespace))
	{
          tp = namespace_find_root (p);
	  if (p == tp)
	    {
	      /* The creator of the task namespace died.  Terminate
		 all tasks.  */
	      prociterate (namespace_terminate, &p->p_task_namespace);

	      mach_port_deallocate (mach_task_self (), p->p_task_namespace);
	      p->p_task_namespace = MACH_PORT_NULL;
	    }
	  else
	    reparent_to = tp;
	}

      /* first tell them their parent is changing */
      for (tp = p->p_ochild; tp->p_sib; tp = tp->p_sib)
	{
	  if (tp->p_msgport != MACH_PORT_NULL)
	    nowait_msg_proc_newids (tp->p_msgport, tp->p_task,
				    1, tp->p_pgrp->pg_pgid,
				    !tp->p_pgrp->pg_orphcnt);
	  tp->p_parent = reparent_to;
	  if (tp->p_dead)
	    isdead = 1;
	}
      if (tp->p_msgport != MACH_PORT_NULL)
	nowait_msg_proc_newids (tp->p_msgport, tp->p_task,
				1, tp->p_pgrp->pg_pgid,
				!tp->p_pgrp->pg_orphcnt);
      tp->p_parent = reparent_to;
      if (tp->p_dead)
	isdead = 1;

      /* And now append the lists. */
      tp->p_sib = reparent_to->p_ochild;
      if (tp->p_sib)
	tp->p_sib->p_prevsib = &tp->p_sib;
      reparent_to->p_ochild = p->p_ochild;
      p->p_ochild->p_prevsib = &reparent_to->p_ochild;

      /* Alert each dead child individually.  Stop at the
	 splice point so REPARENT_TO's own children are not
	 re-alerted.  Pending children come through
	 alert_parent_if_pending, which follows the new
	 p_parent and charges there for the first time.
	 Already-alerted children were charged to P at death;
	 alerting them again would charge nt_to a second
	 time, so only wake REPARENT_TO for them. */
      if (isdead)
	{
	  struct proc *cp;
	  struct proc *end = tp->p_sib;

	  for (cp = p->p_ochild; cp != end; cp = cp->p_sib)
	    {
	      if (!cp->p_dead)
		continue;
	      if (cp->p_alert_pending)
		alert_parent_if_pending (cp);
	      else if (reparent_to->p_waiting)
		{
		  pthread_cond_broadcast (&reparent_to->p_wakeup);
		  reparent_to->p_waiting = 0;
		}
	    }
	}
    }

  /* If an operation is in progress for this process, cause it
     to wakeup and return now. */
  if (p->p_waiting || p->p_msgportwait)
    pthread_cond_broadcast (&p->p_wakeup);

  p->p_dead = 1;

  /* Cancel any outstanding RPCs done on behalf of the dying process.  */
  ports_interrupt_rpcs (p);

  /* No one is going to wait for processes in a task namespace.  */
  if (MACH_PORT_VALID (p->p_task_namespace))
    {
      mach_port_deallocate (mach_task_self (), p->p_task_namespace);
      p->p_waited = 1;
      complete_exit (p);
    }
}

void
complete_exit (struct proc *p)
{
  assert_backtrace (p->p_dead);
  assert_backtrace (p->p_waited);

  remove_proc_from_hash (p);
  if (p->p_task != MACH_PORT_NULL)
    {
      mach_port_deallocate (mach_task_self (), p->p_task);
      p->p_task = MACH_PORT_NULL;
    }

  /* Remove us from our parent's list of children. */
  if (p->p_sib)
    p->p_sib->p_prevsib = p->p_prevsib;
  *p->p_prevsib = p->p_sib;

  leave_pgrp (p);

  /* Drop the reference we created long ago in new_proc.  The only
     other references that ever show up are those for RPC args, which
     will shortly vanish (because we are p_dead, those routines do
     nothing).  */
  ports_port_deref (p);
}

/* Get the list of all tasks from the kernel and start adding them.
   If we encounter TASK, then don't do any more and return its proc.
   If TASK is null or we never find it, then return 0. */
struct proc *
add_tasks (task_t task)
{
  mach_port_t *psets;
  mach_msg_type_number_t npsets;
  int i;
  struct proc *foundp = 0;

  host_processor_sets (mach_host_self (), &psets, &npsets);
  for (i = 0; i < npsets; i++)
    {
      mach_port_t psetpriv;
      mach_port_t *tasks;
      mach_msg_type_number_t ntasks;
      int j;

      /* The kernel can deliver us an array with null slots in the
	 middle, e.g. if a pset was dropped during the call.  */
      if (! MACH_PORT_VALID (psets[i]))
	continue;

      if (!foundp)
	{
	  host_processor_set_priv (_hurd_host_priv, psets[i], &psetpriv);
	  processor_set_tasks (psetpriv, &tasks, &ntasks);
	  for (j = 0; j < ntasks; j++)
	    {
	      int set = 0;

	      /* The kernel can deliver us an array with null slots in the
		 middle, e.g. if a task died during the call.  */
	      if (! MACH_PORT_VALID (tasks[j]))
		continue;

	      if (!foundp)
		{
		  struct proc *p = task_find_nocreate (tasks[j]);
		  if (!p)
		    {
		      p = new_proc (tasks[j]);
		      if (p)
			set = 1;
		    }
		  if (!foundp && tasks[j] == task)
		    foundp = p;
		}
	      if (!set)
		mach_port_deallocate (mach_task_self (), tasks[j]);
	    }
	  munmap (tasks, ntasks * sizeof (task_t));
	  mach_port_deallocate (mach_task_self (), psetpriv);
	}
      mach_port_deallocate (mach_task_self (), psets[i]);
    }
  munmap (psets, npsets * sizeof (mach_port_t));

  if (!foundp && task)
    {
      /* A just-created task may not appear in any pset list yet
	 (nested kernels lag task_create), so enumeration misses it
	 and task2proc fails ESRCH for a task demonstrably alive.
	 The caller's valid task port is all entry creation needs;
	 the +1 in new_proc keeps the hash key stable. */
      foundp = new_proc (task);
      if (foundp)
	mach_port_mod_refs (mach_task_self (), task,
			    MACH_PORT_RIGHT_SEND, +1);
    }

  return foundp;
}

/* Allocate a new unused PID.
   (Unused means it is neither the pid nor pgrp of any relevant data.) */
int
genpid (void)
{
#define WRAP_AROUND 30000
#define START_OVER 100
  static int nextpid = 1;
  static int wrap = WRAP_AROUND;

  while (nextpid < wrap && !pidfree (nextpid))
    ++nextpid;
  if (nextpid >= wrap)
    {
      nextpid = START_OVER;
      while (!pidfree (nextpid))
	nextpid++;

      while (nextpid > wrap)
	wrap *= 2;
    }

  return nextpid++;
}



/* Support for making sysvinit PID 1.  */

/* We reserve PID 1 for sysvinit.  However, proc may pick up the task
   when it is created and reserve an entry in the process table for
   it.  When startup tells us the task that it created for sysvinit,
   we need to locate this preliminary entry and remove it.  Otherwise,
   we end up with two entries for sysvinit with the same task.  */

/* XXX: This is a mess.  It would be nicer if startup gave us the
   ports (e.g. sysvinit's task, the kernel task...) before starting
   us, communicating the names using command line options.  */

/* Implement proc_set_init_task as described in <hurd/process.defs>.  */
kern_return_t
S_proc_set_init_task(struct proc *callerp,
		     task_t task)
{
  struct proc *shadow;

  if (! callerp)
    return EOPNOTSUPP;

  if (callerp != startup_proc)
    return EPERM;

  /* Check if TASK already made it into the process table, and if so
     remove it.  */
  shadow = task_find_nocreate (task);
  if (shadow)
    {
      /* Cheat a little so we can use complete_exit.  */
      shadow->p_dead = 1;
      shadow->p_waited = 1;
      mach_port_deallocate (mach_task_self (), shadow->p_task);
      shadow->p_task = MACH_PORT_NULL;
      complete_exit (shadow);
    }

  init_proc->p_task = task;
  add_proc_to_hash (init_proc);
  proc_death_notify (init_proc);

  return 0;
}



/* Implement proc_mark_important as described in <hurd/process.defs>. */
kern_return_t
S_proc_mark_important (struct proc *p)
{
  if (!p)
    return EOPNOTSUPP;

  /* Only root may use this interface.  Any children of startup_proc
     exempt from this restriction, as startup_proc calls this on their
     behalf.  The kernel process is a notable example of an process
     that needs this exemption.  That is not an problem however, since
     all children of /hurd/startup are important and we mark them as
     such anyway.  */
  if (! check_uid (p, 0) && p->p_parent != startup_proc)
    return EPERM;

  p->p_important = 1;
  return 0;
}

/* Implement proc_is_important as described in <hurd/process.defs>.  */
kern_return_t
S_proc_is_important (struct proc *callerp,
		     boolean_t *essential)
{
  if (!callerp)
    return EOPNOTSUPP;

  *essential = callerp->p_important;

  return 0;
}

/* Implement proc_set_code as described in <hurd/process.defs>.  */
kern_return_t
S_proc_set_code (struct proc *callerp,
		 vm_address_t start_code,
		 vm_address_t end_code)
{
  if (!callerp)
    return EOPNOTSUPP;

  callerp->start_code = start_code;
  callerp->end_code = end_code;

  return 0;
}

/* Implement proc_get_code as described in <hurd/process.defs>.  */
kern_return_t
S_proc_get_code (struct proc *callerp,
		 vm_address_t *start_code,
		 vm_address_t *end_code)
{
  if (!callerp)
    return EOPNOTSUPP;

  *start_code = callerp->start_code;
  *end_code = callerp->end_code;

  return 0;
}

/* Undo a new_proc() record when the namespace relay is dropped,
   so hash entries and pgrp membership do not leak (no SIGCHLD:
   this never lived).  Caller holds global_lock, so the p_dead
   check is atomic w.r.t. the exit path; if p_dead the exit path
   owns teardown and the record must not be touched again.
   Otherwise release whatever ids/login are installed (possibly
   the parent's, from a failed S_proc_child).  NAMESPACE_COPIED
   drops exactly S_proc_child's +1, never the owner's. */
static void
rollback_new_proc (struct proc *childp, int namespace_copied)
{
  if (childp->p_dead)
    {
      /* Deliver any deferred alert first, or the parking
	 parent never learns of the death.  The exit path
	 already tore the record down (or will, via the
	 parent's wait); touching it further here would be a
	 use-after-free / double-free. */
      if (childp->p_alert_pending)
	alert_parent_if_pending (childp);
      return;
    }

  /* Release the ids/login currently installed.  complete_proc()
     took refs on the null ids/login; a partially-successful
     S_proc_child() may have swapped in the parent's instead, in
     which case these are the refs it took.  Either way one rele
     per installed pointer balances.  */
  if (!--childp->p_login->l_refcnt)
    free (childp->p_login);
  childp->p_login = NULL;
  ids_rele (childp->p_id);
  childp->p_id = NULL;

  free (childp->exe);
  childp->exe = NULL;

  if (namespace_copied && MACH_PORT_VALID (childp->p_task_namespace))
    {
      mach_port_deallocate (mach_task_self (), childp->p_task_namespace);
      childp->p_task_namespace = MACH_PORT_NULL;
    }

  /* Drop only the +1 S_proc_child() took when it copied the
     namespace (tracked by the caller), never the owner's ref:
     deallocating unconditionally here broke namespace boot,
     because the namespace owner is still live at this point.  */

  remove_proc_from_hash (childp);

  /* Remove us from our parent's list of children (init unless a
     partially-successful S_proc_child() already moved us).  */
  if (childp->p_sib)
    childp->p_sib->p_prevsib = childp->p_prevsib;
  *childp->p_prevsib = childp->p_sib;

  /* Quiet: do not SIGHUP init's group for a record that never
     really lived there. */
  leave_pgrp_quiet (childp);

  /* Destroy the port right rather than freeing here: other
     threads may still hold payload refs (queued messages, RPC
     args).  destroy_right defers the final deref until those
     drain, and ports_port_deref drops our creation ref.  */
  ports_destroy_right (childp);
  ports_port_deref (childp);
}

/* Relay tolerance is scoped to a dead destination: the namespace
   port is bogus (KERN_INVALID_RIGHT from the lookup, or
   MACH_SEND_INVALID_DEST from the send).  Any other error is a
   real bug and propagates.  Retries cover the transient case
   where the namespace is being torn down and the lookup raced
   it; after RELAY_MAX_ATTEMPTS we drop (log) rather than kill
   an essential server. */
#define RELAY_MAX_ATTEMPTS 3

/* mach_notify_new_task is one-way (no reply), so an interrupt
   cannot abort it at the destination; relay_send_bounded instead
   bounds the wait for the send itself.  A timeout there still
   delivers (the detached sender keeps its rights), so it returns
   success; only a genuinely dead destination (see
   relay_dest_dead) retries/drops. */
#define RELAY_WATCHDOG_ERR ECONNRESET

static int
relay_dest_dead (error_t err)
{
  return err == KERN_INVALID_RIGHT || err == MACH_SEND_INVALID_DEST
    || err == RELAY_WATCHDOG_ERR;
}

struct relay_send_arg
{
  mach_port_t namespace;
  mach_port_t task;
  mach_port_t parent;
  error_t err;
  int done;
  int refs;	/* waiter holds 1 until it stops touching the arg */
  pthread_cond_t finished;
  pthread_mutex_t lock;
};

/* Counted under the same ABANDON_MAX_WORKERS cap as the relay
   abandon workers: an abandoned sender is a leaked thread blocked
   in its send, so senders against a wedged namespace forwarder
   must not pile up unbounded (boot storms time out every send).
   At the cap the caller sends inline (unbounded, the
   pre-watchdog behavior) rather than leaking another thread. */
static void *
relay_send_thread (void *arg)
{
  struct relay_send_arg *a = arg;

  a->err = mach_notify_new_task (a->namespace, a->task, a->parent);
  abandon_worker_finish (&a->done, &a->refs,
  			 &a->finished, &a->lock);
  /* Drop the sender's own +1s (null-safe: taken refs only, see
     abandon_take_ref).  The one-way stub already consumed its
     message copies by the time the send returned. */
  mach_port_deallocate (mach_task_self (), a->namespace);
  mach_port_deallocate (mach_task_self (), a->task);
  mach_port_deallocate (mach_task_self (), a->parent);
  pthread_cond_destroy (&a->finished);
  pthread_mutex_destroy (&a->lock);
  free (a);
  return NULL;
}

static error_t
relay_send_bounded (mach_port_t namespace, mach_port_t task, mach_port_t parent)
{
  struct relay_send_arg *a = malloc (sizeof *a);
  struct timespec deadline;
  pthread_t send_thread;
  int err;

  if (! a)
    /* Out of memory: fall back to the unbounded send, matching
       the pre-watchdog behavior. */
    return mach_notify_new_task (namespace, task, parent);

  /* Own +1s for the sender thread: on abandon the waiter returns
     and the demuxer's consume semantics drop the caller's rights,
     so without our own the names could be recycled under the
     still-sending thread.  Null on failure (already-dead name):
     the send then fails fast with invalid-dest, which the caller
     already tolerates as a dead destination. */
  a->namespace = abandon_take_ref (namespace);
  a->task = abandon_take_ref (task);
  a->parent = abandon_take_ref (parent);
  a->err = 0;
  a->done = 0;
  a->refs = 1;
  pthread_cond_init (&a->finished, NULL);
  pthread_mutex_init (&a->lock, NULL);

  if (!abandon_spawn (relay_send_thread, a, &send_thread))
    {
      /* Drop our +1s before the inline send consumes the caller's
	 refs (null-safe; sender cleanup owns them on the spawned
	 path, nobody owns them here). */
      mach_port_deallocate (mach_task_self (), a->namespace);
      mach_port_deallocate (mach_task_self (), a->task);
      mach_port_deallocate (mach_task_self (), a->parent);
      pthread_cond_destroy (&a->finished);
      pthread_mutex_destroy (&a->lock);
      free (a);
      return mach_notify_new_task (namespace, task, parent);
    }

  /* Send window equals the watchdog window (no abandon grace:
     a one-way send times out into success delivery, see below). */
  clock_gettime (CLOCK_REALTIME, &deadline);
  deadline.tv_sec += RELAY_TIMEOUT_SECS;

  /* One-way message: bound only the send wait.  On timeout the
     detached thread keeps sending with its abandoned rights and
     the notification still lands (late linkage is tolerated:
     proc_child reports EBUSY), so timeout returns success.
     Returning an error would retry, then DROP the notification,
     leaving the child parked under init (measured: boot storms
     fill the forwarder queue and every send times out). */
  pthread_mutex_lock (&a->lock);
  err = pthread_cond_timedwait (&a->finished, &a->lock, &deadline);
  if (! a->done && (err == ETIMEDOUT || err == EINTR))
    {
      /* Abandon: sender owns the arg once its send completes.
	 EINTR abandons too (waiter was cancelled), unlike
	 abandon_wait's retry loop; the send still delivers. */
      a->refs = 0;
      pthread_cond_broadcast (&a->finished);
      pthread_mutex_unlock (&a->lock);
      return 0;
    }
  err = a->err;
  a->refs = 0;
  pthread_cond_broadcast (&a->finished);
  pthread_mutex_unlock (&a->lock);
  return err;
}

/* Rate-limited logging for dropped relays: under boot/teardown
   churn the relay can fail repeatedly, and an unbounded error()
   per failure spams the console.  One counter per failure kind;
   log the first and every 1000th thereafter.  Caller holds
   global_lock, so the increments need no atomics. */
static unsigned long relay_drop_count_child;
static unsigned long relay_drop_count_relay;
static void
log_relay_drop (error_t err, const char *what)
{
  unsigned long *count = (what[0] == 'p')
    ? &relay_drop_count_child : &relay_drop_count_relay;
  if (++*count == 1 || *count % 1000 == 0)
    error (0, err, "proc: mach_notify_new_task: %s failed; dropping relay (count %lu)",
	   what, *count);
}

/* Handle new task notifications from the kernel.  */
kern_return_t
S_mach_notify_new_task (struct port_info *notify,
			mach_port_t task,
			mach_port_t parent)
{
  struct proc *parentp, *childp;

  if (! notify
      || (kernel_proc == NULL && notify->class != generic_port_class)
      || (kernel_proc != NULL && notify != (struct port_info *) kernel_proc))
    return EOPNOTSUPP;

  if (task == MACH_PORT_DEAD)
    return ESRCH;

  parentp = task_find_nocreate (parent);
  if (! parentp)
    return ESRCH;

  error_t err;
  int needs_task_dealloc = 0;
  childp = task_find_nocreate (task);
  if (! childp)
    {
      err = mach_port_mod_refs (mach_task_self (), task,
				MACH_PORT_RIGHT_SEND, +1);
      if (err)
	return err;

      childp = new_proc (task);
      if (! childp)
	{
	  err = errno;
	  mach_port_deallocate (mach_task_self (), task);
	  return err;
	}

      needs_task_dealloc = 1;
    }

  if (MACH_PORT_VALID (parentp->p_task_namespace))
    {
      mach_port_t namespace_before = childp->p_task_namespace;
      int attempt;

      /* Tasks in a task namespace are not expected to call
	 proc_child, so we do it on their behalf.  */
      err = mach_port_mod_refs (mach_task_self (), task,
				MACH_PORT_RIGHT_SEND, +1);
      if (err)
	{
	  if (needs_task_dealloc)
	    {
	      rollback_new_proc (childp, 0);
	      mach_port_deallocate (mach_task_self (), task);
	    }
	  else
	    /* A pre-existing record still owns the parameter right
	       passed in with this notification.  */
	    mach_port_deallocate (mach_task_self (), task);
	  mach_port_deallocate (mach_task_self (), parent);

	  if (relay_dest_dead (err))
	    {
	      log_relay_drop (err, "proc_child");
	      return 0;
	    }
	  return err;
	}

      /* Link the child up (EBUSY = already linked, success).
	 Essential server: failures must not kill proc.  Dead
	 destinations drop after bounded retries, others propagate.
	 S_proc_child consumes TASK only on success, so error paths
	 release it and roll back our record.  */
      err = S_proc_child (parentp, task);
      if (err && err != EBUSY)
	{
	  int namespace_copied =
	    needs_task_dealloc
	    && !MACH_PORT_VALID (namespace_before)
	    && MACH_PORT_VALID (childp->p_task_namespace);
	  if (needs_task_dealloc)
	    rollback_new_proc (childp, namespace_copied);
	  mach_port_deallocate (mach_task_self (), task);
	  mach_port_deallocate (mach_task_self (), parent);
	  if (relay_dest_dead (err))
	    {
	      log_relay_drop (err, "proc_child");
	      return 0;
	    }
	  return err;
	}

      /* Relay the notification (consumes TASK and PARENT).
	 Scoped tolerance: only a dead destination (bogus namespace
	 port) is dropped, after bounded retries for the transient
	 teardown race; other errors propagate instead of being
	 silently swallowed.  Each attempt needs fresh +1 refs
	 because a failed send consumes its MOVE_SEND rights.  */
      for (attempt = 0; attempt < RELAY_MAX_ATTEMPTS; attempt++)
	{
	  if (attempt > 0)
	    {
	      err = mach_port_mod_refs (mach_task_self (), task,
					MACH_PORT_RIGHT_SEND, +1);
	      if (!err)
		err = mach_port_mod_refs (mach_task_self (), parent,
					  MACH_PORT_RIGHT_SEND, +1);
	      if (err)
		{
		  mach_port_deallocate (mach_task_self (), task);
		  mach_port_deallocate (mach_task_self (), parent);
		  break;
		}
	    }
	  /* Bound the send: a wedged namespace forwarder would
	     otherwise block this demuxer thread forever.  The send
	     runs on a pool thread; on timeout it is abandoned with
	     its rights, and the loop's retry/drop logic takes the
	     synthetic error.  global_lock is dropped around the wait
	     (up to RELAY_TIMEOUT_SECS per attempt): payload refs on
	     both records keep them alive across the unlock, the
	     namespace port stays valid via the sender's own +1, and
	     both records are revalidated zombie-aware on return
	     (a just-died child must still deliver its deferred
	     parent alert, never look simply "gone").  A duplicate
	     notification racing in here relays a second time; the
	     home proc tolerates it (EBUSY), and all record mutation
	     above happened under global_lock before this unlock. */
	  {
	    mach_port_t ns = childp->p_task_namespace;
	    ports_port_ref (childp);
	    ports_port_ref (parentp);
	    pthread_mutex_unlock (&global_lock);
	    err = relay_send_bounded (ns, task, parent);
	    pthread_mutex_lock (&global_lock);
	    {
	      /* Payload refs above keep both records alive across
		 the unlock, so a same-pointer hash hit is the same
		 record (possibly zombie: still deliver its alert);
		 NULL means complete_exit already removed it. */
	      struct proc *live_child = task_find_allow_zombie (task);
	      struct proc *live_parent = task_find_allow_zombie (parent);
	      if (live_child && live_child->p_dead
		  && live_child->p_alert_pending)
		alert_parent_if_pending (live_child);
	      ports_port_deref (childp);
	      ports_port_deref (parentp);
	      if (!live_child || !live_parent)
		{
		  /* Record(s) completed exit during the send (exit
		     path owns teardown; the notification may already
		     have landed via the abandoned sender thread).
		     TASK/PARENT rights are the demuxer's to consume
		     on return. */
		  return 0;
		}
	      childp = live_child;
	      parentp = live_parent;
	    }
	  }
	  if (!err)
	    return 0;
	  if (!relay_dest_dead (err))
	    return err;
	  /* Dead destination: retry with fresh refs (loop top),
	     consuming this attempt's rights on failure.  On the
	     final attempt the rights are already consumed by the
	     failed send, so nothing remains to release. */
	}
      if (relay_dest_dead (err))
	{
	  log_relay_drop (err, "namespace relay");
	  return 0;
	}
      return err;
    }

  mach_port_deallocate (mach_task_self (), task);
  mach_port_deallocate (mach_task_self (), parent);
  return 0;
}

/* Implement proc_make_task_namespace as described in
   <hurd/process.defs>.  */
kern_return_t
S_proc_make_task_namespace (struct proc *callerp,
			    mach_port_t notify)
{
  if (! callerp)
    return EOPNOTSUPP;

  if (! MACH_PORT_VALID (notify))
    return EINVAL;

  if (MACH_PORT_VALID (callerp->p_task_namespace))
    return EBUSY;

  callerp->p_task_namespace = notify;

  return 0;
}

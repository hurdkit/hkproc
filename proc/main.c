/* Initialization of the proc server
   Copyright (C) 1993,94,95,96,97,99,2000,01,13 Free Software Foundation, Inc.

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
#include <hurd/hurd_types.h>
#include <hurd.h>
#include <hurd/paths.h>
#include <hurd/startup.h>
#include <device/device.h>
#include <assert-backtrace.h>
#include <argp.h>
#include <error.h>
#include <version.h>
#include <pids.h>
#include <time.h>
#include <hurd/interrupt.h>

#include "proc.h"
#include "gnumach_U.h"

const char *argp_program_version = STANDARD_HURD_VERSION (proc);

#include "process_S.h"
#include "../libports/interrupt_S.h"
#include "../libports/notify_S.h"
#include "proc_exc_S.h"
#include "task_notify_S.h"

mach_port_t authserver;
struct proc *self_proc;
struct proc *init_proc;
struct proc *startup_proc;

struct port_bucket *proc_bucket;
struct port_class *proc_class;
struct port_class *generic_port_class;
struct port_class *exc_class;

mach_port_t generic_port;
struct proc *kernel_proc;

pthread_mutex_t global_lock;

int
message_demuxer (mach_msg_header_t *inp,
		 mach_msg_header_t *outp)
{
  mig_routine_t routine;
  if ((routine = process_server_routine (inp)) ||
      (routine = ports_notify_server_routine (inp)) ||
      (routine = ports_interrupt_server_routine (inp)) ||
      (routine = proc_exc_server_routine (inp)) ||
      (routine = task_notify_server_routine (inp)))
    {
      pthread_mutex_lock (&global_lock);
      (*routine) (inp, outp);
      pthread_mutex_unlock (&global_lock);
      return TRUE;
    }
  else
    return FALSE;
}

pthread_mutex_t global_lock = PTHREAD_MUTEX_INITIALIZER;
int startup_fallback;

/* Relay brackets: per-thread slots + one scan watchdog, ported
   from overlayfs layer_hurd.c (proven live there).  Each demux
   thread claims a TLS slot once and keeps it while it lives;
   slots recycle to a free list at thread exit (pthread key
   destructor), so claims track LIVE pool size, not cumulative
   thread creations.  The proc demux pool is unbounded and
   non-shrinking (manage-multithread spawns on demand, threads
   never exit), hence 4096 slots: sized unreachable by plausible
   concurrent relays, not by pool reasoning.  Exhaustion (and
   depth overflow past RELAY_MAX_DEPTH) still runs the bracket
   unbounded: degradation to the pre-watchdog status quo, never
   below it.  Abandoned translate workers claim slots only for
   their own lifetime and are capped at ABANDON_MAX_WORKERS (8)
   in any case, far below the table.

   Counters are plain fields under relay_slots_lock (proc has no
   atomics precedent; both are only touched with the lock held).
   The watchdog-started flag is the one exception: tested on
   every relay_begin before the lock, so plain __atomic builtins
   (already used by libports pool code), declared int here.
   __thread (not _Thread_local) is the gnu99-native TLS spelling
   for this -std=gnu99 build; overlayfs uses _Thread_local under
   gnu11.  Spawn failure of the watchdog retries on every
   relay_begin until success (rate-limited log): first brackets
   can occur mid-boot-storm under EAGAIN pressure, where the
   overlayfs permanent-disarm posture (startup-time spawn) would
   silently revert proc to unbounded for its lifetime. */
#define RELAY_NSLOTS 4096
#define RELAY_MAX_DEPTH 8

struct relay_slot
{
  mach_port_t ports[RELAY_MAX_DEPTH];
  uint64_t deadlines[RELAY_MAX_DEPTH];	/* CLOCK_MONOTONIC ms */
  bool signalled[RELAY_MAX_DEPTH];
  uint64_t seq[RELAY_MAX_DEPTH];	/* per-bracket generation */
  unsigned depth;
  unsigned overflow;		/* begins past RELAY_MAX_DEPTH */
};

struct relay_signal_arg
{
  mach_port_t port;
  unsigned slot;
  unsigned lvl;
  uint64_t seq;
};

static struct relay_slot relay_slots[RELAY_NSLOTS];
static pthread_mutex_t relay_slots_lock = PTHREAD_MUTEX_INITIALIZER;
static __thread struct relay_slot *relay_my_slot;
static unsigned long relay_next_slot;
static unsigned long relay_next_seq;
static int relay_watchdog_started;
static unsigned long relay_watchdog_failures;
/* Free list of slots returned by exited threads (stack under
   relay_slots_lock; relay_free_count entries valid).  Demux pool
   threads never exit, so in practice only short-lived abandon
   workers recycle; without this each worker spawn permanently
   burned one slot and cumulative churn at the cap degraded every
   later bracket on new threads to unbounded. */
static unsigned relay_free_stack[RELAY_NSLOTS];
static unsigned relay_free_count;
static pthread_key_t relay_slot_key;
static int relay_slot_key_ok;
static pthread_once_t relay_slot_key_once = PTHREAD_ONCE_INIT;

static void
relay_slot_release (void *arg)
{
  /* Runs at thread exit (pthread key destructor).  The exiting
     thread must have closed all its brackets (workers end their
     bracket inside RELAY_RPC before cleanup; pool threads never
     exit), so depth is 0 here; if that invariant ever breaks,
     leak the slot rather than hand a live bracket to the next
     claimant. */
  unsigned idx = (unsigned) (uintptr_t) arg - 1;
  struct relay_slot *s;
  if (idx >= RELAY_NSLOTS)
    return;
  pthread_mutex_lock (&relay_slots_lock);
  s = &relay_slots[idx];
  if (s->depth == 0 && s->overflow == 0
      && relay_free_count < RELAY_NSLOTS)
    relay_free_stack[relay_free_count++] = idx;
  pthread_mutex_unlock (&relay_slots_lock);
}

static void
relay_slot_make_key (void)
{
  /* Only register recycling when the key really exists: the
     static key is 0, which pthread_once failure would otherwise
     alias to some other subsystem's key. */
  relay_slot_key_ok =
    pthread_key_create (&relay_slot_key, relay_slot_release) == 0;
}

static uint64_t
relay_now_ms (void)
{
  struct timespec ts;
  clock_gettime (CLOCK_MONOTONIC, &ts);
  return (uint64_t) ts.tv_sec * 1000 + (uint64_t) ts.tv_nsec / 1000000;
}

static void *
relay_signaller (void *arg)
{
  struct relay_signal_arg *a = arg;
  mach_port_t port = a->port;
  free (a);
  /* The timeout arg is unused by libports servers (all current
     RPCs on the object are cancelled); pass 0, as overlayfs does.
     The signaller holds its own send right (taken at collect,
     dropped here), so the name stays valid however the caller's
     namespace object fares.  Known limit (measured in overlayfs):
     a server whose demuxer thread is itself blocked in the wedged
     handler may not process the interrupt either; the bound is
     best-effort, guaranteed bounds need caller-side abandonment
     (namespace_translate_pids). */
  interrupt_operation (port, 0);
  mach_port_deallocate (mach_task_self (), port);
  return NULL;
}

static void *
relay_watchdog_thread (void *arg)
{
  (void) arg;
  /* Jobs are watchdog-thread scratch only; keep the 4096-entry
     array off the (small, default-stack) thread stack.  BSS,
     sized to the slot table: one job max per slot per tick by
     construction (only the top level is collected), so njobs
     cannot overflow it.  Mirrors layer_hurd.c:285. */
  static struct relay_signal_arg jobs[RELAY_NSLOTS];
  for (;;)
    {
      struct timespec pause = { 0, 50 * 1000 * 1000 }; /* 50 ms */
      unsigned njobs = 0;
      uint64_t now;
      unsigned i;

      nanosleep (&pause, NULL);
      now = relay_now_ms ();
      /* Collect under the lock (no allocation, no thread
	 creation, no RPC): spawn outside it below.  Only the TOP
	 level of each slot is checked per tick.  That is adequate
	 because no current BODY nests brackets; a wedged outer
	 bracket with a live inner one delays the outer interrupt
	 until the inner closes. */
      pthread_mutex_lock (&relay_slots_lock);
      for (i = 0; i < RELAY_NSLOTS; i++)
	{
	  struct relay_slot *s = &relay_slots[i];
	  if (s->depth > 0)
	    {
	      unsigned lvl = s->depth - 1;
	      if (s->deadlines[lvl] && !s->signalled[lvl]
		  && now >= s->deadlines[lvl]
		  && MACH_PORT_VALID (s->ports[lvl]))
		{
		  /* Mark before spawning: exactly one interrupt
		     per bracket, however long the call then takes
		     to return to relay_end.  Blind timed retries
		     (the old 5/+10/+20s loop) are gone: each retry
		     cancelled ALL in-flight RPCs on the port object,
		     including healthy siblings queued behind the
		     wedged one. */
		  s->signalled[lvl] = true;
		  jobs[njobs].port = s->ports[lvl];
		  jobs[njobs].slot = i;
		  jobs[njobs].lvl = lvl;
		  jobs[njobs].seq = s->seq[lvl];
		  njobs++;
		  /* Hold a send right for the signaller thread. */
		  mach_port_mod_refs (mach_task_self (),
				      jobs[njobs - 1].port,
				      MACH_PORT_RIGHT_SEND, +1);
		}
	    }
	}
      pthread_mutex_unlock (&relay_slots_lock);

      for (i = 0; i < njobs; i++)
	{
	  struct relay_signal_arg *a = malloc (sizeof *a);
	  pthread_t th;
	  bool spawned = false, live;
	  struct relay_slot *s;

	  /* The bracket may have closed while previous jobs were
	     spawned.  Recheck under the lock: only interrupt the
	     exact bracket collected (slot, level, port and
	     generation all match, still marked signalled).  The
	     generation check matters: a level closed and reused by
	     a fresh bracket at the same depth with the same port,
	     itself since marked signalled, would otherwise pass a
	     port+flag recheck and take the stale job's interrupt
	     (or lose its own to the stale job's un-mark). */
	  pthread_mutex_lock (&relay_slots_lock);
	  s = &relay_slots[jobs[i].slot];
	  live = s->depth > jobs[i].lvl
	    && s->ports[jobs[i].lvl] == jobs[i].port
	    && s->seq[jobs[i].lvl] == jobs[i].seq
	    && s->signalled[jobs[i].lvl];
	  pthread_mutex_unlock (&relay_slots_lock);
	  if (!live)
	    {
	      free (a);
	      mach_port_deallocate (mach_task_self (), jobs[i].port);
	      continue;
	    }
	  if (a)
	    {
	      *a = jobs[i];
	      spawned = pthread_create (&th, NULL, relay_signaller, a) == 0;
	    }
	  if (spawned)
	    pthread_detach (th);
	  else
	    {
	      /* Spawn failed (or no heap for the arg): un-mark the exact
		 generation so the next tick retries instead of losing
		 this bracket's one interrupt.  Requires signalled
		 still set, matching the live recheck above. */
	      free (a);
	      mach_port_deallocate (mach_task_self (), jobs[i].port);
	      pthread_mutex_lock (&relay_slots_lock);
	      s = &relay_slots[jobs[i].slot];
	      if (s->depth > jobs[i].lvl
		  && s->ports[jobs[i].lvl] == jobs[i].port
		  && s->seq[jobs[i].lvl] == jobs[i].seq
		  && s->signalled[jobs[i].lvl])
		s->signalled[jobs[i].lvl] = false;
	      pthread_mutex_unlock (&relay_slots_lock);
	    }
	}
    }
  return NULL;
}

bool
relay_begin (mach_port_t port)
{
  struct relay_slot *s = relay_my_slot;
  bool pushed = false;

  /* Lazy watchdog start, retried until it spawns (see header
     comment).  Fast path is one atomic load; spawn happens
     outside relay_slots_lock with the started flag as claim. */
  if (!__atomic_load_n (&relay_watchdog_started, __ATOMIC_RELAXED))
    {
      if (__atomic_exchange_n (&relay_watchdog_started, 1,
			       __ATOMIC_RELAXED) == 0)
	{
	  pthread_t th;
	  if (pthread_create (&th, NULL, relay_watchdog_thread, NULL) == 0)
	    pthread_detach (th);
	  else
	    {
	      unsigned long n =
		__atomic_add_fetch (&relay_watchdog_failures, 1,
				    __ATOMIC_RELAXED);
	      if (n == 1 || n % 100 == 0)
		error (0, 0, "proc: relay watchdog spawn failed (%lu);"
		       " relays unbounded until retry succeeds", n);
	      __atomic_store_n (&relay_watchdog_started, 0,
				__ATOMIC_RELAXED);
	    }
	}
    }

  if (!s)
    {
      unsigned idx;
      pthread_once (&relay_slot_key_once, relay_slot_make_key);
      pthread_mutex_lock (&relay_slots_lock);
      if (relay_free_count > 0)
	idx = relay_free_stack[--relay_free_count];
      else if (relay_next_slot < RELAY_NSLOTS)
	/* Only consume a fresh index when one is available:
	   repeated claims past exhaustion must not run the
	   counter away (thread churn at the cap would otherwise
	   burn index space pointlessly, though wrap is
	   unreachable). */
	idx = relay_next_slot++;
      else
	{
	  pthread_mutex_unlock (&relay_slots_lock);
	  return false;
	}
      pthread_mutex_unlock (&relay_slots_lock);
      s = &relay_slots[idx];
      relay_my_slot = s;
      /* Register recycling at thread exit (value is idx+1 so a
	 legitimate slot 0 is distinguishable from unset).  If key
	 creation failed above the slot simply never recycles,
	 the pre-recycling behavior. */
      if (relay_slot_key_ok)
	pthread_setspecific (relay_slot_key,
			     (void *) (uintptr_t) (idx + 1));
    }

  pthread_mutex_lock (&relay_slots_lock);
  /* Hold a send right for the bracket's lifetime: the watchdog
     interrupts s->ports[depth] by name, and a name whose object
     was dropped mid-call could already name a different port.
     Every caller holds its own right across the call, so taking
     ours cannot race a recycle; if it fails anyway the name was
     already dead here, so count the bracket as overflow
     (unbounded, paired by relay_end's unpushed path) instead of
     storing a dead name the watchdog would interrupt by mistake
     and relay_end would deallocate as bogus. */
  if (s->depth < RELAY_MAX_DEPTH
      && mach_port_mod_refs (mach_task_self (), port,
			     MACH_PORT_RIGHT_SEND, +1) == 0)
    {
      s->ports[s->depth] = port;
      s->deadlines[s->depth] =
	relay_now_ms () + (uint64_t) RELAY_TIMEOUT_SECS * 1000;
      s->signalled[s->depth] = false;
      /* Fresh generation per bracket (ABA guard, see watchdog). */
      s->seq[s->depth] = ++relay_next_seq;
      s->depth++;
      pushed = true;
    }
  else
    s->overflow++;
  pthread_mutex_unlock (&relay_slots_lock);
  return pushed;
}

error_t
relay_end (bool pushed, error_t err)
{
  struct relay_slot *s;
  bool timed_out = false;
  mach_port_t done_port = MACH_PORT_NULL;

  /* PUSHED (from relay_begin's return) is the sole authority for
     pop/no-pop of a tracked level.  When false nothing tracked was
     taken: no pop, no right drop, error passes through unchanged
     (no ETIMEDOUT attribution is possible).  One accounting duty
     remains on that path: an overflow begin (depth was full,
     relay_begin returned false and incremented overflow) pairs
     with exactly this end, so decrement here.  Decrementing on the
     pushed path instead would eat a tracked level's pop: the
     overflow end already returned without decrementing, leaving
     overflow>0 for the next tracked end to consume in place of
     its depth pop, stranding that level (port right leaked,
     stale deadline re-signalled by the watchdog) forever. */
  s = relay_my_slot;
  if (!pushed)
    {
      if (s)
	{
	  pthread_mutex_lock (&relay_slots_lock);
	  if (s->overflow > 0)
	    s->overflow--;
	  pthread_mutex_unlock (&relay_slots_lock);
	}
      return err;
    }
  if (!s)
    return err;	/* pushed implies a slot was claimed; defensive.
			   The retained right cannot be dropped without
			   the slot level identifying the port, but this
			   branch is unreachable: relay_begin sets
			   relay_my_slot before returning true. */

  pthread_mutex_lock (&relay_slots_lock);
  if (s->depth > 0)
    {
      unsigned lvl = s->depth - 1;
      /* Attribution reads signalled, not the clock: an EINTR
	 after the deadline not caused by our interrupt is the
	 client's, not a timeout. */
      timed_out = err == EINTR && s->signalled[lvl];
      done_port = s->ports[lvl];
      s->ports[lvl] = MACH_PORT_NULL;
      s->deadlines[lvl] = 0;
      s->signalled[lvl] = false;
      s->depth--;
    }
  pthread_mutex_unlock (&relay_slots_lock);
  if (MACH_PORT_VALID (done_port))
    mach_port_deallocate (mach_task_self (), done_port);
  return timed_out ? ETIMEDOUT : err;
}

error_t
increase_priority (void)
{
  mach_port_t pset = MACH_PORT_NULL, psetcntl = MACH_PORT_NULL;
  error_t err;

  err = thread_get_assignment (mach_thread_self (), &pset);
  if (err)
    goto out;

  err = host_processor_set_priv (_hurd_host_priv, pset, &psetcntl);
  if (err)
    goto out;

  err = thread_max_priority (mach_thread_self (), psetcntl, 0);
  /* If we are running in an unprivileged subhurd, we got a faked
     privileged processor set port.  This is indeed a kind of
     permission problem, and we treat it as such.  */
  if (err == KERN_INVALID_ARGUMENT)
    err = EPERM;
  if (err)
    goto out;

  err = task_priority (mach_task_self (), 2, 1);

 out:
  if (MACH_PORT_VALID (pset))
    mach_port_deallocate (mach_task_self (), pset);
  if (MACH_PORT_VALID (psetcntl))
    mach_port_deallocate (mach_task_self (), psetcntl);

  return err;
}

/* Get our stderr set up to print on the console, in case we have to
   panic or something.  */
error_t
open_console (mach_port_t device_master)
{
  static int got_console = 0;
  mach_port_t cons;
  error_t err;

  if (got_console)
    return 0;

  err = device_open (device_master, D_READ|D_WRITE, "console", &cons);
  if (err)
    return err;

  stdin = mach_open_devstream (cons, "r");
  stdout = stderr = mach_open_devstream (cons, "w");
  setlinebuf (stderr);

  got_console = 1;
  mach_port_deallocate (mach_task_self (), cons);
  return 0;
}



static task_t kernel_task;

#define OPT_KERNEL_TASK	-1

static struct argp_option
options[] =
{
  {"kernel-task", OPT_KERNEL_TASK, "PORT"},
  {0}
};

static int
parse_opt (int key, char *arg, struct argp_state *state)
{
  switch (key)
    {
    case OPT_KERNEL_TASK:
      kernel_task = atoi (arg);
      break;
    default: return ARGP_ERR_UNKNOWN;
    }
  return 0;
}

int
main (int argc, char **argv, char **envp)
{
  mach_port_t boot;
  error_t err;
  void *genport;
  process_t startup_port;
  mach_port_t startup;
  struct argp argp = { options, parse_opt, 0, "Hurd process server" };

  argp_parse (&argp, argc, argv, 0, 0, 0);

  initialize_version_info ();

  err = task_get_bootstrap_port (mach_task_self (), &boot);
  assert_perror_backtrace (err);
  if (boot == MACH_PORT_NULL)
    error (2, 0, "proc server can only be run by startup during boot");

  proc_bucket = ports_create_bucket ();
  if (!proc_bucket)
    error (2, errno, "can't create proc bucket");

  proc_class = ports_create_class (0, 0);
  if (!proc_class)
    error (2, errno, "can't create proc class");

  generic_port_class = ports_create_class (0, 0);
  if (!generic_port_class)
    error (2, errno, "can't create generic port class");

  exc_class = ports_create_class (exc_clean, 0);
  if (!exc_class)
    error (2, errno, "can't create exc class");

  ports_create_port (generic_port_class, proc_bucket,
		     sizeof (struct port_info), &genport);
  generic_port = ports_get_right (genport);

  /* Create the initial proc object for init (PID 1).  */
  init_proc = create_init_proc ();

  /* Create the startup proc object for /hurd/startup (PID 2).  */
  startup_proc = allocate_proc (MACH_PORT_NULL);
  assert_backtrace (startup_proc);
  startup_proc->p_deadmsg = 1;
  complete_proc (startup_proc, HURD_PID_STARTUP);

  /* Create our own proc object.  */
  self_proc = allocate_proc (mach_task_self ());
  assert_backtrace (self_proc);

  complete_proc (self_proc, HURD_PID_PROC);

  startup_port = ports_get_send_right (startup_proc);
  err = startup_procinit (boot, startup_port, &startup_proc->p_task,
			  &authserver, &_hurd_host_priv, &_hurd_device_master);
  assert_perror_backtrace (err);
  mach_port_deallocate (mach_task_self (), startup_port);

  /* Get our stderr set up to print on the console, in case we have
     to panic or something.  */
  open_console (_hurd_device_master);

  err = mach_port_mod_refs (mach_task_self (), authserver,
			    MACH_PORT_RIGHT_SEND, 1);
  assert_perror_backtrace (err);
  _hurd_port_set (&_hurd_ports[INIT_PORT_AUTH], authserver);
  mach_port_deallocate (mach_task_self (), boot);

  add_proc_to_hash (startup_proc); /* Now that we have the task port.  */
  proc_death_notify (startup_proc);

  /* Set our own argv and envp locations.  */
  self_proc->p_argv = (vm_address_t) argv;
  self_proc->p_envp = (vm_address_t) envp;

  /* Give ourselves good scheduling performance, because we are so
     important. */
  err = increase_priority ();
  if (err && err != EPERM)
    error (0, err, "Increasing priority failed");

  /* Find the kernel.  */
  if (MACH_PORT_VALID (kernel_task))
    kernel_proc = task_find (kernel_task);
  else
    {
      /* Get a list of all tasks to find the kernel.  */
      add_tasks (MACH_PORT_NULL);
      kernel_proc = pid_find (HURD_PID_KERNEL);
    }

  /* Register for new task notifications using the kernel's process as
     the port.  */
  err = register_new_task_notification (_hurd_host_priv,
					kernel_proc
                                        ? ports_get_right (kernel_proc)
                                        : generic_port,
					MACH_MSG_TYPE_MAKE_SEND);
  if (err)
    error (0, err, "Registering task notifications failed");

  startup = file_name_lookup (_SERVERS_STARTUP, 0, 0);
  if (MACH_PORT_VALID (startup))
    {
      err = startup_essential_task (startup, mach_task_self (),
				    MACH_PORT_NULL, "proc", _hurd_host_priv);
      if (err)
	/* Due to the single-threaded nature of /hurd/startup, it can
	   only handle requests once the core server bootstrap has
	   completed.  Therefore, it does not bind itself to
	   /servers/startup until it is ready.	*/
	/* Fall back to abusing the message port lookup.  */
	startup_fallback = 1;

      err = mach_port_deallocate (mach_task_self (), startup);
      assert_perror_backtrace (err);
    }
  else
    /* Fall back to abusing the message port lookup.	*/
    startup_fallback = 1;

  while (1)
    ports_manage_port_operations_multithread (proc_bucket,
					      message_demuxer,
					      0, 0, 0);
}

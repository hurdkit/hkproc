/* Host test for the pure abandon-waiter verdicts in proc/proc.h.
   The verdict function is extracted from proc.h by the Makefile
   rule (waiter-pure.inc) so the test exercises production logic,
   never a hand copy.  Covers the state machine the driver, the
   translate batch, and the bounded send all share:
   continue / done / timeout-abandon, including spurious wakeups
   and EINTR (waiter must keep waiting, never abandon on EINTR --
   the send path maps EINTR to abandon explicitly at its site). */
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include "waiter-pure.inc"

static int failures;
static void ck (const char *what, int got, int want)
{
  if (got != want)
    {
      printf ("FAIL %s got=%d want=%d\n", what, got, want);
      failures++;
    }
}

int main (void)
{
  /* Not done, no timeout yet: keep waiting (incl. spurious). */
  ck ("pending+ok continues", relay_waiter_verdict (0, 0),
      RELAY_WAIT_CONTINUE);
  ck ("pending+EINTR continues", relay_waiter_verdict (0, EINTR),
      RELAY_WAIT_CONTINUE);
  ck ("pending+EAGAIN continues", relay_waiter_verdict (0, EAGAIN),
      RELAY_WAIT_CONTINUE);
  /* Done wins over any wait result, incl. a racing timeout. */
  ck ("done+ok done", relay_waiter_verdict (1, 0), RELAY_WAIT_DONE);
  ck ("done+timeout done", relay_waiter_verdict (1, ETIMEDOUT),
      RELAY_WAIT_DONE);
  ck ("done+EINTR done", relay_waiter_verdict (1, EINTR),
      RELAY_WAIT_DONE);
  /* Timeout with work outstanding: abandon. */
  ck ("pending+timeout abandons", relay_waiter_verdict (0, ETIMEDOUT),
      RELAY_WAIT_TIMEOUT);
  if (failures)
    {
      printf ("FAIL (%d)\n", failures);
      return 1;
    }
  printf ("PASS (relay waiter verdicts)\n");
  return 0;
}

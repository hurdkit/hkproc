/* Host test for the pure relay-cooldown verdicts in proc/main.c.
   Links the production predicate functions by extracting them via
   -DTEST_COOLDOWN_MAIN trick: simpler to include the two pure
   functions copied signature-identical from main.c through a
   shared snippet? No: link main.c is Hurd-only. Instead this test
   includes the predicates through the header-less copy below,
   kept byte-identical to main.c by the Makefile sed rule. */
#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#define RELAY_COOLDOWN_SECS 30
struct relay_cooldown_state { uint64_t open_until_ms; int probe_in_flight; };
#include "cooldown-pure.inc"
static int failures;
static void ck(const char*what,int got,int want){
  if(got!=want){printf("FAIL %s got=%d want=%d\n",what,got,want);failures++;}
}
int main(void){
  struct relay_cooldown_state st={0,0};
  /* closed admits */
  ck("closed admits",relay_cooldown_admit(&st,1000),1);
  /* timeout opens +30s window */
  relay_cooldown_resolve(&st,1000,false);
  ck("open_until set",st.open_until_ms==31000,1);
  ck("open refuses",relay_cooldown_admit(&st,2000),0);
  ck("open refuses late",relay_cooldown_admit(&st,30999),0);
  /* expired admits one probe */
  ck("expired admits probe",relay_cooldown_admit(&st,31000),1);
  ck("probe marked",st.probe_in_flight,1);
  ck("second probe refused",relay_cooldown_admit(&st,31001),0);
  /* probe success closes */
  relay_cooldown_resolve(&st,32000,true);
  ck("closed after probe ok",st.open_until_ms==0 && st.probe_in_flight==0,1);
  ck("admits after close",relay_cooldown_admit(&st,33000),1);
  /* probe failure reopens */
  relay_cooldown_resolve(&st,33000,false);
  ck("expired admits again",relay_cooldown_admit(&st,63000),1);
  relay_cooldown_resolve(&st,64000,false);
  ck("reopen refuses",relay_cooldown_admit(&st,65000),0);
  /* Lost probe (waiter died without resolving): after a full
     grace window past expiry a fresh probe is re-admitted
     instead of wedging shut forever.  Window opened at 64000,
     expires 94000; grace ends 124000. */
  ck("probe admitted after expiry",relay_cooldown_admit(&st,94000),1);
  ck("lost probe refused within grace",relay_cooldown_admit(&st,100000),0);
  ck("lost probe re-admitted past grace",relay_cooldown_admit(&st,124001),1);
  if(failures){printf("FAIL (%d)\n",failures);return 1;}
  printf("PASS (relay cooldown verdicts)\n");
  return 0;
}

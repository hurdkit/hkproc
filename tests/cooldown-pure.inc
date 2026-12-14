bool
relay_cooldown_admit (struct relay_cooldown_state *st, uint64_t now_ms)
{
  if (st->open_until_ms == 0)
    return true;
  if (now_ms < st->open_until_ms)
    return false;
  /* Expired: admit one probe.  A probe already in flight whose
     window has long passed is assumed lost (its waiter died
     without resolving: inline error paths, a killed demux
     thread mid-relay) and is re-admitted rather than wedging
     the namespace shut forever.  RELAY_COOLDOWN_SECS of grace
     bounds the double-probe window to at most two legs. */
  if (st->probe_in_flight
      && now_ms < st->open_until_ms
	+ (uint64_t) RELAY_COOLDOWN_SECS * 1000)
    return false;
  st->probe_in_flight = 1;
  return true;
}

void
relay_cooldown_resolve (struct relay_cooldown_state *st, uint64_t now_ms,
			bool ok)
{
  st->probe_in_flight = 0;
  if (ok)
    st->open_until_ms = 0;
  else
    st->open_until_ms = now_ms + (uint64_t) RELAY_COOLDOWN_SECS * 1000;
}

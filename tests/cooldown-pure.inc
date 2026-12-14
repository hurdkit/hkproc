bool
relay_cooldown_admit (struct relay_cooldown_state *st, uint64_t now_ms)
{
  if (st->open_until_ms == 0)
    return true;
  if (now_ms < st->open_until_ms)
    return false;
  if (st->probe_in_flight)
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

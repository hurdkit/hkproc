enum relay_wait_verdict { RELAY_WAIT_CONTINUE, RELAY_WAIT_DONE, RELAY_WAIT_TIMEOUT };
enum relay_wait_verdict
relay_waiter_verdict (int done, int wait_err)
{
  if (done)
    return RELAY_WAIT_DONE;
  if (wait_err == ETIMEDOUT)
    return RELAY_WAIT_TIMEOUT;
  return RELAY_WAIT_CONTINUE;
}

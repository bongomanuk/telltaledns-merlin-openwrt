/** Runs `f` now and every `ms` while the page is visible; returns a stop function. */
export function poll(f: () => Promise<unknown> | void, ms: number): () => void {
  let timer: ReturnType<typeof setTimeout> | undefined;
  let stopped = false;
  let running = false;
  const tick = async () => {
    // One timer chain: coming back to the tab during a read starts no second one.
    if (stopped || running) return;
    running = true;
    clearTimeout(timer);
    if (document.visibilityState === 'visible') {
      try {
        await f();
      } catch {
        // Errors are shown by the caller; keep polling.
      }
    }
    running = false;
    if (!stopped) timer = setTimeout(tick, ms);
  };
  const onVisible = () => {
    if (document.visibilityState === 'visible') void tick();
  };
  document.addEventListener('visibilitychange', onVisible);
  void tick();
  return () => {
    stopped = true;
    clearTimeout(timer);
    document.removeEventListener('visibilitychange', onVisible);
  };
}

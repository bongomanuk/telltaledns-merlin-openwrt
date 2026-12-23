// REQ: OBS-050, OBS-051 — the reads of the query log this page makes, one at a time (a node counts one
// at a time), so a press never waits behind the presses it replaced.
let last: Promise<unknown> = Promise.resolve();

/** Runs `read` after those before it unless it is no longer `wanted`; a busy node (409) is asked again. */
export function logRead<T>(wanted: () => boolean, read: () => Promise<T>, wait = 3000): Promise<T | undefined> {
  const next = last.then(async () => {
    for (let tries = 0; wanted(); tries++) {
      try {
        return await read();
      } catch (e) {
        if (tries >= 3 || (e as { status?: number }).status !== 409) throw e;
        await new Promise((r) => setTimeout(r, wait));
      }
    }
    return undefined;
  });
  last = next.catch(() => {});
  return next;
}

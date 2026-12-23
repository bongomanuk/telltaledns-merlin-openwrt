// REQ: OBS-050, OBS-051 — the helpers behind the query-log reads, without a browser (like 5-markers.spec.ts).
import { expect, test } from '@playwright/test';
import { logRead } from '../../src/lib/dash/logRead';
import { poll } from '../../src/lib/poll';

const busy = () => Promise.reject(Object.assign(new Error('busy'), { status: 409 }));

test('obs_050 a read that was replaced while it waited is not made', async () => {
  const made: number[] = [];
  let newest = 0;
  let release = () => {};
  const ask = (n: number) => {
    newest = n;
    return logRead(
      () => n === newest,
      async () => {
        made.push(n);
        if (n === 1) await new Promise<void>((done) => (release = done));
        return n;
      },
    );
  };
  const first = ask(1);
  await expect.poll(() => made).toEqual([1]);
  // While the first is being read, two more presses.
  const all = [first, ask(2), ask(3)];
  release();
  expect(await Promise.all(all)).toEqual([1, undefined, 3]);
  expect(made).toEqual([1, 3]);
});

test('obs_050 a busy node is asked again a few times, other failures are not', async () => {
  let n = 0;
  expect(await logRead(() => true, () => (++n < 3 ? busy() : Promise.resolve('ok')), 1)).toBe('ok');
  n = 0;
  await expect(logRead(() => true, () => (n++, busy()), 1)).rejects.toThrow('busy');
  expect(n).toBe(4);
  n = 0;
  await expect(logRead(() => true, () => (n++, Promise.reject(new Error('off'))), 1)).rejects.toThrow('off');
  expect(n).toBe(1);
});

test('obs_051 coming back to the tab during a read starts no second timer', async () => {
  let visible = () => {};
  const doc = {
    visibilityState: 'visible',
    addEventListener: (_: string, f: () => void) => (visible = f),
    removeEventListener: () => {},
  };
  const had = Object.getOwnPropertyDescriptor(globalThis, 'document');
  Object.defineProperty(globalThis, 'document', { value: doc, configurable: true });
  let calls = 0;
  let release = () => {};
  const stop = poll(async () => {
    if (++calls === 1) await new Promise<void>((done) => (release = done));
  }, 100);
  try {
    visible();
    expect(calls).toBe(1);
    release();
    await new Promise((r) => setTimeout(r, 350));
    // One chain: about three more, not six.
    expect(calls).toBeLessThanOrEqual(4);
  } finally {
    stop();
    if (had) Object.defineProperty(globalThis, 'document', had);
    else Reflect.deleteProperty(globalThis, 'document');
  }
});

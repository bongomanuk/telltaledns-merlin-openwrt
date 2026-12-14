// REQ: API-003, API-006, OBS-035 — small behaviours of the Settings pages and the wall displays, kept in one place: a
// copy that says so, a button that is off while its request runs, and a button that asks twice. Each returns state
// the page reads (`on`, `is`); the words stay with the page, which owns the messages.

/** Writes `text` to the clipboard. False where the page may not (it is neither HTTPS nor localhost): the text stays on the page to copy by hand. */
export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

/** `on` is true for `ms` after a copy that worked, and never after one that did not. */
export function useCopied(ms = 2000) {
  let on = $state(false);
  let timer: ReturnType<typeof setTimeout> | undefined;
  $effect(() => () => clearTimeout(timer));
  const reset = () => {
    clearTimeout(timer);
    on = false;
  };
  return {
    get on() {
      return on;
    },
    reset,
    async copy(text: string) {
      reset();
      on = await copyText(text);
      if (on) timer = setTimeout(reset, ms);
    },
  };
}

/** `on` is true while the function given to `run` runs; a call while one runs does nothing. */
export function useBusy() {
  let on = $state(false);
  return {
    get on() {
      return on;
    },
    async run(f: () => Promise<unknown>) {
      if (on) return;
      on = true;
      try {
        await f();
      } finally {
        on = false;
      }
    },
  };
}

/** A button that asks twice: `hit(key)` arms the key and returns false; a second `hit` of it within `ms` returns true. Arming
 * another key, `clear()` and the time run out disarm it. */
export function useArmed(ms = 4000) {
  let key = $state<string | null>(null);
  let timer: ReturnType<typeof setTimeout> | undefined;
  $effect(() => () => clearTimeout(timer));
  const clear = () => {
    clearTimeout(timer);
    key = null;
  };
  return {
    clear,
    is: (k: string) => key === k,
    hit(k: string) {
      const again = key === k;
      clear();
      if (!again) {
        key = k;
        timer = setTimeout(clear, ms);
      }
      return again;
    },
  };
}

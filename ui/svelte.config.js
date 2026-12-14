import { vitePreprocess } from '@sveltejs/vite-plugin-svelte';
import { readFileSync, readdirSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

// REQ: API-005 — the class that ties a component's CSS to it is `_` and a short base-36 number, not `svelte-` and a hash of
// the CSS: the same elements, selectors and look, with a class name of two or three characters in the script and in the
// stylesheet. The number is the place of the file among the sorted `.svelte` files under `src/` that have a `<style>`
// block, so two components never share one. No class in `src/` starts with `_`. A file this does not know keeps the
// default name.
const src = fileURLToPath(new URL('./src', import.meta.url));
const slashed = (p) => relative(src, p).split('\\').join('/');
function* styled(dir) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) yield* styled(p);
    else if (p.endsWith('.svelte') && /<style[\s>]/.test(readFileSync(p, 'utf8'))) yield slashed(p);
  }
}
const ids = new Map([...styled(src)].sort().map((p, i) => [p, `_${i.toString(36)}`]));

export default {
  preprocess: vitePreprocess(),
  compilerOptions: {
    cssHash: ({ filename, css, hash }) => (filename && ids.get(slashed(filename))) || `svelte-${hash(css)}`,
  },
};

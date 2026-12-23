// Runs Outpost's whole test suite against its source, without building the workspace first.
//   OUTPOST_ROOT=/path/to/outpost node /path/to/outpost/node_modules/vitest/vitest.mjs run --config outpost-live/vitest.config.mjs
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
const root = resolve(process.env.OUTPOST_ROOT);
const alias = [];
for (const group of ['packages', 'adapters', 'apps'])
  for (const dir of readdirSync(join(root, group))) {
    const manifest = join(root, group, dir, 'package.json');
    const entry = join(root, group, dir, 'src', 'index.ts');
    if (!existsSync(manifest) || !existsSync(entry)) continue;
    const name = JSON.parse(readFileSync(manifest, 'utf8')).name;
    alias.push({ find: new RegExp('^' + name.replace(/[/.]/g, m => '[' + m + ']') + '$'), replacement: entry });
  }
export default {
  root,
  resolve: { alias },
  test: { include: ['{packages,adapters,apps}/*/src/**/*.test.ts'], exclude: ['**/node_modules/**', '**/dist/**'], testTimeout: 20000 }
};

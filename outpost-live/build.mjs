// Bundles Outpost's real adapter twice, so the page can run both versions side by side in the browser.
//   node outpost-live/build.mjs <outpost at a664c95> <same commit with the patch applied> <out dir>
// Both checkouts need their dependencies installed (bun install).
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const [headRoot, fixedRoot, outDir] = process.argv.slice(2).map(p => resolve(p));
if (!outDir) throw new Error('usage: node build.mjs <outpost head> <outpost patched> <out dir>');
const here = dirname(fileURLToPath(import.meta.url));
const { build } = createRequire(join(headRoot, 'node_modules', 'vite', 'package.json'))('esbuild');

const aliasesFor = root => {
  const alias = { 'node:fs/promises': join(here, 'no-node.ts'), 'node:path': join(here, 'no-node.ts') };
  for (const group of ['packages', 'adapters'])
    for (const dir of readdirSync(join(root, group))) {
      const manifest = join(root, group, dir, 'package.json');
      const entry = join(root, group, dir, 'src', 'index.ts');
      if (existsSync(manifest) && existsSync(entry)) alias[JSON.parse(readFileSync(manifest, 'utf8')).name] = entry;
    }
  return alias;
};

mkdirSync(outDir, { recursive: true });
const shared = { bundle: true, format: 'esm', platform: 'browser', target: 'es2022', minify: true, legalComments: 'linked', logLevel: 'warning' };
for (const [name, root] of [['head', headRoot], ['fixed', fixedRoot]]) {
  const proxy = join(root, 'apps', 'mcp-proxy', 'src');
  await build({
    ...shared,
    outfile: join(outDir, `${name}.js`),
    stdin: { contents: `export { run, TOOL_CALL } from ${JSON.stringify(join(here, 'harness.ts'))};`, resolveDir: here, loader: 'ts' },
    alias: aliasesFor(root),
    nodePaths: [join(root, 'node_modules')],
    plugins: [{
      name: 'mcp-proxy-helpers',
      setup(b) {
        // The package index also starts a Node server, so take the three files its examples import from.
        b.onResolve({ filter: /^@metorial\/mcp-proxy$/ }, () => ({ path: 'helpers', namespace: 'mcp-proxy' }));
        b.onLoad({ filter: /.*/, namespace: 'mcp-proxy' }, () => ({
          resolveDir: proxy,
          loader: 'ts',
          contents: "export * from './middleware'; export * from './tools'; export * from './error-response';"
        }));
      }
    }]
  });
}
if (existsSync(join(here, 'page.ts'))) {
  await build({ ...shared, entryPoints: [join(here, 'page.ts')], outfile: join(outDir, 'page.js'), external: ['./head.js', './fixed.js'] });
  copyFileSync(join(here, 'index.html'), join(outDir, 'index.html'));
  copyFileSync(join(headRoot, 'LICENSE'), join(outDir, 'OUTPOST-LICENSE.txt'));
}

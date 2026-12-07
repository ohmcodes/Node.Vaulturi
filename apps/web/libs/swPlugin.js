// Vite plugin: after the build, write dist/sw.js with the exact list of built files. The desktop app
// registers it so the application itself still loads when the server cannot be reached. It never
// touches /api or /ws, so no vault data passes through this cache.
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join, relative, resolve } from 'node:path';

const walk = (dir) => readdirSync(dir, { withFileTypes: true }).flatMap((d) => (d.isDirectory() ? walk(join(dir, d.name)) : [join(dir, d.name)]));

export default function swPlugin() {
  let out;
  return {
    name: 'vaulturi-sw',
    apply: 'build',
    configResolved: (c) => { out = resolve(c.root, c.build.outDir); },
    closeBundle() {
      const files = walk(out).filter((f) => !f.endsWith('sw.js')).sort();
      const hash = createHash('sha256');
      for (const f of files) hash.update(readFileSync(f));
      const urls = files.map((f) => `/${relative(out, f).replaceAll('\\', '/')}`);
      const template = readFileSync(new URL('./sw.template.js', import.meta.url), 'utf8');
      writeFileSync(join(out, 'sw.js'), template.replace('__CACHE__', `vaulturi-shell-${hash.digest('hex').slice(0, 12)}`).replace('__FILES__', JSON.stringify(urls)));
    },
  };
}

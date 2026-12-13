import { readdir, rm } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { material, rejectInherited, verifyRotation } from './build-guards.mjs';
process.chdir(fileURLToPath(new URL('../', import.meta.url)));
await rejectInherited('.');
const retired = await material('.next', false);
if (process.env.ASTRA_NEXT_TMPFS === '1') {
  for (const entry of await readdir('.next')) {
    await rm(`.next/${entry}`, { recursive: true, force: true });
  }
} else {
  await rm('.next', { recursive: true, force: true });
}
const result = spawnSync(process.execPath, ['node_modules/next/dist/bin/next', 'build'], { stdio: 'inherit', env: { ...process.env, NEXT_TELEMETRY_DISABLED: '1' } });
if (result.status !== 0) process.exit(result.status || 1);
const fresh = await material('.next');
verifyRotation(fresh, retired);
console.log(`PASS: four required production manifests and optional preview cache validated; ${fresh.length} material entries verified; zero prior values reused`);

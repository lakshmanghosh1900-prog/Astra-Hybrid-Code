import { spawn } from 'node:child_process';
import { cp } from 'node:fs/promises';
// Build in the container writable layer: image contains no generated Next keys.
const build = spawn(process.execPath, ['scripts/clean-build.mjs'], { stdio: 'inherit' });
const code = await new Promise(resolve => build.once('exit', resolve).once('error', () => resolve(1)));
if (code !== 0) process.exit(code || 1);
await cp('.next/static', '.next/standalone/.next/static', { recursive: true });
const server = spawn(process.execPath, ['.next/standalone/server.js'], { stdio: 'inherit' });
for (const signal of ['SIGTERM', 'SIGINT']) process.on(signal, () => server.kill(signal));
server.once('exit', code => process.exit(code || 0));
server.once('error', () => process.exit(1));

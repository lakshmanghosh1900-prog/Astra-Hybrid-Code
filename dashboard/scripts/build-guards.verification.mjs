import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdtemp, mkdir, writeFile, rm, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { locations, material, rejectInherited, verifyRotation } from './build-guards.mjs';

async function fixture() {
 const root = await mkdtemp(join(tmpdir(), 'astra-guards-'));
 const preview = { previewModeId: randomBytes(16).toString('hex'),
  previewModeSigningKey: randomBytes(32).toString('hex'),
  previewModeEncryptionKey: randomBytes(32).toString('hex') };
 const action = { encryptionKey: randomBytes(32).toString('base64') };
 for (const [name, field] of locations) {
  await mkdir(dirname(join(root, name)), { recursive: true });
  const entry = field || name.includes('previewinfo') ? preview : action;
  await writeFile(join(root, name), JSON.stringify(field ? { [field]: entry } : entry));
 }
 return root;
}

test('complete fresh inventory and cross-category stale reuse rejection', async () => {
 const root = await fixture();
 try {
  const fresh = await material(root);
  assert.equal(fresh.length, 11);
  verifyRotation(fresh, []);
  for (const value of fresh) assert.throws(() => verifyRotation(fresh, [value]));
 } finally { await rm(root, { recursive: true, force: true }); }
});
for (const [name, field, keys] of locations) {
 test(`manifest absence policy, parsing and field formats: ${name}`, async () => {
  const root = await fixture();
  try {
   const path = join(root, name), saved = await readFile(path);
   await rm(path);
   if (name === 'cache/.previewinfo') assert.equal((await material(root)).length, 8);
   else await assert.rejects(material(root));
   await writeFile(path, '{'); await assert.rejects(material(root));
   await writeFile(path, '{}'); await assert.rejects(material(root));
   for (const key of keys) {
    const data = JSON.parse(saved), entry = field ? data[field] : data;
    entry[key] = 'invalid-format';
    await writeFile(path, JSON.stringify(data)); await assert.rejects(material(root));
   }
   await writeFile(path, saved); assert.equal((await material(root)).length, 11);
  } finally { await rm(root, { recursive: true, force: true }); }
 });
}
test('divergent standalone material is rejected', async () => {
 const root = await fixture();
 try {
  const path = join(root, locations[4][0]);
  await writeFile(path, JSON.stringify({ encryptionKey: randomBytes(32).toString('base64') }));
  await assert.rejects(material(root));
 } finally { await rm(root, { recursive: true, force: true }); }
});
test('inherited process and local env assignment guards', async () => {
 const root = await fixture();
 try {
  await rejectInherited(root, {});
  await assert.rejects(rejectInherited(root, { NEXT_SERVER_ACTIONS_ENCRYPTION_KEY: '' }));
  for (const name of ['.env', '.env.local', '.env.production', '.env.production.local', '.env.custom']) {
   for (const assignment of ['NEXT_SERVER_ACTIONS_ENCRYPTION_KEY=', 'export NEXT_SERVER_ACTIONS_ENCRYPTION_KEY="synthetic"', 'NEXT_SERVER_ACTIONS_ENCRYPTION_KEY: synthetic']) {
    await writeFile(join(root, name), assignment);
    await assert.rejects(rejectInherited(root, {}));
   }
   await writeFile(join(root, name), '# NEXT_SERVER_ACTIONS_ENCRYPTION_KEY=comment\nUNRELATED=synthetic');
   await rejectInherited(root, {}); await rm(join(root, name));
  }
 } finally { await rm(root, { recursive: true, force: true }); }
});
test('Docker ownership, isolated build context and EOF hygiene', async () => {
 const text = await readFile(new URL('../Dockerfile', import.meta.url), 'utf8');
 assert.match(text, /RUN mkdir \.next && chown node:node \.next\s+USER node/);
 assert.doesNotMatch(text, /chown -R node:node \/app/);
 assert.match(text, /ASTRA_NEXT_TMPFS=1/);
 assert.ok(text.endsWith('\n') && !text.endsWith('\n\n'));
 assert.doesNotMatch(text, /RUN npm run build/);
 const ignore = await readFile(new URL('../.dockerignore', import.meta.url), 'utf8');
 for (const pattern of ['.next', '**/.next', '**/.env', '**/.env.*']) assert.ok(ignore.split(/\r?\n/).includes(pattern));
});

test('present stale preview cache rejected even when absent in fresh production build', async () => {
 const root = await fixture();
 try {
  const retired = await material(root);
  await rm(join(root, 'cache/.previewinfo'));
  const fresh = await material(root);
  assert.throws(() => verifyRotation(fresh, retired));
 } finally { await rm(root, { recursive: true, force: true }); }
});

test('optional cache absence passes but present divergent cache fails', async () => {
 const root = await fixture();
 try {
  const path = join(root, 'cache/.previewinfo');
  const data = JSON.parse(await readFile(path));
  data.previewModeSigningKey = randomBytes(32).toString('hex');
  await writeFile(path, JSON.stringify(data));
  await assert.rejects(material(root));
  await rm(path);
  assert.equal((await material(root)).length, 8);
 } finally { await rm(root, { recursive: true, force: true }); }
});
test('missing required production inventory cannot be replaced by optional cache', async () => {
 const root = await fixture();
 try {
  await rm(join(root, 'standalone/.next/server/server-reference-manifest.json'));
  await assert.rejects(material(root));
 } finally { await rm(root, { recursive: true, force: true }); }
});

import { readFile, readdir } from 'node:fs/promises';
export const locations = [ ['cache/.previewinfo', null, ['previewModeId','previewModeSigningKey','previewModeEncryptionKey']], ['prerender-manifest.json','preview',['previewModeId','previewModeSigningKey','previewModeEncryptionKey']], ['standalone/.next/prerender-manifest.json','preview',['previewModeId','previewModeSigningKey','previewModeEncryptionKey']], ['server/server-reference-manifest.json',null,['encryptionKey']], ['standalone/.next/server/server-reference-manifest.json',null,['encryptionKey']] ];
export async function material(root, required = true) {
 const values = [];
 const entries = new Map();
 for (const [name, field, keys] of locations) {
  let data;
  try { data = JSON.parse(await readFile(`${root}/${name}`, 'utf8')); }
  catch (error) { if ((!required || name === 'cache/.previewinfo') && error.code === 'ENOENT') continue; throw new Error(`Missing or invalid manifest: ${name}`); }
  const entry = field ? data?.[field] : data;
  entries.set(name, entry);
  for (const key of keys) {
   if (typeof entry?.[key] !== 'string' || !entry[key].trim()) throw new Error(`Missing material in manifest: ${name}`);
   const value = entry[key];
   const valid = key === 'encryptionKey'
     ? /^[A-Za-z0-9+/]{43}=$/.test(value) && Buffer.from(value, 'base64').length === 32
       && Buffer.from(value, 'base64').toString('base64') === value
     : new RegExp(`^[a-f0-9]{${key === 'previewModeId' ? 32 : 64}}$`, 'i').test(value);
   if (!valid) throw new Error(`Invalid material format in manifest: ${name}`);
   values.push(value);
  }
 }
 if (required) {
  const preview = entries.get('prerender-manifest.json');
  for (const name of ['standalone/.next/prerender-manifest.json', 'cache/.previewinfo']) {
   const other = entries.get(name);
   if (other && ['previewModeId','previewModeSigningKey','previewModeEncryptionKey'].some(key => other[key] !== preview[key])) throw new Error('Inconsistent preview material across manifests');
  }
  if (entries.get('server/server-reference-manifest.json').encryptionKey !== entries.get('standalone/.next/server/server-reference-manifest.json').encryptionKey) throw new Error('Inconsistent server-reference material');
 }
 return values;
}
export function verifyRotation(fresh, retired) {
 if (fresh.some(value => retired.includes(value))) throw new Error('Stale generated material; build refused');
}
export async function rejectInherited(root, env = process.env) {
 if (Object.hasOwn(env, 'NEXT_SERVER_ACTIONS_ENCRYPTION_KEY')) throw new Error('Inherited server-action key prohibited');
 for (const name of await readdir(root)) {
  if (!name.startsWith('.env')) continue;
  const content = await readFile(`${root}/${name}`, 'utf8');
  if (/^\s*(?:export\s+)?NEXT_SERVER_ACTIONS_ENCRYPTION_KEY(?:\s*=|\s*:\s)/m.test(content)) throw new Error('Inherited server-action key in local environment file prohibited');
 }
}

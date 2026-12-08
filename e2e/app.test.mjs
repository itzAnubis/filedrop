// End-to-end tests over real HTTP against a freshly built FileDrop binary.
//
// Run:
//   cargo build
//   node --test e2e
//
// Uses only Node built-ins (node:test, fetch, FormData, Blob), so no npm install
// is required. The server runs on a random free port with a throwaway database.

import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';

const exe =
  process.env.FILEDROP_EXE ||
  (process.platform === 'win32' ? 'target/debug/filedrop.exe' : 'target/debug/filedrop');

let server;
let base;
let tempDir;
let logs = '';

function freePort() {
  return new Promise((resolve, reject) => {
    const probe = net.createServer();
    probe.once('error', reject);
    probe.listen(0, '127.0.0.1', () => {
      const { port } = probe.address();
      probe.close(() => resolve(port));
    });
  });
}

async function waitForHealth() {
  for (let attempt = 0; attempt < 150; attempt += 1) {
    try {
      const res = await fetch(`${base}/api/health`);
      if (res.ok) return;
    } catch {
      // server not up yet
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(`FileDrop did not start.\n${logs}`);
}

class Client {
  constructor() {
    this.cookies = new Map();
  }

  async fetch(urlPath, options = {}) {
    const headers = new Headers(options.headers || {});
    if (this.cookies.size > 0) {
      headers.set(
        'cookie',
        [...this.cookies.entries()].map(([name, value]) => `${name}=${value}`).join('; '),
      );
    }
    const res = await fetch(base + urlPath, { ...options, headers, redirect: 'manual' });
    for (const raw of res.headers.getSetCookie()) {
      const [pair] = raw.split(';');
      const index = pair.indexOf('=');
      const name = pair.slice(0, index);
      const value = pair.slice(index + 1);
      if (value) this.cookies.set(name, value);
      else this.cookies.delete(name);
    }
    return res;
  }

  form(urlPath, data) {
    return this.fetch(urlPath, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams(data).toString(),
    });
  }
}

function basicAuth(username, password) {
  return `Basic ${Buffer.from(`${username}:${password}`).toString('base64')}`;
}

async function login(client, username, password) {
  const res = await client.form('/login', { username, password, next: '/' });
  assert.equal(res.status, 303, `login failed for ${username}: ${await res.text()}`);
}

before(async () => {
  const exePath = path.resolve(exe);
  if (!existsSync(exePath)) {
    throw new Error(`Missing ${exePath}. Run "cargo build" first.`);
  }

  tempDir = mkdtempSync(path.join(os.tmpdir(), 'filedrop-e2e-'));
  const port = await freePort();
  base = `http://127.0.0.1:${port}`;

  server = spawn(exePath, [], {
    cwd: tempDir,
    env: {
      ...process.env,
      FILEDROP_BIND: `127.0.0.1:${port}`,
      FILEDROP_MASTER_KEY: '11'.repeat(32),
      FILEDROP_DB_PATH: 'storage/filedrop.db',
      FILEDROP_BLOB_DIR: 'storage/blobs',
      FILEDROP_MAX_UPLOAD_MB: '10',
      FILEDROP_REAPER_INTERVAL_SECS: '1',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  server.stdout.on('data', (chunk) => {
    logs += chunk;
  });
  server.stderr.on('data', (chunk) => {
    logs += chunk;
  });

  await waitForHealth();
});

after(async () => {
  if (server) {
    const exited = new Promise((resolve) => server.once('exit', resolve));
    server.kill();
    await Promise.race([exited, new Promise((resolve) => setTimeout(resolve, 3000))]);
  }
  if (tempDir) {
    rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  }
});

test('health endpoint reports an intact audit chain', async () => {
  const res = await fetch(`${base}/api/health`);
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.status, 'ok');
  assert.equal(body.audit_chain_intact, true);
  assert.ok(body.db_pool.max >= 1);
});

test('login, dashboard access, and bad credentials', async () => {
  const anonymous = new Client();
  const redirect = await anonymous.fetch('/');
  assert.equal(redirect.status, 303);
  assert.match(redirect.headers.get('location'), /\/login/);

  const bad = new Client();
  const badLogin = await bad.form('/login', {
    username: 'ahmed',
    password: 'wrong-password',
    next: '/',
  });
  assert.equal(badLogin.status, 200);
  assert.equal(bad.cookies.has('filedrop_session'), false);

  const ahmed = new Client();
  await login(ahmed, 'ahmed', 'FileDrop@123');
  assert.ok(ahmed.cookies.has('filedrop_session'));

  const dashboard = await ahmed.fetch('/');
  assert.equal(dashboard.status, 200);
  assert.match(await dashboard.text(), /Dashboard|لوحة التحكم/);
});

test('transfer upload, recipient download, trash, and restore', async () => {
  const ahmed = new Client();
  await login(ahmed, 'ahmed', 'FileDrop@123');
  const youssef = new Client();
  await login(youssef, 'youssef', 'FileDrop@123');

  const upload = new FormData();
  upload.append('file', new Blob(['transfer payload'], { type: 'text/plain' }), 'e2e-transfer.txt');
  upload.append('visibility_mode', 'specific_users');
  // Fresh DB seed order: admin=1, ahmed=2, youssef=3.
  upload.append('recipient_ids', '3');
  upload.append('expires_in_hours', '24');

  const uploadRes = await ahmed.fetch('/upload', { method: 'POST', body: upload });
  assert.equal(uploadRes.status, 303);
  const location = uploadRes.headers.get('location');
  const transferId = location.match(/uploaded:([^:&]+)/)?.[1];
  assert.ok(transferId, `unexpected upload redirect: ${location}`);

  const gate = await youssef.fetch(`/d/${transferId}`);
  assert.equal(gate.status, 200);
  assert.match(await gate.text(), /e2e-transfer\.txt/);

  const download = await youssef.fetch(`/d/${transferId}/download`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: 'pin=',
  });
  assert.equal(download.status, 200);
  assert.equal(await download.text(), 'transfer payload');

  const deleted = await ahmed.fetch(`/d/${transferId}/delete`, { method: 'POST' });
  assert.equal(deleted.status, 200);

  const trash = await ahmed.fetch('/trash');
  assert.equal(trash.status, 200);
  assert.match(await trash.text(), new RegExp(transferId));

  const restored = await ahmed.fetch(`/d/${transferId}/undelete`, { method: 'POST' });
  assert.equal(restored.status, 303);

  const trashAfter = await ahmed.fetch('/trash');
  assert.doesNotMatch(await trashAfter.text(), new RegExp(transferId));
});

test('shared drive, WebDAV read/write, and SSE', async () => {
  const ahmed = new Client();
  await login(ahmed, 'ahmed', 'FileDrop@123');
  const auth = { Authorization: basicAuth('ahmed', 'FileDrop@123') };

  const create = await ahmed.form('/drives', {
    name: 'E2E Drive',
    description: 'created by e2e test',
    departments: 'Logistics',
    department_role: 'contribute',
    password: '',
    preview_only: '',
    quota_mb: '',
  });
  assert.equal(create.status, 303);
  const driveId = create.headers.get('location').match(/\/drives\/([^?]+)/)?.[1];
  assert.ok(driveId, 'drive id missing from redirect');

  const driveUpload = new FormData();
  driveUpload.append('folder_id', '');
  driveUpload.append(
    'files',
    new Blob(['drive payload'], { type: 'text/plain' }),
    'e2e-drive.txt',
  );
  const driveUploadRes = await ahmed.fetch(`/drives/${driveId}/upload`, {
    method: 'POST',
    body: driveUpload,
  });
  assert.equal(driveUploadRes.status, 303);

  const unauthPropfind = await fetch(`${base}/dav/${driveId}/`, {
    method: 'PROPFIND',
    headers: { Depth: '1' },
  });
  assert.equal(unauthPropfind.status, 401);

  const propfind = await fetch(`${base}/dav/${driveId}/`, {
    method: 'PROPFIND',
    headers: { ...auth, Depth: '1' },
  });
  assert.equal(propfind.status, 207);
  assert.match(await propfind.text(), /e2e-drive\.txt/);

  const download = await fetch(`${base}/dav/${driveId}/e2e-drive.txt`, { headers: auth });
  assert.equal(download.status, 200);
  assert.equal(await download.text(), 'drive payload');

  const put = await fetch(`${base}/dav/${driveId}/put.txt`, {
    method: 'PUT',
    headers: { ...auth, 'content-type': 'text/plain' },
    body: 'put payload',
  });
  assert.equal(put.status, 201);

  const mkcol = await fetch(`${base}/dav/${driveId}/sub`, {
    method: 'MKCOL',
    headers: auth,
  });
  assert.equal(mkcol.status, 201);

  const move = await fetch(`${base}/dav/${driveId}/put.txt`, {
    method: 'MOVE',
    headers: { ...auth, Destination: `${base}/dav/${driveId}/sub/put.txt` },
  });
  assert.equal(move.status, 201);

  const remove = await fetch(`${base}/dav/${driveId}/sub/put.txt`, {
    method: 'DELETE',
    headers: auth,
  });
  assert.equal(remove.status, 204);

  const gone = await fetch(`${base}/dav/${driveId}/sub/put.txt`, { headers: auth });
  assert.equal(gone.status, 404);

  const controller = new AbortController();
  const events = await ahmed.fetch('/api/events', {
    headers: { Accept: 'text/event-stream' },
    signal: controller.signal,
  });
  assert.equal(events.status, 200);
  assert.match(events.headers.get('content-type'), /text\/event-stream/);
  controller.abort();
});

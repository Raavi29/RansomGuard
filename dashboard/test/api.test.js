// API tests against a real sealed incident made by ransomguard.harness.demo
// (needs Python with the repo's requirements, and root for the cgroup freezer).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { makeApp } from '../server/index.js';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const python = process.env.PYTHON || 'python3';
let tmp; let demo; let app; let server; let base;

async function listen(a) {
  return new Promise((resolve) => { const s = a.listen(0, '127.0.0.1', () => resolve(s)); });
}
const get = (p, opts) => fetch(base + p, opts);

before(async () => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'rg-dash-'));
  const out = execFileSync(python, ['-m', 'ransomguard.harness.demo', '--store', path.join(tmp, 'demo')],
    { cwd: repo, env: { ...process.env, PYTHONPATH: repo }, encoding: 'utf8', timeout: 120000 });
  demo = JSON.parse(out);
  app = makeApp({ store: demo.store, indexDir: path.join(tmp, 'index'), python, repo });
  server = await listen(app);
  base = `http://127.0.0.1:${server.address().port}`;
});

after(() => {
  server?.close();
  app?.close();
  fs.rmSync(tmp, { recursive: true, force: true });
});

test('run list comes from the index and shows the incident', async () => {
  const runs = await (await get('/api/runs')).json();
  const r = runs.find((x) => x.run === demo.run);
  assert.ok(r, 'demo run listed');
  assert.equal(r.confirmed, 1);
  assert.equal(r.packages, 1);
  assert.equal(r.recovered, '30/30');
  assert.equal(r.meta.demo, true);
  assert.equal((await (await get('/api/runs?q=no-such-thing')).json()).length, 0);
});

test('run detail gives the response steps in order', async () => {
  const d = await (await get(`/api/runs/${demo.run}`)).json();
  const kinds = d.timeline.map((e) => e.kind);
  const order = ['decision', 'freeze', 'seal', 'receipt', 'contain', 'restore', 'recovery_verified'];
  const idx = order.map((k) => kinds.indexOf(k));
  assert.ok(idx.every((i) => i >= 0), `all steps present: ${kinds}`);
  assert.deepEqual([...idx].sort((a, b) => a - b), idx, 'steps in order');
  assert.deepEqual(d.packages, [demo.pkg]);
  assert.ok(d.custody.some((c) => c.action === 'package_received'));
  assert.ok(d.timeline.every((e) => e.wall), 'wall time kept');
});

test('verify calls the Python verifier and says PASS', async () => {
  const v = await (await get(`/api/runs/${demo.run}/packages/${demo.pkg}/verify`)).json();
  assert.equal(v.verdict, 'PASS', JSON.stringify(v.findings));
});

test('a tampered copy of the store says FAIL', async () => {
  const copy = path.join(tmp, 'tampered');
  fs.cpSync(demo.store, copy, { recursive: true });
  const dec = path.join(copy, 'runs', demo.run, 'packages', demo.pkg, 'decision.json');
  fs.chmodSync(dec, 0o644);
  fs.writeFileSync(dec, fs.readFileSync(dec, 'utf8').replace('CONFIRMED', 'NORMAL'));
  const a2 = makeApp({ store: copy, indexDir: path.join(tmp, 'index2'), python, repo });
  const s2 = await listen(a2);
  try {
    const r = await fetch(`http://127.0.0.1:${s2.address().port}/api/runs/${demo.run}/packages/${demo.pkg}/verify`);
    const v = await r.json();
    assert.equal(v.verdict, 'FAIL');
    assert.ok(v.findings.length > 0);
  } finally { s2.close(); a2.close(); }
});

test('only GET is allowed', async () => {
  for (const method of ['POST', 'PUT', 'DELETE', 'PATCH']) {
    const r = await get(`/api/runs/${demo.run}`, { method });
    assert.equal(r.status, 405, method);
  }
});

test('bad ids are refused, no path tricks', async () => {
  assert.equal((await get('/api/runs/..%2F..%2Fetc')).status, 404);
  assert.equal((await get('/api/runs/no-such-run')).status, 404);
  assert.equal((await get(`/api/runs/${demo.run}/packages/..%2Fx/verify`)).status, 400);
  assert.equal((await get(`/api/runs/${demo.run}/analysis/..%2F..%2Fkeys`)).status, 400);
});

test('analysis is labelled as not evidence', async () => {
  const a = await (await get(`/api/runs/${demo.run}/analysis/${demo.pkg}`)).json();
  assert.equal(a.label, 'analysis (not evidence)');
  assert.equal(a.check.score, 1);
  assert.ok(a.report.includes('[E1]'));
  assert.ok(a.triage.length > 0);
});

test('chain pages are capped', async () => {
  const rows = await (await get(`/api/runs/${demo.run}/chain?start=0&count=100000`)).json();
  assert.ok(rows.length > 0 && rows.length <= 500);
  assert.equal(rows[0].seq, 0);
});

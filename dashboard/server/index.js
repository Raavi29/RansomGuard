// RansomGuard dashboard API (read-only). Node/Express is used ONLY here (mentor review);
// every security part stays in Python.
//
// Plain words: this server reads the host's evidence store and shows it. It has no
// route that writes, deletes or changes anything: only GET is accepted. The SQLite
// file is a search index rebuilt from the store; it is never evidence (a database
// can be edited, the sealed files are what count). Package verification calls the
// separate Python verifier, which only reads.

import express from 'express';
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildIndex } from './indexer.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const SAFE = /^[A-Za-z0-9._-]{1,80}$/;

export function readJsonl(p, start = 0, count = Infinity) {
  if (!fs.existsSync(p)) return [];
  const lines = fs.readFileSync(p, 'utf8').split('\n').filter(Boolean);
  return lines.slice(start, start + count).map((l) => JSON.parse(l));
}

export function makeApp({ store, indexDir, python = 'python3', repo = path.resolve(here, '..', '..') }) {
  const app = express();
  const runsDir = path.join(store, 'runs');
  let index = buildIndex(store, indexDir);
  const timer = setInterval(() => { index = buildIndex(store, indexDir); }, 10000);
  timer.unref();

  app.use((req, res, next) => {
    if (req.method !== 'GET' && req.method !== 'HEAD') return res.status(405).json({ error: 'read-only dashboard' });
    res.set('Cache-Control', 'no-store');
    next();
  });
  const runDir = (req, res) => {
    const { run } = req.params;
    if (!SAFE.test(run) || !fs.existsSync(path.join(runsDir, run))) { res.status(404).json({ error: 'no such run' }); return null; }
    return path.join(runsDir, run);
  };

  app.get('/api/runs', (req, res) => {
    const q = String(req.query.q || '');
    res.json(index.search(q));
  });

  app.get('/api/runs/:run', (req, res) => {
    const d = runDir(req, res); if (!d) return;
    const chain = readJsonl(path.join(d, 'chain.jsonl'));
    const keep = new Set(['run_start', 'decision', 'shadow_decision', 'freeze', 'thaw', 'reprobe', 'snapshot', 'seal',
      'receipt', 'receipt_timeout', 'contain', 'supplement', 'restore', 'recovery_verified', 'run_end', 'responder_error']);
    const timeline = chain.filter((e) => keep.has(e.kind)).map((e) => ({ seq: e.seq, kind: e.kind, t: e.t, wall: e.wall, body: e.body }));
    const pkgs = fs.existsSync(path.join(d, 'packages')) ? fs.readdirSync(path.join(d, 'packages')) : [];
    const netChain = readJsonl(path.join(d, 'net', 'chain.jsonl'));
    const net = netChain.filter((e) => e.kind === 'net_decision' || e.kind === 'seal').map((e) => ({ seq: e.seq, kind: e.kind, body: e.body }));
    const custody = readJsonl(path.join(d, 'custody.jsonl')).map((c) => ({ time: c.time, actor: c.actor, action: c.action, details: c.details }));
    const alarms = readJsonl(path.join(d, 'alarms.jsonl'));
    const analysis = fs.existsSync(path.join(d, 'analysis')) ? fs.readdirSync(path.join(d, 'analysis')) : [];
    let meta = {};
    try { meta = JSON.parse(fs.readFileSync(path.join(d, 'meta.json'), 'utf8')); } catch { /* no meta */ }
    res.json({ run: req.params.run, meta, entries: chain.length, timeline, packages: pkgs, network: net, custody, alarms, analysis });
  });

  app.get('/api/runs/:run/chain', (req, res) => {
    const d = runDir(req, res); if (!d) return;
    const start = Math.max(0, parseInt(req.query.start || '0', 10) || 0);
    const count = Math.min(500, Math.max(1, parseInt(req.query.count || '100', 10) || 100));
    res.json(readJsonl(path.join(d, 'chain.jsonl'), start, count));
  });

  app.get('/api/runs/:run/packages/:pkg/verify', (req, res) => {
    const d = runDir(req, res); if (!d) return;
    if (!SAFE.test(req.params.pkg)) return res.status(400).json({ error: 'bad package id' });
    execFile(python, ['-m', 'ransomguard.host.verifier', '--store', store, '--run', req.params.run, '--pkg', req.params.pkg],
      { cwd: repo, env: { ...process.env, PYTHONPATH: repo }, timeout: 60000, maxBuffer: 8 << 20 }, (err, stdout) => {
        try { res.json(JSON.parse(stdout)); } catch { res.status(500).json({ error: 'verifier failed', detail: String(err).slice(0, 300) }); }
      });
  });

  app.get('/api/runs/:run/analysis/:pkg', (req, res) => {
    const d = runDir(req, res); if (!d) return;
    if (!SAFE.test(req.params.pkg)) return res.status(400).json({ error: 'bad package id' });
    const a = path.join(d, 'analysis', req.params.pkg);
    if (!fs.existsSync(a)) return res.status(404).json({ error: 'no analysis' });
    const read = (n) => (fs.existsSync(path.join(a, n)) ? fs.readFileSync(path.join(a, n), 'utf8') : null);
    res.json({ label: 'analysis (not evidence)', report: read('report.md'), check: JSON.parse(read('check.json') || 'null'),
      triage: JSON.parse(read('triage.json') || '[]') });
  });

  const dist = path.join(here, '..', 'web', 'dist');
  if (fs.existsSync(dist)) {
    app.use(express.static(dist));
    app.get('*', (req, res) => res.sendFile(path.join(dist, 'index.html')));
  }
  app.close = () => { clearInterval(timer); index.close(); };
  return app;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const store = process.env.RG_STORE;
  if (!store) { console.error('set RG_STORE to the host evidence store folder'); process.exit(2); }
  const indexDir = process.env.RG_INDEX_DIR || path.join(here, '..', 'index');
  const host = process.env.RG_DASH_HOST || '127.0.0.1';
  const port = parseInt(process.env.RG_DASH_PORT || '8780', 10);
  makeApp({ store, indexDir }).listen(port, host, () => console.log(`RansomGuard dashboard (read-only) on http://${host}:${port}`));
}

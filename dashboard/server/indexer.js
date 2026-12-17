// SQLite search index over the host store. Index only, never evidence:
// it is rebuilt from the sealed files and can be deleted at any time.
import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';

function firstLine(p) {
  if (!fs.existsSync(p)) return null;
  const fd = fs.openSync(p, 'r');
  const buf = Buffer.alloc(65536);
  const n = fs.readSync(fd, buf, 0, buf.length, 0);
  fs.closeSync(fd);
  const line = buf.subarray(0, n).toString('utf8').split('\n')[0];
  try { return JSON.parse(line); } catch { return null; }
}

export function buildIndex(store, indexDir) {
  fs.mkdirSync(indexDir, { recursive: true });
  const db = new DatabaseSync(path.join(indexDir, 'index.sqlite'));
  db.exec(`CREATE TABLE IF NOT EXISTS runs (run TEXT PRIMARY KEY, meta TEXT, entries INTEGER, decisions INTEGER,
           confirmed INTEGER, packages INTEGER, net_packages INTEGER, recovered TEXT, mtime REAL)`);
  const runsDir = path.join(store, 'runs');
  const upsert = db.prepare(`INSERT OR REPLACE INTO runs VALUES (?,?,?,?,?,?,?,?,?)`);
  const seen = db.prepare('SELECT mtime FROM runs WHERE run = ?');
  if (fs.existsSync(runsDir)) {
    for (const run of fs.readdirSync(runsDir)) {
      const chainPath = path.join(runsDir, run, 'chain.jsonl');
      if (!fs.existsSync(chainPath)) continue;
      const mtime = fs.statSync(chainPath).mtimeMs;
      const old = seen.get(run);
      if (old && old.mtime === mtime) continue;
      const lines = fs.readFileSync(chainPath, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
      const decisions = lines.filter((e) => e.kind === 'decision');
      const rv = lines.filter((e) => e.kind === 'recovery_verified').pop();
      const meta = firstLine(path.join(runsDir, run, 'meta.json')) || {};
      const pk = path.join(runsDir, run, 'packages');
      const npk = path.join(runsDir, run, 'net', 'packages');
      upsert.run(run, JSON.stringify(meta).slice(0, 4000), lines.length, decisions.length,
        decisions.filter((d) => d.body.state === 'CONFIRMED').length,
        fs.existsSync(pk) ? fs.readdirSync(pk).length : 0, fs.existsSync(npk) ? fs.readdirSync(npk).length : 0,
        rv ? `${rv.body.ok}/${rv.body.total}` : null, mtime);
    }
  }
  const search = db.prepare(`SELECT * FROM runs WHERE run LIKE ? OR meta LIKE ? ORDER BY mtime DESC LIMIT 500`);
  return {
    search: (q) => search.all(`%${q}%`, `%${q}%`).map((r) => ({ ...r, meta: JSON.parse(r.meta || '{}') })),
    close: () => db.close(),
  };
}

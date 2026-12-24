// RansomGuard evidence viewer (read-only).
//
// Plain words: this page only reads. It lists the runs in the host store, shows
// what happened in each one (the timeline from the hash chain), and can ask the
// separate Python verifier to re-check a sealed package. AI output is shown in
// its own tab and labelled "analysis (not evidence)".
import { useCallback, useEffect, useState } from 'react';

async function api(p) {
  const r = await fetch(p);
  const j = await r.json().catch(() => ({}));
  if (!r.ok && !j.verdict) throw new Error(j.error || r.statusText);
  return j;
}

const short = (v, n = 14) => (typeof v === 'string' && v.length > n ? `${v.slice(0, n)}…` : v);

// One plain sentence per chain entry kind; falls back to the scalar fields.
export function describe(kind, b = {}) {
  switch (kind) {
    case 'decision': return `${b.detector || 'detector'} moved family ${b.family} from ${b.from || '?'} to ${b.state} (${b.reason || 'no reason given'})`;
    case 'shadow_decision': return `shadow ${b.detector || 'detector'} said ${b.state} for family ${b.family} (recorded only, takes no action)`;
    case 'freeze': return `froze family ${b.family} with ${b.method}${b.ok === false ? ' (FAILED)' : ''}`;
    case 'thaw': return `thawed family ${b.family}: the deep re-check did not confirm`;
    case 'reprobe': return `deep re-check while frozen for family ${b.family}`;
    case 'snapshot': return `${b.kind || ''} snapshot ${b.name}${b.ok === false ? ` failed: ${b.error}` : ''}`;
    case 'seal': return `sealed package ${b.pkg}, manifest ${short(b.manifest_sha256)}`;
    case 'receipt': return `host signed a receipt for ${b.pkg} at ${b.host_time}`;
    case 'receipt_timeout': return `no receipt in time for ${b.pkg}: contained anyway`;
    case 'contain': return `stopped family ${b.family} with ${b.method}`;
    case 'supplement': return `sent ${b.sent} extra files after the seal (${b.stored} stored, ${b.refused} refused)`;
    case 'restore': return `restored ${b.restored} files from the last clean snapshot, quarantined ${b.quarantined}`;
    case 'recovery_verified': return `recovery check: ${b.ok}/${b.total} files match the baseline, ${b.lost_count} lost`;
    case 'responder_error': return `responder error: ${b.error || JSON.stringify(b).slice(0, 120)}`;
    default: {
      const kv = Object.entries(b || {}).filter(([, v]) => v === null || typeof v !== 'object').slice(0, 4);
      return kv.map(([k, v]) => `${k}=${short(String(v), 24)}`).join(' · ') || '—';
    }
  }
}

function tone(kind, body = {}) {
  if (kind === 'decision') return body.state === 'CONFIRMED' ? 'bad' : body.state === 'SUSPICIOUS' ? 'warn' : '';
  if (['seal', 'receipt', 'recovery_verified'].includes(kind)) return body.lost_count > 0 ? 'bad' : 'good';
  if (['receipt_timeout', 'responder_error'].includes(kind)) return 'bad';
  if (['freeze', 'contain'].includes(kind)) return 'warn';
  return '';
}

function label(run) {
  const s = (run.meta && run.meta.spec) || {};
  if (run.meta && run.meta.demo) return 'demo incident';
  return [s.workload, s.mode, s.emulator && s.workload && /^[PN]\d/.test(s.workload) ? s.emulator : null].filter(Boolean).join(' · ') || '—';
}

function RunList({ runs, selected, onSelect, q, setQ }) {
  return (
    <aside className="runs">
      <input className="search" placeholder="Search runs (P1, respond, tar_gzip…)" value={q} onChange={(e) => setQ(e.target.value)} />
      <ol>
        {runs.map((r) => (
          <li key={r.run}>
            <button className={r.run === selected ? 'run sel' : 'run'} onClick={() => onSelect(r.run)}>
              <span className="mono">{r.run}</span>
              <span className="what">{label(r)}</span>
              <span className="chips">
                {r.confirmed > 0 ? <em className="chip bad">confirmed</em> : <em className="chip">no alarm</em>}
                {r.packages > 0 && <em className="chip">{r.packages} pkg</em>}
                {r.net_packages > 0 && <em className="chip">net</em>}
                {r.recovered && <em className="chip good">recovered {r.recovered}</em>}
              </span>
            </button>
          </li>
        ))}
        {runs.length === 0 && <li className="empty">No runs match.</li>}
      </ol>
    </aside>
  );
}

function Timeline({ items }) {
  if (!items.length) return <p className="empty">No response steps were logged in this run.</p>;
  return (
    <ol className="timeline">
      {items.map((e) => (
        <li key={e.seq} className={tone(e.kind, e.body)}>
          <span className="seq mono">#{e.seq}</span>
          <span className="kind">{e.kind.replace(/_/g, ' ')}</span>
          <span className="text">{describe(e.kind, e.body)}</span>
          <span className="when mono">{e.wall ? String(e.wall).slice(11, 23) : ''}</span>
        </li>
      ))}
    </ol>
  );
}

function Packages({ run, pkgs }) {
  const [res, setRes] = useState({});
  const verify = async (p) => {
    setRes((r) => ({ ...r, [p]: { busy: true } }));
    try { const v = await api(`/api/runs/${run}/packages/${p}/verify`); setRes((r) => ({ ...r, [p]: { v } })); }
    catch (e) { setRes((r) => ({ ...r, [p]: { err: e.message } })); }
  };
  if (!pkgs.length) return <p className="empty">No sealed package in this run (nothing was confirmed, or it was a watch-only run).</p>;
  return (
    <div className="pkgs">
      <p className="note">Verification runs the separate Python verifier on the stored files. It checks the hash chain, the manifest, the seal and the host's signed receipt. It changes nothing.</p>
      {pkgs.map((p) => {
        const r = res[p] || {};
        return (
          <div className="pkg" key={p}>
            <span className="mono">{p}</span>
            <button onClick={() => verify(p)} disabled={r.busy}>{r.busy ? 'Checking…' : r.v ? 'Verify again' : 'Verify'}</button>
            {r.v && <strong className={r.v.verdict === 'PASS' ? 'verdict good' : 'verdict bad'}>{r.v.verdict}</strong>}
            {r.err && <span className="verdict bad">{r.err}</span>}
            {r.v && r.v.checked && <span className="sub">{r.v.checked.items} items, {r.v.checked.chain_entries} chain entries checked</span>}
            {r.v && r.v.findings && r.v.findings.length > 0 && (
              <ul className="findings">{r.v.findings.map((f, i) => <li key={i}>{f.where || f.check}: {f.problem || f.msg || JSON.stringify(f)}</li>)}</ul>
            )}
          </div>
        );
      })}
    </div>
  );
}

function Network({ items }) {
  if (!items.length) return <p className="empty">No network witness in this run. Remote-encryption runs (N1–N3) have one.</p>;
  return <Timeline items={items.map((e) => ({ ...e, kind: e.kind === 'seal' ? 'seal' : 'decision' }))} />;
}

function Custody({ items, alarms }) {
  return (
    <div>
      {alarms.length > 0 && (
        <div className="alarms">{alarms.map((a, i) => <p key={i} className="bad">Alarm: {a.kind} {JSON.stringify(a.details || {})}</p>)}</div>
      )}
      <p className="note">Every action on the evidence, signed by the host key and linked to the record before it.</p>
      <table className="custody">
        <thead><tr><th>time (UTC)</th><th>who</th><th>action</th><th>details</th></tr></thead>
        <tbody>
          {items.map((c, i) => (
            <tr key={i}><td className="mono">{String(c.time).slice(11, 23)}</td><td>{c.actor}</td><td>{c.action.replace(/_/g, ' ')}</td>
              <td className="mono small">{short(JSON.stringify(c.details || {}), 110)}</td></tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Chain({ run, total }) {
  const [start, setStart] = useState(0);
  const [rows, setRows] = useState([]);
  useEffect(() => { api(`/api/runs/${run}/chain?start=${start}&count=50`).then(setRows).catch(() => setRows([])); }, [run, start]);
  return (
    <div>
      <div className="pager">
        <button disabled={start === 0} onClick={() => setStart(Math.max(0, start - 50))}>Earlier</button>
        <span>entries {start}–{Math.min(start + 50, total) - 1} of {total}</span>
        <button disabled={start + 50 >= total} onClick={() => setStart(start + 50)}>Later</button>
      </div>
      <table className="chain">
        <thead><tr><th>seq</th><th>kind</th><th>prev (hash of the entry before)</th><th>mac</th></tr></thead>
        <tbody>{rows.map((e) => <tr key={e.seq}><td className="mono">{e.seq}</td><td>{e.kind}</td><td className="mono small">{short(e.prev, 24)}</td><td className="mono small">{short(e.mac, 16)}</td></tr>)}</tbody>
      </table>
    </div>
  );
}

function Analysis({ run, pkgs }) {
  const [a, setA] = useState(null);
  const [err, setErr] = useState('');
  useEffect(() => {
    setA(null); setErr('');
    if (pkgs[0]) api(`/api/runs/${run}/analysis/${pkgs[0]}`).then(setA).catch((e) => setErr(e.message));
  }, [run, pkgs]);
  if (!pkgs.length) return <p className="empty">No AI analysis: the AI steps only run after a sealed package passes the verifier.</p>;
  if (err) return <p className="empty">{err}</p>;
  if (!a) return <p className="empty">Loading…</p>;
  return (
    <div className="analysis">
      <p className="banner">{a.label}. Written after the seal by a language model from a code-built facts table. Each sentence cites a fact id; the checker marks unsupported sentences.</p>
      {a.check && <p><strong>{a.check.supported}/{a.check.sentences}</strong> sentences supported by the facts (score {a.check.score}).</p>}
      {a.check && a.check.rows && a.check.rows.some((r) => !r.supported) && (
        <ul className="findings">{a.check.rows.filter((r) => !r.supported).map((r, i) => <li key={i}>Unsupported: {r.sentence}</li>)}</ul>
      )}
      {a.triage && a.triage.length > 0 && (
        <>
          <h3>Triage advice (advisory only, takes no action)</h3>
          <ul>{a.triage.map((t, i) => <li key={i}>{t.advice} <span className="mono small">[{(t.cites || []).join(', ')}]</span></li>)}</ul>
        </>
      )}
      <h3>Report</h3>
      <pre className="report">{a.report}</pre>
    </div>
  );
}

const TABS = ['Timeline', 'Packages', 'Network', 'Custody', 'Chain', 'Analysis'];

export default function App() {
  const [q, setQ] = useState('');
  const [runs, setRuns] = useState([]);
  const [sel, setSel] = useState(null);
  const [run, setRun] = useState(null);
  const [tab, setTab] = useState('Timeline');
  const [err, setErr] = useState('');

  useEffect(() => {
    const t = setTimeout(() => api(`/api/runs?q=${encodeURIComponent(q)}`).then((r) => { setRuns(r); setErr(''); }).catch((e) => setErr(e.message)), 200);
    return () => clearTimeout(t);
  }, [q]);
  const open = useCallback((id) => {
    setSel(id); setRun(null);
    api(`/api/runs/${id}`).then(setRun).catch((e) => setErr(e.message));
  }, []);

  return (
    <div className="app">
      <header>
        <h1>RansomGuard <span>evidence viewer</span></h1>
        <p className="ro">Read-only. The search index is a convenience copy; the sealed files in the host store are the evidence.</p>
      </header>
      {err && <p className="error">{err}</p>}
      <main>
        <RunList runs={runs} selected={sel} onSelect={open} q={q} setQ={setQ} />
        <section className="detail">
          {!sel && <p className="empty big">Pick a run on the left.</p>}
          {sel && !run && <p className="empty">Loading {sel}…</p>}
          {run && (
            <>
              <h2 className="mono">{run.run}</h2>
              <p className="sub">{run.entries} chain entries · {run.packages.length} sealed package(s) · {run.network.length ? 'network witness present' : 'host only'}</p>
              <nav className="tabs">
                {TABS.map((t) => <button key={t} className={t === tab ? 'on' : ''} onClick={() => setTab(t)}>{t}</button>)}
              </nav>
              {tab === 'Timeline' && <Timeline items={run.timeline} />}
              {tab === 'Packages' && <Packages run={run.run} pkgs={run.packages} />}
              {tab === 'Network' && <Network items={run.network} />}
              {tab === 'Custody' && <Custody items={run.custody} alarms={run.alarms} />}
              {tab === 'Chain' && <Chain run={run.run} total={run.entries} />}
              {tab === 'Analysis' && <Analysis run={run.run} pkgs={run.analysis} />}
            </>
          )}
        </section>
      </main>
    </div>
  );
}

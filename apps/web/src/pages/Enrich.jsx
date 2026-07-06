import { useState } from 'react';
import { postEnrich } from '../api.js';

export default function Enrich() {
  const [text, setText] = useState('');
  const [alertRef, setAlertRef] = useState('');
  const [noVt, setNoVt] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [result, setResult] = useState(null);

  async function onSubmit(e) {
    e.preventDefault();
    if (!text.trim()) return;
    setLoading(true);
    setError(null);
    try {
      const data = await postEnrich({ text, alertRef: alertRef || undefined, noVt });
      setResult(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <form className="card" onSubmit={onSubmit} style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
        <label style={{ fontSize: 13 }} className="secondary">
          Alert text (paste an MDR alert, Falcon detection, or InsightIDR investigation)
        </label>
        <textarea
          value={text}
          onChange={e => setText(e.target.value)}
          rows={10}
          placeholder="Paste alert text here…"
          style={{
            width: '100%', padding: 10, borderRadius: 8, border: '1px solid var(--border)',
            background: 'var(--page)', color: 'var(--text-primary)', fontFamily: 'monospace', fontSize: 13, resize: 'vertical',
          }}
        />
        <div style={{ display: 'flex', alignItems: 'center', gap: 16 }}>
          <input
            type="text"
            value={alertRef}
            onChange={e => setAlertRef(e.target.value)}
            placeholder="alert reference (optional)"
            style={{ padding: 8, borderRadius: 8, border: '1px solid var(--border)', background: 'var(--page)', color: 'var(--text-primary)', flex: 1 }}
          />
          <label style={{ fontSize: 13 }} className="secondary">
            <input type="checkbox" checked={noVt} onChange={e => setNoVt(e.target.checked)} /> skip VirusTotal
          </label>
          <button
            type="submit"
            disabled={loading || !text.trim()}
            style={{ padding: '8px 18px', borderRadius: 8, border: 'none', background: 'var(--series-1)', color: '#fff', cursor: 'pointer' }}
          >
            {loading ? 'Running…' : 'Run enrichment'}
          </button>
        </div>
      </form>

      {error && <p style={{ color: 'var(--status-critical)' }}>{error}</p>}
      {result && <Results result={result} />}
    </div>
  );
}

function Results({ result }) {
  const { techniques, iocs, vt } = result;
  const iocCount = iocs.sha256.length + iocs.sha1.length + iocs.md5.length + iocs.ips.length + iocs.domains.length + iocs.urls.length;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div className="card">
        <h2 style={{ fontSize: 15, margin: '0 0 12px' }}>ATT&amp;CK techniques</h2>
        {!techniques.length ? (
          <p className="muted" style={{ margin: 0 }}>No techniques identified. Add vendor tags or extend the keyword map.</p>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            {techniques.map(t => (
              <div key={t.id} style={{ borderTop: '1px solid var(--gridline)', paddingTop: 14 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <strong style={{ fontFamily: 'monospace' }}>{t.id}</strong>
                  <span>{t.name ?? <span className="muted">unknown — run npm run sync</span>}</span>
                  <Badge color={t.provenance === 'vendor' ? 'var(--series-1)' : 'var(--status-warning)'}>
                    {t.provenance}
                  </Badge>
                  <Badge color={t.covered ? 'var(--status-good)' : 'var(--status-critical)'}>
                    {t.covered ? 'covered' : 'gap'}
                  </Badge>
                </div>
                <p className="muted" style={{ fontSize: 13, margin: '4px 0 10px' }}>{t.why}</p>
                {t.checks.rows.length > 0 && (
                  <div>
                    <div className="muted" style={{ fontSize: 12, marginBottom: 6 }}>
                      Suggested checks (resolved at {t.checks.level} level)
                    </div>
                    <ol style={{ margin: 0, paddingLeft: 20 }}>
                      {t.checks.rows.map((c, i) => (
                        <li key={i} style={{ marginBottom: 6, fontSize: 14 }}>
                          <strong>{c.title}</strong> <span className="muted">[{c.tool_hint}]</span>
                          <div className="secondary" style={{ fontSize: 13 }}>{c.detail}</div>
                        </li>
                      ))}
                    </ol>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="card">
        <h2 style={{ fontSize: 15, margin: '0 0 12px' }}>IOCs</h2>
        {!iocCount ? (
          <p className="muted" style={{ margin: 0 }}>None found.</p>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6, fontSize: 13 }}>
            <IocRow label="SHA256" values={iocs.sha256} />
            <IocRow label="SHA1" values={iocs.sha1} />
            <IocRow label="MD5" values={iocs.md5} />
            <IocRow label="URLs" values={iocs.urls} />
            <IocRow label="Domains" values={iocs.domains} />
            <IocRow label="IPs" values={iocs.ips.map(i => i.value + (i.private ? ' (private)' : ''))} />
          </div>
        )}
      </div>

      {vt?.results && (
        <div className="card">
          <h2 style={{ fontSize: 15, margin: '0 0 12px' }}>VirusTotal</h2>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            {vt.results.map((r, i) => (
              <div key={i} style={{ fontSize: 13, fontFamily: 'monospace' }}>
                [{r.type}] {r.value}
                <div className="secondary" style={{ fontFamily: 'system-ui' }}>
                  {r.stats
                    ? `${r.stats.malicious} malicious / ${r.stats.suspicious} suspicious${r.stats.label ? ` — ${r.stats.label}` : ''}`
                    : r.verdict}
                </div>
              </div>
            ))}
            {vt.skipped > 0 && <p className="muted" style={{ fontSize: 12, margin: 0 }}>{vt.skipped} IOCs skipped (free-tier limit)</p>}
          </div>
        </div>
      )}
      {vt?.skipped === 'no-api-key' && (
        <p className="muted">VirusTotal enrichment skipped — set VT_API_KEY on the API server to enable.</p>
      )}
    </div>
  );
}

function IocRow({ label, values }) {
  if (!values.length) return null;
  return (
    <div>
      <span className="muted">{label}:</span> <span style={{ fontFamily: 'monospace' }}>{values.join(', ')}</span>
    </div>
  );
}

function Badge({ color, children }) {
  return (
    <span style={{ fontSize: 11, padding: '2px 8px', borderRadius: 999, background: color, color: '#fff' }}>
      {children}
    </span>
  );
}

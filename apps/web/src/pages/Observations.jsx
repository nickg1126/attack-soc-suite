import { useEffect, useState } from 'react';
import { getObservations } from '../api.js';

export default function Observations() {
  const [rows, setRows] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    getObservations(200).then(setRows).catch(err => setError(err.message));
  }, []);

  if (error) return <p style={{ color: 'var(--status-critical)' }}>Failed to load: {error}</p>;
  if (!rows) return <p className="muted">Loading…</p>;

  return (
    <div className="card">
      <h2 style={{ fontSize: 15, margin: '0 0 12px' }}>Recent observations</h2>
      {!rows.length ? (
        <p className="muted" style={{ margin: 0 }}>
          No observations recorded yet. Run enrichment against an alert to populate this list.
        </p>
      ) : (
        <table>
          <thead>
            <tr>
              <th>Observed at</th>
              <th>Technique</th>
              <th>Name</th>
              <th>Alert ref</th>
              <th>Source</th>
              <th>Coverage at the time</th>
            </tr>
          </thead>
          <tbody>
            {rows.map(row => (
              <tr key={row.id}>
                <td className="tabular secondary">{row.observed_at}</td>
                <td className="tabular">{row.technique_id}</td>
                <td>{row.name ?? 'unknown'}</td>
                <td className="secondary">{row.alert_ref ?? '—'}</td>
                <td className="secondary">{row.source ?? '—'}</td>
                <td style={{ color: row.was_covered ? 'var(--status-good)' : 'var(--status-critical)' }}>
                  {row.was_covered ? 'covered' : 'GAP'}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

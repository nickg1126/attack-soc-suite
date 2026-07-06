import { pathToFileURL } from 'node:url';
import { getDb } from './db.js';

/** Coverage totals plus per-technique hit counts observed in real alerts. */
export function getCoverageData() {
  const db = getDb();

  const totals = db.prepare(
    `SELECT COUNT(*) AS total, SUM(is_covered) AS covered FROM technique_coverage`
  ).get();

  const observed = db.prepare(
    `SELECT o.technique_id, t.name,
            COUNT(*) AS hits,
            SUM(CASE WHEN o.was_covered = 0 THEN 1 ELSE 0 END) AS uncovered_hits
     FROM observations o
     LEFT JOIN techniques t ON t.id = o.technique_id
     GROUP BY o.technique_id
     ORDER BY uncovered_hits DESC, hits DESC`
  ).all();

  return { totals, observed };
}

export function coverageReport() {
  const { totals, observed } = getCoverageData();

  console.log(`\nDetection coverage: ${totals.covered ?? 0}/${totals.total} techniques\n`);

  if (!observed.length) {
    console.log('No observations recorded yet. Run the enrichment tool against real alerts first.');
    return;
  }

  console.log('Techniques observed in real alerts:');
  for (const row of observed) {
    const flag = row.uncovered_hits > 0 ? '  << GAP: seen in the wild, not covered' : '';
    console.log(
      `  ${row.technique_id.padEnd(10)} ${String(row.name ?? 'unknown').padEnd(40)} ` +
      `hits: ${row.hits}, uncovered at alert time: ${row.uncovered_hits}${flag}`
    );
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  coverageReport();
}

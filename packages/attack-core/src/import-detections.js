import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { getDb } from './db.js';

/**
 * Import detections from a JSON export produced by your coverage mapper.
 * Format: [{ source, vendor_rule_id, name, logic?, enabled?, techniques: ["T1566", ...],
 *            provenance? ("vendor" | "manual" | "inferred") }]
 */
export function importDetections(filePath) {
  const rules = JSON.parse(readFileSync(filePath, 'utf8'));
  const db = getDb();

  const upsertRule = db.prepare(
    `INSERT INTO detections (source, vendor_rule_id, name, logic, enabled, last_synced)
     VALUES (?, ?, ?, ?, ?, datetime('now'))
     ON CONFLICT(source, vendor_rule_id) DO UPDATE SET
       name = excluded.name, logic = excluded.logic,
       enabled = excluded.enabled, last_synced = datetime('now')
     RETURNING id`
  );
  const upsertMap = db.prepare(
    `INSERT OR REPLACE INTO detection_technique_map (detection_id, technique_id, provenance)
     VALUES (?, ?, ?)`
  );

  let rows = 0, maps = 0;
  db.exec('BEGIN');
  try {
    for (const r of rules) {
      const { id } = upsertRule.get(
        r.source,
        r.vendor_rule_id,
        r.name ?? null,
        r.logic ?? null,
        r.enabled === false ? 0 : 1
      );
      rows++;
      for (const t of r.techniques ?? []) {
        upsertMap.run(id, t, r.provenance ?? 'manual');
        maps++;
      }
    }
    db.exec('COMMIT');
  } catch (e) {
    db.exec('ROLLBACK');
    throw e;
  }

  console.log(`Imported ${rows} detections, ${maps} technique mappings.`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const file = process.argv[2];
  if (!file) {
    console.error('Usage: npm run import -- <rules.json>');
    process.exit(1);
  }
  importDetections(file);
}

import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
const DB_PATH = process.env.SUITE_DB || join(here, '../../../data/suite.db');

let db;

export function getDb() {
  if (!db) {
    db = new DatabaseSync(DB_PATH);
    db.exec('PRAGMA journal_mode = WAL');
    db.exec('PRAGMA foreign_keys = ON');
    db.exec(readFileSync(join(here, 'schema.sql'), 'utf8'));
  }
  return db;
}

/** Look up a technique row; returns undefined if unknown. */
export function getTechnique(id) {
  return getDb().prepare('SELECT * FROM techniques WHERE id = ?').get(id);
}

/** Is this technique covered by at least one enabled detection right now? */
export function isCovered(techniqueId) {
  const row = getDb()
    .prepare('SELECT is_covered FROM technique_coverage WHERE id = ?')
    .get(techniqueId);
  return row ? Boolean(row.is_covered) : false;
}

/**
 * Ordered checks for a technique, with fallback:
 * exact technique -> parent technique (T1566.001 -> T1566) -> tactic name(s).
 */
export function getChecks(techniqueId) {
  const d = getDb();
  const byId = d.prepare(
    'SELECT * FROM checks WHERE technique_id = ? ORDER BY ordinal'
  );

  let rows = byId.all(techniqueId);
  if (rows.length) return { rows, level: 'technique' };

  if (techniqueId.includes('.')) {
    rows = byId.all(techniqueId.split('.')[0]);
    if (rows.length) return { rows, level: 'parent technique' };
  }

  const tech = getTechnique(techniqueId);
  if (tech?.tactic) {
    for (const tactic of String(tech.tactic).split(',')) {
      rows = byId.all(tactic.trim());
      if (rows.length) return { rows, level: `tactic (${tactic.trim()})` };
    }
  }
  return { rows: [], level: 'none' };
}

/** All non-deprecated techniques with their live coverage status (heatmap source). */
export function listTechniquesWithCoverage() {
  return getDb().prepare('SELECT * FROM technique_coverage ORDER BY id').all();
}

/** Most recent observations, newest first. */
export function listObservations({ limit = 100 } = {}) {
  return getDb()
    .prepare(
      `SELECT o.id, o.technique_id, t.name, o.alert_ref, o.source, o.observed_at, o.was_covered
       FROM observations o
       LEFT JOIN techniques t ON t.id = o.technique_id
       ORDER BY o.observed_at DESC, o.id DESC
       LIMIT ?`
    )
    .all(limit);
}

/** Record that a technique was seen in a real alert, snapshotting coverage. */
export function recordObservation({ techniqueId, alertRef, source }) {
  getDb()
    .prepare(
      `INSERT INTO observations (technique_id, alert_ref, source, was_covered)
       VALUES (?, ?, ?, ?)`
    )
    .run(techniqueId, alertRef ?? null, source ?? null, isCovered(techniqueId) ? 1 : 0);
}

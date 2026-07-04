import { pathToFileURL } from 'node:url';
import { getDb } from './db.js';

const BUNDLE_URL =
  'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json';

export async function syncAttack() {
  console.log('Downloading ATT&CK Enterprise STIX bundle (~50 MB)...');
  const res = await fetch(BUNDLE_URL);
  if (!res.ok) throw new Error(`Download failed: ${res.status} ${res.statusText}`);
  const bundle = await res.json();

  const collection = bundle.objects.find(o => o.type === 'x-mitre-collection');
  const version = collection?.x_mitre_version ?? 'unknown';

  const patterns = bundle.objects.filter(o => o.type === 'attack-pattern');
  const db = getDb();
  const upsert = db.prepare(
    `INSERT INTO techniques (id, name, tactic, attack_version, is_deprecated)
     VALUES (?, ?, ?, ?, ?)
     ON CONFLICT(id) DO UPDATE SET
       name = excluded.name, tactic = excluded.tactic,
       attack_version = excluded.attack_version, is_deprecated = excluded.is_deprecated`
  );

  let count = 0;
  db.exec('BEGIN');
  try {
    for (const p of patterns) {
      const ref = (p.external_references || []).find(r => r.source_name === 'mitre-attack');
      if (!ref?.external_id) continue;
      upsert.run(
        ref.external_id,
        p.name,
        (p.kill_chain_phases || []).map(k => k.phase_name).join(','),
        version,
        p.x_mitre_deprecated || p.revoked ? 1 : 0
      );
      count++;
    }
    db.exec('COMMIT');
  } catch (e) {
    db.exec('ROLLBACK');
    throw e;
  }

  console.log(`Synced ${count} techniques (ATT&CK v${version}).`);
  return { count, version };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  syncAttack().catch(err => {
    console.error(err.message);
    process.exit(1);
  });
}

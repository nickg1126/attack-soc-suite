CREATE TABLE IF NOT EXISTS techniques (
  id TEXT PRIMARY KEY,             -- 'T1566.001'
  name TEXT NOT NULL,
  tactic TEXT,                     -- comma-separated kill chain phases
  attack_version TEXT,
  is_deprecated INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS detections (
  id INTEGER PRIMARY KEY,
  source TEXT CHECK(source IN ('falcon','insightidr')),
  vendor_rule_id TEXT,
  name TEXT,
  logic TEXT,
  enabled INTEGER DEFAULT 1,
  last_synced TEXT,
  UNIQUE(source, vendor_rule_id)
);

CREATE TABLE IF NOT EXISTS detection_technique_map (
  detection_id INTEGER REFERENCES detections(id) ON DELETE CASCADE,
  technique_id TEXT REFERENCES techniques(id),
  provenance TEXT CHECK(provenance IN ('vendor','manual','inferred')),
  PRIMARY KEY (detection_id, technique_id)
);

CREATE TABLE IF NOT EXISTS checks (
  id INTEGER PRIMARY KEY,
  technique_id TEXT,               -- technique id OR tactic name for fallback rows
  ordinal INTEGER DEFAULT 0,
  title TEXT NOT NULL,
  detail TEXT,
  tool_hint TEXT
);

CREATE TABLE IF NOT EXISTS observations (
  id INTEGER PRIMARY KEY,
  technique_id TEXT REFERENCES techniques(id),
  alert_ref TEXT,
  source TEXT,
  observed_at TEXT DEFAULT (datetime('now')),
  was_covered INTEGER              -- coverage snapshot at alert time
);

-- Coverage is computed, never stored.
CREATE VIEW IF NOT EXISTS technique_coverage AS
SELECT
  t.id,
  t.name,
  t.tactic,
  EXISTS(
    SELECT 1 FROM detection_technique_map m
    JOIN detections d ON d.id = m.detection_id
    WHERE m.technique_id = t.id AND d.enabled = 1
  ) AS is_covered
FROM techniques t
WHERE t.is_deprecated = 0;

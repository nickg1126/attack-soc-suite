import { extractIocs, iocCount } from './ioc.js';
import { inferTechniques } from './infer.js';
import { enrichWithVt } from './vt.js';
import {
  getTechnique, isCovered, getChecks, recordObservation,
} from '../../../packages/attack-core/src/db.js';

/**
 * Run the full enrichment pipeline against raw alert text and return a
 * structured result. Shared by the CLI and the web API so both stay in sync.
 */
export async function runEnrichment({ raw, alertRef, noVt = false, source = 'cli' }) {
  const techniques = inferTechniques(raw).map(t => {
    const meta = getTechnique(t.id);
    return {
      ...t,
      name: meta?.name ?? null,
      covered: isCovered(t.id),
      checks: getChecks(t.id),
    };
  });

  const iocs = extractIocs(raw);

  let vt = null;
  const apiKey = process.env.VT_API_KEY;
  if (!noVt && apiKey && iocCount(iocs)) {
    vt = await enrichWithVt(iocs, apiKey);
  } else if (!noVt && !apiKey) {
    vt = { skipped: 'no-api-key' };
  }

  for (const t of techniques) {
    recordObservation({ techniqueId: t.id, alertRef, source });
  }

  return {
    alertRef,
    techniques,
    iocs,
    vt,
    observationsRecorded: techniques.length,
  };
}

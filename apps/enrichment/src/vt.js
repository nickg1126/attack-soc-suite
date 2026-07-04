const BASE = 'https://www.virustotal.com/api/v3';
const FREE_TIER_SPACING_MS = 15_500; // 4 requests/min on the free tier

let lastCall = 0;

async function throttled(path, apiKey) {
  const wait = lastCall + FREE_TIER_SPACING_MS - Date.now();
  if (wait > 0) {
    process.stderr.write(`  (VT free-tier throttle: waiting ${Math.ceil(wait / 1000)}s)\n`);
    await new Promise(r => setTimeout(r, wait));
  }
  lastCall = Date.now();

  const res = await fetch(`${BASE}${path}`, { headers: { 'x-apikey': apiKey } });
  if (res.status === 404) return { notFound: true };
  if (res.status === 429) return { error: 'rate limited (429) - free tier quota hit' };
  if (!res.ok) return { error: `HTTP ${res.status}` };
  return res.json();
}

function summarize(data) {
  const attrs = data?.data?.attributes;
  if (!attrs) return null;
  const stats = attrs.last_analysis_stats || {};
  return {
    malicious: stats.malicious ?? 0,
    suspicious: stats.suspicious ?? 0,
    harmless: stats.harmless ?? 0,
    undetected: stats.undetected ?? 0,
    label: attrs.popular_threat_classification?.suggested_threat_label ?? null,
    reputation: attrs.reputation ?? null,
  };
}

/**
 * Enrich extracted IOCs via VirusTotal. Caps lookups (free tier is slow) and
 * prioritizes: file hashes > URLs > domains > public IPs.
 */
export async function enrichWithVt(iocs, apiKey, { maxLookups = 4 } = {}) {
  const queue = [];
  for (const h of [...iocs.sha256, ...iocs.sha1, ...iocs.md5])
    queue.push({ type: 'file', value: h, path: `/files/${h}` });
  for (const u of iocs.urls) {
    const id = Buffer.from(u).toString('base64url');
    queue.push({ type: 'url', value: u, path: `/urls/${id}` });
  }
  for (const d of iocs.domains)
    queue.push({ type: 'domain', value: d, path: `/domains/${d}` });
  for (const ip of iocs.ips.filter(i => !i.private))
    queue.push({ type: 'ip', value: ip.value, path: `/ip_addresses/${ip.value}` });

  const results = [];
  for (const item of queue.slice(0, maxLookups)) {
    const raw = await throttled(item.path, apiKey);
    results.push({
      type: item.type,
      value: item.value,
      ...(raw.notFound
        ? { verdict: 'not found on VT' }
        : raw.error
          ? { verdict: `lookup failed: ${raw.error}` }
          : { stats: summarize(raw) }),
    });
  }

  const skipped = queue.length - Math.min(queue.length, maxLookups);
  return { results, skipped };
}

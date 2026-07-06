import { readFileSync } from 'node:fs';
import { basename } from 'node:path';
import { iocCount } from './ioc.js';
import { runEnrichment } from './enrich.js';

const BOLD = '\x1b[1m', DIM = '\x1b[2m', RED = '\x1b[31m', GREEN = '\x1b[32m',
      YELLOW = '\x1b[33m', CYAN = '\x1b[36m', RESET = '\x1b[0m';

function section(title) {
  console.log(`\n${BOLD}${CYAN}== ${title} ${'='.repeat(Math.max(0, 50 - title.length))}${RESET}`);
}

async function main() {
  const args = process.argv.slice(2);
  const noVt = args.includes('--no-vt');
  const file = args.find(a => !a.startsWith('--'));

  if (!file) {
    console.log('Usage: npm run enrich -- <alert-file.txt|json> [--no-vt]');
    console.log('Set VT_API_KEY in your environment to enable VirusTotal lookups.');
    process.exit(1);
  }

  const raw = readFileSync(file, 'utf8');
  const alertRef = basename(file);

  section('Alert intake');
  console.log(`File: ${file} (${raw.length} chars)`);

  const { techniques, iocs, vt } = await runEnrichment({ raw, alertRef, noVt, source: 'cli' });

  // 1. Technique inference
  section('ATT&CK technique inference');
  if (!techniques.length) {
    console.log(`${YELLOW}No techniques identified. Add vendor tags or extend the keyword map.${RESET}`);
  }
  for (const t of techniques) {
    const name = t.name ?? `${YELLOW}(unknown - run npm run sync)${RESET}`;
    const tag = t.provenance === 'vendor' ? `${GREEN}[vendor]${RESET}` : `${YELLOW}[inferred]${RESET}`;
    console.log(`  ${BOLD}${t.id}${RESET} ${name} ${tag} ${DIM}- ${t.why}${RESET}`);
  }

  // 2. Coverage snapshot per technique
  section('Detection coverage check');
  for (const t of techniques) {
    console.log(
      t.covered
        ? `  ${GREEN}COVERED${RESET}   ${t.id} - at least one enabled rule maps here`
        : `  ${RED}GAP${RESET}       ${t.id} - no enabled detection maps to this technique`
    );
  }

  // 3. IOC extraction
  section('IOC extraction');
  const show = (label, arr) => arr.length && console.log(`  ${label}: ${arr.join(', ')}`);
  show('SHA256', iocs.sha256);
  show('SHA1', iocs.sha1);
  show('MD5', iocs.md5);
  show('URLs', iocs.urls);
  show('Domains', iocs.domains);
  if (iocs.ips.length) {
    console.log('  IPs: ' + iocs.ips.map(i => i.private ? `${i.value} ${DIM}(private)${RESET}` : i.value).join(', '));
  }
  if (!iocCount(iocs)) console.log('  none found');

  // 4. VirusTotal enrichment
  if (vt?.results) {
    section('VirusTotal enrichment');
    for (const r of vt.results) {
      if (r.stats) {
        const bad = r.stats.malicious + r.stats.suspicious;
        const verdictColor = bad > 5 ? RED : bad > 0 ? YELLOW : GREEN;
        console.log(
          `  [${r.type}] ${r.value}\n    ${verdictColor}${r.stats.malicious} malicious / ` +
          `${r.stats.suspicious} suspicious${RESET}` +
          (r.stats.label ? ` - ${r.stats.label}` : '')
        );
      } else {
        console.log(`  [${r.type}] ${r.value}\n    ${DIM}${r.verdict}${RESET}`);
      }
    }
    if (vt.skipped) console.log(`  ${DIM}(${vt.skipped} IOCs skipped to respect free-tier limits - raise maxLookups if keyed)${RESET}`);
  } else if (vt?.skipped === 'no-api-key') {
    section('VirusTotal enrichment');
    console.log(`  ${DIM}Skipped - set VT_API_KEY to enable.${RESET}`);
  }

  // 5. Suggested checks
  section('Suggested next checks');
  for (const t of techniques) {
    const { rows, level } = t.checks;
    console.log(`\n  ${BOLD}${t.id}${RESET} ${DIM}(checks resolved at ${level} level)${RESET}`);
    if (!rows.length) {
      console.log('    No checks seeded for this technique or its tactic yet.');
      continue;
    }
    rows.forEach((c, i) => {
      console.log(`    ${i + 1}. ${BOLD}${c.title}${RESET} ${DIM}[${c.tool_hint}]${RESET}`);
      console.log(`       ${c.detail}`);
    });
  }

  // 6. Observations already recorded by runEnrichment
  if (techniques.length) {
    console.log(`\n${DIM}Recorded ${techniques.length} observation(s) with coverage snapshot. Run 'npm run coverage' to see gaps observed in the wild.${RESET}`);
  }
}

main().catch(err => {
  console.error(err);
  process.exit(1);
});

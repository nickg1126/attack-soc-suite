import { pathToFileURL } from 'node:url';
import { getDb } from '../../../packages/attack-core/src/db.js';

// key = technique ID, parent technique ID, or tactic phase name (fallback tier)
const CHECKS = {
  'T1566': [
    ['Pull full email headers', 'Verify SPF/DKIM/DMARC results and originating IP; compare Return-Path vs From.', 'Proofpoint smart search'],
    ['Trace campaign scope', 'Search for the same sender, subject pattern, or attachment hash across all mailboxes to size the blast radius.', 'Proofpoint / IDR log search'],
    ['Check for clicks and opens', 'Identify users who clicked the URL or opened the attachment; those endpoints move to the top of the triage list.', 'Proofpoint TAP / Falcon'],
    ['Detonate the payload', 'Submit attachment or URL to a sandbox before touching it on any real host.', 'VT / sandbox'],
    ['Hunt for post-click activity', 'On clicking hosts, review process trees for child processes of outlook.exe or the browser.', 'Falcon process timeline'],
  ],
  'T1059.001': [
    ['Decode the command line', 'Base64-decode any -enc payload; extract URLs, IPs, and file paths from the decoded script.', 'CyberChef / manual'],
    ['Review parent process', 'PowerShell spawned by office apps, wscript, or w3wp is rarely legitimate.', 'Falcon process tree'],
    ['Check script block logging', 'Pull PowerShell 4104 events from the host for the full deobfuscated script.', 'IDR log search'],
    ['Sweep for the same command', 'Hunt the command-line hash or distinctive substrings fleet-wide.', 'Falcon advanced event search'],
  ],
  'T1055': [
    ['Capture process memory', 'Grab memory of the target process before containment kills the evidence.', 'Falcon RTR / Velociraptor'],
    ['Review injection telemetry', 'Look for CreateRemoteThread/QueueUserAPC indicators and unsigned modules in the target process.', 'Falcon events'],
    ['Identify the injector', 'Trace which process performed the injection and how it arrived on the host.', 'Falcon process tree'],
  ],
  'T1003': [
    ['Assume credential exposure', 'Treat all credentials used on the host as compromised from the earliest suspicious timestamp.', 'scoping decision'],
    ['Check LSASS access events', 'Review which processes opened handles to lsass.exe with read rights.', 'Falcon events'],
    ['Force resets in order', 'Reset privileged and service accounts first; check Delinea for vaulted accounts used on that host.', 'Entra ID / Delinea'],
    ['Hunt lateral movement', 'Search for logons using the exposed accounts to other hosts after the compromise window opened.', 'IDR log search'],
  ],
  'T1078': [
    ['Build a session timeline', 'Pull all sign-ins for the account: IPs, geos, user agents, MFA results.', 'Entra ID sign-in logs'],
    ['Check MFA changes', 'Look for newly registered MFA methods or devices - classic persistence move.', 'Entra ID audit log'],
    ['Review mailbox rules', 'Inbox forwarding/delete rules are the most common BEC follow-on.', 'M365 / Proofpoint'],
    ['Revoke and reset', 'Revoke refresh tokens, reset the password, and re-verify MFA enrollment with the user.', 'Entra ID'],
  ],
  'T1486': [
    ['Isolate immediately', 'Network-contain affected hosts before investigating; encryption spreads faster than analysis.', 'Falcon containment'],
    ['Identify the strain', 'Hash the ransom note and an encrypted sample; check VT and ID Ransomware.', 'VT'],
    ['Find patient zero', 'Trace the earliest encryption event backwards to initial access.', 'Falcon / IDR timeline'],
    ['Verify backup integrity', 'Confirm backups predate compromise and were not reachable from affected hosts.', 'backup platform'],
    ['Check for exfil first', 'Modern operators steal before encrypting - review outbound volume in the prior 72h.', 'IDR / firewall logs'],
  ],
  'T1110': [
    ['Profile the source', 'Single IP vs distributed; check the source against threat intel.', 'IDR / VT'],
    ['Identify targeted accounts', 'Spray (many accounts, few passwords) vs brute force (one account) changes the response.', 'IDR log search'],
    ['Check for success', 'Any successful auth from the attacking source is an immediate escalation.', 'Entra ID / IDR'],
    ['Block and harden', 'Block source at the edge; confirm lockout policy and MFA on targeted accounts.', 'Zscaler / Entra ID'],
  ],
  'T1091': [
    ['Pull USB device history', 'Identify device VID/PID, serial, and first/last connect times.', 'Falcon USB telemetry'],
    ['Review file operations', 'What was written to or executed from the device.', 'Falcon events'],
    ['Interview the user', 'Confirm whether use was sanctioned before assuming malice.', 'human step'],
  ],
  // Tactic-level fallbacks (kill chain phase names as stored from STIX)
  'initial-access': [
    ['Establish the entry vector', 'Email, exposed service, valid account, or removable media - the vector decides the playbook.', 'triage'],
    ['Scope affected assets', 'Enumerate every host/account touched by the suspected vector.', 'Falcon / IDR'],
  ],
  'execution': [
    ['Reconstruct the process tree', 'Parent-child chain and full command lines around the alert timestamp.', 'Falcon process timeline'],
    ['Hash and check every binary', 'VT-check binaries in the chain; note unsigned or low-prevalence files.', 'Falcon / VT'],
  ],
  'persistence': [
    ['Enumerate persistence points', 'Run keys, services, scheduled tasks, WMI subscriptions, startup folders.', 'Falcon RTR / Velociraptor'],
    ['Diff against baseline', 'Compare autoruns output to a known-good host of the same build.', 'Velociraptor'],
  ],
  'privilege-escalation': [
    ['Map token/privilege changes', 'Look for UAC bypass, token manipulation, or new local admin additions.', 'Falcon / IDR'],
  ],
  'stealth': [
    ['Review deleted artifacts', 'Look for log clearing, shadow copy deletion, or timestomping.', 'IDR / Falcon'],
    ['Deobfuscate payloads', 'Decode/unpack obfuscated scripts or binaries; extract embedded IOCs.', 'CyberChef / sandbox'],
  ],
  'defense-impairment': [
    ['Check sensor health', 'Confirm the EDR sensor was not tampered with, unloaded, or put in reduced functionality mode.', 'Falcon console'],
    ['Review security tool changes', 'Look for disabled AV, modified firewall rules, or excluded paths added recently.', 'Falcon / IDR'],
  ],
  'reconnaissance': [
    ['Review external probing', 'Correlate scanning or credential-harvesting attempts against exposed services.', 'IDR / firewall logs'],
  ],
  'resource-development': [
    ['Profile attacker infrastructure', 'WHOIS/passive DNS on registered domains or staged infrastructure referenced in the alert.', 'VT / threat intel'],
  ],
  'credential-access': [
    ['Assume exposure and reset', 'Identify accounts at risk on the host and reset in privilege order.', 'Entra ID / Delinea'],
  ],
  'discovery': [
    ['Review recon commands', 'net/whoami/nltest/ipconfig bursts indicate hands-on-keyboard activity.', 'Falcon events'],
  ],
  'lateral-movement': [
    ['Map the movement graph', 'Which host/account pairs moved where, via RDP, SMB, WinRM, or PsExec.', 'IDR log search'],
    ['Contain the beachhead', 'Isolate source hosts before resetting credentials to avoid re-compromise.', 'Falcon containment'],
  ],
  'collection': [
    ['Find staging locations', 'Look for archives (7z/rar/zip) created in temp or public directories.', 'Falcon events'],
  ],
  'command-and-control': [
    ['Profile the destination', 'VT/WHOIS the C2 address; check JA3/SNI and beacon periodicity.', 'VT / IDR'],
    ['Block and monitor', 'Sinkhole or block at proxy, keep watching for fallback channels.', 'Zscaler'],
  ],
  'exfiltration': [
    ['Quantify outbound volume', 'Bytes out to the destination vs host baseline; identify what was staged.', 'IDR / firewall logs'],
    ['Preserve evidence', 'Snapshot logs now - retention windows kill exfil investigations.', 'IDR'],
  ],
  'impact': [
    ['Contain first', 'Stop ongoing destruction before forensics.', 'Falcon containment'],
    ['Assess recovery path', 'Backups, shadow copies, rebuild candidates - in that order.', 'backup platform'],
  ],
};

export function seedChecks() {
  const db = getDb();
  db.prepare('DELETE FROM checks').run();
  const ins = db.prepare(
    'INSERT INTO checks (technique_id, ordinal, title, detail, tool_hint) VALUES (?, ?, ?, ?, ?)'
  );
  let n = 0;
  db.exec('BEGIN');
  {
    for (const [key, list] of Object.entries(CHECKS)) {
      list.forEach(([title, detail, hint], i) => {
        ins.run(key, i, title, detail, hint);
        n++;
      });
    }
  }
  db.exec('COMMIT');
  console.log(`Seeded ${n} checks across ${Object.keys(CHECKS).length} techniques/tactics.`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  seedChecks();
}

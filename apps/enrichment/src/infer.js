/**
 * Infer ATT&CK techniques from an alert.
 * Tier 1 (provenance: vendor)  - explicit technique IDs anywhere in the alert.
 *   Falcon detections carry these natively; many MDR tickets quote them.
 * Tier 2 (provenance: inferred) - keyword heuristics, clearly lower confidence.
 */

const TECHNIQUE_ID_RE = /\bT1\d{3}(?:\.\d{3})?\b/g;

const KEYWORD_MAP = [
  { re: /phish|malicious email|email bomb|suspicious attachment/i, id: 'T1566', why: 'phishing/email indicators' },
  { re: /encoded powershell|-enc\b|frombase64string|powershell.*downloadstring/i, id: 'T1059.001', why: 'PowerShell abuse indicators' },
  { re: /process injection|injected into|reflective dll|hollowing/i, id: 'T1055', why: 'process injection language' },
  { re: /lsass|mimikatz|credential dump|sekurlsa/i, id: 'T1003', why: 'credential dumping indicators' },
  { re: /ransom|files encrypted|encryption of files|\.locked\b/i, id: 'T1486', why: 'ransomware/encryption language' },
  { re: /brute force|password spray|multiple failed login/i, id: 'T1110', why: 'authentication attack pattern' },
  { re: /anomalous (login|sign-?in)|impossible travel|compromised account|valid account/i, id: 'T1078', why: 'account misuse indicators' },
  { re: /usb|removable (media|drive|device)/i, id: 'T1091', why: 'removable media indicators' },
  { re: /registry run key|autorun|startup folder/i, id: 'T1547.001', why: 'persistence via run keys' },
  { re: /scheduled task|schtasks/i, id: 'T1053.005', why: 'scheduled task activity' },
  { re: /beacon|c2\b|command[- ]and[- ]control|cobalt strike/i, id: 'T1071', why: 'C2 communication language' },
  { re: /exfil|data (staged|transfer(red)? out)|rclone|mega\.nz/i, id: 'T1567', why: 'exfiltration indicators' },
];

export function inferTechniques(alertText) {
  const explicit = [...new Set(alertText.match(TECHNIQUE_ID_RE) || [])];
  if (explicit.length) {
    return explicit.map(id => ({ id, provenance: 'vendor', why: 'technique ID present in alert' }));
  }

  const inferred = [];
  for (const { re, id, why } of KEYWORD_MAP) {
    if (re.test(alertText) && !inferred.some(t => t.id === id)) {
      inferred.push({ id, provenance: 'inferred', why });
    }
  }
  return inferred;
}

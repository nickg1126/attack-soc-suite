const COMMON_TLDS = new Set([
  'com','net','org','io','co','us','uk','de','fr','nl','ru','cn','jp','au','ca',
  'in','br','it','es','pl','se','ch','at','be','dk','no','fi','cz','info','biz',
  'xyz','top','online','site','club','shop','app','dev','cloud','link','live',
  'me','tv','cc','ws','to','ly','gg','su','icu','buzz','click','digital','store',
]);

const FILE_EXTS = new Set([
  'exe','dll','pdf','doc','docx','xls','xlsx','ppt','pptx','txt','zip','rar',
  '7z','js','ps1','bat','cmd','vbs','lnk','iso','img','msi','jar','py','sh',
  'tmp','log','dat','bin','sys','ini','json','xml','html','htm','php','csv',
]);

/** Undo common defanging so regexes can work: hxxp, [.], (.), [:], {.} */
export function refang(text) {
  return text
    .replace(/hxxps?:\/\//gi, m => m.toLowerCase().replace('hxxp', 'http'))
    .replace(/\[\.\]|\(\.\)|\{\.\}/g, '.')
    .replace(/\[:\/\/\]|\[:\]\/\//g, '://')
    .replace(/\[at\]|\(at\)/gi, '@');
}

const RE = {
  sha256: /\b[a-f0-9]{64}\b/gi,
  sha1: /\b[a-f0-9]{40}\b/gi,
  md5: /\b[a-f0-9]{32}\b/gi,
  ipv4: /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g,
  url: /\bhttps?:\/\/[^\s"'<>)\]]+/gi,
  domain: /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b/gi,
};

function isPrivateIp(ip) {
  const [a, b] = ip.split('.').map(Number);
  return (
    a === 10 || a === 127 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 169 && b === 254)
  );
}

export function extractIocs(rawText) {
  const text = refang(rawText);
  const uniq = re => [...new Set((text.match(re) || []).map(s => s.toLowerCase()))];

  const sha256 = uniq(RE.sha256);
  const sha1 = uniq(RE.sha1);
  const md5 = uniq(RE.md5);
  const urls = uniq(RE.url);

  const ips = uniq(RE.ipv4).map(ip => ({ value: ip, private: isPrivateIp(ip) }));

  const urlHosts = new Set(
    urls.map(u => { try { return new URL(u).hostname; } catch { return null; } }).filter(Boolean)
  );
  const domains = uniq(RE.domain).filter(d => {
    const tld = d.split('.').pop();
    if (FILE_EXTS.has(tld)) return false;          // report.pdf is not a domain
    if (!COMMON_TLDS.has(tld)) return false;        // j.smith is a username, not a domain
    if (/^\d+(\.\d+)+$/.test(d)) return false;      // version numbers / bare IPs
    if (urlHosts.has(d)) return false;              // already represented by a URL
    return true;
  });

  return { sha256, sha1, md5, ips, domains, urls };
}

export function iocCount(iocs) {
  return (
    iocs.sha256.length + iocs.sha1.length + iocs.md5.length +
    iocs.ips.length + iocs.domains.length + iocs.urls.length
  );
}

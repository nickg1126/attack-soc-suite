async function request(path, options) {
  const res = await fetch(path, options);
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.error || `${res.status} ${res.statusText}`);
  }
  return res.json();
}

export const getCoverage = () => request('/api/coverage');
export const getTechniques = () => request('/api/techniques');
export const getObservations = (limit = 100) => request(`/api/observations?limit=${limit}`);
export const postEnrich = (payload) =>
  request('/api/enrich', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });

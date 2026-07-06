import express from 'express';
import { runEnrichment } from '@suite/enrichment/src/enrich.js';
import { listTechniquesWithCoverage, listObservations } from '@suite/attack-core/src/db.js';
import { getCoverageData } from '@suite/attack-core/src/coverage-report.js';

const app = express();
app.use(express.json({ limit: '2mb' }));

app.post('/api/enrich', async (req, res, next) => {
  try {
    const { text, alertRef, noVt } = req.body ?? {};
    if (!text || typeof text !== 'string') {
      return res.status(400).json({ error: 'body.text (string) is required' });
    }
    const result = await runEnrichment({ raw: text, alertRef: alertRef || null, noVt: Boolean(noVt), source: 'web' });
    res.json(result);
  } catch (err) {
    next(err);
  }
});

app.get('/api/coverage', (req, res, next) => {
  try {
    res.json(getCoverageData());
  } catch (err) {
    next(err);
  }
});

app.get('/api/techniques', (req, res, next) => {
  try {
    res.json(listTechniquesWithCoverage());
  } catch (err) {
    next(err);
  }
});

app.get('/api/observations', (req, res, next) => {
  try {
    const limit = Number(req.query.limit) || 100;
    res.json(listObservations({ limit }));
  } catch (err) {
    next(err);
  }
});

app.use((err, req, res, _next) => {
  console.error(err);
  res.status(500).json({ error: err.message });
});

const port = process.env.API_PORT || 3001;
app.listen(port, () => {
  console.log(`@suite/api listening on http://localhost:${port}`);
});

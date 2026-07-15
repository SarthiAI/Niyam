// Gateway load: authenticated governed chat calls through the Niyam gateway.
// One request = key auth + (optional PII regex) + deterministic policy gate + one
// post-quantum audit signature + forward to the upstream stub. This is the
// model-call boundary hot path.
//
// Env:
//   BASE      gateway base url            (default http://127.0.0.1:8080)
//   TOKEN     a minted marg_live_ key     (required)
//   MODEL     model name -> marg.chat.<m> (default gpt-4o-mini)
//   VUS       constant virtual users      (default 10)
//   DURATION  test duration               (default 20s)
import http from 'k6/http';
import { check } from 'k6';
import { Counter } from 'k6/metrics';

const BASE = __ENV.BASE || 'http://127.0.0.1:8080';
const TOKEN = __ENV.TOKEN || '';
const MODEL = __ENV.MODEL || 'gpt-4o-mini';
const VUS = parseInt(__ENV.VUS || '10', 10);
const DURATION = __ENV.DURATION || '20s';
// A benign prompt (no injection, no PII) so a safety-on run measures the full pass-through
// cost of the classifiers, not an early rejection. Override for safety-off runs.
const CONTENT = __ENV.CONTENT || 'hello from the p15 load harness';

const shed = new Counter('shed_503');
const other = new Counter('errors_other');

export const options = {
  scenarios: { load: { executor: 'constant-vus', vus: VUS, duration: DURATION } },
  discardResponseBodies: true,
  summaryTrendStats: ['avg', 'min', 'med', 'p(90)', 'p(95)', 'p(99)', 'max'],
};

const body = JSON.stringify({ model: MODEL, messages: [{ role: 'user', content: CONTENT }] });
const params = { headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${TOKEN}` } };

export default function () {
  const res = http.post(`${BASE}/v1/chat/completions`, body, params);
  if (res.status === 503) shed.add(1);
  else if (res.status !== 200) other.add(1);
  check(res, { 'status 200': (r) => r.status === 200 });
}

export function handleSummary(data) {
  const m = data.metrics;
  const v = (n, s) => (m[n] && m[n].values && m[n].values[s] !== undefined ? m[n].values[s] : null);
  const c = (n) => (m[n] && m[n].values && m[n].values.count !== undefined ? m[n].values.count : 0);
  const out = {
    scenario: 'chat', vus: VUS, duration: DURATION,
    reqs: v('http_reqs', 'count'), rps: v('http_reqs', 'rate'),
    avg_ms: v('http_req_duration', 'avg'), p50_ms: v('http_req_duration', 'med'),
    p90_ms: v('http_req_duration', 'p(90)'), p95_ms: v('http_req_duration', 'p(95)'),
    p99_ms: v('http_req_duration', 'p(99)'), max_ms: v('http_req_duration', 'max'),
    fail_rate: v('http_req_failed', 'rate'), shed_503: c('shed_503'), errors_other: c('errors_other'),
  };
  return { stdout: JSON.stringify(out) + '\n' };
}

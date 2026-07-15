// Control-plane write ceiling: concurrent node enrollment. Each request registers a
// node in the single-writer store, so this exercises the write path (not the read
// path that policy_pull.js measures). Enroll validates only the enrollment token and
// stores the node record; the public_bundle here is a placeholder (a real node sends
// its real Kavach bundle, which the centre later pins and verifies audit against).
//
// Env: BASE (control url), TOKEN (the enrollment token), VUS (default 20), DURATION.
import http from 'k6/http';
import { check } from 'k6';

const BASE = __ENV.BASE || 'http://127.0.0.1:9090';
const TOKEN = __ENV.TOKEN || '';
const VUS = parseInt(__ENV.VUS || '20', 10);
const DURATION = __ENV.DURATION || '15s';

export const options = {
  scenarios: { load: { executor: 'constant-vus', vus: VUS, duration: DURATION } },
  discardResponseBodies: true,
  summaryTrendStats: ['avg', 'med', 'p(95)', 'p(99)', 'max'],
};

const params = { headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${TOKEN}` } };

export default function () {
  const body = JSON.stringify({
    name: `storm-${__VU}-${__ITER}`,
    public_bundle: '{"placeholder":true}',
    hybrid: true,
  });
  const res = http.post(`${BASE}/v1/enroll`, body, params);
  check(res, { 'enrolled 200': (r) => r.status === 200 });
}

export function handleSummary(data) {
  const m = data.metrics;
  const v = (n, s) => (m[n] && m[n].values && m[n].values[s] !== undefined ? m[n].values[s] : null);
  const out = {
    scenario: 'enroll_storm', vus: VUS, duration: DURATION,
    reqs: v('http_reqs', 'count'), rps: v('http_reqs', 'rate'),
    avg_ms: v('http_req_duration', 'avg'), p50_ms: v('http_req_duration', 'med'),
    p95_ms: v('http_req_duration', 'p(95)'), p99_ms: v('http_req_duration', 'p(99)'),
    max_ms: v('http_req_duration', 'max'), fail_rate: v('http_req_failed', 'rate'),
  };
  return { stdout: JSON.stringify(out) + '\n' };
}

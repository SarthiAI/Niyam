// Control-plane hot path: node policy pull. Every enrolled node and SDK polls this
// on its refresh interval, so it is the dominant steady-state load a fleet puts on
// the control plane. Node-authenticated.
//
// Env: BASE (control url, default http://127.0.0.1:9090), TOKEN (a niyam_node_ token),
//      VUS (default 50), DURATION (default 20s).
import http from 'k6/http';

const BASE = __ENV.BASE || 'http://127.0.0.1:9090';
const TOKEN = __ENV.TOKEN || '';
const VUS = parseInt(__ENV.VUS || '50', 10);
const DURATION = __ENV.DURATION || '20s';

export const options = {
  scenarios: { load: { executor: 'constant-vus', vus: VUS, duration: DURATION } },
  discardResponseBodies: true,
  summaryTrendStats: ['avg', 'med', 'p(95)', 'p(99)', 'max'],
};

const params = { headers: { Authorization: `Bearer ${TOKEN}` } };

export default function () {
  http.get(`${BASE}/v1/policy`, params);
}

export function handleSummary(data) {
  const m = data.metrics;
  const v = (n, s) => (m[n] && m[n].values && m[n].values[s] !== undefined ? m[n].values[s] : null);
  const out = {
    scenario: 'policy_pull', vus: VUS, duration: DURATION,
    reqs: v('http_reqs', 'count'), rps: v('http_reqs', 'rate'),
    avg_ms: v('http_req_duration', 'avg'), p50_ms: v('http_req_duration', 'med'),
    p95_ms: v('http_req_duration', 'p(95)'), p99_ms: v('http_req_duration', 'p(99)'),
    max_ms: v('http_req_duration', 'max'), fail_rate: v('http_req_failed', 'rate'),
  };
  return { stdout: JSON.stringify(out) + '\n' };
}

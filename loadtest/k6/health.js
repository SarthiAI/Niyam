// Unauthenticated axum baseline. Isolates the framework/runtime ceiling from the
// governance cost measured by chat.js and policy_pull.js.
//
// Env: BASE (default http://127.0.0.1:8080), VUS (default 50), DURATION (default 15s).
import http from 'k6/http';

const BASE = __ENV.BASE || 'http://127.0.0.1:8080';
const VUS = parseInt(__ENV.VUS || '50', 10);
const DURATION = __ENV.DURATION || '15s';

export const options = {
  scenarios: { load: { executor: 'constant-vus', vus: VUS, duration: DURATION } },
  discardResponseBodies: true,
  summaryTrendStats: ['avg', 'med', 'p(95)', 'p(99)', 'max'],
};

export default function () {
  http.get(`${BASE}/niyam/health`);
}

export function handleSummary(data) {
  const m = data.metrics;
  const v = (n, s) => (m[n] && m[n].values && m[n].values[s] !== undefined ? m[n].values[s] : null);
  const out = {
    scenario: 'health', vus: VUS, duration: DURATION,
    reqs: v('http_reqs', 'count'), rps: v('http_reqs', 'rate'),
    p50_ms: v('http_req_duration', 'med'), p99_ms: v('http_req_duration', 'p(99)'),
    fail_rate: v('http_req_failed', 'rate'),
  };
  return { stdout: JSON.stringify(out) + '\n' };
}

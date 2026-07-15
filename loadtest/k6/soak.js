// Steady-rate soak for the leak hunt: a constant, realistic governed-call rate held
// for hours while observe/soak_observe.sh trends the gateway's and control plane's
// RSS, fds, threads, and connections. Rate-controlled (not VU-saturating) so memory
// stability over time is what is measured, not peak throughput.
//
// Env: BASE (gateway), TOKEN (marg_live_ key), RATE (req/s, default 150),
//      DURATION (default 45m), MODEL (default gpt-4o-mini).
import http from 'k6/http';
import { Counter } from 'k6/metrics';

const BASE = __ENV.BASE || 'http://127.0.0.1:8080';
const TOKEN = __ENV.TOKEN || '';
const MODEL = __ENV.MODEL || 'gpt-4o-mini';
const RATE = parseInt(__ENV.RATE || '150', 10);
const DURATION = __ENV.DURATION || '45m';

const shed = new Counter('shed_503');
const other = new Counter('errors_other');

export const options = {
  scenarios: {
    soak: {
      executor: 'constant-arrival-rate',
      rate: RATE,
      timeUnit: '1s',
      duration: DURATION,
      preAllocatedVUs: Math.max(20, Math.ceil(RATE / 10)),
      maxVUs: Math.max(50, RATE),
    },
  },
  discardResponseBodies: true,
};

const body = JSON.stringify({ model: MODEL, messages: [{ role: 'user', content: 'p15 soak steady load' }] });
const params = { headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${TOKEN}` } };

export default function () {
  const r = http.post(`${BASE}/v1/chat/completions`, body, params);
  if (r.status === 503) shed.add(1);
  else if (r.status !== 200) other.add(1);
}

export function handleSummary(data) {
  const m = data.metrics;
  const v = (n, s) => (m[n] && m[n].values && m[n].values[s] !== undefined ? m[n].values[s] : null);
  const c = (n) => (m[n] && m[n].values && m[n].values.count !== undefined ? m[n].values.count : 0);
  return {
    stdout: JSON.stringify({
      scenario: 'soak', rate: RATE, duration: DURATION,
      reqs: v('http_reqs', 'count'), rps: v('http_reqs', 'rate'),
      p50_ms: v('http_req_duration', 'med'), p99_ms: v('http_req_duration', 'p(99)'),
      fail_rate: v('http_req_failed', 'rate'), shed_503: c('shed_503'), errors_other: c('errors_other'),
    }) + '\n',
  };
}

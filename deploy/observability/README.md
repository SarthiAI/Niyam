# Niyam observability

Niyam exposes a Prometheus metrics endpoint and ships governance-focused alert rules
and a Grafana dashboard (P20, ADR-027). Metrics are always measured in memory; you only
choose whether to expose them.

## Turn it on

Add a `[metrics]` block to the niyam config (control-plane or data-plane), on its OWN
bind - never the AI-traffic or admin port:

```toml
[metrics]
enabled = true
bind = "0.0.0.0:9091"
```

`GET http://<host>:9091/metrics` then returns the Prometheus text exposition. The
endpoint is unauthenticated by design (network-guard it: bind to localhost, a private
subnet, or a mesh). It runs on both the control plane and every data-plane node; each
sees the metrics relevant to what it does.

## Files here

- `alerts.yml` - Prometheus alerting rules for the governance-critical conditions
  (center-verify failure, node dark, safety failing closed, store errors, capability
  rejection spikes). Load via `rule_files:` or a `PrometheusRule` CR.
- `prometheus-scrape.yml` - a minimal scrape + rules config to run Prometheus against a
  control plane and a set of gateways.
- `dashboard.json` - a starter Grafana dashboard. Import it and pick your Prometheus
  data source.

## Kubernetes

The Helm chart exposes the metrics port and can create a `ServiceMonitor` for the
Prometheus Operator:

```
helm install niyam ./deploy/helm \
  --set profile=control \
  --set metrics.enabled=true \
  --set metrics.serviceMonitor.enabled=true
```

`metrics.enabled` opens container port `metrics.port` (9091) and adds it to the Service;
`metrics.serviceMonitor.enabled` creates the ServiceMonitor (needs the Prometheus
Operator CRDs). The niyam config still needs its `[metrics]` block - the baked profile
configs enable it on `0.0.0.0:9091`.

## The signals that matter

See `docs/OPERATIONS.md` -> "What to monitor and alert on" for what each metric means
for governance and the recommended alert.

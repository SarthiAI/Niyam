#!/usr/bin/env bash
# Civo instance bootstrap for the P15 campaign (passed via `civo instance create
# --script`). Installs Docker (to run the niyam image + nginx upstream), the harness
# tools, and k6 (native amd64 load generator), and raises fd/conn limits. Idempotent;
# drops a completion marker the orchestrator polls for.
set -eux
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y docker.io jq curl ca-certificates iproute2 gnupg
systemctl enable --now docker

# k6 from its official apt repo (native amd64).
install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://dl.k6.io/key.gpg -o /etc/apt/keyrings/k6.asc
echo "deb [signed-by=/etc/apt/keyrings/k6.asc] https://dl.k6.io/deb stable main" > /etc/apt/sources.list.d/k6.list
apt-get update
apt-get install -y k6 || true   # non-fatal: only the load-gen box needs k6

# Headroom for load: fds and ephemeral ports.
grep -q "p15 nofile" /etc/security/limits.conf || {
  echo "* soft nofile 1048576 # p15 nofile" >> /etc/security/limits.conf
  echo "* hard nofile 1048576 # p15 nofile" >> /etc/security/limits.conf
}
sysctl -w net.ipv4.ip_local_port_range="1024 65535" || true
sysctl -w net.core.somaxconn=65535 || true
mkdir -p /etc/systemd/system/docker.service.d
printf '[Service]\nLimitNOFILE=1048576\n' > /etc/systemd/system/docker.service.d/nofile.conf
systemctl daemon-reload && systemctl restart docker || true

touch /var/lib/niyam-setup-done

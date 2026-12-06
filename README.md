# K3SSingeEdgeNodeSetup

Python helper that installs a hardened single-node [k3s](https://docs.k3s.io/) Kubernetes cluster, aimed at a single edge node, using the official install script at [https://get.k3s.io](https://get.k3s.io). Security hardening from the k3s CIS hardening guide is **on by default**; pass `--no-harden` to opt out.

The script re-runs itself with `sudo` when it is not already root, writes a log next to the script, and also supports `status`, `harden-check`, and `uninstall`.

A real `install` or `uninstall` run changes the machine: it writes config and policy files, applies kernel parameters, starts or removes the `k3s` systemd service, and manages the local cluster. Use `--dry-run` to print the planned actions, including the full generated `config.yaml` and policy files, without writing anything.

## Requirements

- Linux on an architecture k3s officially supports: x86_64, armhf, or arm64/aarch64
- Python 3 (standard library only)
- `sudo`
- `curl`
- `systemd` actually running as init (the official installer also supports openrc; this app targets systemd, and a `systemctl` binary alone is not enough)
- k3s v1.25 or newer when hardening is on (Pod Security admission). Without `--version` the installer picks the channel's current release.
- Official k3s server baseline: 2 CPU cores and 2 GB RAM, not including your workloads. Disk size is not specified in the docs; an SSD is recommended because k3s performance depends on the datastore.

On Fedora, RHEL, CentOS, and related systems, see the [firewalld and SELinux](#firewalld-and-selinux) notes below.

## Usage

```bash
chmod +x k3s_setup.py
./k3s_setup.py
```

Or:

```bash
python3 k3s_setup.py                                  # hardened install
python3 k3s_setup.py install --copy-kubeconfig        # also copy kubeconfig to ~/.kube/config
python3 k3s_setup.py install --tls-san edge01.example.com --tls-san 10.0.0.5
python3 k3s_setup.py install --version v1.31.4+k3s1
python3 k3s_setup.py install --channel latest
python3 k3s_setup.py install --no-harden              # opt out of hardening
python3 k3s_setup.py --dry-run --verbose              # print everything, write nothing
python3 k3s_setup.py harden-check                     # report hardening state
python3 k3s_setup.py status
python3 k3s_setup.py uninstall --yes
```

If no subcommand is given, `install` is used. `--dry-run` and `--verbose` work with every subcommand.

### Options

| Flag | What it does |
| --- | --- |
| `--no-harden` | Skips all CIS hardening. Only `write-kubeconfig-mode` (and `--tls-san`) are written to `config.yaml`. |
| `--tls-san NAME_OR_IP` | Adds `tls-san` entries to `config.yaml` so the API server certificate is valid for that name or IP. Repeatable or comma-separated. |
| `--psa-level {restricted,baseline,privileged}` | Pod Security admission level for enforce, audit, and warn (default `restricted`). |
| `--psa-exempt-namespace NAMESPACE` | Also exempt a namespace from Pod Security admission. `kube-system` is always exempt. Repeatable. |
| `--version VERSION` | Sets `INSTALL_K3S_VERSION` (for example `v1.31.4+k3s1`). If omitted, the installer uses the selected channel. |
| `--channel {stable,latest,testing}` | Sets `INSTALL_K3S_CHANNEL`. The official installer default is `stable`. |
| `--write-kubeconfig-mode MODE` | Sets `write-kubeconfig-mode` in `config.yaml`. Default is `0600` when hardened and `0644` with `--no-harden`. |
| `--copy-kubeconfig` | Copies `/etc/rancher/k3s/k3s.yaml` to the invoking user's `~/.kube/config`, including when the script is run through `sudo` (`SUDO_USER`). An existing file is backed up first. |
| `--timeout SECONDS` | How long to wait for the node to become Ready (default: 180). |
| `--selinux` | Sets `K3S_SELINUX=true` so k3s starts with `--selinux` (SELinux enforcement in containerd). |
| `--force` | Rewrites the config and re-runs the official installer even if k3s already appears to be installed. The restart needed to load the new config is forced with `INSTALL_K3S_FORCE_RESTART=true`. |
| `--yes` / `-y` | Required for `uninstall`. The official uninstall script deletes the local cluster. |

## Security hardening

Hardening follows the [k3s CIS Hardening Guide](https://docs.k3s.io/security/hardening-guide) (the v1.29-and-newer configuration, or the v1.25 to v1.28 variant when `--version` is older than v1.29), the [CIS self-assessment guides](https://docs.k3s.io/security/self-assessment-2.0), and the [secrets encryption docs](https://docs.k3s.io/security/secrets-encryption). Settings are written to `/etc/rancher/k3s/config.yaml` (an existing file is backed up to `config.yaml.bak-<timestamp>` first), and every file is written **before** the installer runs.

| Control | What this app does | Source |
| --- | --- | --- |
| Kernel parameters | Writes `/etc/sysctl.d/90-kubelet.conf` (`vm.panic_on_oom=0`, `vm.overcommit_memory=1`, `kernel.panic=10`, `kernel.panic_on_oops=1`) and runs `sysctl -p` on it. | [Hardening guide: host-level requirements](https://docs.k3s.io/security/hardening-guide#host-level-requirements) |
| `protect-kernel-defaults` | `protect-kernel-defaults: true` in `config.yaml`. | [Hardening guide](https://docs.k3s.io/security/hardening-guide#ensure-protect-kernel-defaults-is-set) |
| Secrets encryption at rest | `secrets-encryption: true` (k3s generates the AES-CBC key and encryption config). Checked afterwards with `k3s secrets-encrypt status`. | [Secrets encryption](https://docs.k3s.io/security/secrets-encryption), [`k3s secrets-encrypt`](https://docs.k3s.io/cli/secrets-encrypt) |
| Pod Security admission | Writes `/var/lib/rancher/k3s/server/psa.yaml` with `restricted` enforce/audit/warn defaults and `kube-system` exempted; passed via `admission-control-config-file`. | [Hardening guide: pod security](https://docs.k3s.io/security/hardening-guide#pod-security) |
| Admission plugins | `enable-admission-plugins=NodeRestriction,EventRateLimit`. The guide does not include a config for EventRateLimit, which needs one, so the app writes `eventconfig.yaml` with a single generous `Server` limit (5000 qps, burst 20000) and references it from `psa.yaml`. | [Hardening guide](https://docs.k3s.io/security/hardening-guide#configuration-for-kubernetes-components), [Kubernetes EventRateLimit](https://kubernetes.io/docs/reference/access-authn-authz/admission-controllers/#eventratelimit) |
| API server audit logging | Writes `audit.yaml` (`level: Metadata`) and sets `audit-log-path`, `audit-policy-file`, `audit-log-maxage=30`, `audit-log-maxbackup=10`, `audit-log-maxsize=100`. The log directory `/var/lib/rancher/k3s/server/logs` is created with mode 700. | [Hardening guide: API server audit configuration](https://docs.k3s.io/security/hardening-guide#api-server-audit-configuration) |
| Other kube-apiserver / controller-manager args | `service-account-extend-token-expiration=false` and `terminated-pod-gc-threshold=100` (v1.29+; `10` and no token-expiration flag for older versions, as in the guide). | [Hardening guide](https://docs.k3s.io/security/hardening-guide#configuration-for-kubernetes-components) |
| Kubelet args | `streaming-connection-idle-timeout=5m`, `make-iptables-util-chains=true`, and the guide's `tls-cipher-suites` list. | [Hardening guide](https://docs.k3s.io/security/hardening-guide#configuration-for-kubernetes-components), CIS 4.2.5, 4.2.6, 4.2.12 in the [self-assessment](https://docs.k3s.io/security/self-assessment-2.0) |
| Admin kubeconfig mode | `write-kubeconfig-mode: "0600"` (a more permissive mode needs `--write-kubeconfig-mode` or `--no-harden`). A non-root user needs `--copy-kubeconfig` or `sudo k3s kubectl`. | [`k3s server`](https://docs.k3s.io/cli/server#admin-kubeconfig-options), CIS 1.1.13 |
| Network policies | Writes `/var/lib/rancher/k3s/server/manifests/k3s-hardening-network-policies.yaml`, which k3s deploys at startup: an `intra-namespace` policy for `kube-system`, `default`, and `kube-public` (ingress only from the same namespace), a DNS policy for CoreDNS, and allow-all ingress policies for metrics-server and Traefik in `kube-system`. | [Hardening guide: NetworkPolicies](https://docs.k3s.io/security/hardening-guide#networkpolicies) |
| Default service accounts | After the node is Ready, patches the `default` service account in `default`, `kube-node-lease`, and `kube-public` with `automountServiceAccountToken: false`. | [Hardening guide: control 5.1.5](https://docs.k3s.io/security/hardening-guide#control-515) |
| File and directory permissions | `/etc/rancher/k3s` and `config.yaml` 700/600; `/var/lib/rancher/k3s/server`, `manifests`, and `logs` 700; policy files 600; after start, `chmod 600` on `server/tls/*.crt`. | [Hardening guide: API server audit configuration](https://docs.k3s.io/security/hardening-guide#api-server-audit-configuration), [control 1.1.20](https://docs.k3s.io/security/hardening-guide#control-1120) |
| Optional TLS SAN | `--tls-san` adds `tls-san` entries to `config.yaml`. | [Configuration file](https://docs.k3s.io/installation/configuration#configuration-file) |

The Pod Security configuration uses `pod-security.admission.config.k8s.io/v1` (generally available since Kubernetes v1.25) instead of the `v1beta1` shown in the guide's example; the fields are the same.

### Check the hardening state

```bash
python3 k3s_setup.py harden-check
```

This read-only report prints `PASS`, `WARN`, `FAIL`, or `SKIP` for each control: live and persisted kernel parameters, `config.yaml` contents and permissions, the policy files, directory and certificate permissions, secrets encryption status, network policies, and the default service accounts. It exits with code 7 if anything fails. `status` also prints a short hardening summary.

### Turn hardening off

```bash
python3 k3s_setup.py install --no-harden
```

With `--no-harden`, none of the hardening files, kernel parameters, or post-install steps are applied, and `write-kubeconfig-mode` is `0644` unless you set `--write-kubeconfig-mode`. To turn individual controls off after install, edit `/etc/rancher/k3s/config.yaml` and restart with `sudo systemctl restart k3s`. If you re-run an install on a host that was hardened earlier, the old policy files are not deleted.

### Things to know before you rely on it

- The `intra-namespace` policy on `default` blocks ingress from other namespaces, including Traefik, to workloads in `default`. Add a NetworkPolicy for each application (and for every namespace you create), or deploy apps into your own namespace with its own policies.
- `restricted` Pod Security admission rejects pods that run as root, mount host paths, and so on, outside the exempt namespaces. Use `--psa-exempt-namespace` or `--psa-level baseline` if a workload needs it.
- `kernel.panic_on_oops=1` and `kernel.panic=10` make the host panic and reboot ten seconds after a kernel oops, which suits an unattended edge node but affects the whole machine.
- `secrets-encryption` is applied when the server first starts. Enabling it on an existing cluster does not re-encrypt secrets already stored; see the `k3s secrets-encrypt` docs.
- `EventRateLimit` is an alpha Kubernetes admission plugin. The limit values are this app's choice, not the guide's.
- The generated config has not been tested against a live k3s start in this repo's checks. Run `--dry-run` first and review the files.

## Verify

After a successful install, the node should show `Ready`:

```bash
sudo k3s kubectl get nodes
```

Or, if you used `--copy-kubeconfig` (needed for a non-root user when hardened):

```bash
kubectl get nodes
```

`k3s kubectl` uses `/etc/rancher/k3s/k3s.yaml` when `KUBECONFIG` is not set. For a standalone `kubectl` or Helm, export that path or pass `--kubeconfig`:

```bash
sudo KUBECONFIG=/etc/rancher/k3s/k3s.yaml kubectl get nodes
```

The systemd service name for a k3s server is `k3s`:

```bash
systemctl status k3s
```

You can also run:

```bash
python3 k3s_setup.py status
python3 k3s_setup.py harden-check
```

## Uninstall

Uninstalling k3s may cause data loss. The official script stops k3s and all running pods, and deletes the local cluster datastore, local-storage persistent volume data, node configuration (including `/etc/rancher/k3s/config.yaml` and its backups), and the k3s CLI tools. `/etc/sysctl.d/90-kubelet.conf` is left in place.

```bash
python3 k3s_setup.py uninstall --yes
```

That runs the official uninstall script at `/usr/local/bin/k3s-uninstall.sh`. You can also invoke that script directly, as documented in the [k3s uninstall guide](https://docs.k3s.io/installation/uninstall).

## Firewalld and SELinux

On Fedora/RHEL-family hosts, official k3s docs recommend turning off firewalld:

```bash
systemctl disable firewalld --now
```

If you keep firewalld enabled, the default rules they document are:

```bash
firewall-cmd --permanent --add-port=6443/tcp
firewall-cmd --permanent --zone=trusted --add-source=10.42.0.0/16
firewall-cmd --permanent --zone=trusted --add-source=10.43.0.0/16
firewall-cmd --reload
```

This app does not change firewalld; it logs a warning when firewalld is active.

If SELinux is enabled, the official install script installs the `k3s-selinux` RPM on compatible systems. Automatic RPM install can be skipped with `INSTALL_K3S_SKIP_SELINUX_RPM=true`, and `INSTALL_K3S_SELINUX_WARN=true` makes a missing policy a warning instead of a failure. Enabling enforcement in k3s itself still requires `--selinux` or `K3S_SELINUX=true` (this app's `--selinux` flag). See the [k3s SELinux notes](https://docs.k3s.io/advanced).

On RHEL 10, the docs also require `sudo dnf install -y kernel-modules-extra`.

## Log file

Actions, command output, and errors are printed to the console and appended to `k3s_setup.log` in the same directory as the script. The log is ignored by git.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success |
| 1 | Preflight or general error |
| 2 | k3s already installed (use `--force`) |
| 3 | Install script failed |
| 4 | Node did not become Ready in time |
| 5 | Uninstall failed |
| 6 | Writing config/policy files or applying kernel parameters failed |
| 7 | `harden-check` found at least one failing control |

## Sources

Details in this project follow the official k3s documentation:

- [Quick-Start Guide](https://docs.k3s.io/quick-start)
- [Install script](https://get.k3s.io) and [installer environment variables](https://docs.k3s.io/reference/env-variables)
- [Requirements](https://docs.k3s.io/installation/requirements)
- [Configuration options and config file](https://docs.k3s.io/installation/configuration)
- [CIS Hardening Guide](https://docs.k3s.io/security/hardening-guide)
- [CIS self-assessment 2.0](https://docs.k3s.io/security/self-assessment-2.0)
- [Secrets encryption](https://docs.k3s.io/security/secrets-encryption) and [`k3s secrets-encrypt`](https://docs.k3s.io/cli/secrets-encrypt)
- [Cluster access](https://docs.k3s.io/cluster-access) (`/etc/rancher/k3s/k3s.yaml`)
- [k3s server](https://docs.k3s.io/cli/server) (`--write-kubeconfig-mode`)
- [CLI tools](https://docs.k3s.io/cli) (`k3s kubectl`)
- [Uninstall](https://docs.k3s.io/installation/uninstall)
- [SELinux support](https://docs.k3s.io/advanced)
- [k3s source](https://github.com/k3s-io/k3s) (`install.sh`)
- Kubernetes: [Pod Security admission](https://kubernetes.io/docs/concepts/security/pod-security-admission/), [EventRateLimit](https://kubernetes.io/docs/reference/access-authn-authz/admission-controllers/#eventratelimit), [auditing](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)

#!/usr/bin/env python3
"""Install and manage a hardened single-node k3s Kubernetes cluster, with logging."""
import argparse
import json
import logging
import os
import pwd
import re
import shutil
import stat
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

LOG_PATH = Path(__file__).resolve().parent / "k3s_setup.log"
INSTALL_SCRIPT_URL = "https://get.k3s.io"
KUBECONFIG_PATH = Path("/etc/rancher/k3s/k3s.yaml")
K3S_BIN = Path("/usr/local/bin/k3s")
UNINSTALL_SCRIPT = Path("/usr/local/bin/k3s-uninstall.sh")
SERVICE_NAME = "k3s"
SUPPORTED_ARCHES = {
    "x86_64",
    "amd64",
    "aarch64",
    "arm64",
    "armv7l",
    "armv6l",
    "armhf",
    "arm",
}
# Official server minimums from https://docs.k3s.io/installation/requirements
MIN_SERVER_CPUS = 2
MIN_SERVER_RAM_KIB = 2 * 1024 * 1024
DEFAULT_TIMEOUT = 180
DEFAULT_KUBECONFIG_MODE = "0644"
HARDENED_KUBECONFIG_MODE = "0600"

# Hardening paths and values come from the k3s CIS hardening guide:
# https://docs.k3s.io/security/hardening-guide
ROOT = Path("/")  # tests point this at a temp dir; it is "/" in normal use
RANCHER_ETC_DIR = "/etc/rancher/k3s"
CONFIG_FILE = f"{RANCHER_ETC_DIR}/config.yaml"
SYSCTL_FILE = "/etc/sysctl.d/90-kubelet.conf"
DATA_DIR = "/var/lib/rancher/k3s"
SERVER_DIR = f"{DATA_DIR}/server"
MANIFESTS_DIR = f"{SERVER_DIR}/manifests"
LOGS_DIR = f"{SERVER_DIR}/logs"
AUDIT_LOG_FILE = f"{LOGS_DIR}/audit.log"
PSA_FILE = f"{SERVER_DIR}/psa.yaml"
AUDIT_POLICY_FILE = f"{SERVER_DIR}/audit.yaml"
EVENT_CONFIG_FILE = f"{SERVER_DIR}/eventconfig.yaml"
NETPOL_FILE = f"{MANIFESTS_DIR}/k3s-hardening-network-policies.yaml"
TLS_DIR = f"{SERVER_DIR}/tls"
CRED_DIR = f"{SERVER_DIR}/cred"
KUBELET_SYSCTLS = (
    ("vm.panic_on_oom", "0"),
    ("vm.overcommit_memory", "1"),
    ("kernel.panic", "10"),
    ("kernel.panic_on_oops", "1"),
)
KUBELET_TLS_CIPHER_SUITES = (
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,"
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,"
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,"
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,"
    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,"
    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305"
)
PSA_DEFAULT_EXEMPT_NAMESPACES = ("kube-system",)
PSA_LEVELS = ("restricted", "baseline", "privileged")
NETPOL_NAMESPACES = ("kube-system", "default", "kube-public")
DEFAULT_SA_NAMESPACES = ("default", "kube-node-lease", "kube-public")
MIN_HARDENING_VERSION = (1, 25)  # Pod Security admission needs k3s v1.25+

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_ALREADY_INSTALLED = 2
EXIT_INSTALL_FAILED = 3
EXIT_NOT_READY = 4
EXIT_UNINSTALL_FAILED = 5
EXIT_CONFIG_FAILED = 6
EXIT_HARDEN_CHECK_FAILED = 7


def setup_logging(verbose=False):
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)s %(message)s",
        handlers=[
            logging.FileHandler(LOG_PATH, encoding="utf-8"),
            logging.StreamHandler(sys.stdout),
        ],
        force=True,
    )


def ensure_root():
    if os.geteuid() != 0:
        logging.info("Not running as root; re-running with sudo...")
        os.execvp("sudo", ["sudo", sys.executable, *sys.argv])


def parse_args(argv=None):
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--dry-run",
        action="store_true",
        help="Run preflight checks and print the install or uninstall actions without changing the system.",
    )
    common.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        help="Enable debug logging.",
    )
    common.add_argument(
        "--version",
        metavar="VERSION",
        help="Set INSTALL_K3S_VERSION (for example v1.31.4+k3s1). If omitted, the installer uses the selected channel.",
    )
    common.add_argument(
        "--channel",
        choices=("stable", "latest", "testing"),
        help="Set INSTALL_K3S_CHANNEL. Defaults to stable when the installer is left unset.",
    )
    common.add_argument(
        "--write-kubeconfig-mode",
        default=None,
        metavar="MODE",
        help=(
            "Set write-kubeconfig-mode in config.yaml. Default: 0600 when hardened "
            "(non-root users need --copy-kubeconfig) or 0644 with --no-harden."
        ),
    )
    common.add_argument(
        "--no-harden",
        action="store_true",
        help="Skip the k3s CIS hardening (hardening is on by default).",
    )
    common.add_argument(
        "--tls-san",
        action="append",
        metavar="NAME_OR_IP",
        help="Add an extra TLS SAN (hostname or IP) to the API server certificate. Repeatable or comma-separated.",
    )
    common.add_argument(
        "--psa-level",
        choices=PSA_LEVELS,
        default="restricted",
        help="Pod Security admission level for enforce/audit/warn (default: restricted).",
    )
    common.add_argument(
        "--psa-exempt-namespace",
        action="append",
        metavar="NAMESPACE",
        help="Also exempt this namespace from Pod Security admission (kube-system is always exempt). Repeatable.",
    )
    common.add_argument(
        "--copy-kubeconfig",
        action="store_true",
        help="Copy /etc/rancher/k3s/k3s.yaml to the invoking user's ~/.kube/config.",
    )
    common.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT,
        metavar="SECONDS",
        help=f"Seconds to wait for the node to become Ready (default: {DEFAULT_TIMEOUT}).",
    )
    common.add_argument(
        "--selinux",
        action="store_true",
        help="Enable SELinux enforcement in k3s by setting K3S_SELINUX=true (passes --selinux).",
    )
    common.add_argument(
        "--force",
        action="store_true",
        help="Re-run the official installer even if k3s already appears to be installed.",
    )
    common.add_argument(
        "--yes",
        "-y",
        action="store_true",
        help="Do not prompt before running the official uninstall script.",
    )
    parser = argparse.ArgumentParser(
        description=(
            "Set up a single-node Kubernetes cluster with the official k3s "
            "install script (https://get.k3s.io)."
        ),
        epilog="""\
examples:
  python3 k3s_setup.py
  python3 k3s_setup.py install --copy-kubeconfig
  python3 k3s_setup.py install --version v1.31.4+k3s1
  python3 k3s_setup.py install --channel latest --dry-run
  python3 k3s_setup.py install --tls-san edge01.example.com --copy-kubeconfig
  python3 k3s_setup.py install --no-harden
  python3 k3s_setup.py harden-check
  python3 k3s_setup.py status
  python3 k3s_setup.py uninstall --yes

If no subcommand is given, install is used.
""",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        parents=[common],
    )
    sub = parser.add_subparsers(dest="command")
    sub.add_parser(
        "install",
        parents=[common],
        help="Install a single-node k3s server (default).",
    )
    sub.add_parser(
        "status",
        parents=[common],
        help="Show the k3s service and node status.",
    )
    sub.add_parser(
        "harden-check",
        parents=[common],
        help="Report the security hardening state (read-only).",
    )
    sub.add_parser(
        "uninstall",
        parents=[common],
        help="Uninstall k3s with /usr/local/bin/k3s-uninstall.sh.",
    )
    raw = list(sys.argv[1:] if argv is None else argv)
    args = parser.parse_args(_normalize_argv(raw))
    if args.command is None:
        args.command = "install"
    if args.timeout <= 0:
        parser.error("--timeout must be a positive number of seconds.")
    if args.write_kubeconfig_mode is not None and not re.fullmatch(
        r"[0-7]{3,4}", args.write_kubeconfig_mode
    ):
        parser.error("--write-kubeconfig-mode must be an octal mode such as 0600.")
    san_pattern = re.compile(r"[A-Za-z0-9._:*-]+")
    for item in args.tls_san or []:
        for part in item.split(","):
            if part.strip() and not san_pattern.fullmatch(part.strip()):
                parser.error(f"--tls-san value {part!r} is not a valid hostname or IP.")
    for name in args.psa_exempt_namespace or []:
        if not re.fullmatch(r"[a-z0-9]([-a-z0-9]*[a-z0-9])?", name):
            parser.error(f"--psa-exempt-namespace {name!r} is not a valid namespace name.")
    return args


def _normalize_argv(argv):
    """Move the subcommand first so parent-parser defaults cannot overwrite flags."""
    commands = {"install", "status", "uninstall", "harden-check"}
    help_flags = {"-h", "--help"}
    if any(arg in help_flags for arg in argv) and not any(arg in commands for arg in argv):
        return argv
    for index, arg in enumerate(argv):
        if arg in commands:
            return [arg, *argv[:index], *argv[index + 1 :]]
    return ["install", *argv]


def run_command(cmd, env=None, check=False, log_output=True):
    if isinstance(cmd, str):
        display = cmd
        use_shell = True
    else:
        display = " ".join(cmd)
        use_shell = False
    logging.debug("Running: %s", display)
    proc = subprocess.run(
        cmd,
        shell=use_shell,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    output = proc.stdout or ""
    if output:
        if log_output:
            for line in output.splitlines():
                logging.info("%s", line)
        else:
            logging.debug("%s", output.rstrip())
    if check and proc.returncode != 0:
        logging.error("Command failed with exit code %s: %s", proc.returncode, display)
        raise subprocess.CalledProcessError(proc.returncode, cmd, output=output)
    return proc.returncode, output


def command_exists(name):
    return shutil.which(name) is not None


def read_os_release():
    data = {}
    path = Path("/etc/os-release")
    if not path.exists():
        return data
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            data[key] = value.strip().strip('"')
    except OSError as e:
        logging.warning("Could not read %s: %s", path, e)
    return data


def mem_total_kib():
    path = Path("/proc/meminfo")
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("MemTotal:"):
                return int(line.split()[1])
    except (OSError, ValueError) as e:
        logging.warning("Could not read memory size from %s: %s", path, e)
    return None


def format_bytes(num):
    value = float(num)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024 or unit == "TiB":
            return f"{value:.1f} {unit}"
        value /= 1024
    return f"{num} B"


def systemd_available():
    return command_exists("systemctl") or Path("/bin/systemctl").exists()


def systemd_is_running():
    # /run/systemd/system exists only when systemd is the running init.
    if Path("/run/systemd/system").is_dir():
        return True
    if not systemd_available():
        return False
    _, output = run_command(["systemctl", "is-system-running"], log_output=False)
    state = output.strip().splitlines()[-1] if output.strip() else ""
    return state in {"running", "degraded"}


def service_is_active(name):
    if not systemd_available():
        return False
    code, _ = run_command(["systemctl", "is-active", "--quiet", name], log_output=False)
    return code == 0


def unit_exists(name):
    if not systemd_available():
        return False
    code, output = run_command(
        ["systemctl", "list-unit-files", f"{name}.service", "--no-legend"],
        log_output=False,
    )
    if code != 0:
        return False
    return name in output


def k3s_is_installed():
    if K3S_BIN.is_file() or UNINSTALL_SCRIPT.is_file() or KUBECONFIG_PATH.exists():
        return True
    if command_exists("k3s"):
        return True
    return unit_exists(SERVICE_NAME)


def k3s_binary():
    if K3S_BIN.is_file():
        return str(K3S_BIN)
    found = shutil.which("k3s")
    return found


def selinux_status():
    enforce = Path("/sys/fs/selinux/enforce")
    if enforce.exists():
        try:
            value = enforce.read_text(encoding="utf-8").strip()
            if value == "1":
                return "enforcing"
            if value == "0":
                return "permissive"
        except OSError:
            pass
    if command_exists("getenforce"):
        code, output = run_command(["getenforce"], log_output=False)
        if code == 0 and output.strip():
            return output.strip().lower()
    return None


def is_rhel_family(os_release):
    ident = os_release.get("ID", "").lower()
    like = os_release.get("ID_LIKE", "").lower()
    tokens = {ident, *like.split()}
    return bool(tokens & {"rhel", "fedora", "centos", "rocky", "almalinux", "ol"})


def preflight(args):
    errors = []
    warnings = []

    if not sys.platform.startswith("linux"):
        errors.append(f"k3s requires Linux; this host reports platform {sys.platform!r}.")
        return errors, warnings

    machine = os.uname().machine.lower()
    logging.info("Architecture: %s", machine)
    if machine not in SUPPORTED_ARCHES:
        errors.append(
            f"Unsupported architecture {machine!r}. Official k3s builds are available "
            "for x86_64, armhf, and arm64/aarch64."
        )
    else:
        logging.info("Architecture is supported by official k3s builds.")

    cpus = os.cpu_count() or 0
    logging.info("CPU cores: %s", cpus)
    if cpus < MIN_SERVER_CPUS:
        warnings.append(
            f"This host has {cpus} CPU core(s). Official k3s server minimum is "
            f"{MIN_SERVER_CPUS} cores (https://docs.k3s.io/installation/requirements)."
        )

    ram = mem_total_kib()
    if ram is None:
        warnings.append("Could not read MemTotal from /proc/meminfo.")
    else:
        logging.info("Memory: %s", format_bytes(ram * 1024))
        if ram < MIN_SERVER_RAM_KIB:
            warnings.append(
                f"This host has {format_bytes(ram * 1024)} RAM. Official k3s server "
                "minimum is 2 GB (https://docs.k3s.io/installation/requirements)."
            )

    for mount in ("/", "/var/lib"):
        target = mount if Path(mount).exists() else "/"
        try:
            usage = shutil.disk_usage(target)
        except OSError as e:
            warnings.append(f"Could not check disk space on {target}: {e}")
            continue
        logging.info(
            "Disk on %s: %s free of %s.",
            target,
            format_bytes(usage.free),
            format_bytes(usage.total),
        )
        if mount == "/var/lib":
            break
    logging.info(
        "k3s performance depends on database disk speed; official docs recommend an SSD."
    )

    if not systemd_available():
        errors.append(
            "systemd was not found. The official install script requires systemd or "
            "openrc to supervise k3s; this app targets a systemd install."
        )
    elif systemd_is_running():
        logging.info("systemd is available and running.")
    else:
        errors.append(
            "systemctl is present, but systemd is not the running init system "
            "(PID 1). The official installer will not be able to enable or start "
            "the k3s service on this host."
        )

    if command_exists("curl"):
        logging.info("curl is available.")
    else:
        errors.append("curl was not found. The official installer is fetched from https://get.k3s.io.")

    os_release = read_os_release()
    pretty = os_release.get("PRETTY_NAME") or os_release.get("NAME") or "unknown"
    logging.info("Operating system: %s", pretty)
    if is_rhel_family(os_release):
        ident = os_release.get("ID", "")
        version_id = os_release.get("VERSION_ID", "")
        logging.info("Detected a Fedora/RHEL-family system (%s %s).", ident, version_id)
        if ident == "rhel" and version_id.startswith("10"):
            warnings.append(
                "On RHEL 10, official k3s docs require: sudo dnf install -y kernel-modules-extra"
            )
        major = version_id.split(".")[0]
        minor = version_id.split(".")[1] if "." in version_id else "0"
        if ident in {"rhel", "centos"} and major.isdigit() and (
            int(major) < 8 or (int(major) == 8 and minor.isdigit() and int(minor) < 4)
        ):
            warnings.append(
                "OS versions prior to RHEL 8.4 have a NetworkManager bug that interferes "
                "with k3s networking. Official docs require disabling nm-cloud-setup and rebooting."
            )

    if service_is_active("firewalld"):
        warnings.append(
            "firewalld is active. Official k3s docs recommend turning it off with "
            "'systemctl disable firewalld --now', or allowing TCP 6443 and adding "
            "pod CIDR 10.42.0.0/16 and service CIDR 10.43.0.0/16 as trusted sources."
        )
    else:
        logging.info("firewalld is not active.")

    selinux = selinux_status()
    if selinux:
        logging.info("SELinux status: %s", selinux)
        warnings.append(
            "SELinux is enabled. The official install script installs the k3s-selinux "
            "RPM on compatible systems. Enforcement in containerd is off unless you "
            "pass --selinux (this app's --selinux flag sets K3S_SELINUX=true). To "
            "continue if the policy is missing, the installer supports "
            "INSTALL_K3S_SELINUX_WARN=true. See https://docs.k3s.io/advanced"
        )
    else:
        logging.info("SELinux does not appear to be enabled.")

    if k3s_is_installed():
        logging.info("k3s already appears to be installed on this host.")
    else:
        logging.info("k3s does not appear to be installed.")

    if args.command == "install":
        hardening_preflight(args, errors, warnings)

    for item in warnings:
        logging.warning("%s", item)
    for item in errors:
        logging.error("%s", item)
    return errors, warnings


def hardening_preflight(args, errors, warnings):
    if args.no_harden:
        warnings.append(
            "Security hardening is disabled (--no-harden). The cluster will use k3s "
            "defaults without the CIS hardening guide settings."
        )
        return

    logging.info("Security hardening: enabled (k3s CIS hardening guide).")
    parsed = parse_k3s_version(args.version)
    if parsed is not None and parsed < MIN_HARDENING_VERSION:
        errors.append(
            f"--version {args.version} is older than v1.25, which the Pod Security "
            "admission configuration requires. Use a newer version or --no-harden."
        )
    for key, _value in KUBELET_SYSCTLS:
        proc = Path("/proc/sys") / key.replace(".", "/")
        if not proc.exists():
            errors.append(
                f"Kernel parameter {key} is not available here, so the required "
                f"{SYSCTL_FILE} cannot be applied. Use --no-harden on this host."
            )
    if not args.copy_kubeconfig and effective_kubeconfig_mode(args) == HARDENED_KUBECONFIG_MODE:
        warnings.append(
            f"The admin kubeconfig will be mode 0600 and root-only. Non-root users cannot "
            f"read {KUBECONFIG_PATH}; use 'sudo k3s kubectl' or re-run with --copy-kubeconfig "
            "to copy it to the invoking user's ~/.kube/config."
        )
    elif effective_kubeconfig_mode(args).lstrip("0") not in ("600", "400", ""):
        warnings.append(
            f"write-kubeconfig-mode {effective_kubeconfig_mode(args)} is more permissive than the "
            "hardened default of 0600."
        )
    if host_path(CONFIG_FILE).exists():
        warnings.append(
            f"{CONFIG_FILE} already exists. It will be backed up and replaced; settings in "
            "it are not merged into the generated file."
        )
    if host_path(RANCHER_ETC_DIR + "/config.yaml.d").is_dir():
        warnings.append(
            f"{RANCHER_ETC_DIR}/config.yaml.d exists; drop-in files there are loaded after "
            "config.yaml and may override hardening settings."
        )
    if is_rhel_family(read_os_release()) and selinux_status() == "enforcing" and not args.selinux:
        warnings.append(
            "SELinux is enforcing but --selinux was not given; consider adding it so k3s "
            "enables SELinux support in containerd."
        )


def install_environment(args, already_installed=False):
    env = os.environ.copy()
    if args.version:
        env["INSTALL_K3S_VERSION"] = args.version
    if args.channel:
        env["INSTALL_K3S_CHANNEL"] = args.channel
    if args.selinux:
        env["K3S_SELINUX"] = "true"
    if already_installed and args.force:
        # The installer skips the service restart when the binary and unit are
        # unchanged, so new config.yaml settings would not load without this.
        env["INSTALL_K3S_FORCE_RESTART"] = "true"
    return env


def describe_install(args, env):
    parts = []
    if args.version:
        parts.append(f"INSTALL_K3S_VERSION={env['INSTALL_K3S_VERSION']}")
    if args.channel:
        parts.append(f"INSTALL_K3S_CHANNEL={env['INSTALL_K3S_CHANNEL']}")
    if args.selinux:
        parts.append(f"K3S_SELINUX={env['K3S_SELINUX']}")
    if env.get("INSTALL_K3S_FORCE_RESTART") == "true":
        parts.append("INSTALL_K3S_FORCE_RESTART=true")
    prefix = " ".join(parts)
    if prefix:
        return f"curl -sfL {INSTALL_SCRIPT_URL} | {prefix} sh -"
    return f"curl -sfL {INSTALL_SCRIPT_URL} | sh -"


def wait_for_node_ready(timeout):
    binary = k3s_binary()
    if not binary:
        logging.error("k3s binary not found; cannot check node status.")
        return False

    wait_cmd = [
        binary,
        "kubectl",
        "wait",
        "--for=condition=Ready",
        "node",
        "--all",
        f"--timeout={timeout}s",
    ]
    logging.info("Waiting up to %s seconds for the node to become Ready.", timeout)
    code, _ = run_command(wait_cmd)
    if code == 0:
        logging.info("Node is Ready.")
        run_command([binary, "kubectl", "get", "nodes"])
        return True

    logging.error("Timed out or failed waiting for the node to become Ready.")
    run_command([binary, "kubectl", "get", "nodes", "-o", "wide"])
    return False


def invoking_user():
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user and sudo_user != "root":
        try:
            return pwd.getpwnam(sudo_user)
        except KeyError:
            logging.warning("SUDO_USER=%s was set, but that account was not found.", sudo_user)
    try:
        return pwd.getpwuid(os.getuid())
    except KeyError:
        return None


def copy_kubeconfig():
    if not KUBECONFIG_PATH.is_file():
        logging.error("Kubeconfig not found at %s.", KUBECONFIG_PATH)
        return False

    user = invoking_user()
    if user is None:
        logging.error("Could not determine the invoking user for ~/.kube/config.")
        return False

    dest_dir = Path(user.pw_dir) / ".kube"
    dest = dest_dir / "config"
    try:
        dest_dir.mkdir(mode=0o700, exist_ok=True)
        os.chown(dest_dir, user.pw_uid, user.pw_gid)
        os.chmod(dest_dir, 0o700)
        if dest.exists() or dest.is_symlink():
            backup = dest.with_name(
                f"config.bak-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
            )
            shutil.copy2(dest, backup)
            os.chown(backup, user.pw_uid, user.pw_gid)
            logging.info("Existing kubeconfig backed up to %s.", backup)
        shutil.copy2(KUBECONFIG_PATH, dest)
        os.chown(dest, user.pw_uid, user.pw_gid)
        os.chmod(dest, 0o600)
    except OSError as e:
        logging.error("Could not copy kubeconfig to %s: %s", dest, e)
        return False

    logging.info("Copied %s to %s (owner %s).", KUBECONFIG_PATH, dest, user.pw_name)
    logging.info(
        "k3s updates certificates in the admin kubeconfig when it starts. "
        "A copied file may need to be refreshed later if those certificates expire."
    )
    return True


# --- security hardening (k3s CIS hardening guide) ---------------------------


def host_path(path):
    """Map an absolute host path under ROOT (ROOT is "/" except in tests)."""
    return ROOT / str(path).lstrip("/")


def yq(value):
    """Quote a string for YAML (JSON strings are valid double-quoted YAML)."""
    return json.dumps(value)


def parse_k3s_version(version):
    if not version:
        return None
    match = re.match(r"^v?(\d+)\.(\d+)", version.strip())
    if not match:
        return None
    return int(match.group(1)), int(match.group(2))


def guide_profile(version):
    """Pick the guide's config variant. Unspecified/unparseable means newest."""
    parsed = parse_k3s_version(version)
    modern = parsed is None or parsed >= (1, 29)
    return {
        "terminated_pod_gc_threshold": 100 if modern else 10,
        "service_account_extend_token_expiration": modern,
    }


def effective_kubeconfig_mode(args):
    mode = args.write_kubeconfig_mode
    if not mode:
        mode = HARDENED_KUBECONFIG_MODE if not args.no_harden else DEFAULT_KUBECONFIG_MODE
    return mode.zfill(4)


def psa_exempt_namespaces(args):
    names = list(PSA_DEFAULT_EXEMPT_NAMESPACES)
    for name in args.psa_exempt_namespace or []:
        if name not in names:
            names.append(name)
    return names


def tls_sans(args):
    sans = []
    for item in args.tls_san or []:
        for part in item.split(","):
            part = part.strip()
            if part and part not in sans:
                sans.append(part)
    return sans


def hardening_config_lines(args):
    """The guide's config.yaml entries (v1.29+ variant unless --version is older)."""
    profile = guide_profile(args.version)
    lines = [
        "protect-kernel-defaults: true",
        "secrets-encryption: true",
        "kube-apiserver-arg:",
        f"  - {yq('enable-admission-plugins=NodeRestriction,EventRateLimit')}",
        f"  - {yq('admission-control-config-file=' + PSA_FILE)}",
        f"  - {yq('audit-log-path=' + AUDIT_LOG_FILE)}",
        f"  - {yq('audit-policy-file=' + AUDIT_POLICY_FILE)}",
        f"  - {yq('audit-log-maxage=30')}",
        f"  - {yq('audit-log-maxbackup=10')}",
        f"  - {yq('audit-log-maxsize=100')}",
    ]
    if profile["service_account_extend_token_expiration"]:
        lines.append(f"  - {yq('service-account-extend-token-expiration=false')}")
    lines += [
        "kube-controller-manager-arg:",
        f"  - {yq('terminated-pod-gc-threshold=%d' % profile['terminated_pod_gc_threshold'])}",
        "kubelet-arg:",
        f"  - {yq('streaming-connection-idle-timeout=5m')}",
        f"  - {yq('make-iptables-util-chains=true')}",
        f"  - {yq('tls-cipher-suites=' + KUBELET_TLS_CIPHER_SUITES)}",
    ]
    return lines


def render_config(args):
    hardened = not args.no_harden
    lines = [
        "# Generated by k3s_setup.py. Existing file contents were backed up before replacing.",
        "# Sources: https://docs.k3s.io/installation/configuration#configuration-file",
    ]
    if hardened:
        lines.append("# Hardening: https://docs.k3s.io/security/hardening-guide")
    else:
        lines.append("# Hardening disabled (--no-harden).")
    lines.append(f'write-kubeconfig-mode: "{effective_kubeconfig_mode(args)}"')
    sans = tls_sans(args)
    if sans:
        lines.append("tls-san:")
        lines += [f"  - {yq(san)}" for san in sans]
    if hardened:
        lines += hardening_config_lines(args)
    return "\n".join(lines) + "\n"


def render_sysctl():
    lines = ["# Required by the kubelet when protect-kernel-defaults is true.",
             "# Source: https://docs.k3s.io/security/hardening-guide"]
    lines += [f"{key}={value}" for key, value in KUBELET_SYSCTLS]
    return "\n".join(lines) + "\n"


def render_psa(args):
    level = args.psa_level
    namespaces = ", ".join(psa_exempt_namespaces(args))
    return f"""\
apiVersion: apiserver.config.k8s.io/v1
kind: AdmissionConfiguration
plugins:
- name: PodSecurity
  configuration:
    apiVersion: pod-security.admission.config.k8s.io/v1
    kind: PodSecurityConfiguration
    defaults:
      enforce: "{level}"
      enforce-version: "latest"
      audit: "{level}"
      audit-version: "latest"
      warn: "{level}"
      warn-version: "latest"
    exemptions:
      usernames: []
      runtimeClasses: []
      namespaces: [{namespaces}]
- name: EventRateLimit
  path: {EVENT_CONFIG_FILE}
"""


def render_event_config():
    return """\
apiVersion: eventratelimit.admission.k8s.io/v1alpha1
kind: Configuration
limits:
- type: Server
  qps: 5000
  burst: 20000
"""


def render_audit_policy():
    return """\
apiVersion: audit.k8s.io/v1
kind: Policy
rules:
- level: Metadata
"""


def render_network_policies():
    docs = []
    for namespace in NETPOL_NAMESPACES:
        docs.append(f"""\
kind: NetworkPolicy
apiVersion: networking.k8s.io/v1
metadata:
  name: intra-namespace
  namespace: {namespace}
spec:
  podSelector: {{}}
  ingress:
    - from:
      - namespaceSelector:
          matchLabels:
            kubernetes.io/metadata.name: {namespace}
""")
    docs.append("""\
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-network-dns-policy
  namespace: kube-system
spec:
  ingress:
  - ports:
    - port: 53
      protocol: TCP
    - port: 53
      protocol: UDP
  podSelector:
    matchLabels:
      k8s-app: kube-dns
  policyTypes:
  - Ingress
""")
    for name, label_key, label_value in (
        ("allow-all-metrics-server", "k8s-app", "metrics-server"),
        ("allow-all-svclbtraefik-ingress", "svccontroller.k3s.cattle.io/svcname", "traefik"),
        ("allow-all-traefik-v121-ingress", "app.kubernetes.io/name", "traefik"),
    ):
        docs.append(f"""\
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: {name}
  namespace: kube-system
spec:
  podSelector:
    matchLabels:
      {label_key}: {label_value}
  ingress:
  - {{}}
  policyTypes:
  - Ingress
""")
    header = (
        "# Generated by k3s_setup.py from the k3s CIS hardening guide\n"
        "# https://docs.k3s.io/security/hardening-guide#networkpolicies\n"
        "# Operators must add policies for any namespaces they create.\n"
    )
    return header + "---\n".join(docs)


def planned_files(args):
    """(path, content, mode, backup) for every file written before the install."""
    files = []
    if not args.no_harden:
        files += [
            (SYSCTL_FILE, render_sysctl(), 0o644, True),
            (PSA_FILE, render_psa(args), 0o600, True),
            (EVENT_CONFIG_FILE, render_event_config(), 0o600, True),
            (AUDIT_POLICY_FILE, render_audit_policy(), 0o600, True),
            (NETPOL_FILE, render_network_policies(), 0o600, True),
        ]
    files.append((CONFIG_FILE, render_config(args), 0o600, True))
    return files


def planned_dirs(args):
    """(path, mode) directories created or tightened before the install."""
    if args.no_harden:
        return [(RANCHER_ETC_DIR, None)]
    return [
        (RANCHER_ETC_DIR, 0o700),
        (SERVER_DIR, 0o700),
        (MANIFESTS_DIR, 0o700),
        (LOGS_DIR, 0o700),
    ]


def read_text_or_none(path):
    try:
        return Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def log_block(title, text):
    logging.info("----- BEGIN %s -----", title)
    for line in text.rstrip("\n").splitlines():
        logging.info("%s", line)
    logging.info("----- END %s -----", title)


def show_plan(args):
    """Dry run: print everything that would be written, without writing it."""
    hardened = not args.no_harden
    for path, mode in planned_dirs(args):
        action = f"mode {mode:o}" if mode else "default mode"
        logging.info("Dry run: would create or tighten directory %s (%s).", path, action)
    for path, content, mode, backup in planned_files(args):
        target = host_path(path)
        existing = read_text_or_none(target)
        if existing is None:
            note = "new file"
        elif existing == content:
            note = "already up to date"
        else:
            note = "existing file would be backed up first" if backup else "would be replaced"
        log_block(f"{path} (mode {mode:o}, {note}; NOT written)", content)
    if hardened:
        logging.info("Dry run: would run: sysctl -p %s", SYSCTL_FILE)
        logging.info(
            "Dry run: after the node is Ready, would chmod 600 %s/*.crt (CIS 1.1.20).", TLS_DIR
        )
        for namespace in DEFAULT_SA_NAMESPACES:
            logging.info(
                "Dry run: would patch serviceaccount default in %s with "
                "automountServiceAccountToken=false (CIS 5.1.5).",
                namespace,
            )
        logging.info("Dry run: would verify with 'k3s secrets-encrypt status'.")


def backup_file(path):
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    backup = path.with_name(f"{path.name}.bak-{stamp}")
    shutil.copy2(path, backup)
    os.chmod(backup, 0o600)
    return backup


def write_managed_file(path, content, mode, backup=True):
    target = host_path(path)
    existing = read_text_or_none(target)
    if existing == content:
        os.chmod(target, mode)
        logging.info("%s is already up to date.", path)
        return
    target.parent.mkdir(parents=True, exist_ok=True)
    if existing is not None and backup:
        saved = backup_file(target)
        logging.info("Backed up existing %s to %s.", path, saved)
    tmp = target.with_name(target.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.chmod(tmp, mode)
        os.replace(tmp, target)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    logging.info("Wrote %s (mode %o).", path, mode)


def ensure_dir(path, mode):
    target = host_path(path)
    target.mkdir(parents=True, exist_ok=True)
    if mode is not None:
        current = stat.S_IMODE(target.stat().st_mode)
        if current & ~mode:
            os.chmod(target, mode)
            logging.info("Tightened %s from %o to %o.", path, current, mode)
        else:
            logging.info("Directory %s is mode %o (ok).", path, current)


def apply_sysctl():
    code, _ = run_command(["sysctl", "-p", SYSCTL_FILE])
    if code != 0:
        logging.error(
            "sysctl -p %s failed (exit %s). protect-kernel-defaults would make the "
            "kubelet exit, so the install is stopped. Fix the kernel parameters or "
            "re-run with --no-harden.",
            SYSCTL_FILE,
            code,
        )
        return False
    logging.info("Kernel parameters from %s applied.", SYSCTL_FILE)
    return True


def apply_pre_install(args):
    """Write every config/policy file before the installer runs."""
    try:
        for path, mode in planned_dirs(args):
            ensure_dir(path, mode)
        for path, content, mode, backup in planned_files(args):
            write_managed_file(path, content, mode, backup)
    except OSError as e:
        logging.error("Could not write hardening/config files: %s", e)
        return False
    if not args.no_harden:
        return apply_sysctl()
    return True


def tighten_tls_permissions():
    tls = host_path(TLS_DIR)
    changed = 0
    for cert in sorted(tls.glob("*.crt")):
        try:
            current = stat.S_IMODE(cert.stat().st_mode)
            if current & 0o177:
                os.chmod(cert, 0o600)
                changed += 1
        except OSError as e:
            logging.warning("Could not chmod %s: %s", cert, e)
    logging.info("Set mode 600 on %s certificate file(s) in %s (CIS 1.1.20).", changed, TLS_DIR)


def patch_default_service_accounts(binary):
    patch = '{"automountServiceAccountToken": false}'
    for namespace in DEFAULT_SA_NAMESPACES:
        for attempt in range(1, 6):
            code, _ = run_command(
                [binary, "kubectl", "patch", "serviceaccount", "--namespace", namespace,
                 "default", "--patch", patch]
            )
            if code == 0:
                break
            logging.info("Retrying service account patch in %s (%s/5)...", namespace, attempt)
            time.sleep(3)
        else:
            logging.warning(
                "Could not patch the default service account in %s (CIS 5.1.5).", namespace
            )


def post_install_hardening(args):
    binary = k3s_binary()
    tighten_tls_permissions()
    if not binary:
        logging.warning("k3s binary not found; skipping service account patch and encryption check.")
        return
    patch_default_service_accounts(binary)
    code, _ = run_command([binary, "secrets-encrypt", "status"])
    if code != 0:
        logging.warning("'k3s secrets-encrypt status' failed with exit code %s.", code)
    logging.info(
        "Re-run 'python3 k3s_setup.py harden-check' any time to verify the hardening state."
    )


# --- hardening report -------------------------------------------------------


class HardeningReport:
    def __init__(self):
        self.rows = []

    def add(self, status, name, detail=""):
        self.rows.append((status, name, detail))

    def count(self, status):
        return sum(1 for row in self.rows if row[0] == status)


def check_mode(report, path, max_mode, name, required=True):
    target = host_path(path)
    try:
        info = target.stat()
    except FileNotFoundError:
        report.add("FAIL" if required else "SKIP", name, f"{path} not found")
        return
    except PermissionError:
        report.add("SKIP", name, f"{path} not readable (run with sudo)")
        return
    current = stat.S_IMODE(info.st_mode)
    if current & ~max_mode:
        report.add("FAIL", name, f"{path} is mode {current:o}, expected {max_mode:o} or stricter")
    else:
        report.add("PASS", name, f"{path} is mode {current:o}")


def check_glob_modes(report, directory, pattern, max_mode, name):
    target = host_path(directory)
    try:
        files = sorted(target.glob(pattern))
    except PermissionError:
        report.add("SKIP", name, f"{directory} not readable (run with sudo)")
        return
    if not files:
        report.add("SKIP", name, f"no {pattern} files in {directory} yet (k3s has not started)")
        return
    try:
        loose = [f"{f.name}={stat.S_IMODE(f.stat().st_mode):o}"
                 for f in files if stat.S_IMODE(f.stat().st_mode) & ~max_mode]
    except PermissionError:
        report.add("SKIP", name, f"{directory} not readable (run with sudo)")
        return
    if loose:
        report.add("FAIL", name, f"expected {max_mode:o} or stricter: " + ", ".join(loose))
    else:
        report.add("PASS", name, f"{len(files)} file(s) are {max_mode:o} or stricter")


def check_managed_file(report, path, expected, name):
    target = host_path(path)
    try:
        content = target.read_text(encoding="utf-8")
    except FileNotFoundError:
        report.add("FAIL", name, f"{path} not found")
        return
    except PermissionError:
        report.add("SKIP", name, f"{path} not readable (run with sudo)")
        return
    if content == expected:
        report.add("PASS", name, f"{path} matches the generated content")
    else:
        report.add("WARN", name, f"{path} exists but differs from the generated content (customised?)")


def kubectl_value(binary, *kubectl_args):
    code, output = run_command([binary, "kubectl", *kubectl_args], log_output=False)
    return code, output.strip()


def collect_hardening_report(args):
    report = HardeningReport()

    for key, expected in KUBELET_SYSCTLS:
        proc = Path("/proc/sys") / key.replace(".", "/")
        try:
            value = proc.read_text(encoding="utf-8").strip()
        except OSError:
            report.add("WARN", f"sysctl {key}", "could not be read")
            continue
        status = "PASS" if value == expected else "FAIL"
        report.add(status, f"sysctl {key}", f"value {value}, expected {expected}")
    check_managed_file(report, SYSCTL_FILE, render_sysctl(), "sysctl file")

    config_path = host_path(CONFIG_FILE)
    try:
        config_text = config_path.read_text(encoding="utf-8")
    except FileNotFoundError:
        config_text = None
        report.add("FAIL", "config.yaml", f"{CONFIG_FILE} not found")
    except PermissionError:
        config_text = None
        report.add("SKIP", "config.yaml", f"{CONFIG_FILE} not readable (run with sudo)")
    if config_text is not None:
        present = {line.rstrip() for line in config_text.splitlines()}
        missing = [line for line in hardening_config_lines(args) if line.rstrip() not in present]
        if missing:
            report.add("FAIL", "config.yaml hardening settings",
                       f"{len(missing)} missing, e.g. {missing[0].strip()}")
        else:
            report.add("PASS", "config.yaml hardening settings",
                       "protect-kernel-defaults, secrets-encryption, apiserver/kubelet/controller args present")
        match = re.search(r'^write-kubeconfig-mode:\s*"?(\d+)"?\s*$', config_text, re.M)
        if not match:
            report.add("WARN", "write-kubeconfig-mode", "not set in config.yaml (k3s default is 0600)")
        elif int(match.group(1), 8) & 0o077:
            report.add("FAIL", "write-kubeconfig-mode", f"{match.group(1)} lets other users read the admin kubeconfig")
        else:
            report.add("PASS", "write-kubeconfig-mode", match.group(1))
    check_mode(report, CONFIG_FILE, 0o600, "config.yaml permissions")
    check_mode(report, RANCHER_ETC_DIR, 0o700, "/etc/rancher/k3s directory permissions")

    check_managed_file(report, PSA_FILE, render_psa(args), "Pod Security admission config (psa.yaml)")
    check_managed_file(report, EVENT_CONFIG_FILE, render_event_config(), "EventRateLimit config")
    check_managed_file(report, AUDIT_POLICY_FILE, render_audit_policy(), "audit policy (audit.yaml)")
    check_managed_file(report, NETPOL_FILE, render_network_policies(), "NetworkPolicy manifest")
    check_mode(report, SERVER_DIR, 0o700, "server data directory permissions")
    check_mode(report, LOGS_DIR, 0o700, "audit log directory permissions")
    check_mode(report, AUDIT_LOG_FILE, 0o600, "audit.log permissions", required=False)

    check_mode(report, str(KUBECONFIG_PATH), 0o600, "admin kubeconfig permissions", required=False)
    check_glob_modes(report, TLS_DIR, "*.crt", 0o600, "PKI certificate permissions (CIS 1.1.20)")
    check_glob_modes(report, TLS_DIR, "*.key", 0o600, "PKI key permissions (CIS 1.1.21)")
    for name in ("admin", "scheduler", "controller"):
        check_mode(report, f"{CRED_DIR}/{name}.kubeconfig", 0o600,
                   f"{name}.kubeconfig permissions", required=False)

    binary = k3s_binary()
    if not binary or not service_is_active(SERVICE_NAME):
        report.add("SKIP", "live cluster checks", "k3s is not installed or the k3s service is not active")
        return report

    code, output = run_command([binary, "secrets-encrypt", "status"], log_output=False)
    if code != 0:
        report.add("SKIP", "secrets encryption", "'k3s secrets-encrypt status' failed (run with sudo)")
    elif "Encryption Status: Enabled" in output:
        report.add("PASS", "secrets encryption", "Encryption Status: Enabled")
    else:
        first = output.strip().splitlines()[0] if output.strip() else "no output"
        report.add("FAIL", "secrets encryption", first)

    code, output = kubectl_value(binary, "get", "networkpolicy", "--all-namespaces", "-o", "name")
    if code != 0:
        report.add("SKIP", "NetworkPolicies", "kubectl could not list network policies (run with sudo)")
    else:
        names = [line for line in output.splitlines() if line.strip()]
        status = "PASS" if names else "FAIL"
        report.add(status, "NetworkPolicies", f"{len(names)} policy object(s) in the cluster")

    for namespace in DEFAULT_SA_NAMESPACES:
        code, output = kubectl_value(
            binary, "get", "serviceaccount", "default", "--namespace", namespace,
            "-o", "jsonpath={.automountServiceAccountToken}",
        )
        label = f"default ServiceAccount token automount ({namespace})"
        if code != 0:
            report.add("SKIP", label, "kubectl could not read the service account")
        elif output == "false":
            report.add("PASS", label, "automountServiceAccountToken=false")
        else:
            report.add("WARN", label, "automountServiceAccountToken is not false (CIS 5.1.5)")
    return report


def print_hardening_report(report, summary_only=False):
    for status, name, detail in report.rows:
        if summary_only and status in ("PASS", "SKIP"):
            continue
        message = f"[{status}] {name}" + (f": {detail}" if detail else "")
        if status == "FAIL":
            logging.error("%s", message)
        elif status == "WARN":
            logging.warning("%s", message)
        else:
            logging.info("%s", message)
    logging.info(
        "Hardening summary: %s pass, %s warn, %s fail, %s skipped.",
        report.count("PASS"),
        report.count("WARN"),
        report.count("FAIL"),
        report.count("SKIP"),
    )


def cmd_harden_check(args):
    if args.dry_run:
        logging.info("harden-check is read-only; running without sudo, so some checks may be skipped.")
    report = collect_hardening_report(args)
    print_hardening_report(report)
    return EXIT_HARDEN_CHECK_FAILED if report.count("FAIL") else EXIT_OK


def cmd_install(args):
    errors, _warnings = preflight(args)
    already = k3s_is_installed()
    env = install_environment(args, already)
    command = describe_install(args, env)
    hardened = not args.no_harden
    logging.info("Security hardening: %s", "enabled" if hardened else "DISABLED (--no-harden)")
    logging.info("Install command: %s", command)
    logging.info("Admin kubeconfig will be written to %s.", KUBECONFIG_PATH)
    logging.info("The systemd service name for a k3s server is %s.", SERVICE_NAME)

    if args.dry_run:
        show_plan(args)
        if already:
            logging.info("Dry run: k3s already appears to be installed; a real run would skip unless --force is set.")
        if args.copy_kubeconfig:
            user = invoking_user()
            home = user.pw_dir if user else "~"
            logging.info("Dry run: would copy %s to %s/.kube/config.", KUBECONFIG_PATH, home)
        if errors:
            logging.error("Dry run complete; preflight errors would block a real install.")
            return EXIT_ERROR
        logging.info("Dry run complete; nothing was written and the official installer was not executed.")
        return EXIT_OK

    if errors:
        logging.error("Preflight checks failed; refusing to install.")
        return EXIT_ERROR

    if already and not args.force:
        logging.error(
            "k3s already appears to be installed. Use 'status' or 'harden-check' to inspect it, "
            "or re-run with --force to rewrite the config and execute the official installer again."
        )
        return EXIT_ALREADY_INSTALLED

    logging.info("Writing configuration and policy files before the install.")
    if not apply_pre_install(args):
        return EXIT_CONFIG_FAILED

    logging.info("Downloading and running the official k3s install script from %s.", INSTALL_SCRIPT_URL)
    try:
        curl = subprocess.run(
            ["curl", "-sfL", INSTALL_SCRIPT_URL],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
    except OSError as e:
        logging.error("Failed to execute curl: %s", e)
        return EXIT_INSTALL_FAILED
    if curl.returncode != 0:
        err = curl.stderr.decode("utf-8", errors="replace").strip()
        logging.error("Failed to download %s (exit %s). %s", INSTALL_SCRIPT_URL, curl.returncode, err)
        return EXIT_INSTALL_FAILED
    if not curl.stdout:
        logging.error("Downloaded install script from %s was empty.", INSTALL_SCRIPT_URL)
        return EXIT_INSTALL_FAILED

    proc = subprocess.run(
        ["sh", "-s", "-"],
        input=curl.stdout,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    output = proc.stdout.decode("utf-8", errors="replace") if proc.stdout else ""
    for line in output.splitlines():
        logging.info("%s", line)
    if proc.returncode != 0:
        logging.error("k3s install script failed with exit code %s.", proc.returncode)
        return EXIT_INSTALL_FAILED
    logging.info("k3s install script completed successfully.")

    if not wait_for_node_ready(args.timeout):
        logging.error(
            "If hardening is on and the service keeps restarting, check 'journalctl -u k3s' "
            "and %s; re-run with --no-harden to compare.", AUDIT_LOG_FILE,
        )
        return EXIT_NOT_READY

    if hardened:
        post_install_hardening(args)

    if args.copy_kubeconfig:
        if not copy_kubeconfig():
            return EXIT_ERROR

    logging.info(
        "Done. Verify with: k3s kubectl get nodes   or   kubectl get nodes"
    )
    return EXIT_OK


def cmd_status(args):
    if args.dry_run:
        logging.info(
            "Dry run: would report whether k3s is installed, systemd status for %s, "
            "'k3s kubectl get nodes', and a hardening summary.",
            SERVICE_NAME,
        )
        logging.info("Dry run complete.")
        return EXIT_OK

    installed = k3s_is_installed()
    logging.info("Installed: %s", "yes" if installed else "no")
    if K3S_BIN.exists():
        logging.info("k3s binary: %s", K3S_BIN)
    if KUBECONFIG_PATH.exists():
        mode = stat.S_IMODE(KUBECONFIG_PATH.stat().st_mode)
        logging.info("Kubeconfig: %s (mode %o)", KUBECONFIG_PATH, mode)
    else:
        logging.info("Kubeconfig: %s not found.", KUBECONFIG_PATH)
    if UNINSTALL_SCRIPT.exists():
        logging.info("Uninstall script: %s", UNINSTALL_SCRIPT)

    if systemd_available():
        run_command(["systemctl", "status", f"{SERVICE_NAME}.service", "--no-pager"])
    else:
        logging.warning("systemd is not available; cannot query the %s service.", SERVICE_NAME)

    binary = k3s_binary()
    if binary:
        code, _ = run_command([binary, "kubectl", "get", "nodes", "-o", "wide"])
        if code != 0:
            logging.error("k3s kubectl get nodes failed with exit code %s.", code)
            return EXIT_ERROR
    elif installed:
        logging.error("k3s appears installed, but the k3s binary was not found in PATH or %s.", K3S_BIN)
        return EXIT_ERROR
    else:
        logging.info("k3s is not installed.")
        return EXIT_ERROR

    logging.info("Hardening state (details: 'harden-check'):")
    print_hardening_report(collect_hardening_report(args), summary_only=True)
    return EXIT_OK


def cmd_uninstall(args):
    script = UNINSTALL_SCRIPT
    if not script.is_file():
        found = shutil.which("k3s-uninstall.sh")
        if found:
            script = Path(found)

    logging.info(
        "The official uninstall script stops k3s and pods, and deletes the local "
        "cluster datastore, local-storage volumes, node configuration, and CLI tools."
    )
    logging.info(
        "It also removes /etc/rancher/k3s (config.yaml and its backups); %s stays "
        "in place and is harmless to keep.", SYSCTL_FILE,
    )

    if args.dry_run:
        if script.is_file():
            logging.info("Dry run: would run %s", script)
        else:
            logging.info("Dry run: %s is not present; a real uninstall would fail.", UNINSTALL_SCRIPT)
        return EXIT_OK

    if not script.is_file():
        logging.error(
            "Uninstall script not found at %s. Install k3s with this app first, or "
            "run the official script from the k3s docs.",
            UNINSTALL_SCRIPT,
        )
        return EXIT_UNINSTALL_FAILED

    if not args.yes:
        logging.error("Refusing to uninstall without --yes (this deletes the local cluster).")
        return EXIT_ERROR

    logging.info("Running official uninstall script: %s", script)
    code, _ = run_command([str(script)])
    if code != 0:
        logging.error("Uninstall script failed with exit code %s.", code)
        return EXIT_UNINSTALL_FAILED
    logging.info("k3s uninstall completed.")
    return EXIT_OK


def main():
    args = parse_args()
    setup_logging(verbose=args.verbose)
    logging.debug("Arguments: %s", args)

    needs_root = args.command in {"install", "uninstall", "harden-check"} and not args.dry_run
    if needs_root:
        ensure_root()

    if args.command == "install":
        code = cmd_install(args)
    elif args.command == "status":
        code = cmd_status(args)
    elif args.command == "harden-check":
        code = cmd_harden_check(args)
    elif args.command == "uninstall":
        code = cmd_uninstall(args)
    else:
        logging.error("Unknown command: %s", args.command)
        code = EXIT_ERROR

    logging.info("Finished with exit code %s.", code)
    sys.exit(code)


if __name__ == "__main__":
    main()

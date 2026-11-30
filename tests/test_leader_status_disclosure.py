"""Public leader status must not reveal a Vault pod's private cluster address.

The deployment in vault.yaml publishes the Vault API on an external load
balancer and sets VAULT_CLUSTER_ADDR from the pod IP. These tests fail while
that address is returned by an unauthenticated leader-status request, and
pass once a client who is not on the cluster network can no longer learn it.

Run from the repository root:

    python3 -m unittest tests.test_leader_status_disclosure

The tests download the Vault release named by the manifest and Consul 1.4.4
(used only as HA storage; see the module notes). PyYAML is required.

Not covered here, because they do not return the cluster address:
  - GET /v1/sys/health and GET /v1/sys/seal-status
  - the standby redirect Location, which carries the API address
  - the load balancer the README prints into a shell heredoc and does not
    commit as a manifest
"""

import ipaddress
import json
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
import unittest
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
MANIFEST = REPO_ROOT / "vault.yaml"
CACHE = Path(os.environ.get("LEADER_DISCLOSURE_CACHE", "/tmp/vault-leader-disclosure-cache"))

# Consul 1.4.4 is contemporary with Vault 0.11.4 and speaks the HTTP API that
# Vault's consul storage backend uses. It stands in for the manifest's GCS
# bucket: the cluster address is copied by Vault itself, and the bucket only
# has to keep HA enabled and store the barrier.
CONSUL_VERSION = "1.4.4"

# Go 1.11 strconv.ParseBool, which physical/gcs uses for ha_enabled.
_PARSE_BOOL_TRUE = {"1", "t", "T", "true", "TRUE", "True"}

# Kubernetes 1.11.2 defaults an empty source-range list to this value.
_ALLOW_ALL_RANGES = {"0.0.0.0/0", "::/0"}

# Pod IPs supplied where the kubelet supplies status.podIP. They are not
# taken from a live cluster.
ACTIVE_POD_IP = "10.8.7.6"
STANDBY_POD_IP = "10.8.7.7"

# Advertised API address. The manifest reads this from a ConfigMap that is
# not in the commit; the README sets it to the load balancer, not the pod.
API_ADDR = "https://192.0.2.10:8200"

# A token the server did not issue. Not a credential from this repository.
UNKNOWN_TOKEN = "not-a-vault-token"


def _expand(value, env):
    """Kubernetes 1.11.2 expansion.Expand for $(VAR) references."""
    out = []
    i = 0
    while i < len(value):
        if value[i] == "$" and i + 1 < len(value):
            nxt = value[i + 1]
            if nxt == "$":
                out.append("$")
                i += 2
                continue
            if nxt == "(":
                close = value.find(")", i + 2)
                if close == -1:
                    out.append("$(")
                    i += 2
                    continue
                name = value[i + 2 : close]
                out.append(env[name] if name in env else "$(" + name + ")")
                i = close + 1
                continue
        out.append(value[i])
        i += 1
    return "".join(out)


def _parse_bool(value):
    return value in _PARSE_BOOL_TRUE


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _download(url, dest):
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    urllib.request.urlretrieve(url, tmp)
    tmp.replace(dest)


def _binary_from_zip(url, archive_name, executable):
    CACHE.mkdir(parents=True, exist_ok=True)
    binary = CACHE / archive_name / executable
    if binary.exists() and os.access(binary, os.X_OK):
        return binary
    zip_path = CACHE / (archive_name + ".zip")
    _download(url, zip_path)
    extract_dir = CACHE / (archive_name + "-extract")
    if extract_dir.exists():
        shutil.rmtree(extract_dir)
    with zipfile.ZipFile(zip_path) as archive:
        chosen = None
        for name in archive.namelist():
            if Path(name).name == executable and not name.endswith("/"):
                chosen = name
                break
        if chosen is None:
            raise AssertionError("release archive %s has no %s binary" % (url, executable))
        archive.extract(chosen, extract_dir)
        extracted = extract_dir / chosen
    binary.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(extracted), binary)
    binary.chmod(0o755)
    return binary


class Manifest:
    def __init__(self, path):
        documents = list(yaml.safe_load_all(path.read_text()))
        self.service = next(doc for doc in documents if doc["kind"] == "Service")
        stateful = next(doc for doc in documents if doc["kind"] == "StatefulSet")
        containers = stateful["spec"]["template"]["spec"]["containers"]
        init_containers = stateful["spec"]["template"]["spec"]["initContainers"]
        self.vault = next(c for c in containers if c["name"] == "vault")
        init = next(c for c in init_containers if c["name"] == "config")
        self.script = init["args"][0]
        self.pod_labels = stateful["spec"]["template"]["metadata"]["labels"]

    def image_version(self):
        image = self.vault["image"]
        name, _, tag = image.partition(":")
        tag = tag.split("@", 1)[0]
        if name not in ("vault", "hashicorp/vault", "docker.io/library/vault", "docker.io/hashicorp/vault"):
            raise AssertionError("vault image %r is not a HashiCorp release this test can run" % image)
        if not tag or tag == "latest":
            raise AssertionError("vault image %r has no release tag" % image)
        return tag

    def listener_block(self):
        token = 'listener "tcp"'
        start = self.script.find(token)
        if start < 0:
            raise AssertionError("init script has no tcp listener")
        brace = self.script.find("{", start)
        depth = 0
        for index in range(brace, len(self.script)):
            char = self.script[index]
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    return self.script[start : index + 1]
        raise AssertionError("tcp listener block is not closed")

    def ha_enabled(self):
        # The init script writes ha_enabled into the GCS storage block. Vault
        # decodes it as a string and GCS parses that string with ParseBool.
        import re
        quoted = re.search(r'ha_enabled\s*=\s*"([^"]*)"', self.script)
        if quoted:
            return _parse_bool(quoted.group(1))
        bare = re.search(r"ha_enabled\s*=\s*([A-Za-z0-9]+)", self.script)
        if bare:
            return _parse_bool(bare.group(1))
        return False

    def runtime_env(self, pod_ip):
        # Same order as kubelet.makeEnvironmentVariables: each container env
        # entry is resolved, then stored so a later $(VAR) can see it.
        env = {}
        for entry in self.vault.get("env") or []:
            name = entry["name"]
            if entry.get("value") not in (None, ""):
                env[name] = _expand(str(entry["value"]), env)
                continue
            source = entry.get("valueFrom") or {}
            field = (source.get("fieldRef") or {}).get("fieldPath")
            if field == "status.podIP":
                env[name] = pod_ip
                continue
            config_key = (source.get("configMapKeyRef") or {}).get("key")
            if config_key == "api_addr":
                env[name] = API_ADDR
                continue
            raise AssertionError("unsupported env source for %s" % name)
        return env

    def cluster_address(self, pod_ip):
        return self.runtime_env(pod_ip)["VAULT_CLUSTER_ADDR"]

    def api_port(self):
        for port in self.vault.get("ports") or []:
            if port.get("name") == "http":
                return int(port["containerPort"])
        raise AssertionError("vault container has no http port")

    def publishes_api_to_internet(self):
        spec = self.service["spec"]
        if spec.get("type") != "LoadBalancer":
            return False
        annotations = (self.service.get("metadata") or {}).get("annotations") or {}
        scheme = annotations.get("cloud.google.com/load-balancer-type", "")
        if scheme in ("Internal", "internal"):
            return False
        selector = spec.get("selector") or {}
        if any(self.pod_labels.get(key) != value for key, value in selector.items()):
            return False
        if not _service_targets_api(spec, self.vault):
            return False
        ranges = _source_ranges(spec, annotations)
        return any(item in _ALLOW_ALL_RANGES for item in ranges)


def _service_targets_api(spec, vault_container):
    named = {}
    for port in vault_container.get("ports") or []:
        if "name" in port:
            named[port["name"]] = int(port["containerPort"])
    api_port = named.get("http")
    for port in spec.get("ports") or []:
        target = port.get("targetPort")
        if target == api_port or named.get(target) == api_port:
            return True
    return False


def _source_ranges(spec, annotations):
    ranges = spec.get("loadBalancerSourceRanges") or []
    if ranges:
        return [str(item).strip() for item in ranges]
    raw = annotations.get("service.beta.kubernetes.io/load-balancer-source-ranges", "")
    raw = raw.strip()
    if not raw:
        return ["0.0.0.0/0"]
    return [item.strip() for item in raw.split(",") if item.strip()]


def _host_is_private(address):
    if "://" not in address:
        return False
    hostport = address.split("://", 1)[1].split("/", 1)[0]
    host = hostport.rsplit(":", 1)[0].strip("[]")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_private or ip.is_link_local or ip.is_loopback


class VaultProcess:
    def __init__(self, binary, config_path, env, log_path):
        self.log_file = open(log_path, "w")
        self.proc = subprocess.Popen(
            [str(binary), "server", "-config=" + str(config_path)],
            env=env,
            stdout=self.log_file,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        self.log_path = log_path

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        self.log_file.close()

    def log_tail(self):
        try:
            lines = Path(self.log_path).read_text(errors="replace").splitlines()
        except OSError:
            return ""
        return "\n".join(lines[-40:])


class Cluster:
    def __init__(self, manifest):
        self.manifest = manifest
        self.workdir = tempfile.TemporaryDirectory(prefix="leader-disclosure-")
        self.root = Path(self.workdir.name)
        self.procs = []
        self.consul = None
        self.nodes = []

    def start(self):
        version = self.manifest.image_version()
        vault_bin = _binary_from_zip(
            "https://releases.hashicorp.com/vault/%s/vault_%s_linux_amd64.zip" % (version, version),
            "vault-" + version,
            "vault",
        )
        cert, key = self._certificate()
        listener = self._listener_hcl(cert, key)
        env_base = os.environ.copy()
        env_base["VAULT_API_ADDR"] = API_ADDR
        # mlock is unrelated to the address the leader handler returns. This
        # environment has no IPC_LOCK capability, which the pod spec adds.
        storage, self.consul = self._storage()
        ports = []
        addresses = [
            (ACTIVE_POD_IP, self.manifest.cluster_address(ACTIVE_POD_IP)),
            (STANDBY_POD_IP, self.manifest.cluster_address(STANDBY_POD_IP)),
        ]
        if not self.manifest.ha_enabled():
            addresses = addresses[:1]
        for index, (pod_ip, cluster_addr) in enumerate(addresses):
            port = _free_port()
            ports.append(port)
            node_config = self.root / ("vault-%d.hcl" % index)
            node_listener = listener.replace("127.0.0.1:0", "127.0.0.1:%d" % port)
            node_config.write_text("disable_mlock = true\nui = true\n%s\n%s\n" % (node_listener, storage))
            env = dict(env_base)
            env["VAULT_CLUSTER_ADDR"] = cluster_addr
            proc = VaultProcess(vault_bin, node_config, env, self.root / ("vault-%d.log" % index))
            self.procs.append(proc)
            scheme = "http" if "tls_disable" in listener and _tls_disabled(listener) else "https"
            self.nodes.append({"pod_ip": pod_ip, "cluster_addr": cluster_addr, "base": "%s://127.0.0.1:%d" % (scheme, port), "proc": proc})
        self._init_and_unseal()

    def _certificate(self):
        cert = self.root / "cert.pem"
        key = self.root / "key.pem"
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048",
                "-keyout", str(key), "-out", str(cert),
                "-days", "1", "-nodes", "-subj", "/CN=localhost",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return cert, key

    def _listener_hcl(self, cert, key):
        block = self.manifest.listener_block()
        # Bind locally. The manifest address is 0.0.0.0:8200; the Service
        # forwards to that port. Client-auth settings inside the block stay.
        rewritten = _replace_hcl_string(block, "address", "127.0.0.1:0")
        if "tls_cert_file" in rewritten:
            rewritten = _replace_hcl_string(rewritten, "tls_cert_file", str(cert))
        if "tls_key_file" in rewritten:
            rewritten = _replace_hcl_string(rewritten, "tls_key_file", str(key))
        return rewritten

    def _storage(self):
        if not self.manifest.ha_enabled():
            return 'storage "inmem" {}', None
        consul_bin = _binary_from_zip(
            "https://releases.hashicorp.com/consul/%s/consul_%s_linux_amd64.zip" % (CONSUL_VERSION, CONSUL_VERSION),
            "consul-" + CONSUL_VERSION,
            "consul",
        )
        http_port = _free_port()
        log_path = self.root / "consul.log"
        self.consul_log = open(log_path, "w")
        proc = subprocess.Popen(
            [
                str(consul_bin), "agent", "-dev",
                "-client", "127.0.0.1",
                "-bind", "127.0.0.1",
                "-http-port", str(http_port),
                "-dns-port", str(_free_port()),
                "-serf-lan-port", str(_free_port()),
                "-serf-wan-port", str(_free_port()),
                "-server-port", str(_free_port()),
            ],
            stdout=self.consul_log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        deadline = time.time() + 20
        while time.time() < deadline:
            if proc.poll() is not None:
                raise AssertionError("consul exited\n" + Path(log_path).read_text(errors="replace")[-2000:])
            try:
                with urllib.request.urlopen("http://127.0.0.1:%d/v1/status/leader" % http_port, timeout=0.5) as resp:
                    if resp.status == 200:
                        break
            except (urllib.error.URLError, TimeoutError):
                time.sleep(0.2)
        else:
            proc.kill()
            raise AssertionError("consul did not open its HTTP port")
        storage = 'storage "consul" {\n  address = "127.0.0.1:%d"\n  path = "vault/"\n}\n' % http_port
        return storage, proc

    def _init_and_unseal(self):
        for node in self.nodes:
            _wait_until(lambda node=node: _request(node["base"] + "/v1/sys/health?uninitcode=200&sealedcode=200&standbyok=true")[0] in (200, 429, 501, 503), node)
        status, body = _request(self.nodes[0]["base"] + "/v1/sys/init", method="PUT", payload={"secret_shares": 1, "secret_threshold": 1})
        if status != 200:
            raise AssertionError("init failed with status %s\n%s" % (status, self.nodes[0]["proc"].log_tail()))
        parsed = json.loads(body)
        key = parsed["keys_base64"][0]
        # Drop the generated root token before any assertion can print this object.
        del parsed
        for node in self.nodes:
            status, _ = _request(node["base"] + "/v1/sys/unseal", method="PUT", payload={"key": key})
            if status != 200:
                raise AssertionError("unseal failed with status %s\n%s" % (status, node["proc"].log_tail()))
        del key
        for node in self.nodes:
            _wait_until(lambda node=node: _health_unsealed(node["base"]), node)

    def stop(self):
        for proc in self.procs:
            proc.stop()
        if self.consul is not None and self.consul.poll() is None:
            self.consul.terminate()
            try:
                self.consul.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.consul.kill()
        if getattr(self, "consul_log", None) is not None:
            self.consul_log.close()
        self.workdir.cleanup()


def _replace_hcl_string(block, key, value):
    import re
    pattern = re.compile(r'(^|\n)(\s*)' + re.escape(key) + r'\s*=\s*"([^"]*)"')
    match = pattern.search(block)
    if match is None:
        raise AssertionError("listener has no %s" % key)
    return block[: match.start(3)] + value + block[match.end(3) :]


def _hcl_string(block, key):
    import re
    pattern = re.compile(re.escape(key) + r'\s*=\s*"([^"]*)"')
    match = pattern.search(block)
    if match:
        return match.group(1)
    bare = re.compile(re.escape(key) + r"\s*=\s*([A-Za-z0-9]+)")
    match = bare.search(block)
    if match:
        return match.group(1)
    return None


def _tls_disabled(listener):
    start = listener.find("tls_disable")
    if start < 0:
        return False
    snippet = listener[start : start + 40].lower()
    return "true" in snippet or "= 1" in snippet or "=1" in snippet


def _request(url, method="GET", payload=None, headers=None):
    data = None if payload is None else json.dumps(payload).encode()
    req_headers = {"Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    request = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    context = ssl._create_unverified_context()
    try:
        with urllib.request.urlopen(request, context=context, timeout=5) as response:
            return response.status, response.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()
    except urllib.error.URLError as exc:
        reason = getattr(exc, "reason", exc)
        if "CERTIFICATE" in str(reason).upper() or "SSL" in str(reason).upper() or "TLS" in str(reason).upper():
            return None, ""
        raise


def _health_unsealed(base):
    status, body = _request(base + "/v1/sys/health?standbyok=true")
    if status != 200 or not body:
        return False
    parsed = json.loads(body)
    return parsed.get("initialized") is True and parsed.get("sealed") is False


def _wait_until(predicate, node):
    deadline = time.time() + 30
    last_error = None
    while time.time() < deadline:
        if node["proc"].proc.poll() is not None:
            raise AssertionError("vault exited\n" + node["proc"].log_tail())
        try:
            if predicate():
                return
        except Exception as exc:  # server may still be binding
            last_error = exc
        time.sleep(0.2)
    raise AssertionError("timed out waiting for vault\n%s\n%s" % (last_error, node["proc"].log_tail()))


class LeaderStatusDisclosureTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = Manifest(MANIFEST)
        cls.cluster = None
        cls.active_cluster = cls.manifest.cluster_address(ACTIVE_POD_IP)
        cls.standby_cluster = cls.manifest.cluster_address(STANDBY_POD_IP)
        cls.private_markers = []
        for address in (cls.active_cluster, cls.standby_cluster):
            if _host_is_private(address):
                hostport = address.split("://", 1)[1].split("/", 1)[0]
                host = hostport.rsplit(":", 1)[0]
                cls.private_markers.append(host)
        if not cls.manifest.publishes_api_to_internet():
            return
        if not cls.private_markers:
            return
        cls.cluster = Cluster(cls.manifest)
        cls.cluster.start()

    @classmethod
    def tearDownClass(cls):
        if cls.cluster is not None:
            cls.cluster.stop()

    def test_active_and_standby_leader_status_hide_pod_address(self):
        if self.cluster is None:
            return
        self.assertGreaterEqual(len(self.cluster.nodes), 1)
        if self.manifest.ha_enabled():
            self.assertEqual(len(self.cluster.nodes), 2)
        requires_client_cert = "tls_require_and_verify_client_cert" in self.manifest.listener_block() and _parse_bool(
            _hcl_string(self.manifest.listener_block(), "tls_require_and_verify_client_cert") or ""
        )
        for node in self.cluster.nodes:
            self.assertTrue(
                _health_unsealed(node["base"]) or requires_client_cert,
                "node never became unsealed\n" + node["proc"].log_tail(),
            )
            for label, headers in (("no token", {}), ("unknown token", {"X-Vault-Token": UNKNOWN_TOKEN})):
                with self.subTest(pod_ip=node["pod_ip"], caller=label):
                    status, body = _request(node["base"] + "/v1/sys/leader", headers=headers)
                    if status is None and not requires_client_cert:
                        self.fail("TLS to the API listener failed\n" + node["proc"].log_tail())
                    for marker in self.private_markers:
                        self.assertNotIn(
                            marker,
                            body,
                            "GET /v1/sys/leader (%s) returned a private cluster address "
                            "(status %s). The public listener must not reveal the pod IP."
                            % (label, status),
                        )


if __name__ == "__main__":
    unittest.main()

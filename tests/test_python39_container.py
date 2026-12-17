from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

import pytest

from openels.models import PythonRecipe, load_recipe
from openels.sbom_vex import (
    build_rpm_copyleft_source_manifest,
    inspect_image_rpm_packages,
    merge_custom_spdx,
)
from tests.conftest import REPO_ROOT, run_cmd

pytestmark = pytest.mark.container


def test_g1_standard_and_dev_cleanliness_evr_openssl35_and_licenses(
    python39_standard_image: str, python39_dev_image: str
) -> None:
    recipe = load_recipe(REPO_ROOT / "recipes" / "python" / "3.9.yaml")
    assert isinstance(recipe, PythonRecipe)

    for variant, image in (("standard", python39_standard_image), ("dev", python39_dev_image)):
        dev_checks = (
            f'test "$(rpm -q --qf \'%{{EPOCHNUM}}:%{{VERSION}}-%{{RELEASE}}\\n\' python3-devel)" = "{recipe.upstream.package_evr}"\n'
            "command -v gcc >/dev/null\n"
            "command -v make >/dev/null\n"
            "test -L /usr/local/bin/python-config\n"
            if variant == "dev"
            else "! command -v gcc >/dev/null 2>&1\n! rpm -q python3-devel >/dev/null 2>&1\n"
        )
        check_script = f"""
        set -eu
        test -L /usr/local/bin/python
        test -L /usr/local/bin/pip
        test -L /usr/local/bin/pydoc
        test -f /usr/share/doc/openels/LICENSE.PSF
        test -f /usr/share/doc/openels/LICENSE-APACHE-2.0
        test -f /usr/share/doc/openels/SOURCE-OFFER.txt
        grep -q "three (3) years" /usr/share/doc/openels/SOURCE-OFFER.txt
        grep -q "PSF-2.0" /usr/share/doc/openels/SOURCE-OFFER.txt
        test "$PYTHON_VERSION" = "{recipe.upstream.upstream_base_version}"
        test "$OPENELS_PACKAGE_EVR" = "{recipe.upstream.package_evr}"
        test "$OPENELS_VARIANT" = "{variant}"
        test "$(rpm -q --qf '%{{EPOCHNUM}}:%{{VERSION}}-%{{RELEASE}}\\n' python3)" = "{recipe.upstream.package_evr}"
        test "$(rpm -q --qf '%{{EPOCHNUM}}:%{{VERSION}}-%{{RELEASE}}\\n' python3-libs)" = "{recipe.upstream.package_evr}"
        getconf GNU_LIBC_VERSION | grep -Eq '^glibc {recipe.base_image.glibc_version.replace(".", "\\.")}$'
        rpm -q --qf '%{{VERSION}}\\n' openssl-libs | grep -Eq '^{recipe.base_image.openssl_series.replace(".", "\\.")}\\.'
        {dev_checks}
        python --version
        pip --version
        """
        res = run_cmd(["docker", "run", "--rm", image, "/bin/sh", "-c", check_script])
        assert f"Python {recipe.upstream.upstream_base_version}" in res.stdout

        labels = json.loads(
            run_cmd(["docker", "inspect", "-f", "{{json .Config.Labels}}", image]).stdout
        )
        assert labels["org.opencontainers.image.licenses"] == "PSF-2.0"
        assert labels["org.openels.variant"] == variant
        assert labels["org.openels.upstream.maintenance-tier"] == "tier1_enterprise_lts"
        assert labels["org.openels.upstream.glibc-version"] == recipe.base_image.glibc_version
        assert labels["org.openels.upstream.openssl-series"] == recipe.base_image.openssl_series


def test_g2_stdlib_ssl_openssl35_tls13_pip_and_venv(
    python39_standard_image: str, tmp_path: Path
) -> None:
    recipe = load_recipe(REPO_ROOT / "recipes" / "python" / "3.9.yaml")
    assert isinstance(recipe, PythonRecipe)

    # 1. Core stdlib + SQLite ACID + venv isolation + OpenSSL 3.5 verification (as unprivileged UID 65534)
    py_script = f"""
import bz2, ctypes, hashlib, json, lzma, sqlite3, ssl, subprocess, sys, tempfile, venv, zlib
from pathlib import Path

assert sys.version_info[:2] == (3, 9), sys.version_info
assert ssl.OPENSSL_VERSION.startswith("OpenSSL {recipe.base_image.openssl_series}."), ssl.OPENSSL_VERSION
assert ssl.HAS_TLSv1_3 is True

# Compression & crypto stdlib
payload = b"openels-python-3.9-el9" * 64
assert zlib.decompress(zlib.compress(payload)) == payload
assert lzma.decompress(lzma.compress(payload)) == payload
assert bz2.decompress(bz2.compress(payload)) == payload
assert len(hashlib.sha256(payload).hexdigest()) == 64
assert ctypes.sizeof(ctypes.c_void_p) == 8

# SQLite ACID transaction
con = sqlite3.connect(":memory:")
con.execute("CREATE TABLE t (k TEXT PRIMARY KEY, v INT)")
con.execute("INSERT INTO t VALUES ('el9', 2032)")
con.commit()
assert con.execute("SELECT v FROM t WHERE k='el9'").fetchone() == (2032,)

# Isolated venv creation and execution
with tempfile.TemporaryDirectory() as td:
    vdir = Path(td) / "env"
    venv.create(vdir, with_pip=True)
    out = subprocess.check_output([str(vdir / "bin" / "python"), "-c", "import sys; print(sys.prefix)"], text=True).strip()
    assert out == str(vdir), f"venv prefix mismatch: {{out}} != {{vdir}}"

print(json.dumps({{"openssl": ssl.OPENSSL_VERSION, "status": "ok"}}))
"""
    res = run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--user",
            "65534:65534",
            python39_standard_image,
            "python",
            "-c",
            py_script,
        ]
    )
    parsed = json.loads(res.stdout.strip().splitlines()[-1])
    assert parsed["status"] == "ok"
    assert parsed["openssl"].startswith(f"OpenSSL {recipe.base_image.openssl_series}.")

    # 2. Loopback TLS 1.3 handshake via Python ssl module (if host openssl can mint ephemeral cert)
    openssl_bin = shutil.which("openssl")
    if openssl_bin:
        cert_dir = tmp_path / "certs"
        cert_dir.mkdir()
        run_cmd(
            [
                openssl_bin,
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                str(cert_dir / "server.key"),
                "-out",
                str(cert_dir / "server.crt"),
                "-days",
                "1",
                "-subj",
                "/CN=127.0.0.1",
                "-addext",
                "subjectAltName=IP:127.0.0.1",
            ]
        )
        (cert_dir / "server.key").chmod(0o644)
        (cert_dir / "server.crt").chmod(0o644)

        tls_script = """
import socket, ssl, threading

srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
srv_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
srv_ctx.load_cert_chain("/certs/server.crt", "/certs/server.key")

cli_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
cli_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
cli_ctx.load_verify_locations("/certs/server.crt")

sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.bind(("127.0.0.1", 0))
port = sock.getsockname()[1]
sock.listen(1)

def serve():
    conn, _ = sock.accept()
    with srv_ctx.wrap_socket(conn, server_side=True) as tls_conn:
        data = tls_conn.recv(64)
        tls_conn.sendall(b"echo:" + data)
    sock.close()

t = threading.Thread(target=serve, daemon=True)
t.start()

with socket.create_connection(("127.0.0.1", port), timeout=10) as raw:
    with cli_ctx.wrap_socket(raw, server_hostname="127.0.0.1") as tls_cli:
        assert tls_cli.version() == "TLSv1.3", tls_cli.version()
        tls_cli.sendall(b"openels")
        resp = tls_cli.recv(64)
        assert resp == b"echo:openels", resp
t.join(timeout=5)
print("TLS1.3_OK")
"""
        tls_res = run_cmd(
            [
                "docker",
                "run",
                "--rm",
                "--user",
                "65534:65534",
                "-v",
                f"{cert_dir}:/certs:ro",
                python39_standard_image,
                "python",
                "-c",
                tls_script,
            ]
        )
        assert "TLS1.3_OK" in tls_res.stdout


def test_g3_dev_variant_compiles_and_imports_c_extension(python39_dev_image: str) -> None:
    compile_script = r"""
set -eu
WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT
cat > "${WORKDIR}/_openels_cext.c" <<'EOF'
#define PY_SSIZE_T_CLEAN
#include <Python.h>

static PyObject *add_vals(PyObject *self, PyObject *args) {
    long a, b;
    if (!PyArg_ParseTuple(args, "ll", &a, &b)) return NULL;
    return PyLong_FromLong(a + b);
}

static PyMethodDef Methods[] = {
    {"add_vals", add_vals, METH_VARARGS, "Add two integers."},
    {NULL, NULL, 0, NULL}
};

static struct PyModuleDef moduledef = {
    PyModuleDef_HEAD_INIT, "_openels_cext", NULL, -1, Methods
};

PyMODINIT_FUNC PyInit__openels_cext(void) {
    return PyModule_Create(&moduledef);
}
EOF
INCLUDES="$(python-config --includes)"
# shellcheck disable=SC2086
gcc -O2 -shared -fPIC ${INCLUDES} "${WORKDIR}/_openels_cext.c" -o "${WORKDIR}/_openels_cext.so"
PYTHONPATH="${WORKDIR}" python -c "import _openels_cext; assert _openels_cext.add_vals(2000, 32) == 2032; print('CEXT_OK')"
make --version | head -n 1
"""
    res = run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--user",
            "65534:65534",
            python39_dev_image,
            "/bin/bash",
            "-c",
            compile_script,
        ]
    )
    assert "CEXT_OK" in res.stdout


def test_g5_trivy_syft_and_rpm_copyleft_manifest_both_variants(
    python39_standard_image: str, python39_dev_image: str, tmp_path: Path
) -> None:
    require = os.environ.get("OPENELS_REQUIRE_SUPPLYCHAIN") == "1"
    trivy = shutil.which("trivy")
    syft = shutil.which("syft")
    if not trivy or not syft:
        if require:
            pytest.fail("OPENELS_REQUIRE_SUPPLYCHAIN=1 but trivy or syft is missing")
        pytest.skip("trivy/syft not installed locally")

    recipe = load_recipe(REPO_ROOT / "recipes" / "python" / "3.9.yaml")
    assert isinstance(recipe, PythonRecipe)

    for variant, image in (("standard", python39_standard_image), ("dev", python39_dev_image)):
        trivy_out = run_cmd(
            [
                trivy,
                "image",
                "--quiet",
                "--scanners",
                "vuln",
                "--vuln-type",
                "os",
                "--severity",
                "CRITICAL,HIGH",
                "--ignore-unfixed",
                "--format",
                "json",
                image,
            ]
        )
        report = json.loads(trivy_out.stdout)
        vulns = [
            v
            for r in report.get("Results", [])
            for v in (r.get("Vulnerabilities") or [])
        ]
        assert vulns == [], f"Fixable CRITICAL/HIGH OS CVEs detected in {variant}: {[v.get('VulnerabilityID') for v in vulns]}"

        spdx_file = tmp_path / f"python39-{variant}.spdx.json"
        run_cmd([syft, f"docker:{image}", "-o", f"spdx-json={spdx_file}"])
        merged = merge_custom_spdx(
            syft_spdx=json.loads(spdx_file.read_text(encoding="utf-8")),
            recipe=recipe,
            image_ref=f"{recipe.full_image_repo()}:{recipe.immutable_tag(variant)}",
            image_digest="sha256:" + "f" * 64,
            variant=variant,
        )
        assert any(
            f"OpenELS python 3.9 [{variant}] Compat" in a.get("comment", "")
            for a in merged.get("annotations", [])
        )

        pkgs = inspect_image_rpm_packages(image)
        manifest = build_rpm_copyleft_source_manifest(
            recipe=recipe,
            recipe_rel_path="recipes/python/3.9.yaml",
            image_ref=f"{recipe.full_image_repo()}:{recipe.immutable_tag(variant)}",
            image_digest="sha256:" + "f" * 64,
            packages=pkgs,
        )
        assert manifest["package_manager"] == "rpm"
        assert manifest["gpl_lgpl_source_package_count"] >= 45
        srpm_names = {entry["sourcerpm"] for entry in manifest["gpl_lgpl_source_packages"]}
        assert any(s.startswith("glibc-") for s in srpm_names)
        assert any(s.startswith("python-pip-") for s in srpm_names), "python3-pip (LGPLv2/MPLv2.0) must be tracked as Copyleft"
        if variant == "dev":
            assert any(s.startswith("gcc-") for s in srpm_names), "dev variant must track GCC Copyleft SRPM"
        assert any(s["filename"].startswith("python3.9-3.9.") for s in manifest["primary_source_archives"])

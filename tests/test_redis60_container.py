from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from openels.models import (
    AlmalinuxBaseImageSpec,
    FreexianEltsSourceUpstreamSpec,
    RedisRecipe,
    load_recipe,
)
from openels.sbom_vex import (
    build_rpm_copyleft_source_manifest,
    inspect_image_rpm_packages,
    merge_custom_spdx,
)
from tests.conftest import REPO_ROOT, DockerCleanup, run_cmd

pytestmark = pytest.mark.container


def _wait_redis_ready(
    container: str,
    password: str | None = None,
    port: int = 6379,
    tls: bool = False,
    cacert: str | None = None,
    timeout: int = 30,
) -> None:
    deadline = time.monotonic() + timeout
    last_err = ""
    while time.monotonic() < deadline:
        cmd = ["docker", "exec", container, "redis-cli", "-p", str(port)]
        if tls:
            cmd.append("--tls")
            if cacert:
                cmd.extend(["--cacert", cacert])
        if password:
            cmd.extend(["-a", password, "--no-auth-warning"])
        cmd.append("PING")
        p = subprocess.run(cmd, capture_output=True, text=True)
        if p.returncode == 0 and "PONG" in p.stdout:
            return
        last_err = (p.stdout + p.stderr).strip()
        st = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Running}}", container],
            capture_output=True,
            text=True,
        )
        if st.stdout.strip() != "true":
            logs = subprocess.run(["docker", "logs", container], capture_output=True, text=True)
            raise AssertionError(f"Container {container} exited early:\n{logs.stdout}\n{logs.stderr}")
        time.sleep(0.5)
    logs = subprocess.run(["docker", "logs", container], capture_output=True, text=True)
    raise AssertionError(f"Timed out waiting for Redis in {container}: {last_err}\nLogs:\n{logs.stdout}\n{logs.stderr}")


def test_g1_image_cleanliness_uid999_el9_openssl35_freexian_bsd3_and_labels(redis60_image: str) -> None:
    recipe = load_recipe(REPO_ROOT / "recipes" / "redis" / "6.0.yaml")
    assert isinstance(recipe, RedisRecipe)
    assert isinstance(recipe.base_image, AlmalinuxBaseImageSpec)
    assert isinstance(recipe.upstream, FreexianEltsSourceUpstreamSpec)

    check_script = f"""
    set -eu
    test "$(id -u redis)" = "999"
    test "$(id -g redis)" = "999"
    command -v setpriv >/dev/null
    test -f /usr/local/lib/openels/openels-guard.sh
    test -x /usr/local/bin/docker-entrypoint.sh
    test -x /usr/local/bin/redis-server
    test -x /usr/local/bin/redis-cli
    test -x /usr/local/bin/redis-sentinel
    test -x /usr/local/bin/redis-benchmark
    test -f /usr/share/doc/openels/LICENSE.REDIS-BSD3
    test -f /usr/share/doc/openels/COPYING-hiredis
    test -f /usr/share/doc/openels/COPYING-jemalloc
    test -f /usr/share/doc/openels/COPYRIGHT-lua
    test -f /usr/share/doc/openels/COPYRIGHT-debian
    test -f /usr/share/doc/openels/FREEXIAN-ELTS-CHANGELOG
    test -f /usr/share/doc/openels/DOCKER-REDIS-LICENSE
    test -f /usr/share/doc/openels/LICENSE-APACHE-2.0
    test -f /usr/share/doc/openels/SOURCE-OFFER.txt
    grep -q "three (3) years" /usr/share/doc/openels/SOURCE-OFFER.txt
    grep -q "BSD-3-Clause" /usr/share/doc/openels/SOURCE-OFFER.txt
    grep -q "CVE-2026-81934" /usr/share/doc/openels/FREEXIAN-ELTS-CHANGELOG
    test "$REDIS_VERSION" = "{recipe.upstream.upstream_base_version}"
    test "$OPENELS_PACKAGE_VERSION" = "{recipe.upstream.package_version}"
    getconf GNU_LIBC_VERSION | grep -Eq '^glibc {recipe.base_image.glibc_version.replace(".", "\\.")}$'
    rpm -q --qf '%{{VERSION}}\\n' openssl-libs | grep -Eq '^{recipe.base_image.openssl_series.replace(".", "\\.")}\\.'
    ldd_srv="$(ldd /usr/local/bin/redis-server)"
    printf '%s\\n' "$ldd_srv" | grep -q 'libssl.so.3'
    ! printf '%s\\n' "$ldd_srv" | grep -q 'not found'
    ldd_cli="$(ldd /usr/local/bin/redis-cli)"
    ! printf '%s\\n' "$ldd_cli" | grep -q 'not found'
    redis-server --version
    """
    res = run_cmd(["docker", "run", "--rm", "--entrypoint", "/bin/sh", redis60_image, "-c", check_script])
    assert f"v={recipe.upstream.upstream_base_version}" in res.stdout

    labels = json.loads(
        run_cmd(["docker", "inspect", "-f", "{{json .Config.Labels}}", redis60_image]).stdout
    )
    assert labels["org.opencontainers.image.licenses"] == "BSD-3-Clause"
    assert labels["org.openels.upstream.maintenance-tier"] == "customer_driven_elts"
    assert labels["org.openels.upstream.glibc-version"] == recipe.base_image.glibc_version
    assert labels["org.openels.upstream.openssl-series"] == recipe.base_image.openssl_series
    assert labels["org.openels.upstream.package"] == f"redis={recipe.upstream.package_version}"


def test_g2_crud_lua_cjson_cmsgpack_aof_rdb_and_sigkill_crash_recovery(
    redis60_image: str, docker_cleanup: DockerCleanup
) -> None:
    vol = docker_cleanup.track_volume(docker_cleanup.unique("r60vol"))
    c1 = docker_cleanup.track_container(docker_cleanup.unique("r60-a"))
    run_cmd(["docker", "volume", "create", vol])

    run_cmd(
        [
            "docker",
            "run",
            "-d",
            "--name",
            c1,
            "-v",
            f"{vol}:/data",
            redis60_image,
            "--save",
            "",
            "--appendonly",
            "yes",
            "--appendfsync",
            "always",
        ]
    )
    _wait_redis_ready(c1)

    uid_out = run_cmd(
        ["docker", "exec", c1, "sh", "-c", "awk '/^Uid:/{print $2}' /proc/1/status"]
    ).stdout.strip()
    comm_out = run_cmd(["docker", "exec", c1, "cat", "/proc/1/comm"]).stdout.strip()
    assert uid_out == "999", f"Expected redis-server PID 1 UID 999, got: {uid_out!r}"
    assert comm_out == "redis-server", f"Expected PID 1 comm 'redis-server', got: {comm_out!r}"

    assert run_cmd(["docker", "exec", c1, "redis-cli", "SET", "openels:key", "elts60-el9"]).stdout.strip() == "OK"
    assert run_cmd(["docker", "exec", c1, "redis-cli", "HSET", "openels:h", "ver", "6.0.16"]).stdout.strip() == "1"
    lua_out = run_cmd(
        [
            "docker",
            "exec",
            c1,
            "redis-cli",
            "EVAL",
            "local j = cjson.decode(cjson.encode({k=redis.call('GET', KEYS[1])})); "
            "local m = cmsgpack.unpack(cmsgpack.pack(j.k)); "
            "return m .. ':lua'",
            "1",
            "openels:key",
        ]
    ).stdout.strip()
    assert lua_out == "elts60-el9:lua"
    # Verify recovery comes strictly from AOF (no dump.rdb generated before SIGKILL)
    run_cmd(["docker", "exec", c1, "sh", "-c", "test -s /data/appendonly.aof && test ! -f /data/dump.rdb"])

    run_cmd(["docker", "kill", "-s", "SIGKILL", c1])
    run_cmd(["docker", "rm", "-f", c1])

    c2 = docker_cleanup.track_container(docker_cleanup.unique("r60-b"))
    run_cmd(
        [
            "docker",
            "run",
            "-d",
            "--name",
            c2,
            "-v",
            f"{vol}:/data",
            redis60_image,
            "--save",
            "",
            "--appendonly",
            "yes",
        ]
    )
    _wait_redis_ready(c2)
    assert run_cmd(["docker", "exec", c2, "redis-cli", "GET", "openels:key"]).stdout.strip() == "elts60-el9"
    assert run_cmd(["docker", "exec", c2, "redis-cli", "HGET", "openels:h", "ver"]).stdout.strip() == "6.0.16"


def test_g3_redis_sentinel_privilege_drop_uid999(
    redis60_image: str, docker_cleanup: DockerCleanup, tmp_path: Path
) -> None:
    sconf = tmp_path / "sentinel.conf"
    sconf.write_text("port 26379\ndir /data\n", encoding="utf-8")
    sconf.chmod(0o666)
    c_name = docker_cleanup.track_container(docker_cleanup.unique("r60-sentinel"))
    run_cmd(
        [
            "docker",
            "run",
            "-d",
            "--name",
            c_name,
            "-v",
            f"{sconf}:/tmp/sentinel.conf:rw",
            redis60_image,
            "redis-sentinel",
            "/tmp/sentinel.conf",
        ]
    )
    deadline = time.time() + 30
    while time.time() < deadline:
        res = run_cmd(
            ["docker", "exec", c_name, "redis-cli", "-p", "26379", "PING"],
            check=False,
        )
        if res.returncode == 0 and res.stdout.strip() == "PONG":
            break
        time.sleep(0.5)
    else:
        logs = subprocess.run(["docker", "logs", c_name], capture_output=True, text=True)
        raise AssertionError(f"Timed out waiting for redis-sentinel in {c_name}\n{logs.stdout}\n{logs.stderr}")

    uid_out = run_cmd(
        ["docker", "exec", c_name, "sh", "-c", "awk '/^Uid:/{print $2}' /proc/1/status"]
    ).stdout.strip()
    gid_out = run_cmd(
        ["docker", "exec", c_name, "sh", "-c", "awk '/^Gid:/{print $2}' /proc/1/status"]
    ).stdout.strip()
    assert uid_out == "999", f"Expected redis-sentinel PID 1 UID 999, got: {uid_out!r}"
    assert gid_out == "999", f"Expected redis-sentinel PID 1 GID 999, got: {gid_out!r}"


def test_g3_foreign_owned_data_volume_refusal_and_explicit_override(
    redis60_image: str, docker_cleanup: DockerCleanup
) -> None:
    vol = docker_cleanup.track_volume(docker_cleanup.unique("r60-foreign"))
    run_cmd(["docker", "volume", "create", vol])
    run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--entrypoint",
            "/bin/sh",
            "-v",
            f"{vol}:/data",
            redis60_image,
            "-c",
            "printf 'legacy-sentinel' > /data/sentinel.txt && chown -R 1234:1234 /data",
        ]
    )

    blocked = run_cmd(
        ["docker", "run", "--rm", "-v", f"{vol}:/data", redis60_image],
        check=False,
    )
    assert blocked.returncode != 0
    assert "Refusing blind recursive chown" in (blocked.stdout + blocked.stderr)

    owner_after_block = run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--entrypoint",
            "/bin/sh",
            "-v",
            f"{vol}:/data",
            redis60_image,
            "-c",
            "stat -c '%u:%g' /data/sentinel.txt",
        ]
    ).stdout.strip()
    assert owner_after_block == "1234:1234"

    c_ok = docker_cleanup.track_container(docker_cleanup.unique("r60-override"))
    run_cmd(
        [
            "docker",
            "run",
            "-d",
            "--name",
            c_ok,
            "-e",
            "OPENELS_CHOWN_EXISTING_DATADIR=1",
            "-v",
            f"{vol}:/data",
            redis60_image,
        ]
    )
    _wait_redis_ready(c_ok)
    new_owner = run_cmd(["docker", "exec", c_ok, "stat", "-c", "%u:%g", "/data/sentinel.txt"]).stdout.strip()
    assert new_owner == "999:999"

    sym_blocked = run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--entrypoint",
            "/bin/sh",
            redis60_image,
            "-c",
            "ln -s /usr/bin /tmp/symdir && docker-entrypoint.sh --dir /tmp/symdir",
        ],
        check=False,
    )
    assert sym_blocked.returncode != 0
    assert "Refusing symbolic link as managed data directory" in (sym_blocked.stdout + sym_blocked.stderr)


def test_g3_custom_config_auth_nonroot_and_tls13_openssl35(
    redis60_image: str, docker_cleanup: DockerCleanup, tmp_path: Path
) -> None:
    conf = tmp_path / "redis.conf"
    conf.write_text(
        "bind 0.0.0.0\nprotected-mode yes\nrequirepass OpenELS#Redis60\nmaxmemory 67108864\n",
        encoding="utf-8",
    )
    c_name = docker_cleanup.track_container(docker_cleanup.unique("r60-conf"))
    run_cmd(
        [
            "docker",
            "run",
            "-d",
            "--name",
            c_name,
            "--user",
            "999:999",
            "-v",
            f"{conf}:/usr/local/etc/redis/redis.conf:ro",
            redis60_image,
            "/usr/local/etc/redis/redis.conf",
        ]
    )
    _wait_redis_ready(c_name, password="OpenELS#Redis60")
    out = run_cmd(
        [
            "docker",
            "exec",
            c_name,
            "redis-cli",
            "-a",
            "OpenELS#Redis60",
            "--no-auth-warning",
            "CONFIG",
            "GET",
            "maxmemory",
        ]
    ).stdout
    assert "67108864" in out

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
                "/CN=localhost",
                "-addext",
                "subjectAltName=DNS:localhost,IP:127.0.0.1",
            ]
        )
        (cert_dir / "server.key").chmod(0o644)
        (cert_dir / "server.crt").chmod(0o644)

        c_tls = docker_cleanup.track_container(docker_cleanup.unique("r60-tls"))
        run_cmd(
            [
                "docker",
                "run",
                "-d",
                "--name",
                c_tls,
                "-v",
                f"{cert_dir}:/certs:ro",
                redis60_image,
                "--port",
                "0",
                "--tls-port",
                "6380",
                "--tls-cert-file",
                "/certs/server.crt",
                "--tls-key-file",
                "/certs/server.key",
                "--tls-auth-clients",
                "no",
                "--tls-protocols",
                "TLSv1.3",
            ]
        )
        _wait_redis_ready(c_tls, port=6380, tls=True, cacert="/certs/server.crt")
        pong = run_cmd(
            [
                "docker",
                "exec",
                c_tls,
                "redis-cli",
                "-p",
                "6380",
                "--tls",
                "--cacert",
                "/certs/server.crt",
                "PING",
            ]
        ).stdout.strip()
        assert pong == "PONG"


def test_g5_trivy_syft_and_rpm_copyleft_manifest(redis60_image: str, tmp_path: Path) -> None:
    require = os.environ.get("OPENELS_REQUIRE_SUPPLYCHAIN") == "1"
    trivy = shutil.which("trivy")
    syft = shutil.which("syft")
    if not trivy or not syft:
        if require:
            pytest.fail("OPENELS_REQUIRE_SUPPLYCHAIN=1 but trivy or syft is missing")
        pytest.skip("trivy/syft not installed locally")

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
            redis60_image,
        ]
    )
    report = json.loads(trivy_out.stdout)
    vulns = [
        v
        for r in report.get("Results", [])
        for v in (r.get("Vulnerabilities") or [])
    ]
    assert vulns == [], f"Fixable CRITICAL/HIGH OS CVEs detected: {[v.get('VulnerabilityID') for v in vulns]}"

    spdx_file = tmp_path / "redis60.spdx.json"
    run_cmd([syft, f"docker:{redis60_image}", "-o", f"spdx-json={spdx_file}"])
    recipe = load_recipe(REPO_ROOT / "recipes" / "redis" / "6.0.yaml")
    assert isinstance(recipe, RedisRecipe)
    merged = merge_custom_spdx(
        syft_spdx=json.loads(spdx_file.read_text(encoding="utf-8")),
        recipe=recipe,
        image_ref=f"{recipe.full_image_repo()}:{recipe.tags.immutable}",
        image_digest="sha256:" + "d" * 64,
    )
    assert any(p.get("SPDXID") == "SPDXRef-OpenELS-redis-compat-6-0" for p in merged.get("packages", []))
    assert any("OpenELS redis 6.0 Compat" in a.get("comment", "") for a in merged.get("annotations", []))

    pkgs = inspect_image_rpm_packages(redis60_image)
    manifest = build_rpm_copyleft_source_manifest(
        recipe=recipe,
        recipe_rel_path="recipes/redis/6.0.yaml",
        image_ref=f"{recipe.full_image_repo()}:{recipe.tags.immutable}",
        image_digest="sha256:" + "d" * 64,
        packages=pkgs,
    )
    assert manifest["package_manager"] == "rpm"
    assert manifest["gpl_lgpl_source_package_count"] >= 45
    srpm_names = {entry["sourcerpm"] for entry in manifest["gpl_lgpl_source_packages"]}
    assert any(s.startswith("glibc-") for s in srpm_names)
    assert any(s.startswith("bash-") for s in srpm_names)
    assert any(s["filename"] == "redis_6.0.16.orig.tar.gz" for s in manifest["primary_source_archives"])

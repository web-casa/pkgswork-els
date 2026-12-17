from __future__ import annotations

import gzip
import json
import lzma
import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from openels.models import PostgresRecipe, load_recipe
from openels.sbom_vex import (
    build_rpm_copyleft_source_manifest,
    inspect_image_rpm_packages,
    merge_custom_spdx,
)
from tests.conftest import REPO_ROOT, DockerCleanup, run_cmd

pytestmark = pytest.mark.container


def _wait_pg_ready(container: str, user: str = "postgres", dbname: str = "postgres", timeout: int = 60) -> None:
    deadline = time.monotonic() + timeout
    last_err = ""
    while time.monotonic() < deadline:
        p = subprocess.run(
            ["docker", "exec", container, "pg_isready", "-h", "127.0.0.1", "-U", user, "-d", dbname],
            capture_output=True,
            text=True,
        )
        if p.returncode == 0:
            return
        last_err = (p.stdout + p.stderr).strip()
        st = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Running}}", container],
            capture_output=True,
            text=True,
        )
        if st.stdout.strip() != "true":
            logs = subprocess.run(["docker", "logs", container], capture_output=True, text=True)
            raise AssertionError(
                f"PostgreSQL 12 container {container} exited early:\n{logs.stdout}\n{logs.stderr}"
            )
        time.sleep(0.5)
    logs = subprocess.run(["docker", "logs", container], capture_output=True, text=True)
    raise AssertionError(
        f"Timed out waiting for PostgreSQL 12 in {container}: {last_err}\nLogs:\n{logs.stdout}\n{logs.stderr}"
    )


def _psql(container: str, sql: str, user: str = "postgres", dbname: str = "postgres") -> str:
    res = run_cmd(
        [
            "docker",
            "exec",
            container,
            "psql",
            "-U",
            user,
            "-d",
            dbname,
            "-Atq",
            "-v",
            "ON_ERROR_STOP=1",
            "-c",
            sql,
        ]
    )
    return res.stdout.strip()


def test_g1_pg12_cleanliness_uid999_el8_openssl11_glibc228_and_licenses(postgres12_image: str) -> None:
    recipe = load_recipe(REPO_ROOT / "recipes" / "postgres" / "12.yaml")
    assert isinstance(recipe, PostgresRecipe)

    check_script = f"""
    set -eu
    test "$(id -u postgres)" = "999"
    test "$(id -g postgres)" = "999"
    command -v setpriv >/dev/null
    command -v find >/dev/null
    test -f /usr/local/lib/openels/openels-guard.sh
    test -x /usr/local/bin/docker-entrypoint.sh
    test -x /usr/local/bin/openels-stamp-pgdata
    test -f /usr/share/doc/openels/LICENSE.POSTGRESQL
    test -f /usr/share/doc/openels/LICENSE-APACHE-2.0
    test -f /usr/share/doc/openels/DOCKER-POSTGRES-LICENSE
    test -f /usr/share/doc/openels/DOCKER-POSTGRES-AUTHORS
    test -f /usr/share/doc/openels/SOURCE-OFFER.txt
    grep -q "three (3) years" /usr/share/doc/openels/SOURCE-OFFER.txt
    grep -q "srpms-almalinux8" /usr/share/doc/openels/SOURCE-OFFER.txt
    test "$PG_MAJOR" = "12"
    test "$PG_VERSION" = "{recipe.upstream.upstream_base_version}"
    test "$OPENELS_PACKAGE_EVR" = "{recipe.upstream.package_evr}"
    test "$(rpm -q --qf '%{{EPOCHNUM}}:%{{VERSION}}-%{{RELEASE}}\\n' postgresql-server)" = "{recipe.upstream.package_evr}"
    test "$(rpm -q --qf '%{{EPOCHNUM}}:%{{VERSION}}-%{{RELEASE}}\\n' postgresql-contrib)" = "{recipe.upstream.package_evr}"
    rpm -q libpq >/dev/null
    getconf GNU_LIBC_VERSION | grep -Eq '^glibc {recipe.base_image.glibc_version.replace(".", "\\.")}$'
    rpm -q --qf '%{{VERSION}}\\n' openssl-libs | grep -Eq '^{recipe.base_image.openssl_series.replace(".", "\\.")}\\.'
    postgres --version
    """
    res = run_cmd(
        ["docker", "run", "--rm", "--entrypoint", "/bin/sh", postgres12_image, "-c", check_script]
    )
    assert f"PostgreSQL) {recipe.upstream.upstream_base_version}" in res.stdout

    cfg = json.loads(
        run_cmd(["docker", "inspect", "-f", "{{json .Config}}", postgres12_image]).stdout
    )
    assert cfg["StopSignal"] == "SIGINT"
    labels = cfg["Labels"]
    assert labels["org.opencontainers.image.licenses"] == "PostgreSQL"
    assert labels["org.openels.upstream.maintenance-tier"] == "tier1_enterprise_lts"
    assert labels["org.openels.upstream.glibc-version"] == recipe.base_image.glibc_version
    assert labels["org.openels.upstream.openssl-series"] == recipe.base_image.openssl_series


def test_g2_pg12_initdb_file_env_compressed_init_scripts_contrib_and_sigkill_recovery(
    postgres12_image: str, docker_cleanup: DockerCleanup, tmp_path: Path
) -> None:
    vol = docker_cleanup.track_volume(docker_cleanup.unique("pg12vol"))
    run_cmd(["docker", "volume", "create", vol])

    pw_file = tmp_path / "pg_password.txt"
    pw_file.write_text("OpenELS#Pg12StrongPass!", encoding="utf-8")
    pw_file.chmod(0o644)

    init_dir = tmp_path / "initdb.d"
    init_dir.mkdir()
    (init_dir / "01-base.sql").write_text(
        "CREATE TABLE init_log (src TEXT PRIMARY KEY, val TEXT NOT NULL);\n"
        "INSERT INTO init_log VALUES ('plain_sql', 'ok');\n",
        encoding="utf-8",
    )
    (init_dir / "02-gzip.sql.gz").write_bytes(
        gzip.compress(b"INSERT INTO init_log VALUES ('gz_sql', 'ok');\n")
    )
    (init_dir / "03-xz.sql.xz").write_bytes(
        lzma.compress(b"INSERT INTO init_log VALUES ('xz_sql', 'ok');\n")
    )
    zst_sql = b"INSERT INTO init_log VALUES ('zst_sql', 'ok');\n"
    zst_proc = subprocess.run(
        ["docker", "run", "--rm", "-i", "--entrypoint", "zstd", postgres12_image, "-c"],
        input=zst_sql,
        capture_output=True,
        check=True,
    )
    (init_dir / "04-zst.sql.zst").write_bytes(zst_proc.stdout)
    sh_script = init_dir / "05-shell.sh"
    sh_script.write_text(
        '#!/usr/bin/env bash\nset -eu\npsql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" '
        '-c "INSERT INTO init_log VALUES (\'shell_sh\', \'ok\');"\n',
        encoding="utf-8",
    )
    sh_script.chmod(0o755)

    c1 = docker_cleanup.track_container(docker_cleanup.unique("pg12-a"))
    run_cmd(
        [
            "docker",
            "run",
            "-d",
            "--name",
            c1,
            "-e",
            "POSTGRES_USER=appuser",
            "-e",
            "POSTGRES_DB=appdb",
            "-e",
            "POSTGRES_PASSWORD_FILE=/run/secrets/pg_password",
            "-v",
            f"{pw_file}:/run/secrets/pg_password:ro",
            "-v",
            f"{init_dir}:/docker-entrypoint-initdb.d:ro",
            "-v",
            f"{vol}:/var/lib/postgresql/data",
            postgres12_image,
            "-c",
            "shared_preload_libraries=pg_stat_statements",
        ]
    )
    _wait_pg_ready(c1, user="appuser", dbname="appdb")

    uid_out = run_cmd(
        ["docker", "exec", c1, "sh", "-c", "awk '/^Uid:/{print $2}' /proc/1/status"]
    ).stdout.strip()
    assert uid_out == "999"
    env_check = run_cmd(
        ["docker", "exec", c1, "sh", "-c", "tr '\\0' '\\n' < /proc/1/environ | grep -E '^POSTGRES_PASSWORD=' || true"]
    ).stdout.strip()
    assert env_check == "", f"Bootstrap POSTGRES_PASSWORD leaked into PID 1 environ: {env_check!r}"

    rows = _psql(c1, "SELECT src FROM init_log ORDER BY src;", user="appuser", dbname="appdb").splitlines()
    assert rows == ["gz_sql", "plain_sql", "shell_sh", "xz_sql", "zst_sql"]

    ext_out = _psql(
        c1,
        "CREATE EXTENSION pgcrypto; CREATE EXTENSION \"uuid-ossp\"; CREATE EXTENSION pg_trgm; "
        "CREATE EXTENSION hstore; CREATE EXTENSION pg_stat_statements; "
        "SELECT encode(digest('openels', 'sha256'), 'hex'), length(uuid_generate_v4()::text), "
        "similarity('postgres', 'postgresql') > 0.5, ('a=>1'::hstore)->'a', "
        "(SELECT count(*) >= 0 FROM pg_stat_statements);",
        user="appuser",
        dbname="appdb",
    )
    assert "|36|t|1|t" in ext_out

    recipe = load_recipe(REPO_ROOT / "recipes" / "postgres" / "12.yaml")
    assert isinstance(recipe, PostgresRecipe)
    meta = json.loads(
        run_cmd(["docker", "exec", c1, "cat", "/var/lib/postgresql/data/.openels-pgdata-meta.json"]).stdout
    )
    assert meta["schema_version"] == 2
    assert meta["product"] == "postgres"
    assert meta["series"] == "12"
    assert meta["os_family"] == "almalinux-8"
    assert meta["glibc_version"] == recipe.base_image.glibc_version
    assert meta["icu_version"] and meta["icu_version"] != "none"

    _psql(c1, "INSERT INTO init_log VALUES ('pre_crash', 'committed');", user="appuser", dbname="appdb")
    run_cmd(["docker", "kill", "-s", "SIGKILL", c1])
    run_cmd(["docker", "rm", "-f", c1])

    c2 = docker_cleanup.track_container(docker_cleanup.unique("pg12-b"))
    run_cmd(
        [
            "docker",
            "run",
            "-d",
            "--name",
            c2,
            "-v",
            f"{vol}:/var/lib/postgresql/data",
            postgres12_image,
        ]
    )
    _wait_pg_ready(c2, user="appuser", dbname="appdb")
    assert _psql(c2, "SELECT val FROM init_log WHERE src='pre_crash';", user="appuser", dbname="appdb") == "committed"


def test_g3_pg12_p0_glibc_collation_guard_cross_distro_c_locale_icu_and_stamp_workflow(
    postgres12_image: str, docker_cleanup: DockerCleanup
) -> None:
    recipe = load_recipe(REPO_ROOT / "recipes" / "postgres" / "12.yaml")
    assert isinstance(recipe, PostgresRecipe)
    expected_glibc = recipe.base_image.glibc_version
    expected_os_family = f"almalinux-{recipe.base_image.el_major}"

    vol = docker_cleanup.track_volume(docker_cleanup.unique("pg12-coll"))
    run_cmd(["docker", "volume", "create", vol])

    c_init = docker_cleanup.track_container(docker_cleanup.unique("pg12-coll-init"))
    run_cmd(
        [
            "docker",
            "run",
            "-d",
            "--name",
            c_init,
            "-e",
            "POSTGRES_PASSWORD=colltest",
            "-e",
            "POSTGRES_INITDB_ARGS=--locale=C --encoding=UTF8",
            "-v",
            f"{vol}:/var/lib/postgresql/data",
            postgres12_image,
        ]
    )
    _wait_pg_ready(c_init)
    assert _psql(c_init, "SHOW lc_collate;") == "C"
    _psql(
        c_init,
        'CREATE TABLE coll_test (id INT PRIMARY KEY, col_en TEXT COLLATE "en_US.utf8" UNIQUE, '
        'col_icu TEXT COLLATE "en-x-icu" UNIQUE); '
        "INSERT INTO coll_test VALUES (1, 'alpha', 'alpha'), (2, 'Beta', 'Beta');",
    )
    run_cmd(["docker", "stop", c_init])
    run_cmd(["docker", "rm", "-f", c_init])

    # Fixture 1: Missing .openels-pgdata-meta.json (simulates Debian postgres:12-bullseye/bookworm volume)
    run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--entrypoint",
            "/bin/sh",
            "-v",
            f"{vol}:/var/lib/postgresql/data",
            postgres12_image,
            "-c",
            "rm -f /var/lib/postgresql/data/.openels-pgdata-meta.json",
        ]
    )
    c_blk1 = docker_cleanup.track_container(docker_cleanup.unique("pg12-blk-miss"))
    blocked_missing = run_cmd(
        ["docker", "run", "--name", c_blk1, "-v", f"{vol}:/var/lib/postgresql/data", postgres12_image],
        check=False,
        timeout=45,
    )
    assert blocked_missing.returncode != 0
    combined_missing = blocked_missing.stdout + blocked_missing.stderr
    assert "Pre-start glibc collation safety guard blocked startup" in combined_missing
    assert "PostgreSQL 12 does NOT track libc collation versions" in combined_missing
    assert "REINDEX INDEX CONCURRENTLY" in combined_missing
    assert "REINDEX DATABASE" in combined_missing
    # Must NEVER suggest PG 15+ illegal syntax on PG 12!
    assert "ALTER DATABASE" not in combined_missing

    # Fixture 2a: Default locale C + stale glibc 2.31 metadata stamp MUST STILL BE BLOCKED
    run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--entrypoint",
            "/bin/sh",
            "-v",
            f"{vol}:/var/lib/postgresql/data",
            postgres12_image,
            "-c",
            'printf \'{"schema_version":1,"product":"postgres","series":"12","distro_id":"debian-11","glibc_version":"2.31","created_at":"2026-01-01T00:00:00Z"}\\n\' > /var/lib/postgresql/data/.openels-pgdata-meta.json && chown 999:999 /var/lib/postgresql/data/.openels-pgdata-meta.json',
        ]
    )
    c_blk2 = docker_cleanup.track_container(docker_cleanup.unique("pg12-blk-glibc"))
    blocked_mismatch = run_cmd(
        ["docker", "run", "--name", c_blk2, "-v", f"{vol}:/var/lib/postgresql/data", postgres12_image],
        check=False,
        timeout=45,
    )
    assert blocked_mismatch.returncode != 0
    assert "recorded glibc_version='2.31'" in (blocked_mismatch.stdout + blocked_mismatch.stderr)

    # Fixture 2b: Same glibc_version + os_family BUT mismatched ICU version MUST ALSO BE BLOCKED
    run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--entrypoint",
            "/bin/sh",
            "-v",
            f"{vol}:/var/lib/postgresql/data",
            postgres12_image,
            "-c",
            f'printf \'{{"schema_version":2,"product":"postgres","series":"12","distro_id":"almalinux-8.10","os_family":"{expected_os_family}","glibc_version":"{expected_glibc}","icu_version":"67.1","created_at":"2026-01-01T00:00:00Z"}}\\n\' > /var/lib/postgresql/data/.openels-pgdata-meta.json && chown 999:999 /var/lib/postgresql/data/.openels-pgdata-meta.json',
        ]
    )
    c_blk_icu = docker_cleanup.track_container(docker_cleanup.unique("pg12-blk-icu"))
    blocked_icu = run_cmd(
        ["docker", "run", "--name", c_blk_icu, "-v", f"{vol}:/var/lib/postgresql/data", postgres12_image],
        check=False,
        timeout=45,
    )
    assert blocked_icu.returncode != 0
    assert "recorded icu_version='67.1'" in (blocked_icu.stdout + blocked_icu.stderr)

    # Fixture 3: Expert opt-in OPENELS_ALLOW_COLLATION_MIGRATION=1 -> REINDEX -> openels-stamp-pgdata -> clean restart
    c_mig = docker_cleanup.track_container(docker_cleanup.unique("pg12-coll-mig"))
    run_cmd(
        [
            "docker",
            "run",
            "-d",
            "--name",
            c_mig,
            "-e",
            "OPENELS_ALLOW_COLLATION_MIGRATION=1",
            "-v",
            f"{vol}:/var/lib/postgresql/data",
            postgres12_image,
        ]
    )
    _wait_pg_ready(c_mig)
    icu_mismatches = _psql(
        c_mig,
        "SELECT collname, collversion, pg_collation_actual_version(oid) FROM pg_collation "
        "WHERE collprovider = 'i' AND collversion IS NOT NULL AND collversion <> pg_collation_actual_version(oid);",
    )
    assert icu_mismatches == "", f"Unexpected ICU collation version mismatches: {icu_mismatches!r}"
    _psql(c_mig, "REINDEX INDEX CONCURRENTLY coll_test_col_en_key;")
    _psql(c_mig, "REINDEX INDEX CONCURRENTLY coll_test_col_icu_key;")
    assert _psql(c_mig, "SELECT count(*) FROM coll_test;") == "2"

    stamp_res = run_cmd(["docker", "exec", c_mig, "openels-stamp-pgdata"])
    assert f'"glibc_version":"{expected_glibc}"' in stamp_res.stdout
    assert '"icu_version":' in stamp_res.stdout
    run_cmd(["docker", "stop", c_mig])
    run_cmd(["docker", "rm", "-f", c_mig])

    c_post = docker_cleanup.track_container(docker_cleanup.unique("pg12-coll-post"))
    run_cmd(
        [
            "docker",
            "run",
            "-d",
            "--name",
            c_post,
            "-v",
            f"{vol}:/var/lib/postgresql/data",
            postgres12_image,
        ]
    )
    _wait_pg_ready(c_post)
    assert _psql(c_post, "SELECT count(*) FROM coll_test;") == "2"
    run_cmd(["docker", "stop", c_post])
    run_cmd(["docker", "rm", "-f", c_post])

    # Fixture 4: Cross-major PG_VERSION (13) MUST be hard-blocked EVEN WITH OPENELS_ALLOW_COLLATION_MIGRATION=1
    run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--entrypoint",
            "/bin/sh",
            "-v",
            f"{vol}:/var/lib/postgresql/data",
            postgres12_image,
            "-c",
            "printf '13\\n' > /var/lib/postgresql/data/PG_VERSION",
        ]
    )
    c_blk_maj = docker_cleanup.track_container(docker_cleanup.unique("pg12-blk-major"))
    blocked_major = run_cmd(
        [
            "docker",
            "run",
            "--name",
            c_blk_maj,
            "-e",
            "OPENELS_ALLOW_COLLATION_MIGRATION=1",
            "-v",
            f"{vol}:/var/lib/postgresql/data",
            postgres12_image,
        ],
        check=False,
        timeout=45,
    )
    assert blocked_major.returncode != 0
    assert "Incompatible PostgreSQL data directory detected" in (blocked_major.stdout + blocked_major.stderr)


def test_g3_pg12_foreign_uid26_ownership_and_symlink_guards(
    postgres12_image: str, docker_cleanup: DockerCleanup
) -> None:
    vol = docker_cleanup.track_volume(docker_cleanup.unique("pg12-uid26"))
    run_cmd(["docker", "volume", "create", vol])
    run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--entrypoint",
            "/bin/sh",
            "-v",
            f"{vol}:/var/lib/postgresql/data",
            postgres12_image,
            "-c",
            "printf 'host-uid26' > /var/lib/postgresql/data/sentinel.txt && chown -R 26:26 /var/lib/postgresql/data",
        ]
    )
    c_blk_uid = docker_cleanup.track_container(docker_cleanup.unique("pg12-blk-uid26"))
    blocked = run_cmd(
        [
            "docker",
            "run",
            "--name",
            c_blk_uid,
            "-e",
            "POSTGRES_PASSWORD=test",
            "-v",
            f"{vol}:/var/lib/postgresql/data",
            postgres12_image,
        ],
        check=False,
        timeout=45,
    )
    assert blocked.returncode != 0
    assert "Refusing blind recursive chown" in (blocked.stdout + blocked.stderr)

    owner = run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--entrypoint",
            "/bin/sh",
            "-v",
            f"{vol}:/var/lib/postgresql/data",
            postgres12_image,
            "-c",
            "stat -c '%u:%g' /var/lib/postgresql/data/sentinel.txt",
        ]
    ).stdout.strip()
    assert owner == "26:26"

    for pgdata_val in ("/tmp/pgsym", "/tmp/pgsym/"):
        c_sym = docker_cleanup.track_container(docker_cleanup.unique("pg12-blk-sym"))
        sym = run_cmd(
            [
                "docker",
                "run",
                "--name",
                c_sym,
                "--entrypoint",
                "/bin/sh",
                postgres12_image,
                "-c",
                f"ln -s /tmp /tmp/pgsym && PGDATA={pgdata_val} POSTGRES_PASSWORD=x docker-entrypoint.sh postgres",
            ],
            check=False,
            timeout=45,
        )
        assert sym.returncode != 0, f"Expected symlink failure for PGDATA={pgdata_val!r}"
        assert "Refusing symbolic link as managed data directory" in (sym.stdout + sym.stderr)


def test_g3_pg12_el8_openssl11_tls13_connection(
    postgres12_image: str, docker_cleanup: DockerCleanup, tmp_path: Path
) -> None:
    cert = tmp_path / "server.crt"
    key = tmp_path / "server.key"
    run_cmd(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
        ]
    )
    cert.chmod(0o644)
    key.chmod(0o600)

    c_tls = docker_cleanup.track_container(docker_cleanup.unique("pg12-tls"))
    vol = docker_cleanup.track_volume(docker_cleanup.unique("pg12-tlsvol"))
    run_cmd(["docker", "volume", "create", vol])

    run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--entrypoint",
            "/bin/sh",
            "-v",
            f"{vol}:/certs",
            "-v",
            f"{cert}:/src/server.crt:ro",
            "-v",
            f"{key}:/src/server.key:ro",
            postgres12_image,
            "-c",
            "cp /src/server.crt /certs/server.crt && cp /src/server.key /certs/server.key && "
            "chown 999:999 /certs/server.crt /certs/server.key && chmod 0644 /certs/server.crt && chmod 0600 /certs/server.key",
        ]
    )

    run_cmd(
        [
            "docker",
            "run",
            "-d",
            "--name",
            c_tls,
            "-e",
            "POSTGRES_PASSWORD=tlspass",
            "-v",
            f"{vol}:/certs:ro",
            postgres12_image,
            "-c",
            "ssl=on",
            "-c",
            "ssl_cert_file=/certs/server.crt",
            "-c",
            "ssl_key_file=/certs/server.key",
            "-c",
            "ssl_min_protocol_version=TLSv1.3",
        ]
    )
    _wait_pg_ready(c_tls)

    ssl_info = run_cmd(
        [
            "docker",
            "exec",
            "-e",
            "PGPASSWORD=tlspass",
            c_tls,
            "psql",
            "host=127.0.0.1 port=5432 user=postgres dbname=postgres sslmode=require",
            "-Atq",
            "-c",
            "SELECT ssl, version FROM pg_stat_ssl WHERE pid = pg_backend_pid();",
        ]
    ).stdout.strip()
    assert ssl_info == "t|TLSv1.3", f"Expected TLSv1.3 connection on EL8 OpenSSL 1.1.1k, got: {ssl_info!r}"


def test_g5_pg12_trivy_syft_and_rpm_copyleft_manifest(postgres12_image: str, tmp_path: Path) -> None:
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
            postgres12_image,
        ]
    )
    report = json.loads(trivy_out.stdout)
    vulns = [
        v
        for r in report.get("Results", [])
        for v in (r.get("Vulnerabilities") or [])
    ]
    assert vulns == [], f"Fixable CRITICAL/HIGH OS CVEs detected: {[v.get('VulnerabilityID') for v in vulns]}"

    spdx_file = tmp_path / "postgres12.spdx.json"
    run_cmd([syft, f"docker:{postgres12_image}", "-o", f"spdx-json={spdx_file}"])
    recipe = load_recipe(REPO_ROOT / "recipes" / "postgres" / "12.yaml")
    assert isinstance(recipe, PostgresRecipe)
    merged = merge_custom_spdx(
        syft_spdx=json.loads(spdx_file.read_text(encoding="utf-8")),
        recipe=recipe,
        image_ref=f"{recipe.full_image_repo()}:{recipe.tags.immutable}",
        image_digest="sha256:" + "e" * 64,
    )
    assert any("OpenELS PostgreSQL 12 Compat" in a.get("comment", "") for a in merged.get("annotations", []))

    pkgs = inspect_image_rpm_packages(postgres12_image)
    manifest = build_rpm_copyleft_source_manifest(
        recipe=recipe,
        recipe_rel_path="recipes/postgres/12.yaml",
        image_ref=f"{recipe.full_image_repo()}:{recipe.tags.immutable}",
        image_digest="sha256:" + "e" * 64,
        packages=pkgs,
    )
    assert manifest["package_manager"] == "rpm"
    assert manifest["gpl_lgpl_source_package_count"] >= 45
    srpm_names = {entry["sourcerpm"] for entry in manifest["gpl_lgpl_source_packages"]}
    assert any(s.startswith("glibc-") for s in srpm_names), "SPDX parser must retain glibc"
    assert any(s.startswith("bash-") for s in srpm_names)
    dual_names = {entry["sourcerpm"] for entry in manifest["dual_licensed_permissive_elected_packages"]}
    assert any(s.startswith("perl-") for s in dual_names)

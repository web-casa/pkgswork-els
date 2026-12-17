from __future__ import annotations

import bz2
import gzip
import hashlib
import lzma
import os
import re
import subprocess
import time
from pathlib import Path

import pytest

from tests.conftest import DockerCleanup, run_cmd

pytestmark = pytest.mark.container


def _wait_mysql_ready(
    container: str, password: str, timeout: int = 90, *, via_socket: bool = False
) -> None:
    deadline = time.monotonic() + timeout
    last_err = ""
    while time.monotonic() < deadline:
        cmd = ["docker", "exec", container, "mysqladmin", "ping"]
        if not via_socket:
            cmd.extend(["-h", "127.0.0.1"])
        cmd.append("-uroot")
        if password:
            cmd.append(f"-p{password}")
        p = subprocess.run(cmd, capture_output=True, text=True)
        if p.returncode == 0 and "alive" in p.stdout:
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
                f"Container {container} exited early!\nLogs:\n{logs.stdout}\n{logs.stderr}"
            )
        time.sleep(1.5)
    logs = subprocess.run(["docker", "logs", container], capture_output=True, text=True)
    raise AssertionError(
        f"Timed out waiting for MySQL 5.7 in {container}: {last_err}\nLogs:\n{logs.stdout}\n{logs.stderr}"
    )


def _mysql_query(container: str, sql: str, user: str = "root", password: str = "") -> str:
    cmd = ["docker", "exec", container, "mysql", "-N", "-B", f"-u{user}"]
    if password:
        cmd.append(f"-p{password}")
    cmd.extend(["-e", sql])
    return run_cmd(cmd).stdout.strip()


def test_g1_image_cleanliness_abi_and_licenses(mysql57_image: str) -> None:
    check_script = """
    set -eu
    test "$(id -u mysql)" = "999"
    test "$(id -g mysql)" = "999"
    test -z "$(ls -A /var/lib/mysql)"
    test "$(stat -c '%a' /var/run/mysqld)" = "1777"
    test "$(stat -c '%a' /var/lib/mysql-files)" = "750"
    test "$(stat -c '%a %u' /usr/local/bin/docker-entrypoint.sh)" = "755 0"
    test "$(stat -c '%a %u' /etc/mysql/mysql.conf.d/99-openels-container.cnf)" = "644 0"
    test ! -e /usr/bin/mysqltest
    test ! -e /usr/bin/mysqlxtest
    test ! -e /usr/bin/mysql_client_test
    test -f /usr/share/doc/openels/LICENSE.GPLv2
    test -f /usr/share/doc/openels/LICENSE-APACHE-2.0
    test -f /usr/share/doc/openels/PERCONA-NOTICE
    test -f /usr/share/doc/openels/SOURCE-OFFER.txt
    grep -q "3-Year Written Offer" /usr/share/doc/openels/SOURCE-OFFER.txt
    grep -q "GPL-2.0-only" /usr/share/doc/openels/SOURCE-OFFER.txt
    grep -q "NOT affiliated" /usr/share/doc/openels/PERCONA-NOTICE
    getconf GNU_LIBC_VERSION | grep -Eq '^glibc 2\\.28$'
    rpm -q --qf '%{VERSION}\\n' openssl-libs | grep -Eq '^1\\.1\\.'
    ! ldd /usr/sbin/mysqld /usr/bin/mysql /usr/lib64/mysql/plugin/*.so 2>&1 | grep -q 'not found'
    mysqld --version
    """
    res = run_cmd(
        ["docker", "run", "--rm", "--entrypoint", "/bin/sh", mysql57_image, "-c", check_script]
    )
    assert "5.7.44-60" in res.stdout


def test_g2_env_vars_initdb_6_formats_conf_d_tls_and_engines(
    mysql57_image: str, docker_cleanup: DockerCleanup, tmp_path: Path
) -> None:
    net = docker_cleanup.track_network(docker_cleanup.unique("m57net"))
    vol = docker_cleanup.track_volume(docker_cleanup.unique("m57vol"))
    c_name = docker_cleanup.track_container(docker_cleanup.unique("m57main"))
    run_cmd(["docker", "network", "create", net])
    run_cmd(["docker", "volume", "create", vol])

    secrets_dir = tmp_path / "secrets"
    secrets_dir.mkdir()
    (secrets_dir / "root_pw").write_text("RootSecret57#2026\n", encoding="utf-8")
    (secrets_dir / "app_pw").write_text("AppSecret57#2026\n", encoding="utf-8")

    conf_dir = tmp_path / "conf.d"
    conf_dir.mkdir()
    (conf_dir / "custom.cnf").write_text("[mysqld]\nmax_connections = 222\n", encoding="utf-8")

    init_dir = tmp_path / "initdb"
    init_dir.mkdir()
    (init_dir / "01_init.sh").write_text(
        '#!/bin/bash\nmysql -uroot -p"$MYSQL_ROOT_PASSWORD" "$MYSQL_DATABASE" '
        '-e "CREATE TABLE t_init (src VARCHAR(32) PRIMARY KEY); INSERT INTO t_init VALUES (\'sh\');"\n',
        encoding="utf-8",
    )
    (init_dir / "01_init.sh").chmod(0o755)
    (init_dir / "02_plain.sql").write_text("INSERT INTO t_init VALUES ('sql');\n", encoding="utf-8")
    (init_dir / "03_gz.sql.gz").write_bytes(gzip.compress(b"INSERT INTO t_init VALUES ('gz');\n"))
    (init_dir / "04_bz2.sql.bz2").write_bytes(bz2.compress(b"INSERT INTO t_init VALUES ('bz2');\n"))
    (init_dir / "05_xz.sql.xz").write_bytes(lzma.compress(b"INSERT INTO t_init VALUES ('xz');\n"))
    zst_out = run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--entrypoint",
            "/bin/sh",
            "-v",
            f"{init_dir}:/work",
            mysql57_image,
            "-c",
            "printf \"INSERT INTO t_init VALUES ('zst');\\n\" | zstd -q -o /work/06_zst.sql.zst",
        ]
    )
    assert zst_out.returncode == 0

    run_cmd(
        [
            "docker",
            "run",
            "-d",
            "--name",
            c_name,
            "--network",
            net,
            "-v",
            f"{vol}:/var/lib/mysql",
            "-v",
            f"{secrets_dir}:/run/secrets:ro",
            "-v",
            f"{conf_dir}:/etc/mysql/conf.d:ro",
            "-v",
            f"{init_dir}:/docker-entrypoint-initdb.d:ro",
            "-e",
            "MYSQL_ROOT_PASSWORD_FILE=/run/secrets/root_pw",
            "-e",
            "MYSQL_DATABASE=appdb",
            "-e",
            "MYSQL_USER=appuser",
            "-e",
            "MYSQL_PASSWORD_FILE=/run/secrets/app_pw",
            "-e",
            "MYSQL_ROOT_HOST=%",
            mysql57_image,
        ]
    )
    _wait_mysql_ready(c_name, "RootSecret57#2026")

    # Verify all 6 initdb.d formats executed
    rows = set(
        _mysql_query(c_name, "SELECT src FROM appdb.t_init;", password="RootSecret57#2026").splitlines()
    )
    assert rows == {"sh", "sql", "gz", "bz2", "xz", "zst"}

    # Verify conf.d override priority & hardened TLS default
    assert _mysql_query(c_name, "SELECT @@max_connections;", password="RootSecret57#2026") == "222"
    tls_vers = _mysql_query(c_name, "SELECT @@tls_version;", password="RootSecret57#2026")
    assert tls_vers == "TLSv1.2,TLSv1.3"

    # Verify standard engines enabled and TokuDB/RocksDB absent
    engines = set(
        _mysql_query(
            c_name,
            "SELECT ENGINE FROM information_schema.ENGINES WHERE SUPPORT IN ('YES','DEFAULT');",
            password="RootSecret57#2026",
        ).splitlines()
    )
    assert {"InnoDB", "MyISAM", "MEMORY", "CSV", "ARCHIVE", "BLACKHOLE"}.issubset(engines)
    assert not any(e.lower() in ("tokudb", "rocksdb") for e in engines)

    # Verify cross-container TCP 3306 TLS connection with appuser
    tcp_tls = run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--network",
            net,
            "--entrypoint",
            "mysql",
            mysql57_image,
            "-h",
            c_name,
            "-P",
            "3306",
            "-uappuser",
            "-pAppSecret57#2026",
            "--ssl-mode=REQUIRED",
            "-N",
            "-B",
            "-e",
            "SHOW SESSION STATUS WHERE Variable_name IN ('Ssl_version','Ssl_cipher');",
        ]
    )
    assert re.search(r"TLSv1\.(2|3)", tcp_tls.stdout)

    # Verify restart idempotency (initdb.d must not re-run)
    run_cmd(["docker", "restart", c_name])
    _wait_mysql_ready(c_name, "RootSecret57#2026")
    assert _mysql_query(c_name, "SELECT COUNT(*) FROM appdb.t_init;", password="RootSecret57#2026") == "6"


def test_g2_password_modes_random_empty_onetime(
    mysql57_image: str, docker_cleanup: DockerCleanup
) -> None:
    # 1. MYSQL_ALLOW_EMPTY_PASSWORD=1
    c_empty = docker_cleanup.track_container(docker_cleanup.unique("m57empty"))
    run_cmd(
        ["docker", "run", "-d", "--name", c_empty, "-e", "MYSQL_ALLOW_EMPTY_PASSWORD=1", mysql57_image]
    )
    _wait_mysql_ready(c_empty, "")
    assert _mysql_query(c_empty, "SELECT 42;") == "42"

    # 2. MYSQL_RANDOM_ROOT_PASSWORD=1
    c_rand = docker_cleanup.track_container(docker_cleanup.unique("m57rand"))
    run_cmd(
        ["docker", "run", "-d", "--name", c_rand, "-e", "MYSQL_RANDOM_ROOT_PASSWORD=1", mysql57_image]
    )
    rand_pw = ""
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        logs = run_cmd(["docker", "logs", c_rand])
        m = re.search(r"GENERATED ROOT PASSWORD:\s*(\S+)", logs.stdout + logs.stderr)
        if m:
            rand_pw = m.group(1)
            break
        time.sleep(1.0)
    assert rand_pw != "", "Timed out waiting for GENERATED ROOT PASSWORD log line"
    _wait_mysql_ready(c_rand, rand_pw)
    assert _mysql_query(c_rand, "SELECT 77;", password=rand_pw) == "77"

    # 3. MYSQL_ONETIME_PASSWORD=1 with remote root
    c_ot = docker_cleanup.track_container(docker_cleanup.unique("m57onetime"))
    run_cmd(
        [
            "docker",
            "run",
            "-d",
            "--name",
            c_ot,
            "-e",
            "MYSQL_ROOT_PASSWORD=TempPass57#1",
            "-e",
            "MYSQL_ROOT_HOST=%",
            "-e",
            "MYSQL_ONETIME_PASSWORD=1",
            mysql57_image,
        ]
    )
    _wait_mysql_ready(c_ot, "TempPass57#1", via_socket=True)
    remote_try = None
    ot_deadline = time.monotonic() + 45
    while time.monotonic() < ot_deadline:
        remote_try = run_cmd(
            [
                "docker",
                "exec",
                c_ot,
                "mysql",
                "-h",
                "127.0.0.1",
                "-uroot",
                "-pTempPass57#1",
                "-e",
                "SELECT 1;",
            ],
            check=False,
        )
        combined_ot = (remote_try.stdout + remote_try.stderr).lower()
        if "error 2003" not in combined_ot and "can't connect to mysql server" not in combined_ot:
            break
        time.sleep(1.0)
    assert remote_try is not None and remote_try.returncode != 0
    assert "expired" in (remote_try.stdout + remote_try.stderr).lower()
    expired = _mysql_query(
        c_ot,
        "SELECT password_expired FROM mysql.user WHERE user='root' AND host='%';",
        password="TempPass57#1",
    )
    assert expired == "Y"


def test_g3_official_mysql57_inplace_replacement_and_sigkill_recovery(
    mysql57_image: str, docker_cleanup: DockerCleanup
) -> None:
    net = docker_cleanup.track_network(docker_cleanup.unique("m57upgnet"))
    vol = docker_cleanup.track_volume(docker_cleanup.unique("m57upgvol"))
    c_off = docker_cleanup.track_container(docker_cleanup.unique("m57off"))
    c_els = docker_cleanup.track_container(docker_cleanup.unique("m57els"))
    run_cmd(["docker", "network", "create", net])
    run_cmd(["docker", "volume", "create", vol])

    official_ref = "docker.io/library/mysql:5.7.44"
    run_cmd(["docker", "pull", official_ref], timeout=300)
    run_cmd(
        [
            "docker",
            "run",
            "-d",
            "--name",
            c_off,
            "--network",
            net,
            "-v",
            f"{vol}:/var/lib/mysql",
            "-e",
            "MYSQL_ROOT_PASSWORD=UpgradeSecret#57",
            "-e",
            "MYSQL_DATABASE=legacy_app",
            "-e",
            "MYSQL_USER=legacy_user",
            "-e",
            "MYSQL_PASSWORD=LegacyUser#57",
            official_ref,
        ]
    )
    _wait_mysql_ready(c_off, "UpgradeSecret#57")

    seed_sql = """
CREATE TABLE orders (
  id INT AUTO_INCREMENT PRIMARY KEY,
  title VARCHAR(120) NOT NULL,
  amount DECIMAL(10,2) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE audit_log (
  id INT AUTO_INCREMENT PRIMARY KEY,
  order_id INT NOT NULL,
  note VARCHAR(64) NOT NULL
) ENGINE=MyISAM DEFAULT CHARSET=utf8mb4;

DELIMITER //
CREATE TRIGGER trg_orders_after_insert AFTER INSERT ON orders
FOR EACH ROW
BEGIN
  INSERT INTO audit_log(order_id, note) VALUES (NEW.id, CONCAT('created:', NEW.title));
END//
CREATE PROCEDURE sp_add_order(IN p_title VARCHAR(120), IN p_amount DECIMAL(10,2))
BEGIN
  INSERT INTO orders(title, amount) VALUES (p_title, p_amount);
END//
DELIMITER ;

CREATE VIEW v_order_summary AS
SELECT COUNT(*) AS cnt, SUM(amount) AS total_amount FROM orders;

CALL sp_add_order('Official-5.7-Order-A', 199.50);
CALL sp_add_order('Legacy-Order-B', 800.25);
"""
    run_cmd(
        ["docker", "exec", "-i", c_off, "mysql", "-uroot", "-pUpgradeSecret#57", "legacy_app"],
        input_text=seed_sql,
    )
    cs_orders_before = _mysql_query(c_off, "CHECKSUM TABLE legacy_app.orders;", password="UpgradeSecret#57")
    cs_audit_before = _mysql_query(c_off, "CHECKSUM TABLE legacy_app.audit_log;", password="UpgradeSecret#57")

    run_cmd(["docker", "stop", "-t", "30", c_off])
    run_cmd(["docker", "rm", c_off])

    # Mount the EXACT same official 5.7.44 volume into OpenELS mysql-compat:5.7
    run_cmd(
        [
            "docker",
            "run",
            "-d",
            "--name",
            c_els,
            "--network",
            net,
            "-v",
            f"{vol}:/var/lib/mysql",
            mysql57_image,
        ]
    )
    _wait_mysql_ready(c_els, "UpgradeSecret#57")
    els_ver = _mysql_query(c_els, "SELECT VERSION();", password="UpgradeSecret#57")
    assert els_ver.startswith("5.7.44-60")

    assert _mysql_query(c_els, "CHECKSUM TABLE legacy_app.orders;", password="UpgradeSecret#57") == cs_orders_before
    assert _mysql_query(c_els, "CHECKSUM TABLE legacy_app.audit_log;", password="UpgradeSecret#57") == cs_audit_before

    # Existing non-root account + stored procedure + trigger + view remain functional
    run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--network",
            net,
            "--entrypoint",
            "mysql",
            mysql57_image,
            "-h",
            c_els,
            "-ulegacy_user",
            "-pLegacyUser#57",
            "legacy_app",
            "-e",
            "CALL sp_add_order('OpenELS-5.7-Order-C', 500.25);",
        ]
    )
    assert _mysql_query(c_els, "SELECT cnt, total_amount FROM legacy_app.v_order_summary;", password="UpgradeSecret#57") == "3\t1500.00"
    assert _mysql_query(c_els, "SELECT COUNT(*) FROM legacy_app.audit_log;", password="UpgradeSecret#57") == "3"

    # Simulate abrupt crash (SIGKILL) and verify InnoDB crash recovery
    run_cmd(["docker", "kill", "-s", "KILL", c_els])
    run_cmd(["docker", "start", c_els])
    _wait_mysql_ready(c_els, "UpgradeSecret#57")
    assert _mysql_query(c_els, "SELECT cnt, total_amount FROM legacy_app.v_order_summary;", password="UpgradeSecret#57") == "3\t1500.00"


def test_g3_reverse_mysql80_datadir_guard_blocks_unconditionally(
    mysql57_image: str, docker_cleanup: DockerCleanup, tmp_path: Path
) -> None:
    fake80 = tmp_path / "mysql80_datadir"
    (fake80 / "mysql").mkdir(parents=True)
    ibd = fake80 / "mysql.ibd"
    ibd_bytes = b"SIMULATED_MYSQL_80_TRANSACTIONAL_DATA_DICTIONARY"
    ibd.write_bytes(ibd_bytes)
    before_sha = hashlib.sha256(ibd_bytes).hexdigest()

    c_guard = docker_cleanup.track_container(docker_cleanup.unique("m57guard80"))
    res = run_cmd(
        [
            "docker",
            "run",
            "--name",
            c_guard,
            "-v",
            f"{fake80}:/var/lib/mysql",
            mysql57_image,
        ],
        check=False,
    )
    assert res.returncode != 0
    combined = res.stdout + res.stderr
    assert "MySQL 8.0+ data directory" in combined
    assert "mysql-compat:8.0" in combined
    assert hashlib.sha256(ibd.read_bytes()).hexdigest() == before_sha


def test_g3_foreign_uid_datadir_guard(
    mysql57_image: str, docker_cleanup: DockerCleanup
) -> None:
    vol = docker_cleanup.track_volume(docker_cleanup.unique("m57uid27"))
    run_cmd(["docker", "volume", "create", vol])
    # Simulate an existing MySQL 5.7 volume owned by Oracle RPM UID 27
    run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--entrypoint",
            "/bin/sh",
            "-v",
            f"{vol}:/var/lib/mysql",
            mysql57_image,
            "-c",
            "mkdir -p /var/lib/mysql/mysql && touch /var/lib/mysql/mysql/user.frm && chown -R 27:27 /var/lib/mysql",
        ]
    )
    c_uid = docker_cleanup.track_container(docker_cleanup.unique("m57uidguard"))
    res = run_cmd(
        ["docker", "run", "--name", c_uid, "-v", f"{vol}:/var/lib/mysql", mysql57_image],
        check=False,
    )
    assert res.returncode != 0
    assert "Refusing blind recursive chown" in (res.stdout + res.stderr)


def test_g5_trivy_zero_fixable_critical_high_when_enforced(mysql57_image: str) -> None:
    if os.environ.get("OPENELS_REQUIRE_SUPPLYCHAIN") != "1":
        pytest.skip("Set OPENELS_REQUIRE_SUPPLYCHAIN=1 to enforce Trivy OS CVE gate")
    run_cmd(
        [
            "trivy",
            "image",
            "--ignore-unfixed",
            "--severity",
            "CRITICAL,HIGH",
            "--exit-code",
            "1",
            mysql57_image,
        ],
        timeout=300,
    )

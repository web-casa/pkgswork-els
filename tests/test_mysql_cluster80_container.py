from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time
from pathlib import Path

import pytest

from tests.conftest import DockerCleanup, run_cmd

pytestmark = pytest.mark.container


def _wait_pxc_synced(container: str, password: str, expected_size: int, timeout: int = 180) -> None:
    deadline = time.monotonic() + timeout
    last_err = ""
    while time.monotonic() < deadline:
        p = subprocess.run(
            [
                "docker",
                "exec",
                "-e",
                f"MYSQL_PWD={password}",
                container,
                "mysql",
                "-uroot",
                "-N",
                "-B",
                "-e",
                (
                    "SELECT VARIABLE_VALUE FROM performance_schema.global_status "
                    "WHERE VARIABLE_NAME IN ('wsrep_cluster_size','wsrep_local_state_comment','wsrep_ready') "
                    "ORDER BY VARIABLE_NAME"
                ),
            ],
            capture_output=True,
            text=True,
        )
        if p.returncode == 0:
            lines = [ln.strip() for ln in p.stdout.splitlines() if ln.strip()]
            if len(lines) == 3:
                size_str, state, ready = lines
                if size_str == str(expected_size) and state == "Synced" and ready == "ON":
                    return
                last_err = f"size={size_str} state={state} ready={ready}"
            else:
                last_err = f"unexpected wsrep status rows ({len(lines)}): {lines!r}"
        else:
            last_err = (p.stdout + p.stderr).strip()

        st = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Running}}", container],
            capture_output=True,
            text=True,
        )
        if st.stdout.strip() != "true":
            logs = subprocess.run(["docker", "logs", "--tail", "120", container], capture_output=True, text=True)
            raise AssertionError(
                f"PXC container {container} exited early!\nLogs:\n{logs.stdout}\n{logs.stderr}"
            )
        time.sleep(2.0)

    logs = subprocess.run(["docker", "logs", "--tail", "120", container], capture_output=True, text=True)
    raise AssertionError(
        f"Timed out waiting for {container} (expected size={expected_size}): {last_err}\n"
        f"Logs:\n{logs.stdout}\n{logs.stderr}"
    )


def _mysql_query(container: str, sql: str, user: str = "root", password: str = "GateRootPass#2026", db: str | None = None) -> str:
    cmd = ["docker", "exec", "-e", f"MYSQL_PWD={password}", container, "mysql", "-N", "-B", f"-u{user}"]
    if db:
        cmd.append(db)
    cmd.extend(["-e", sql])
    return run_cmd(cmd).stdout.strip()


def test_g1_image_cleanliness_abi_sst_layout_and_licenses(mysql_cluster80_image: str) -> None:
    check_script = """
    set -eu
    test "$(id -u mysql)" = "999"
    test "$(id -g mysql)" = "999"
    test -x /usr/sbin/mysqld
    test -x /usr/bin/mysql
    test -x /usr/bin/mysqldump
    test -x /usr/bin/mysqladmin
    test -x /usr/bin/garbd
    test -f /usr/lib64/mysql/libgalera_smm.so
    test -x /usr/bin/wsrep_sst_xtrabackup-v2
    test -x /usr/bin/pxc_extra/pxb-8.0/bin/xtrabackup
    test -x /usr/bin/pxc_extra/pxb-8.0/bin/xbstream
    test -x /usr/bin/pxc_extra/pxb-8.0/bin/xbcrypt
    test -d /usr/bin/pxc_extra/pxb-8.0/lib/plugin
    test -x /usr/bin/socat
    test -f /usr/share/doc/openels/LICENSE.GPLv2
    test -f /usr/share/doc/openels/LICENSE.galera
    test -f /usr/share/doc/openels/LICENSE.asio
    test -f /usr/share/doc/openels/LICENSE-APACHE-2.0
    test -f /usr/share/doc/openels/PERCONA-NOTICE
    test -f /usr/share/doc/openels/SOURCE-OFFER.txt
    grep -q "3-Year Written Offer" /usr/share/doc/openels/SOURCE-OFFER.txt
    grep -q "GPL-2.0-only" /usr/share/doc/openels/SOURCE-OFFER.txt
    grep -q "NOT affiliated" /usr/share/doc/openels/PERCONA-NOTICE
    getconf GNU_LIBC_VERSION | grep -Eq '^glibc 2\\.34$'
    rpm -q --qf '%{VERSION}\\n' openssl-libs | grep -Eq '^3\\.5\\.'
    for bin in /usr/sbin/mysqld /usr/bin/mysql /usr/bin/garbd /usr/lib64/mysql/libgalera_smm.so /usr/bin/pxc_extra/pxb-8.0/bin/xtrabackup /usr/bin/pxc_extra/pxb-8.0/bin/xbstream /usr/lib64/mysql/plugin/*.so; do
      ! ldd "$bin" 2>&1 | grep -q 'not found'
    done
    ldd /usr/sbin/mysqld | grep -q 'libssl.so.3'
    ldd /usr/lib64/mysql/libgalera_smm.so | grep -q 'libssl.so.3'
    ldd /usr/bin/pxc_extra/pxb-8.0/bin/xtrabackup | grep -q 'libssl.so.3'
    setpriv --reuid=999 --regid=999 --init-groups my_print_defaults mysqld | grep -Fxq -- '--wsrep_provider=/usr/lib64/mysql/libgalera_smm.so'
    mysqld --version
    garbd --version 2>&1
    /usr/bin/pxc_extra/pxb-8.0/bin/xtrabackup --version 2>&1
    """
    res = run_cmd(
        ["docker", "run", "--rm", "--entrypoint", "/bin/bash", mysql_cluster80_image, "-c", check_script]
    )
    assert "8.0.46-38" in res.stdout
    assert "4.27" in res.stdout
    assert "8.0.35-36" in res.stdout


def test_g2_3node_tls_galera_sst_multimaster_and_sigkill_ist_recovery(
    mysql_cluster80_image: str, docker_cleanup: DockerCleanup
) -> None:
    net = docker_cleanup.track_network(docker_cleanup.unique("pxcnet"))
    vol1 = docker_cleanup.track_volume(docker_cleanup.unique("pxcv1"))
    vol2 = docker_cleanup.track_volume(docker_cleanup.unique("pxcv2"))
    vol3 = docker_cleanup.track_volume(docker_cleanup.unique("pxcv3"))
    c1 = docker_cleanup.track_container(docker_cleanup.unique("pxc-n1"))
    c2 = docker_cleanup.track_container(docker_cleanup.unique("pxc-n2"))
    c3 = docker_cleanup.track_container(docker_cleanup.unique("pxc-n3"))
    root_pw = "GateRootPass#2026"
    app_pw = "AppUserPass#2026"

    run_cmd(["docker", "network", "create", net])
    for v in (vol1, vol2, vol3):
        run_cmd(["docker", "volume", "create", v])

    with tempfile.TemporaryDirectory(prefix="openels-pxc80-") as tmp:
        tmp_path = Path(tmp)
        ssl_dir = tmp_path / "ssl"
        init_dir = tmp_path / "initdb"
        ssl_dir.mkdir(mode=0o755)
        init_dir.mkdir(mode=0o755)
        os.chmod(ssl_dir, 0o755)
        os.chmod(init_dir, 0o755)

        # Generate shared cluster TLS CA + server cert/key using openssl inside image (zero host deps)
        cert_script = """
        set -eu
        openssl genrsa -out /ssl/ca-key.pem 2048 2>/dev/null
        openssl req -new -x509 -nodes -days 30 -key /ssl/ca-key.pem \
          -subj "/CN=OpenELS-PXC-QA-CA" -out /ssl/ca.pem 2>/dev/null
        openssl req -newkey rsa:2048 -nodes -keyout /ssl/server-key.pem \
          -subj "/CN=pxc-cluster" -out /ssl/server-req.pem 2>/dev/null
        openssl x509 -req -in /ssl/server-req.pem -days 30 \
          -CA /ssl/ca.pem -CAkey /ssl/ca-key.pem -set_serial 01 \
          -out /ssl/server-cert.pem 2>/dev/null
        chmod 644 /ssl/ca.pem /ssl/server-cert.pem /ssl/server-key.pem
        """
        run_cmd(
            [
                "docker",
                "run",
                "--rm",
                "--entrypoint",
                "/bin/bash",
                "-v",
                f"{ssl_dir}:/ssl",
                mysql_cluster80_image,
                "-c",
                cert_script,
            ]
        )

        (init_dir / "01-seed.sql").write_text(
            """
            CREATE TABLE orders (
              id BIGINT AUTO_INCREMENT PRIMARY KEY,
              node_src VARCHAR(32) NOT NULL,
              payload JSON NOT NULL,
              blob_data VARBINARY(64) NOT NULL,
              created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            ) ENGINE=InnoDB;

            CREATE TABLE order_audit (
              id BIGINT AUTO_INCREMENT PRIMARY KEY,
              order_id BIGINT NOT NULL,
              note VARCHAR(64) NOT NULL
            ) ENGINE=InnoDB;

            DELIMITER //
            CREATE TRIGGER trg_orders_after_insert
            AFTER INSERT ON orders
            FOR EACH ROW
            BEGIN
              INSERT INTO order_audit(order_id, note) VALUES (NEW.id, CONCAT('from:', NEW.node_src));
            END //
            CREATE PROCEDURE seed_orders(IN src VARCHAR(32), IN cnt INT)
            BEGIN
              DECLARE i INT DEFAULT 1;
              WHILE i <= cnt DO
                INSERT INTO orders(node_src, payload, blob_data)
                VALUES (src, JSON_OBJECT('seq', i, 'src', src), UNHEX(MD5(CONCAT(src, '-', i))));
                SET i = i + 1;
              END WHILE;
            END //
            DELIMITER ;
            """,
            encoding="utf-8",
        )

        # 1. Bootstrap Node 1 with TLS ON + initdb.d
        run_cmd(
            [
                "docker",
                "run",
                "-d",
                "--name",
                c1,
                "--hostname",
                c1,
                "--network",
                net,
                "-e",
                "CLUSTER_NAME=openels-qa-cluster",
                "-e",
                "PXC_ENCRYPT_CLUSTER_TRAFFIC=ON",
                "-e",
                f"MYSQL_ROOT_PASSWORD={root_pw}",
                "-e",
                "MYSQL_DATABASE=shop",
                "-e",
                "MYSQL_USER=app",
                "-e",
                f"MYSQL_PASSWORD={app_pw}",
                "-v",
                f"{vol1}:/var/lib/mysql",
                "-v",
                f"{ssl_dir}:/etc/mysql/ssl:ro",
                "-v",
                f"{init_dir}:/docker-entrypoint-initdb.d:ro",
                mysql_cluster80_image,
            ]
        )
        _wait_pxc_synced(c1, root_pw, expected_size=1)

        meta = _mysql_query(
            c1,
            "SELECT CONCAT(@@version,'|',@@pxc_encrypt_cluster_traffic,'|',@@tls_version);",
            password=root_pw,
        )
        assert meta.startswith("8.0.46-38|1|TLSv1.2,TLSv1.3"), meta

        _mysql_query(c1, "CALL shop.seed_orders('node1', 150);", password=root_pw)
        assert _mysql_query(c1, "SELECT COUNT(*) FROM shop.orders;", password=root_pw) == "150"
        assert _mysql_query(c1, "SELECT COUNT(*) FROM shop.order_audit;", password=root_pw) == "150"

        # 2. Join Node 2 via XtraBackup-v2 TLS SST
        run_cmd(
            [
                "docker",
                "run",
                "-d",
                "--name",
                c2,
                "--hostname",
                c2,
                "--network",
                net,
                "-e",
                "CLUSTER_NAME=openels-qa-cluster",
                "-e",
                f"CLUSTER_JOIN={c1}",
                "-e",
                "PXC_ENCRYPT_CLUSTER_TRAFFIC=ON",
                "-v",
                f"{vol2}:/var/lib/mysql",
                "-v",
                f"{ssl_dir}:/etc/mysql/ssl:ro",
                mysql_cluster80_image,
            ]
        )
        _wait_pxc_synced(c2, root_pw, expected_size=2)
        _wait_pxc_synced(c1, root_pw, expected_size=2)

        # 3. Join Node 3 via XtraBackup-v2 TLS SST
        run_cmd(
            [
                "docker",
                "run",
                "-d",
                "--name",
                c3,
                "--hostname",
                c3,
                "--network",
                net,
                "-e",
                "CLUSTER_NAME=openels-qa-cluster",
                "-e",
                f"CLUSTER_JOIN={c1},{c2}",
                "-e",
                "PXC_ENCRYPT_CLUSTER_TRAFFIC=ON",
                "-v",
                f"{vol3}:/var/lib/mysql",
                "-v",
                f"{ssl_dir}:/etc/mysql/ssl:ro",
                mysql_cluster80_image,
            ]
        )
        _wait_pxc_synced(c3, root_pw, expected_size=3)
        _wait_pxc_synced(c1, root_pw, expected_size=3)
        _wait_pxc_synced(c2, root_pw, expected_size=3)

        # 4. Multi-master synchronous writes across all 3 nodes + byte-for-byte CHECKSUM TABLE
        _mysql_query(c2, "CALL shop.seed_orders('node2', 40);", password=root_pw)
        _mysql_query(c3, "CALL shop.seed_orders('node3', 40);", password=root_pw)

        cs1 = _mysql_query(c1, "CHECKSUM TABLE shop.orders, shop.order_audit;", password=root_pw)
        cs2 = _mysql_query(c2, "CHECKSUM TABLE shop.orders, shop.order_audit;", password=root_pw)
        cs3 = _mysql_query(c3, "CHECKSUM TABLE shop.orders, shop.order_audit;", password=root_pw)
        assert cs1 == cs2 == cs3, f"Checksum mismatch: n1={cs1} n2={cs2} n3={cs3}"
        assert _mysql_query(c3, "SELECT COUNT(*) FROM shop.orders;", user="app", password=app_pw) == "230"

        # 5. SIGKILL crash on Node 3 + live writes on Node 1 + automatic --wsrep-recover + IST rejoin
        run_cmd(["docker", "kill", "-s", "KILL", c3])
        _wait_pxc_synced(c1, root_pw, expected_size=2)
        _mysql_query(c1, "CALL shop.seed_orders('node1-outage', 20);", password=root_pw)

        run_cmd(["docker", "start", c3])
        _wait_pxc_synced(c3, root_pw, expected_size=3)
        _wait_pxc_synced(c1, root_pw, expected_size=3)

        c3_logs = run_cmd(["docker", "logs", c3]).stderr + run_cmd(["docker", "logs", c3]).stdout
        assert "Recovered WSREP position:" in c3_logs
        assert "IST received:" in c3_logs

        cs1_after = _mysql_query(c1, "CHECKSUM TABLE shop.orders, shop.order_audit;", password=root_pw)
        cs3_after = _mysql_query(c3, "CHECKSUM TABLE shop.orders, shop.order_audit;", password=root_pw)
        assert cs1_after == cs3_after
        assert _mysql_query(c3, "SELECT COUNT(*) FROM shop.orders;", password=root_pw) == "250"


def test_g3_safety_guards(mysql_cluster80_image: str) -> None:
    # 1. Missing bootstrap password must fail closed
    p_empty = subprocess.run(
        ["docker", "run", "--rm", mysql_cluster80_image],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert p_empty.returncode != 0
    assert "MYSQL_ROOT_PASSWORD" in (p_empty.stdout + p_empty.stderr)

    # 2. Foreign-owned populated datadir refuses blind recursive chown
    with tempfile.TemporaryDirectory(prefix="openels-pxc-guard-") as tmp:
        foreign_dir = Path(tmp) / "foreign"
        (foreign_dir / "mysql").mkdir(parents=True)
        p_foreign = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "-e",
                "MYSQL_ALLOW_EMPTY_PASSWORD=1",
                "-v",
                f"{foreign_dir}:/var/lib/mysql",
                mysql_cluster80_image,
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert p_foreign.returncode != 0
        out_foreign = p_foreign.stdout + p_foreign.stderr
        assert "Refusing blind recursive chown" in out_foreign or "legacy MySQL <= 5.7" in out_foreign

        # 3. Legacy MySQL <= 5.7 datadir (running as UID 999) refuses silent irreversible upgrade
        p_legacy = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "--user",
                "999:999",
                "-e",
                "MYSQL_ALLOW_EMPTY_PASSWORD=1",
                "-v",
                f"{foreign_dir}:/var/lib/mysql",
                mysql_cluster80_image,
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert p_legacy.returncode != 0
        assert "legacy MySQL <= 5.7" in (p_legacy.stdout + p_legacy.stderr)


def test_g4_supplychain_trivy_and_syft(mysql_cluster80_image: str) -> None:
    trivy_res = run_cmd(
        [
            "trivy",
            "image",
            "--ignore-unfixed",
            "--severity",
            "CRITICAL,HIGH",
            "--exit-code",
            "1",
            mysql_cluster80_image,
        ],
        timeout=300,
    )
    assert trivy_res.returncode == 0
    syft_res = run_cmd(["syft", f"docker:{mysql_cluster80_image}", "-o", "spdx-json"], timeout=300)
    spdx = json.loads(syft_res.stdout)
    assert spdx.get("spdxVersion") == "SPDX-2.3"

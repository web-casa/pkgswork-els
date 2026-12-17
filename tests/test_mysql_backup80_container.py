from __future__ import annotations

import os
import subprocess
import time

import pytest

from tests.conftest import DockerCleanup, run_cmd

pytestmark = pytest.mark.container

DEFAULT_MYSQL80_QA_IMAGE = (
    "ghcr.io/web-casa/mysql-compat@sha256:341ab4a28fec5a9243f83d80a65c19cbb121115466e03b0d8ce90b07b092edcc"
)


def _wait_mysql_ready(container: str, password: str, timeout: int = 90) -> None:
    deadline = time.monotonic() + timeout
    last_err = ""
    while time.monotonic() < deadline:
        p = subprocess.run(
            ["docker", "exec", container, "mysqladmin", "ping", "-uroot", f"-p{password}"],
            capture_output=True,
            text=True,
        )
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
                f"MySQL container {container} exited early!\nLogs:\n{logs.stdout}\n{logs.stderr}"
            )
        time.sleep(1.5)
    logs = subprocess.run(["docker", "logs", container], capture_output=True, text=True)
    raise AssertionError(
        f"Timed out waiting for MySQL 8.0 in {container}: {last_err}\nLogs:\n{logs.stdout}\n{logs.stderr}"
    )


def _mysql_query(container: str, sql: str, user: str = "root", password: str = "rootpass", db: str | None = None) -> str:
    cmd = ["docker", "exec", container, "mysql", "-N", "-B", f"-u{user}", f"-p{password}"]
    if db:
        cmd.append(db)
    cmd.extend(["-e", sql])
    return run_cmd(cmd).stdout.strip()


def test_g1_image_cleanliness_abi_and_licenses(mysql_backup80_image: str) -> None:
    check_script = """
    set -eu
    test "$(id -u)" = "999"
    test "$(id -g)" = "999"
    test "$(id -u mysql)" = "999"
    test "$(id -g mysql)" = "999"
    test "$(stat -c '%a %u %g' /backup)" = "775 999 0"
    test -x /usr/bin/xtrabackup
    test -x /usr/bin/xbcloud
    test -x /usr/bin/xbcloud_osenv
    test -x /usr/bin/xbstream
    test -x /usr/bin/xbcrypt
    test ! -e /usr/lib/private/libprotobuf.so.3.19.4
    test -f /usr/share/doc/openels/LICENSE.GPLv2
    test -f /usr/share/doc/openels/LICENSE-APACHE-2.0
    test -f /usr/share/doc/openels/PERCONA-NOTICE
    test -f /usr/share/doc/openels/SOURCE-OFFER.txt
    grep -q "3-Year Written Offer" /usr/share/doc/openels/SOURCE-OFFER.txt
    grep -q "GPL-2.0-only" /usr/share/doc/openels/SOURCE-OFFER.txt
    grep -q "NOT affiliated" /usr/share/doc/openels/PERCONA-NOTICE
    getconf GNU_LIBC_VERSION | grep -Eq '^glibc 2\\.34$'
    rpm -q --qf '%{VERSION}\\n' openssl-libs | grep -Eq '^3\\.5\\.'
    for bin in /usr/bin/xtrabackup /usr/bin/xbcloud /usr/bin/xbstream /usr/bin/xbcrypt /usr/lib64/xtrabackup/plugin/*.so; do
      ! ldd "$bin" 2>&1 | grep -q 'not found'
    done
    ldd /usr/bin/xtrabackup | grep -q 'libssl.so.3'
    ldd /usr/bin/xtrabackup | grep -q 'libzstd.so.1'
    ldd /usr/bin/xtrabackup | grep -q 'liblz4.so.1'
    ldd /usr/bin/xbcloud | grep -q 'libcurl.so.4'
    xtrabackup --version 2>&1
    xbcloud --version 2>&1
    """
    res = run_cmd(
        ["docker", "run", "--rm", "--entrypoint", "/bin/bash", mysql_backup80_image, "-c", check_script]
    )
    assert "8.0.35-36" in res.stdout


def test_g2_e2e_hot_backup_stream_zstd_prepare_copyback_against_mysql80(
    mysql_backup80_image: str, docker_cleanup: DockerCleanup
) -> None:
    mysql_img = os.environ.get("OPENELS_MYSQL80_IMAGE") or DEFAULT_MYSQL80_QA_IMAGE
    net = docker_cleanup.track_network(docker_cleanup.unique("pxbnet"))
    vol_data = docker_cleanup.track_volume(docker_cleanup.unique("pxbdata"))
    vol_sock = docker_cleanup.track_volume(docker_cleanup.unique("pxbsock"))
    vol_bak = docker_cleanup.track_volume(docker_cleanup.unique("pxbbak"))
    c_mysql = docker_cleanup.track_container(docker_cleanup.unique("pxbmysql"))

    run_cmd(["docker", "network", "create", net])
    run_cmd(["docker", "volume", "create", vol_data])
    run_cmd(["docker", "volume", "create", vol_sock])
    run_cmd(["docker", "volume", "create", vol_bak])

    run_cmd(
        [
            "docker",
            "run",
            "-d",
            "--name",
            c_mysql,
            "--network",
            net,
            "-e",
            "MYSQL_ROOT_PASSWORD=rootpass",
            "-e",
            "MYSQL_DATABASE=appdb",
            "-e",
            "MYSQL_USER=app_user",
            "-e",
            "MYSQL_PASSWORD=apppass",
            "-v",
            f"{vol_data}:/var/lib/mysql",
            "-v",
            f"{vol_sock}:/var/run/mysqld",
            mysql_img,
        ]
    )
    _wait_mysql_ready(c_mysql, "rootpass")

    server_ver = _mysql_query(c_mysql, "SELECT VERSION();")
    assert server_ver.startswith("8.0."), f"Unexpected MySQL version: {server_ver!r}"

    seed_sql = """
CREATE TABLE orders (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  customer VARCHAR(120) NOT NULL,
  payload JSON NOT NULL,
  amount_cents INT NOT NULL,
  amount_usd DECIMAL(10,2) GENERATED ALWAYS AS (amount_cents / 100.0) STORED,
  raw_blob VARBINARY(256) NOT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  KEY idx_customer (customer)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE order_audit (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  order_id BIGINT NOT NULL,
  event VARCHAR(32) NOT NULL,
  CONSTRAINT fk_order FOREIGN KEY (order_id) REFERENCES orders(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

DELIMITER //
CREATE TRIGGER trg_orders_after_insert
AFTER INSERT ON orders
FOR EACH ROW
BEGIN
  INSERT INTO order_audit (order_id, event) VALUES (NEW.id, 'CREATED');
END//
CREATE PROCEDURE sp_seed_orders(IN n INT)
BEGIN
  DECLARE i INT DEFAULT 1;
  WHILE i <= n DO
    INSERT INTO orders (customer, payload, amount_cents, raw_blob)
    VALUES (
      CONCAT('cust-', LPAD(i, 4, '0')),
      JSON_OBJECT('idx', i, 'tag', 'openels-pxb80', 'nested', JSON_ARRAY(i, i * 2)),
      i * 137,
      UNHEX(SHA2(CONCAT('blob-', i), 256))
    );
    SET i = i + 1;
  END WHILE;
END//
DELIMITER ;

CALL sp_seed_orders(250);
"""
    run_cmd(
        ["docker", "exec", "-i", c_mysql, "mysql", "-uroot", "-prootpass", "appdb"],
        input_text=seed_sql,
    )

    before_checksum = _mysql_query(c_mysql, "CHECKSUM TABLE orders, order_audit;", db="appdb")
    before_counts = _mysql_query(
        c_mysql,
        "SELECT COUNT(*), SUM(amount_cents) FROM orders; SELECT COUNT(*) FROM order_audit;",
        db="appdb",
    )

    # 1. Native hot backup WITHOUT --no-server-version-check against MySQL 8.0.46
    run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--network",
            net,
            "-v",
            f"{vol_data}:/var/lib/mysql:ro",
            "-v",
            f"{vol_sock}:/var/run/mysqld:ro",
            "-v",
            f"{vol_bak}:/backup",
            mysql_backup80_image,
            "--backup",
            f"--host={c_mysql}",
            "--user=root",
            "--password=rootpass",
            "--target-dir=/backup/native",
        ]
    )

    # 2. Streaming + zstd compression -> xbstream extract -> decompress -> prepare
    stream_script = f"""
    set -euo pipefail
    xtrabackup --backup --host={c_mysql} --user=root --password=rootpass \
      --stream=xbstream --compress=zstd --target-dir=/backup/tmp-stream > /backup/full.xbstream
    test -s /backup/full.xbstream
    mkdir -p /backup/restored
    xbstream -x -C /backup/restored < /backup/full.xbstream
    xtrabackup --decompress --remove-original --target-dir=/backup/restored
    xtrabackup --prepare --target-dir=/backup/restored
    """
    run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--network",
            net,
            "--entrypoint",
            "/bin/bash",
            "-v",
            f"{vol_data}:/var/lib/mysql:ro",
            "-v",
            f"{vol_sock}:/var/run/mysqld:ro",
            "-v",
            f"{vol_bak}:/backup",
            mysql_backup80_image,
            "-c",
            stream_script,
        ]
    )

    # 3. Disaster recovery: stop MySQL, wipe datadir, copy-back strictly as UID 999 (zero root chown)
    run_cmd(["docker", "stop", c_mysql])
    run_cmd(["docker", "rm", c_mysql])

    copyback_script = """
    set -euo pipefail
    test "$(id -u)" = "999"
    find /var/lib/mysql -mindepth 1 -delete
    xtrabackup --copy-back --target-dir=/backup/restored --datadir=/var/lib/mysql
    """
    run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--entrypoint",
            "/bin/bash",
            "-v",
            f"{vol_data}:/var/lib/mysql",
            "-v",
            f"{vol_bak}:/backup:ro",
            mysql_backup80_image,
            "-c",
            copyback_script,
        ]
    )

    # 4. Restart mysql-compat:8.0 on restored volume and verify 100% checksum & write integrity
    run_cmd(
        [
            "docker",
            "run",
            "-d",
            "--name",
            c_mysql,
            "--network",
            net,
            "-v",
            f"{vol_data}:/var/lib/mysql",
            "-v",
            f"{vol_sock}:/var/run/mysqld",
            mysql_img,
        ]
    )
    _wait_mysql_ready(c_mysql, "rootpass")

    after_checksum = _mysql_query(c_mysql, "CHECKSUM TABLE orders, order_audit;", db="appdb")
    after_counts = _mysql_query(
        c_mysql,
        "SELECT COUNT(*), SUM(amount_cents) FROM orders; SELECT COUNT(*) FROM order_audit;",
        db="appdb",
    )
    assert after_checksum == before_checksum, (
        f"Restored table checksums differ!\nbefore={before_checksum!r}\nafter={after_checksum!r}"
    )
    assert after_counts == before_counts

    # Verify app_user login, triggers, and post-restore InnoDB write
    post_write = _mysql_query(
        c_mysql,
        (
            "INSERT INTO orders (customer, payload, amount_cents, raw_blob) "
            "VALUES ('post-restore', JSON_OBJECT('ok', true), 4200, UNHEX(SHA2('post', 256))); "
            "SELECT COUNT(*) FROM orders; SELECT COUNT(*) FROM order_audit;"
        ),
        user="app_user",
        password="apppass",
        db="appdb",
    )
    assert post_write.splitlines() == ["251", "251"]


def test_g3_xbcrypt_roundtrip(mysql_backup80_image: str) -> None:
    script = """
    set -euo pipefail
    printf 'openels-pxb80-xbcrypt-roundtrip-check\\n' > /tmp/plain.txt
    xbcrypt --encrypt-algo=AES256 --encrypt-key=0123456789abcdef0123456789abcdef \
      -i /tmp/plain.txt -o /tmp/enc.xbcrypt
    xbcrypt --decrypt --encrypt-algo=AES256 --encrypt-key=0123456789abcdef0123456789abcdef \
      -i /tmp/enc.xbcrypt -o /tmp/dec.txt
    test "$(sha256sum < /tmp/plain.txt)" = "$(sha256sum < /tmp/dec.txt)"
    echo XBCRYPT_OK
    """
    res = run_cmd(
        ["docker", "run", "--rm", "--entrypoint", "/bin/bash", mysql_backup80_image, "-c", script]
    )
    assert "XBCRYPT_OK" in res.stdout


def test_g4_supplychain_trivy_and_syft(mysql_backup80_image: str) -> None:
    if os.environ.get("OPENELS_REQUIRE_SUPPLYCHAIN") != "1":
        pytest.skip("Set OPENELS_REQUIRE_SUPPLYCHAIN=1 to enforce local Trivy + Syft gates")
    trivy_res = run_cmd(
        [
            "trivy",
            "image",
            "--ignore-unfixed",
            "--severity",
            "CRITICAL,HIGH",
            "--exit-code",
            "1",
            mysql_backup80_image,
        ]
    )
    assert trivy_res.returncode == 0
    syft_res = run_cmd(["syft", f"docker:{mysql_backup80_image}", "-o", "spdx-json"])
    assert '"SPDXID"' in syft_res.stdout

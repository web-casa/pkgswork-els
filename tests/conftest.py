from __future__ import annotations

import os
import subprocess
import uuid
from dataclasses import dataclass, field
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent


def run_cmd(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    check: bool = True,
    timeout: int = 600,
    input_text: str | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd else None,
            input=input_text,
            text=True,
            capture_output=True,
            timeout=timeout,
            env=merged_env,
        )
    except subprocess.TimeoutExpired as exc:
        out_tail = (exc.stdout or "")[-4000:] if isinstance(exc.stdout, str) else (exc.stdout or b"").decode("utf-8", errors="replace")[-4000:]
        err_tail = (exc.stderr or "")[-4000:] if isinstance(exc.stderr, str) else (exc.stderr or b"").decode("utf-8", errors="replace")[-4000:]
        raise AssertionError(
            f"Command timed out after {timeout}s: {' '.join(cmd)}\n"
            f"--- STDOUT (tail) ---\n{out_tail}\n"
            f"--- STDERR (tail) ---\n{err_tail}"
        ) from exc
    if check and proc.returncode != 0:
        raise AssertionError(
            f"Command failed (rc={proc.returncode}): {' '.join(cmd)}\n"
            f"--- STDOUT ---\n{proc.stdout}\n"
            f"--- STDERR ---\n{proc.stderr}"
        )
    return proc


@dataclass
class DockerCleanup:
    containers: list[str] = field(default_factory=list)
    volumes: list[str] = field(default_factory=list)
    networks: list[str] = field(default_factory=list)
    images: list[str] = field(default_factory=list)

    def unique(self, prefix: str) -> str:
        return f"openels-test-{prefix}-{uuid.uuid4().hex[:8]}"

    def track_container(self, name: str) -> str:
        self.containers.append(name)
        return name

    def track_volume(self, name: str) -> str:
        self.volumes.append(name)
        return name

    def track_network(self, name: str) -> str:
        self.networks.append(name)
        return name

    def track_image(self, tag: str) -> str:
        self.images.append(tag)
        return tag

    def cleanup(self) -> None:
        for c in reversed(self.containers):
            subprocess.run(["docker", "rm", "-f", c], capture_output=True)
        for v in reversed(self.volumes):
            subprocess.run(["docker", "volume", "rm", "-f", v], capture_output=True)
        for n in reversed(self.networks):
            subprocess.run(["docker", "network", "rm", n], capture_output=True)
        for img in reversed(self.images):
            subprocess.run(["docker", "rmi", "-f", img], capture_output=True)


@pytest.fixture
def docker_cleanup() -> DockerCleanup:
    tracker = DockerCleanup()
    try:
        yield tracker
    finally:
        tracker.cleanup()


@pytest.fixture(scope="session")
def repo_root() -> Path:
    return REPO_ROOT


@pytest.fixture(scope="session")
def mysql80_image() -> str:
    override = os.environ.get("OPENELS_MYSQL80_IMAGE")
    if override:
        return override
    tag = "openels-test/mysql-compat:8.0"
    run_cmd(
        ["docker", "build", "-t", tag, "."],
        cwd=REPO_ROOT / "images" / "mysql" / "8.0",
        timeout=900,
    )
    return tag


@pytest.fixture(scope="session")
def mysql57_image() -> str:
    override = os.environ.get("OPENELS_MYSQL57_IMAGE")
    if override:
        return override
    tag = "openels-test/mysql-compat:5.7"
    run_cmd(
        ["docker", "build", "-f", "mysql/5.7/Dockerfile", "-t", tag, "."],
        cwd=REPO_ROOT / "images",
        timeout=3600,
    )
    return tag


@pytest.fixture(scope="session")
def php_image_resolver():
    """Return a cached resolver get_image(series, variant) honoring CI env overrides."""
    built: dict[tuple[str, str], str] = {}

    def _get(series: str, variant: str) -> str:
        key = (series, variant)
        if key in built:
            return built[key]
        # Primary env var convention: OPENELS_PHP_7_4_CLI_IMAGE, OPENELS_PHP_8_1_APACHE_IMAGE, etc.
        env_key = f"OPENELS_PHP_{series.replace('.', '_')}_{variant.upper()}_IMAGE"
        legacy_key = f"OPENELS_PHP{series.replace('.', '')}_{variant.upper()}_IMAGE"
        override = os.environ.get(env_key) or os.environ.get(legacy_key)
        if override:
            built[key] = override
            return override
        tag = f"openels-test/els-for-php:{series}-{variant}"
        run_cmd(
            ["docker", "build", "-f", f"{series}/{variant}/Dockerfile", "-t", tag, "."],
            cwd=REPO_ROOT / "images" / "runtime-php",
            timeout=1200,
        )
        built[key] = tag
        return tag

    return _get


@pytest.fixture(scope="session")
def nginx124_image() -> str:
    override = os.environ.get("OPENELS_NGINX124_IMAGE")
    if override:
        return override
    tag = "openels-test/nginx-compat:1.24"
    run_cmd(
        ["docker", "build", "-f", "nginx/1.24/Dockerfile", "-t", tag, "."],
        cwd=REPO_ROOT / "images",
        timeout=900,
    )
    return tag


@pytest.fixture(scope="session")
def redis70_image() -> str:
    override = os.environ.get("OPENELS_REDIS70_IMAGE")
    if override:
        return override
    tag = "openels-test/redis-compat:7.0"
    run_cmd(
        ["docker", "build", "-f", "redis/7.0/Dockerfile", "-t", tag, "."],
        cwd=REPO_ROOT / "images",
        timeout=900,
    )
    return tag


@pytest.fixture(scope="session")
def postgres12_image() -> str:
    override = os.environ.get("OPENELS_POSTGRES12_IMAGE")
    if override:
        return override
    tag = "openels-test/postgres-compat:12"
    run_cmd(
        ["docker", "build", "-f", "postgres/12/Dockerfile", "-t", tag, "."],
        cwd=REPO_ROOT / "images",
        timeout=900,
    )
    return tag


@pytest.fixture(scope="session")
def postgres13_image() -> str:
    override = os.environ.get("OPENELS_POSTGRES13_IMAGE")
    if override:
        return override
    tag = "openels-test/postgres-compat:13"
    run_cmd(
        ["docker", "build", "-f", "postgres/13/Dockerfile", "-t", tag, "."],
        cwd=REPO_ROOT / "images",
        timeout=900,
    )
    return tag


@pytest.fixture(scope="session")
def redis60_image() -> str:
    override = os.environ.get("OPENELS_REDIS60_IMAGE")
    if override:
        return override
    tag = "openels-test/redis-compat:6.0"
    run_cmd(
        ["docker", "build", "-f", "redis/6.0/Dockerfile", "-t", tag, "."],
        cwd=REPO_ROOT / "images",
        timeout=900,
    )
    return tag


@pytest.fixture(scope="session")
def redis62_image() -> str:
    override = os.environ.get("OPENELS_REDIS62_IMAGE")
    if override:
        return override
    tag = "openels-test/redis-compat:6.2"
    run_cmd(
        ["docker", "build", "-f", "redis/6.2/Dockerfile", "-t", tag, "."],
        cwd=REPO_ROOT / "images",
        timeout=900,
    )
    return tag


@pytest.fixture(scope="session")
def python39_standard_image() -> str:
    override = os.environ.get("OPENELS_PYTHON39_STANDARD_IMAGE")
    if override:
        return override
    tag = "openels-test/python-compat:3.9"
    run_cmd(
        ["docker", "build", "-f", "python/3.9/standard/Dockerfile", "-t", tag, "."],
        cwd=REPO_ROOT / "images",
        timeout=900,
    )
    return tag


@pytest.fixture(scope="session")
def python39_dev_image() -> str:
    override = os.environ.get("OPENELS_PYTHON39_DEV_IMAGE")
    if override:
        return override
    tag = "openels-test/python-compat:3.9-dev"
    run_cmd(
        ["docker", "build", "-f", "python/3.9/dev/Dockerfile", "-t", tag, "."],
        cwd=REPO_ROOT / "images",
        timeout=900,
    )
    return tag


@pytest.fixture(scope="session")
def ruby30_standard_image() -> str:
    override = os.environ.get("OPENELS_RUBY30_STANDARD_IMAGE")
    if override:
        return override
    tag = "openels-test/ruby-compat:3.0"
    run_cmd(
        ["docker", "build", "-f", "ruby/3.0/standard/Dockerfile", "-t", tag, "."],
        cwd=REPO_ROOT / "images",
        timeout=900,
    )
    return tag


@pytest.fixture(scope="session")
def ruby30_dev_image() -> str:
    override = os.environ.get("OPENELS_RUBY30_DEV_IMAGE")
    if override:
        return override
    tag = "openels-test/ruby-compat:3.0-dev"
    run_cmd(
        ["docker", "build", "-f", "ruby/3.0/dev/Dockerfile", "-t", tag, "."],
        cwd=REPO_ROOT / "images",
        timeout=900,
    )
    return tag


@pytest.fixture(scope="session")
def mysql_backup80_image() -> str:
    override = os.environ.get("OPENELS_MYSQL_BACKUP80_IMAGE")
    if override:
        return override
    tag = "openels-test/mysql-backup-compat:8.0"
    run_cmd(
        ["docker", "build", "-f", "mysql-backup/8.0/Dockerfile", "-t", tag, "."],
        cwd=REPO_ROOT / "images",
        timeout=3600,
    )
    return tag


@pytest.fixture(scope="session")
def mysql_cluster80_image() -> str:
    override = os.environ.get("OPENELS_MYSQL_CLUSTER80_IMAGE")
    if override:
        return override
    tag = "openels-test/mysql-cluster-compat:8.0"
    run_cmd(
        ["docker", "build", "-f", "mysql-cluster/8.0/Dockerfile", "-t", tag, "."],
        cwd=REPO_ROOT / "images",
        timeout=7200,
    )
    return tag

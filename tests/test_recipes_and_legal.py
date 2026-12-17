from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import stat
from pathlib import Path

import httpx
import pytest
import yaml
from pydantic import ValidationError

from openels.cli import build_parser
from openels.models import (
    RECIPE_ADAPTER,
    AlmalinuxLockedRpmRef,
    AlmalinuxSrpmRef,
    DebianSourceFileRef,
    MysqlBackupRecipe,
    MysqlClusterRecipe,
    MysqlRecipe,
    NginxRecipe,
    PostgresRecipe,
    PythonRecipe,
    RedisRecipe,
    RuntimePhpRecipe,
    SourceFileRef,
    is_almalinux_recipe,
    load_all_recipes,
    load_recipe,
    validate_repo_references,
)
from openels.render import render_all
from openels.rpm_utils import (
    RpmRepoPackage,
    compare_rpm_evr,
    decompress_bounded,
    evaluate_rpm_license,
    format_el_immutable_tag,
    format_el_variant_immutable_tag,
    parse_almalinux_oval_xml,
    rpmvercmp,
)
from openels.sbom_vex import (
    _CONTAINER_DPKG_INSPECT_SCRIPT,
    build_gpl_source_manifest,
    build_rpm_copyleft_source_manifest,
    generate_openvex,
    merge_custom_spdx,
    parse_dpkg_inspection_tsv,
    parse_rpm_inspection_tsv,
)
from openels.verify_source import (
    _assert_allowed_response_url,
    _parse_single_primary_gpg_fingerprint,
    _request_with_safe_redirects,
    _safe_dest_path,
    archive_almalinux_copyleft_srpms,
    parse_dsc_metadata,
    parse_dsc_sha256_checksums,
    parse_inrelease_sha256,
    parse_sources_index_checksums,
)
from openels.watch import (
    ALLOWED_UBUNTU_SECURITY_HOSTS,
    AlmalinuxWatchResult,
    BaseImageUpdate,
    BaseWatchReport,
    DebianWatchResult,
    FreexianEltsWatchResult,
    MysqlWatchResult,
    PerconaClusterWatchResult,
    PerconaXtrabackupWatchResult,
    RuntimePhpWatchResult,
    WatchReport,
    _dla_sort_key,
    _fetch_ubuntu_usn_oval_index,
    _get_with_retry,
    _parse_ubuntu_cve_release_status,
    _public_headers,
    apply_base_report,
    apply_watch_report,
    compare_deb_versions,
    format_debian_immutable_tag,
    format_freexian_elts_immutable_tag,
    format_mysql_immutable_tag,
    parse_debian_sources_stanza,
    parse_freexian_sources_stanza,
    parse_ubuntu_usn_oval_xml,
    watch_almalinux_recipe,
    watch_mysql_recipe,
)

ALLOWED_BASE_REPOS = {
    "docker.io/library/ubuntu",
    "docker.io/library/debian",
    "docker.io/library/almalinux",
}


def test_all_committed_recipes_validate(repo_root: Path) -> None:
    recipes = load_all_recipes(repo_root)
    assert len(recipes) >= 17
    types = {(r.product_type, r.series) for _, r in recipes}
    assert ("mysql", "5.7") in types
    assert ("mysql", "8.0") in types
    assert ("runtime-php", "5.6") in types
    assert ("runtime-php", "7.4") in types
    assert ("runtime-php", "8.0") in types
    assert ("runtime-php", "8.1") in types
    assert ("runtime-php", "8.2") in types
    assert ("nginx", "1.24") in types
    assert ("redis", "6.0") in types
    assert ("redis", "6.2") in types
    assert ("redis", "7.0") in types
    assert ("postgres", "12") in types
    assert ("postgres", "13") in types
    assert ("python", "3.9") in types

    for _, recipe in recipes:
        validate_repo_references(repo_root, recipe)
        assert recipe.base_image.repository in ALLOWED_BASE_REPOS
        if isinstance(recipe, RuntimePhpRecipe):
            assert set(recipe.variants) == {"cli", "fpm", "apache"}
        if isinstance(recipe, PythonRecipe):
            assert set(recipe.variants) == {"standard", "dev"}


def test_rendered_files_have_zero_drift(repo_root: Path) -> None:
    drifted = render_all(repo_root, check_only=True)
    assert drifted == [], f"Drifted files detected: {drifted}"


def test_rendered_php_dockerfiles_enforce_clause4_and_hardened_patching(repo_root: Path) -> None:
    for df in sorted((repo_root / "images" / "runtime-php").rglob("Dockerfile")):
        content = df.read_text(encoding="utf-8")
        # Must never expose overridable build ARGs that could drift from baked-in OCI labels
        for forbidden_arg in ("ARG UPSTREAM_COMMIT", "ARG DEBIAN_SNAPSHOT"):
            assert forbidden_arg not in content
        # Title/description must follow "OpenELS for PHP" ('Foo for PHP' allowlist)
        assert 'org.opencontainers.image.title="OpenELS for PHP ' in content
        assert not re.search(r'org\.opencontainers\.image\.title="PHP\b', content)
        assert "COPY --chmod=0755" in content
        assert "COPY --chmod=0644" in content
        # Any patch invocation must be non-interactive, zero-fuzz, and series-scoped
        if "patch -p1" in content:
            assert "patch -p1 --batch --forward --fuzz=0" in content
            assert "COPY --chmod=0644 common/patches/ " not in content
        # PEAR installer must be pinned by commit SHA + unconditional SHA-256 check OUTSIDE `if [ ! -f ... ]` (P1-1)
        assert re.search(
            r"https://raw\.githubusercontent\.com/pear/pearweb_phars/[0-9a-f]{40}/install-pear-nozlib\.phar",
            content,
        )
        assert re.search(
            r"fi;\s*\\\n\s*echo \"[0-9a-f]{64}  pear/install-pear-nozlib\.phar\" \| sha256sum -c -;",
            content,
        )
        assert '"pear_phar_sha256":"a71349da29f1a6e3f0792695b167e582375a93c70c0e9d35e7c4675697c5f039"' in content
        # Apache docroot must be 0755 (never world-writable 1777)
        if df.parent.name == "apache":
            assert "chmod 0755 /var/www/html" in content
            assert 'for dir in "$APACHE_LOCK_DIR" "$APACHE_RUN_DIR" "$APACHE_LOG_DIR" /var/www/html' not in content

    mysql_df = (repo_root / "images" / "mysql" / "8.0" / "Dockerfile").read_text(encoding="utf-8")
    assert "ARG APT_SNAPSHOT" not in mysql_df
    assert "ARG MYSQL_PKG_VERSION" not in mysql_df
    assert "COPY --chmod=0755 docker-entrypoint.sh" in mysql_df
    assert "COPY --chmod=0644 conf.d/99-openels-container.cnf" in mysql_df


def test_php_license_clause4_rejects_invalid_php_names_without_permission(repo_root: Path) -> None:
    raw = yaml.safe_load((repo_root / "recipes/runtime-php/8.1.yaml").read_text(encoding="utf-8"))
    # Explicit "*-for-php" pattern (e.g. els-for-php) is permitted by Clause 4's "Foo for PHP" clause
    assert RECIPE_ADAPTER.validate_python(raw).image_repo == "els-for-php"

    for forbidden_repo in ("php", "php-els", "php8", "myphp"):
        bad = copy.deepcopy(raw)
        bad["image_repo"] = forbidden_repo
        bad["licensing"]["php_group_written_permission_ref"] = None
        with pytest.raises(ValidationError, match="PHP License 3.01 Clause 4"):
            RECIPE_ADAPTER.validate_python(bad)

    bad_tag = copy.deepcopy(raw)
    bad_tag["tags"]["floating_template"] = "php-8.1-{variant}"
    with pytest.raises(ValidationError, match="PHP License 3.01 Clause 4"):
        RECIPE_ADAPTER.validate_python(bad_tag)


def test_php_license_clause4_requires_real_archived_permission_file(
    repo_root: Path, tmp_path: Path
) -> None:
    raw = yaml.safe_load((repo_root / "recipes/runtime-php/8.1.yaml").read_text(encoding="utf-8"))

    # Bare string bypass (e.g. "TODO" or fake path) must fail Pydantic schema validation
    bare_string = copy.deepcopy(raw)
    bare_string["image_repo"] = "php-els"
    bare_string["licensing"]["php_group_written_permission_ref"] = "docs/permissions/fake.txt"
    with pytest.raises(ValidationError):
        RECIPE_ADAPTER.validate_python(bare_string)

    # Structured evidence pointing to a non-existent file must fail repo reference validation
    missing_file = copy.deepcopy(raw)
    missing_file["image_repo"] = "php-els"
    missing_file["licensing"]["php_group_written_permission_ref"] = {
        "path": "docs/permissions/php-group-approval.txt",
        "sha256": "a" * 64,
        "granted_at": "2026-12-15",
    }
    parsed_missing = RECIPE_ADAPTER.validate_python(missing_file)
    with pytest.raises(FileNotFoundError, match="archived permission file missing"):
        validate_repo_references(tmp_path, parsed_missing)

    # Real archived file with wrong SHA256 must fail
    perm_dir = tmp_path / "docs" / "permissions"
    perm_dir.mkdir(parents=True)
    perm_file = perm_dir / "php-group-approval.txt"
    perm_bytes = b"Written permission from group@php.net granted 2026-12-15.\n"
    perm_file.write_bytes(perm_bytes)
    with pytest.raises(ValueError, match="SHA256 mismatch"):
        validate_repo_references(tmp_path, parsed_missing)

    # Real archived file with matching SHA256 passes
    valid_perm = copy.deepcopy(missing_file)
    valid_perm["licensing"]["php_group_written_permission_ref"]["sha256"] = hashlib.sha256(
        perm_bytes
    ).hexdigest()
    parsed_valid = RECIPE_ADAPTER.validate_python(valid_perm)
    validate_repo_references(tmp_path, parsed_valid)
    assert isinstance(parsed_valid, RuntimePhpRecipe)
    assert parsed_valid.image_repo == "php-els"


def test_series_injection_and_filename_mismatch_rejected(repo_root: Path, tmp_path: Path) -> None:
    raw = yaml.safe_load((repo_root / "recipes/mysql/8.0.yaml").read_text(encoding="utf-8"))
    bad_series = copy.deepcopy(raw)
    bad_series["series"] = "../../../.github/workflows/evil"
    with pytest.raises(ValidationError, match="MAJOR.MINOR"):
        RECIPE_ADAPTER.validate_python(bad_series)

    # Series must match filename stem when loaded via validate_filename=True
    recipes_dir = tmp_path / "recipes" / "mysql"
    recipes_dir.mkdir(parents=True)
    wrong_name = recipes_dir / "5.7.yaml"
    wrong_name.write_text(yaml.safe_dump(raw), encoding="utf-8")
    with pytest.raises(ValueError, match="must match declared series"):
        load_recipe(wrong_name, validate_filename=True)


def test_source_file_path_traversal_and_untrusted_host_blocked(tmp_path: Path) -> None:
    with pytest.raises(ValidationError, match="path traversal"):
        SourceFileRef(
            filename="../../../etc/passwd",
            url="https://launchpad.net/ubuntu/+archive/primary/+sourcefiles/mysql-8.0/8.0.46/passwd",
        )
    with pytest.raises(ValidationError, match="allowed hosts"):
        SourceFileRef(
            filename="evil.dsc",
            url="https://evil.example.com/evil.dsc",
        )
    with pytest.raises(ValidationError, match="URL basename"):
        SourceFileRef(
            filename="foo.dsc",
            url="https://launchpad.net/ubuntu/+archive/primary/+sourcefiles/bar.dsc",
        )
    with pytest.raises(ValueError, match="Unsafe filename"):
        _safe_dest_path(
            tmp_path,
            "../escape.dsc",
            "https://launchpad.net/ubuntu/+archive/primary/+sourcefiles/escape.dsc",
        )


def test_public_headers_never_contain_github_token(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_super_secret_test_token")
    monkeypatch.setenv("GH_TOKEN", "ghp_super_secret_test_token")
    headers = _public_headers()
    assert "Authorization" not in headers
    assert "ghp_super_secret_test_token" not in str(headers)


def test_watch_mysql_rejects_untrusted_launchpad_self_link(repo_root: Path) -> None:
    recipe = load_recipe(repo_root / "recipes/mysql/8.0.yaml")
    assert isinstance(recipe, MysqlRecipe)

    def handler(request: httpx.Request) -> httpx.Response:
        assert "Authorization" not in request.headers
        return httpx.Response(
            200,
            json={
                "entries": [
                    {
                        "status": "Published",
                        "source_package_version": "8.0.46-0ubuntu0.24.04.6",
                        "component_name": "main",
                        "date_published": "2026-12-07T13:24:03.957336+00:00",
                        "self_link": "https://attacker.example.com/steal",
                    }
                ]
            },
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    with pytest.raises(ValueError, match="Untrusted Launchpad self_link"):
        watch_mysql_recipe(client, "recipes/mysql/8.0.yaml", recipe)


def test_mysql_rejects_ubuntu_universe_component(repo_root: Path) -> None:
    raw = yaml.safe_load((repo_root / "recipes/mysql/8.0.yaml").read_text(encoding="utf-8"))
    bad = copy.deepcopy(raw)
    bad["upstream"]["component"] = "universe"
    with pytest.raises(ValidationError, match="main"):
        RECIPE_ADAPTER.validate_python(bad)


def test_rejects_unpinned_base_digest_and_cross_major_latest(repo_root: Path) -> None:
    raw = yaml.safe_load((repo_root / "recipes/mysql/8.0.yaml").read_text(encoding="utf-8"))

    bad_digest = copy.deepcopy(raw)
    bad_digest["base_image"]["digest"] = "latest"
    with pytest.raises(ValidationError, match="sha256"):
        RECIPE_ADAPTER.validate_python(bad_digest)

    bad_latest = copy.deepcopy(raw)
    bad_latest["tags"]["floating"].append("latest")
    with pytest.raises(ValidationError, match="latest"):
        RECIPE_ADAPTER.validate_python(bad_latest)

    bad_offer = copy.deepcopy(raw)
    bad_offer["licensing"]["written_offer_years"] = 2
    with pytest.raises(ValidationError):
        RECIPE_ADAPTER.validate_python(bad_offer)


def test_mysql_immutable_tag_formatter() -> None:
    assert (
        format_mysql_immutable_tag("8.0.46-0ubuntu0.24.04.6", 1)
        == "8.0.46-ubuntu24.04.6-r1"
    )
    assert (
        format_mysql_immutable_tag("8.0.46-0ubuntu0.24.04.7", 2)
        == "8.0.46-ubuntu24.04.7-r2"
    )


def test_compare_deb_versions_and_ubuntu_cve_status() -> None:
    assert compare_deb_versions("8.0.46-0ubuntu0.24.04.6", "8.0.46-0ubuntu0.24.04.3") == 1
    assert compare_deb_versions("8.0.46-0ubuntu0.24.04.10", "8.0.46-0ubuntu0.24.04.2") == 1
    assert compare_deb_versions("8.0.46-0ubuntu0.24.04.6", "8.0.46-0ubuntu0.24.04.6") == 0
    assert compare_deb_versions("8.0.46~rc1-1", "8.0.46-1") == -1
    assert compare_deb_versions("1:8.0.1-1", "9.0.0-1") == 1

    sample_cve = {
        "status": "active",
        "packages": [
            {
                "name": "mysql-8.0",
                "statuses": [
                    {"release_codename": "noble", "status": "released", "description": "8.0.46-0ubuntu0.24.04.3"},
                    {"release_codename": "jammy", "status": "needed", "description": ""},
                ],
            }
        ],
    }
    assert _parse_ubuntu_cve_release_status(sample_cve, "mysql-8.0", "noble") == (
        "released",
        "8.0.46-0ubuntu0.24.04.3",
    )
    assert _parse_ubuntu_cve_release_status(sample_cve, "mysql-8.0", "jammy") == ("needed", "")


def test_custom_spdx_merge_and_openvex_generation(repo_root: Path) -> None:
    recipe = load_recipe(repo_root / "recipes/runtime-php/8.1.yaml")
    assert isinstance(recipe, RuntimePhpRecipe)

    base_spdx = {
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "documentDescribes": ["SPDXRef-Image"],
        "packages": [{"name": "openssl", "SPDXID": "SPDXRef-openssl"}],
        "relationships": [],
    }
    digest = "sha256:" + "a" * 64
    merged = merge_custom_spdx(
        syft_spdx=base_spdx,
        recipe=recipe,
        image_ref="ghcr.io/web-casa/els-for-php:8.1-fpm",
        image_digest=digest,
        variant="fpm",
    )
    # Idempotency check
    merged_twice = merge_custom_spdx(
        syft_spdx=merged,
        recipe=recipe,
        image_ref="ghcr.io/web-casa/els-for-php:8.1-fpm",
        image_digest=digest,
        variant="fpm",
    )
    assert len(merged_twice["packages"]) == 2
    expected_id = "SPDXRef-OpenELS-els-for-php-8-1-fpm"
    assert expected_id in merged_twice["documentDescribes"]
    custom = [p for p in merged_twice["packages"] if p["SPDXID"] == expected_id]
    assert len(custom) == 1
    purl = custom[0]["externalRefs"][0]["referenceLocator"]
    # Verify purl qualifiers are sorted alphabetically: commit, patch_level, series
    assert f"pkg:generic/els-for-php@{recipe.upstream.upstream_base_version}?commit={recipe.upstream.commit}&patch_level={recipe.upstream.patch_level}&series=8.1" == purl
    assert custom[0]["downloadLocation"].startswith("git+https://github.com/")

    vex = generate_openvex(
        recipe=recipe,
        image_ref="ghcr.io/web-casa/els-for-php:8.1-fpm",
        image_digest=digest,
        vuln_ids=["GHSA-1111-2222-3333", "GHSA-4444-5555-6666", "CVE-2026-99999"],
        verified_fixed_ids={"GHSA-1111-2222-3333"},
        not_affected_ids={"CVE-2026-99999"},
        variant="fpm",
    )
    assert vex["@context"] == "https://openvex.dev/ns/v0.2.0"
    assert vex["@id"].endswith("/" + "a" * 12)
    assert len(vex["statements"]) == 3
    by_id = {s["vulnerability"]["name"]: s for s in vex["statements"]}
    assert by_id["GHSA-1111-2222-3333"]["status"] == "fixed"
    assert by_id["GHSA-4444-5555-6666"]["status"] == "under_investigation"
    assert by_id["CVE-2026-99999"]["status"] == "not_affected"
    assert "justification" not in by_id["CVE-2026-99999"]
    assert "not-affected" in by_id["CVE-2026-99999"]["impact_statement"]
    # Verify percent-encoding of repository_url qualifier in product @id
    assert "repository_url=ghcr.io%2Fweb-casa" in by_id["GHSA-1111-2222-3333"]["products"][0]["@id"]


def test_gpl_source_manifest_multiarch_and_strict_tsv(repo_root: Path) -> None:
    recipe = load_recipe(repo_root / "recipes/mysql/8.0.yaml")
    assert isinstance(recipe, MysqlRecipe)

    # Verify container inspection script uses ${Package} (not arch-qualified ${binary:Package}) for copyright lookup
    assert "${Package}" in _CONTAINER_DPKG_INSPECT_SCRIPT
    assert 'cfile="/usr/share/doc/${pkg}/copyright"' in _CONTAINER_DPKG_INSPECT_SCRIPT

    tsv = "\n".join(
        [
            "mysql-server-8.0\tmysql-8.0\t8.0.46-0ubuntu0.24.04.6\t8.0.46-0ubuntu0.24.04.6\t1",
            "libc6:amd64\tglibc\t2.39-0ubuntu8.13\t2.39-0ubuntu8.13\t1",
            "bash\tbash\t5.2.21-2ubuntu4\t5.2.21-2ubuntu4\t1",
            "ca-certificates\tca-certificates\t20240203\t20240203\t0",
        ]
    )
    pkgs = parse_dpkg_inspection_tsv(tsv)
    manifest = build_gpl_source_manifest(
        recipe=recipe,
        recipe_rel_path="recipes/mysql/8.0.yaml",
        image_ref="ghcr.io/web-casa/mysql-compat:8.0",
        image_digest="sha256:" + "b" * 64,
        packages=pkgs,
        primary_source_sha256s={"mysql-8.0_8.0.46.orig.tar.gz": "c" * 64},
    )
    assert manifest["total_dpkg_packages_inspected"] == 4
    assert manifest["gpl_lgpl_source_package_count"] == 3
    src_names = {s["source_package"] for s in manifest["gpl_lgpl_source_packages"]}
    assert src_names == {"mysql-8.0", "glibc", "bash"}
    orig_entry = [p for p in manifest["primary_source_archives"] if p["filename"].endswith(".orig.tar.gz")][0]
    assert orig_entry["sha256"] == "c" * 64

    # Malformed TSV rows must raise ValueError instead of silent drop
    with pytest.raises(ValueError, match="Malformed dpkg inspection TSV"):
        parse_dpkg_inspection_tsv("only_two\tcolumns\n")


def test_dsc_and_ubuntu_inrelease_parsers() -> None:
    sample_dsc = (
        "-----BEGIN PGP SIGNED MESSAGE-----\n"
        "Hash: SHA512\n\n"
        "Format: 3.0 (quilt)\n"
        "Source: mysql-8.0\n"
        "Version: 8.0.46-0ubuntu0.24.04.6\n"
        "Checksums-Sha256:\n"
        f" {'1' * 64} 492495969 mysql-8.0_8.0.46.orig.tar.gz\n"
        f" {'2' * 64} 346632 mysql-8.0_8.0.46-0ubuntu0.24.04.6.debian.tar.xz\n"
        "Files:\n"
    )
    meta = parse_dsc_metadata(sample_dsc)
    assert meta["Source"] == "mysql-8.0"
    assert meta["Version"] == "8.0.46-0ubuntu0.24.04.6"
    parsed = parse_dsc_sha256_checksums(sample_dsc)
    assert parsed["mysql-8.0_8.0.46.orig.tar.gz"] == ("1" * 64, 492495969)

    sample_inrelease = (
        "SHA256:\n"
        f" {'3' * 64} 352688 main/source/Sources.xz\n"
        "Acquire-By-Hash: yes\n"
    )
    assert parse_inrelease_sha256(sample_inrelease, "main/source/Sources.xz") == ("3" * 64, 352688)

    sample_sources = (
        "Package: other\nVersion: 1.0\n\n"
        "Package: mysql-8.0\n"
        "Version: 8.0.46-0ubuntu0.24.04.6\n"
        "Checksums-Sha256:\n"
        f" {'4' * 64} 3613 mysql-8.0_8.0.46-0ubuntu0.24.04.6.dsc\n"
    )
    src_sums = parse_sources_index_checksums(sample_sources, "mysql-8.0", "8.0.46-0ubuntu0.24.04.6")
    assert src_sums["mysql-8.0_8.0.46-0ubuntu0.24.04.6.dsc"] == ("4" * 64, 3613)


def test_watch_apply_refuses_traversal_and_is_atomic_on_force_push(
    repo_root: Path, tmp_path: Path
) -> None:
    # 1. Path traversal in WatchReport rejected at model boundary
    with pytest.raises(ValidationError, match="recipe_path"):
        RuntimePhpWatchResult(
            recipe_path="../../.github/workflows/release.yml",
            series="8.1",
            branch="PHP-8.1-security-backports",
            current_commit="8acdc6cbe21d989693173fd31f214a46e8d053c5",
            latest_commit="f" * 40,
            evaluated_commit="f" * 40,
            commit_date="2026-12-16T00:00:00Z",
            patch_level="sec20261216",
            update_available=True,
            ancestor_status="ahead",
            history_rewritten=False,
        )

    # 2. If PHP branch was force-pushed, MySQL recipe in the same batch must NOT be written
    mysql_dir = tmp_path / "recipes" / "mysql"
    mysql_dir.mkdir(parents=True)
    orig_mysql_text = (repo_root / "recipes/mysql/8.0.yaml").read_text(encoding="utf-8")
    (mysql_dir / "8.0.yaml").write_text(orig_mysql_text, encoding="utf-8")

    report = WatchReport(
        checked_at="2026-12-15T00:00:00Z",
        mysql=[
            MysqlWatchResult(
                recipe_path="recipes/mysql/8.0.yaml",
                series="8.0",
                current_version="8.0.46-0ubuntu0.24.04.6",
                latest_version="8.0.46-0ubuntu0.24.04.7",
                evaluated_version="8.0.46-0ubuntu0.24.04.7",
                update_available=True,
                component="main",
                date_published="2026-12-16T00:00:00+00:00",
                changelog_url="https://changelogs.ubuntu.com/changelogs/pool/main/m/mysql-8.0/mysql-8.0_8.0.46-0ubuntu0.24.04.7/changelog",
                source_files=[
                    SourceFileRef(
                        filename="mysql-8.0_8.0.46-0ubuntu0.24.04.7.dsc",
                        url="https://launchpad.net/ubuntu/+archive/primary/+sourcefiles/mysql-8.0/8.0.46-0ubuntu0.24.04.7/mysql-8.0_8.0.46-0ubuntu0.24.04.7.dsc",
                    ),
                    SourceFileRef(
                        filename="mysql-8.0_8.0.46.orig.tar.gz",
                        url="https://launchpad.net/ubuntu/+archive/primary/+sourcefiles/mysql-8.0/8.0.46-0ubuntu0.24.04.7/mysql-8.0_8.0.46.orig.tar.gz",
                    ),
                    SourceFileRef(
                        filename="mysql-8.0_8.0.46-0ubuntu0.24.04.7.debian.tar.xz",
                        url="https://launchpad.net/ubuntu/+archive/primary/+sourcefiles/mysql-8.0/8.0.46-0ubuntu0.24.04.7/mysql-8.0_8.0.46-0ubuntu0.24.04.7.debian.tar.xz",
                    ),
                ],
            )
        ],
        runtime_php=[
            RuntimePhpWatchResult(
                recipe_path="recipes/runtime-php/8.1.yaml",
                series="8.1",
                branch="PHP-8.1-security-backports",
                current_commit="8acdc6cbe21d989693173fd31f214a46e8d053c5",
                latest_commit="f" * 40,
                evaluated_commit="f" * 40,
                commit_date="2026-12-16T00:00:00Z",
                patch_level="sec20261216",
                update_available=True,
                ancestor_status="diverged",
                history_rewritten=True,
            )
        ],
    )
    with pytest.raises(RuntimeError, match="history rewritten"):
        apply_watch_report(tmp_path, report)
    # Atomic guarantee: mysql/8.0.yaml remains byte-identical on disk
    assert (mysql_dir / "8.0.yaml").read_text(encoding="utf-8") == orig_mysql_text


def test_openvex_cli_rejects_mismatched_evaluated_version_commit_missing_series_and_bad_variant(
    repo_root: Path, tmp_path: Path
) -> None:
    parser = build_parser()
    syft_path = tmp_path / "syft.spdx.json"
    syft_path.write_text(
        json.dumps(
            {
                "spdxVersion": "SPDX-2.3",
                "SPDXID": "SPDXRef-DOCUMENT",
                "documentDescribes": ["SPDXRef-Image"],
                "packages": [],
                "relationships": [],
            }
        ),
        encoding="utf-8",
    )
    digest = "sha256:" + "a" * 64
    out_spdx = tmp_path / "out.spdx.json"
    out_vex = tmp_path / "out.openvex.json"

    # 1. MySQL watch report evaluated against newer .7 must be rejected for .6 recipe (P0-1)
    stale_mysql_report = tmp_path / "watch-mysql-ahead.json"
    stale_mysql_report.write_text(
        json.dumps(
            WatchReport(
                checked_at="2026-12-15T00:00:00Z",
                mysql=[
                    MysqlWatchResult(
                        recipe_path="recipes/mysql/8.0.yaml",
                        series="8.0",
                        current_version="8.0.46-0ubuntu0.24.04.6",
                        latest_version="8.0.46-0ubuntu0.24.04.7",
                        evaluated_version="8.0.46-0ubuntu0.24.04.7",
                        update_available=True,
                        component="main",
                        date_published="2026-12-16T00:00:00+00:00",
                        changelog_url="https://changelogs.ubuntu.com/changelogs/pool/main/m/mysql-8.0/mysql-8.0_8.0.46-0ubuntu0.24.04.7/changelog",
                        post_eol_cves=["CVE-2026-99999"],
                        verified_fixed_cves=["CVE-2026-99999"],
                    )
                ],
            ).model_dump()
        ),
        encoding="utf-8",
    )
    args = parser.parse_args(
        [
            "sbom-vex",
            "--recipe",
            str(repo_root / "recipes/mysql/8.0.yaml"),
            "--image-ref",
            "ghcr.io/web-casa/mysql-compat:8.0",
            "--image-digest",
            digest,
            "--syft-spdx",
            str(syft_path),
            "--watch-report",
            str(stale_mysql_report),
            "--out-spdx",
            str(out_spdx),
            "--out-vex",
            str(out_vex),
        ]
    )
    with pytest.raises(ValueError, match="does not match recipe package_version"):
        args.func(args)
    assert not out_spdx.exists() and not out_vex.exists()

    # 2. PHP watch report evaluated against newer HEAD commit must be rejected for pinned recipe (P0-1)
    php_recipe = load_recipe(repo_root / "recipes/runtime-php/8.1.yaml")
    assert isinstance(php_recipe, RuntimePhpRecipe)
    stale_php_report = tmp_path / "watch-php-ahead.json"
    stale_php_report.write_text(
        json.dumps(
            WatchReport(
                checked_at="2026-12-15T00:00:00Z",
                runtime_php=[
                    RuntimePhpWatchResult(
                        recipe_path="recipes/runtime-php/8.1.yaml",
                        series="8.1",
                        branch=php_recipe.upstream.branch,
                        current_commit=php_recipe.upstream.commit,
                        latest_commit="b" * 40,
                        evaluated_commit="b" * 40,
                        commit_date="2026-12-16T00:00:00Z",
                        patch_level="sec20261216",
                        update_available=True,
                        ancestor_status="ahead",
                        history_rewritten=False,
                        ghsa_ids=["GHSA-1111-2222-3333"],
                        verified_advisory_ids=["GHSA-1111-2222-3333"],
                    )
                ],
            ).model_dump()
        ),
        encoding="utf-8",
    )
    args_php = parser.parse_args(
        [
            "sbom-vex",
            "--recipe",
            str(repo_root / "recipes/runtime-php/8.1.yaml"),
            "--image-ref",
            "ghcr.io/web-casa/els-for-php:8.1-fpm",
            "--image-digest",
            digest,
            "--variant",
            "fpm",
            "--syft-spdx",
            str(syft_path),
            "--watch-report",
            str(stale_php_report),
            "--out-spdx",
            str(out_spdx),
            "--out-vex",
            str(out_vex),
        ]
    )
    with pytest.raises(ValueError, match="does not match recipe commit"):
        args_php.func(args_php)

    # 3. Watch report missing target series must fail closed (P2-5)
    empty_report = tmp_path / "watch-empty.json"
    empty_report.write_text(
        json.dumps(WatchReport(checked_at="2026-12-15T00:00:00Z").model_dump()),
        encoding="utf-8",
    )
    args_missing = parser.parse_args(
        [
            "sbom-vex",
            "--recipe",
            str(repo_root / "recipes/runtime-php/8.1.yaml"),
            "--image-ref",
            "ghcr.io/web-casa/els-for-php:8.1-fpm",
            "--image-digest",
            digest,
            "--variant",
            "fpm",
            "--syft-spdx",
            str(syft_path),
            "--watch-report",
            str(empty_report),
            "--out-spdx",
            str(out_spdx),
            "--out-vex",
            str(out_vex),
        ]
    )
    with pytest.raises(ValueError, match="contains no matching entry"):
        args_missing.func(args_missing)

    # 4. Invalid --variant rejected (P2-5)
    args_bad_var = parser.parse_args(
        [
            "sbom-vex",
            "--recipe",
            str(repo_root / "recipes/runtime-php/8.1.yaml"),
            "--image-ref",
            "ghcr.io/web-casa/els-for-php:8.1-evil",
            "--image-digest",
            digest,
            "--variant",
            "evil",
            "--syft-spdx",
            str(syft_path),
            "--out-spdx",
            str(out_spdx),
            "--out-vex",
            str(out_vex),
        ]
    )
    with pytest.raises(ValueError, match="Invalid --variant"):
        args_bad_var.func(args_bad_var)


def test_same_day_php_commit_bumps_revision_and_preserves_file_mode(
    repo_root: Path, tmp_path: Path
) -> None:
    php_dir = tmp_path / "recipes" / "runtime-php"
    php_dir.mkdir(parents=True)
    src_recipe = repo_root / "recipes/runtime-php/8.1.yaml"
    target = php_dir / "8.1.yaml"
    target.write_text(src_recipe.read_text(encoding="utf-8"), encoding="utf-8")
    current = load_recipe(target)
    assert isinstance(current, RuntimePhpRecipe)

    # Same UTC day second upstream commit -> patch_level identical, revision MUST increment instead of resetting to 1
    same_day_report = WatchReport(
        checked_at="2026-12-15T00:00:00Z",
        runtime_php=[
            RuntimePhpWatchResult(
                recipe_path="recipes/runtime-php/8.1.yaml",
                series="8.1",
                branch=current.upstream.branch,
                current_commit=current.upstream.commit,
                latest_commit="e" * 40,
                evaluated_commit="e" * 40,
                commit_date=current.upstream.commit_date,
                patch_level=current.upstream.patch_level,
                update_available=True,
                ancestor_status="ahead",
                history_rewritten=False,
            )
        ],
    )
    updated = apply_watch_report(tmp_path, same_day_report)
    assert updated == [target]
    after = load_recipe(target)
    assert isinstance(after, RuntimePhpRecipe)
    assert after.revision == current.revision + 1
    assert after.tags.immutable_template.endswith(f"-r{current.revision + 1}")
    assert after.tags.immutable_template != current.tags.immutable_template
    # Atomic write preserves 0644 mode (not 0600 from mkstemp)
    assert stat.S_IMODE(target.stat().st_mode) == 0o644

    # Re-applying the same stale report must fail closed (P2-3)
    with pytest.raises(ValueError, match="Stale watch report"):
        apply_watch_report(tmp_path, same_day_report)


def test_mysql_eol_baseline_exact_header_avoids_version_prefix_collision(repo_root: Path) -> None:
    recipe = load_recipe(repo_root / "recipes/mysql/8.0.yaml")
    assert isinstance(recipe, MysqlRecipe)

    # Changelog has .20 at top (prefix-matching .2!) and exact .2 baseline below
    fake_changelog = (
        "mysql-8.0 (8.0.46-0ubuntu0.24.04.20) noble-security; urgency=medium\n\n"
        "  * SECURITY UPDATE: fix CVE-2026-88888 via debian/patches/CVE-2026-88888.patch\n\n"
        " -- Ubuntu Security Team <security@ubuntu.com>  Mon, 15 Dec 2026 12:00:00 +0000\n\n"
        "mysql-8.0 (8.0.46-0ubuntu0.24.04.2) noble-security; urgency=medium\n\n"
        "  * Pre-EOL baseline CVE-2025-00001\n"
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "changelogs.ubuntu.com":
            return httpx.Response(200, text=fake_changelog)
        if request.url.host == "ubuntu.com":
            return httpx.Response(
                200,
                json={
                    "priority": "high",
                    "notices": [{"id": "USN-9999-1"}],
                    "packages": [
                        {
                            "name": "mysql-8.0",
                            "statuses": [
                                {
                                    "release_codename": "noble",
                                    "status": "released",
                                    "description": "8.0.46-0ubuntu0.24.04.6",
                                }
                            ],
                        }
                    ],
                },
            )
        raise AssertionError(f"Unexpected URL: {request.url}")

    client = httpx.Client(transport=httpx.MockTransport(handler))
    res = watch_mysql_recipe(
        client,
        "recipes/mysql/8.0.yaml",
        recipe,
        cross_check_limit=10,
        pinned_only=True,
        use_usn_oval=False,
    )
    assert res.evaluated_version == recipe.upstream.package_version
    assert res.post_eol_cves == ["CVE-2026-88888"]
    assert res.verified_fixed_cves == ["CVE-2026-88888"]
    assert res.security_patches == ["CVE-2026-88888.patch"]


def test_models_hardening_base_repo_allowlist_label_injection_org_clause4_and_redirect_check(
    repo_root: Path, tmp_path: Path
) -> None:
    raw_mysql = yaml.safe_load((repo_root / "recipes/mysql/8.0.yaml").read_text(encoding="utf-8"))
    raw_php = yaml.safe_load((repo_root / "recipes/runtime-php/8.1.yaml").read_text(encoding="utf-8"))

    # 1. Untrusted base image repo rejected directly in Pydantic schema (enforced by openels validate)
    bad_base = copy.deepcopy(raw_mysql)
    bad_base["base_image"]["repository"] = "docker.io/evil/ubuntu"
    with pytest.raises(ValidationError, match="allowed official base image repos"):
        RECIPE_ADAPTER.validate_python(bad_base)

    # 2. Dockerfile LABEL injection via provider/maintenance_note rejected (P2-2)
    bad_provider = copy.deepcopy(raw_mysql)
    bad_provider["upstream"]["provider"] = 'Ubuntu"\nRUN curl evil.example'
    with pytest.raises(ValidationError, match="single-line text"):
        RECIPE_ADAPTER.validate_python(bad_provider)

    # 3. Missing eol_baseline_version rejected (no implicit 8.0 default, P2-8)
    missing_baseline = copy.deepcopy(raw_mysql)
    del missing_baseline["upstream"]["eol_baseline_version"]
    with pytest.raises(ValidationError):
        RECIPE_ADAPTER.validate_python(missing_baseline)

    # 4. PHP Clause 4 checks org as well as image_repo (P2-8)
    bad_org = copy.deepcopy(raw_php)
    bad_org["org"] = "php-community"
    with pytest.raises(ValidationError, match="PHP License 3.01 Clause 4"):
        RECIPE_ADAPTER.validate_python(bad_org)

    # 5. Stale BaseWatchReport rejected by apply_base_report (P2-3)
    mysql_dir = tmp_path / "recipes" / "mysql"
    mysql_dir.mkdir(parents=True)
    (mysql_dir / "8.0.yaml").write_text(
        (repo_root / "recipes/mysql/8.0.yaml").read_text(encoding="utf-8"), encoding="utf-8"
    )
    stale_base = BaseWatchReport(
        checked_at="2026-12-15T00:00:00Z",
        updates=[
            BaseImageUpdate(
                recipe_path="recipes/mysql/8.0.yaml",
                repository="docker.io/library/ubuntu",
                tag="24.04",
                current_digest="sha256:" + "0" * 64,
                latest_digest="sha256:" + "1" * 64,
                current_snapshot="20261214T120000Z",
                proposed_snapshot="20261215T120000Z",
                update_available=True,
            )
        ],
    )
    with pytest.raises(ValueError, match="Stale or mismatched BaseWatchReport"):
        apply_base_report(tmp_path, stale_base)

    # 6. Redirect host/scheme re-verification rejects untrusted final URL (P2-1)
    bad_resp = httpx.Response(200, request=httpx.Request("GET", "http://archive.ubuntu.com/file"))
    with pytest.raises(ValueError, match="Disallowed redirect target"):
        _assert_allowed_response_url(bad_resp)
    bad_host = httpx.Response(200, request=httpx.Request("GET", "https://evil.example/file"))
    with pytest.raises(ValueError, match="Disallowed redirect target"):
        _assert_allowed_response_url(bad_host)

    # 7. Debian GPL manifest includes both debian and debian-security snapshot pool URLs (P2-6)
    php_recipe = load_recipe(repo_root / "recipes/runtime-php/8.1.yaml")
    manifest = build_gpl_source_manifest(
        recipe=php_recipe,
        recipe_rel_path="recipes/runtime-php/8.1.yaml",
        image_ref="ghcr.io/web-casa/els-for-php:8.1-cli",
        image_digest="sha256:" + "a" * 64,
        packages=parse_dpkg_inspection_tsv("libc6:amd64\tglibc\t2.36-9+deb12u9\t2.36-9+deb12u9\t1\n"),
    )
    urls = manifest["gpl_lgpl_source_packages"][0]["snapshot_pool_urls"]
    assert any("archive/debian/" in u for u in urls)
    assert any("archive/debian-security/" in u for u in urls)

    # 8. Launchpad librarian redirect host is explicitly permitted (Stage 2A fix)
    lp_lib_resp = httpx.Response(
        200, request=httpx.Request("GET", "https://launchpadlibrarian.net/123456/nginx_1.24.0.orig.tar.gz")
    )
    _assert_allowed_response_url(lp_lib_resp)


def test_stage2a_nginx_and_redis_rendered_dockerfiles_and_legal_gates(
    repo_root: Path, tmp_path: Path
) -> None:
    nginx_df = (repo_root / "images" / "nginx" / "1.24" / "Dockerfile").read_text(encoding="utf-8")
    assert "ARG APT_SNAPSHOT" not in nginx_df
    assert "ARG NGINX_PKG_VERSION" not in nginx_df
    assert "COPY --chmod=0644 common/openels-guard.sh /usr/local/lib/openels/openels-guard.sh" in nginx_df
    assert "COPY --chmod=0755 nginx/1.24/docker-entrypoint.sh /docker-entrypoint.sh" in nginx_df
    assert "org.openels.security.pqc-note=" in nginx_df
    assert "gosu" not in nginx_df

    redis_df = (repo_root / "images" / "redis" / "7.0" / "Dockerfile").read_text(encoding="utf-8")
    assert "ARG APT_SNAPSHOT" not in redis_df
    assert "ARG REDIS_PKG_VERSION" not in redis_df
    assert "COPY --chmod=0644 common/openels-guard.sh /usr/local/lib/openels/openels-guard.sh" in redis_df
    assert "COPY --chmod=0755 redis/7.0/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh" in redis_df
    assert "/usr/share/doc/redis-server/copyright" in redis_df
    assert "/usr/share/doc/openels/LICENSE.REDIS-BSD3" in redis_df
    assert 'org.openels.upstream.lts-tier="best_effort"' in redis_df
    assert "BSD-3-Clause" in redis_df
    assert "setpriv --reuid=999 --regid=999" in redis_df
    redis_code_lines = [ln for ln in redis_df.splitlines() if not ln.lstrip().startswith("#")]
    assert not any("gosu" in ln for ln in redis_code_lines)

    # Nginx schema guardrails
    raw_nginx = yaml.safe_load((repo_root / "recipes/nginx/1.24.yaml").read_text(encoding="utf-8"))
    bad_ng_comp = copy.deepcopy(raw_nginx)
    bad_ng_comp["upstream"]["component"] = "universe"
    with pytest.raises(ValidationError, match="main"):
        RECIPE_ADAPTER.validate_python(bad_ng_comp)

    bad_ng_base = copy.deepcopy(raw_nginx)
    bad_ng_base["base_image"]["repository"] = "docker.io/library/debian"
    with pytest.raises(ValidationError, match="ubuntu"):
        RECIPE_ADAPTER.validate_python(bad_ng_base)

    # Redis schema guardrails (strict BSD-3-Clause, best_effort tier, pinned SHA-256)
    raw_redis = yaml.safe_load((repo_root / "recipes/redis/7.0.yaml").read_text(encoding="utf-8"))
    for forbidden_lic in ("RSALv2", "SSPLv1", "AGPL-3.0-only"):
        bad_lic = copy.deepcopy(raw_redis)
        bad_lic["licensing"]["primary_license"] = forbidden_lic
        with pytest.raises(ValidationError):
            RECIPE_ADAPTER.validate_python(bad_lic)

    bad_tier = copy.deepcopy(raw_redis)
    bad_tier["upstream"]["lts_support_tier"] = "commercial"
    with pytest.raises(ValidationError):
        RECIPE_ADAPTER.validate_python(bad_tier)

    bad_sha = copy.deepcopy(raw_redis)
    bad_sha["upstream"]["source_files"][0]["sha256"] = "not-a-sha"
    with pytest.raises(ValidationError):
        RECIPE_ADAPTER.validate_python(bad_sha)

    bad_red_base = copy.deepcopy(raw_redis)
    bad_red_base["base_image"]["repository"] = "docker.io/library/ubuntu"
    with pytest.raises(ValidationError, match="(?i)debian"):
        RECIPE_ADAPTER.validate_python(bad_red_base)

    with pytest.raises(ValidationError, match="allowed hosts"):
        DebianSourceFileRef(
            filename="redis_7.0.15.orig.tar.gz",
            url="https://evil.example.com/redis_7.0.15.orig.tar.gz",
            sha256="a" * 64,
        )

    # Guard library must exist for nginx & redis recipes
    nginx_recipe = load_recipe(repo_root / "recipes/nginx/1.24.yaml")
    redis_recipe = load_recipe(repo_root / "recipes/redis/7.0.yaml")
    assert isinstance(nginx_recipe, NginxRecipe)
    assert isinstance(redis_recipe, RedisRecipe)
    with pytest.raises(FileNotFoundError, match="openels-guard.sh"):
        validate_repo_references(tmp_path, nginx_recipe)
    with pytest.raises(FileNotFoundError, match="openels-guard.sh"):
        validate_repo_references(tmp_path, redis_recipe)


def test_stage2a_formatters_debian_parser_sbom_and_base_apply(
    repo_root: Path, tmp_path: Path
) -> None:
    assert format_mysql_immutable_tag("1.24.0-2ubuntu7.23", 1) == "1.24.0-2ubuntu7.23-r1"
    assert format_debian_immutable_tag("5:7.0.15-1~deb12u10", 1) == "7.0.15-deb12u10-r1"
    assert format_debian_immutable_tag("5:7.0.15-1~deb12u10", 2) == "7.0.15-deb12u10-r2"

    sample_deb_sources = (
        "Package: redis\n"
        "Version: 5:7.0.15-1~deb12u9\n"
        "Directory: pool/updates/main/r/redis\n"
        "Checksums-Sha256:\n"
        f" {'1' * 64} 1234 redis_7.0.15-1~deb12u9.dsc\n\n"
        "Package: redis\n"
        "Version: 5:7.0.15-1~deb12u10\n"
        "Directory: pool/updates/main/r/redis\n"
        "Checksums-Sha256:\n"
        f" {'2' * 64} 2345 redis_7.0.15-1~deb12u10.dsc\n"
        f" {'3' * 64} 99999 redis_7.0.15.orig.tar.gz\n"
    )
    parsed = parse_debian_sources_stanza(sample_deb_sources, "redis", snapshot_ts="20261215T120000Z")
    assert parsed is not None
    ver, refs = parsed
    assert ver == "5:7.0.15-1~deb12u10"
    assert len(refs) == 2
    assert refs[0].url.startswith("https://snapshot.debian.org/archive/debian-security/20261215T120000Z/")

    # SPDX / OpenVEX / GPL manifest for Nginx & Redis
    digest = "sha256:" + "d" * 64
    base_spdx = {
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "documentDescribes": ["SPDXRef-Image"],
        "packages": [],
        "relationships": [],
    }
    nginx_recipe = load_recipe(repo_root / "recipes/nginx/1.24.yaml")
    redis_recipe = load_recipe(repo_root / "recipes/redis/7.0.yaml")
    assert isinstance(nginx_recipe, NginxRecipe)
    assert isinstance(redis_recipe, RedisRecipe)

    ng_spdx = merge_custom_spdx(
        syft_spdx=base_spdx,
        recipe=nginx_recipe,
        image_ref="ghcr.io/web-casa/nginx-compat:1.24",
        image_digest=digest,
    )
    assert len(ng_spdx["annotations"]) == 1
    assert "nginx=1.24.0-2ubuntu7.23" in ng_spdx["annotations"][0]["comment"]
    ng_vex = generate_openvex(
        recipe=nginx_recipe,
        image_ref="ghcr.io/web-casa/nginx-compat:1.24",
        image_digest=digest,
        vuln_ids=["CVE-2026-00001"],
        verified_fixed_ids={"CVE-2026-00001"},
    )
    assert ng_vex["statements"][0]["products"][0]["subcomponents"][0]["@id"].startswith("pkg:deb/ubuntu/nginx@")

    rd_spdx = merge_custom_spdx(
        syft_spdx=base_spdx,
        recipe=redis_recipe,
        image_ref="ghcr.io/web-casa/redis-compat:7.0",
        image_digest=digest,
    )
    assert len(rd_spdx["annotations"]) == 1
    assert "redis=5:7.0.15-1~deb12u10" in rd_spdx["annotations"][0]["comment"]
    rd_vex = generate_openvex(
        recipe=redis_recipe,
        image_ref="ghcr.io/web-casa/redis-compat:7.0",
        image_digest=digest,
        vuln_ids=["CVE-2026-00002"],
        verified_fixed_ids={"CVE-2026-00002"},
    )
    assert "debian-bookworm-security" in rd_vex["statements"][0]["products"][0]["subcomponents"][0]["@id"]

    rd_manifest = build_gpl_source_manifest(
        recipe=redis_recipe,
        recipe_rel_path="recipes/redis/7.0.yaml",
        image_ref="ghcr.io/web-casa/redis-compat:7.0",
        image_digest=digest,
        packages=parse_dpkg_inspection_tsv("libc6:amd64\tglibc\t2.36-9+deb12u9\t2.36-9+deb12u9\t1\n"),
    )
    assert any("debian-security" in u for u in rd_manifest["gpl_lgpl_source_packages"][0]["snapshot_pool_urls"])

    # apply_base_report & apply_watch_report on Nginx and Redis
    for subdir, fname in (("nginx", "1.24.yaml"), ("redis", "7.0.yaml")):
        d = tmp_path / "recipes" / subdir
        d.mkdir(parents=True)
        (d / fname).write_text((repo_root / "recipes" / subdir / fname).read_text(encoding="utf-8"), encoding="utf-8")

    base_report = BaseWatchReport(
        checked_at="2026-12-16T00:00:00Z",
        updates=[
            BaseImageUpdate(
                recipe_path="recipes/nginx/1.24.yaml",
                repository=nginx_recipe.base_image.repository,
                tag=nginx_recipe.base_image.tag,
                current_digest=nginx_recipe.base_image.digest,
                latest_digest="sha256:" + "e" * 64,
                current_snapshot=nginx_recipe.base_image.apt_snapshot,
                proposed_snapshot="20261216T000000Z",
                update_available=True,
            ),
            BaseImageUpdate(
                recipe_path="recipes/redis/7.0.yaml",
                repository=redis_recipe.base_image.repository,
                tag=redis_recipe.base_image.tag,
                current_digest=redis_recipe.base_image.digest,
                latest_digest="sha256:" + "f" * 64,
                current_snapshot=redis_recipe.base_image.apt_snapshot,
                proposed_snapshot="20261216T000000Z",
                update_available=True,
            ),
        ],
    )
    updated_base = apply_base_report(tmp_path, base_report)
    assert len(updated_base) == 2
    ng_after = load_recipe(tmp_path / "recipes/nginx/1.24.yaml")
    rd_after = load_recipe(tmp_path / "recipes/redis/7.0.yaml")
    assert isinstance(ng_after, NginxRecipe)
    assert ng_after.revision == nginx_recipe.revision + 1
    assert ng_after.tags.immutable == format_mysql_immutable_tag(
        nginx_recipe.upstream.package_version, nginx_recipe.revision + 1
    )
    assert isinstance(rd_after, RedisRecipe)
    assert rd_after.revision == redis_recipe.revision + 1
    assert rd_after.tags.immutable == format_debian_immutable_tag(
        redis_recipe.upstream.package_version, redis_recipe.revision + 1
    )
    assert stat.S_IMODE((tmp_path / "recipes/redis/7.0.yaml").stat().st_mode) == 0o644

    # Forward watch update for Redis (relative to current version)
    next_redis_ver = f"{redis_recipe.upstream.package_version}9"
    next_dsc = f"redis_{next_redis_ver.split(':', 1)[-1]}.dsc"
    next_deb = f"redis_{next_redis_ver.split(':', 1)[-1]}.debian.tar.xz"
    rd_watch = WatchReport(
        checked_at="2026-12-16T01:00:00Z",
        redis=[
            DebianWatchResult(
                recipe_path="recipes/redis/7.0.yaml",
                series=redis_recipe.series,
                suite=redis_recipe.upstream.suite,
                component="main",
                current_version=redis_recipe.upstream.package_version,
                latest_version=next_redis_ver,
                evaluated_version=next_redis_ver,
                update_available=True,
                source_files=[
                    DebianSourceFileRef(
                        filename=next_dsc,
                        url=f"https://snapshot.debian.org/archive/debian-security/20261216T000000Z/pool/updates/main/r/redis/{next_dsc}",
                        sha256="a" * 64,
                    ),
                    DebianSourceFileRef(
                        filename="redis_7.0.15.orig.tar.gz",
                        url="https://snapshot.debian.org/archive/debian-security/20261216T000000Z/pool/updates/main/r/redis/redis_7.0.15.orig.tar.gz",
                        sha256="b" * 64,
                    ),
                    DebianSourceFileRef(
                        filename=next_deb,
                        url=f"https://snapshot.debian.org/archive/debian-security/20261216T000000Z/pool/updates/main/r/redis/{next_deb}",
                        sha256="c" * 64,
                    ),
                ],
                recent_dlas=["DLA-4794-1", "DLA-4899-1"],
            )
        ],
    )
    updated_rd = apply_watch_report(tmp_path, rd_watch, apt_snapshot="20261216T000000Z")
    assert len(updated_rd) == 1
    rd_w_after = load_recipe(tmp_path / "recipes/redis/7.0.yaml")
    assert isinstance(rd_w_after, RedisRecipe)
    assert rd_w_after.revision == 1
    assert rd_w_after.tags.immutable == format_debian_immutable_tag(next_redis_ver, 1)


def test_pi_review_hardening_urls_hop_redirects_cross_series_dla_and_legal_docs(
    repo_root: Path, tmp_path: Path
) -> None:
    # 1. Port smuggling & userinfo blocked in URL models and response URL checks
    with pytest.raises(ValidationError, match="port 443"):
        SourceFileRef(
            filename="nginx_1.24.0.orig.tar.gz",
            url="https://launchpad.net:8443/ubuntu/nginx_1.24.0.orig.tar.gz",
        )
    with pytest.raises(ValidationError, match="userinfo"):
        DebianSourceFileRef(
            filename="redis_7.0.15.orig.tar.gz",
            url="https://user:pass@snapshot.debian.org/redis_7.0.15.orig.tar.gz",
            sha256="a" * 64,
        )

    # 2. Hop-by-hop redirect validation rejects intermediate untrusted host even if final host is allowed
    def hop_handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "launchpad.net":
            return httpx.Response(302, headers={"location": "https://evil.example/bounce"})
        raise AssertionError(f"Should never have requested intermediate untrusted host: {request.url}")

    with httpx.Client(transport=httpx.MockTransport(hop_handler)) as c:
        with pytest.raises(ValueError, match="not in allowed hosts"):
            _request_with_safe_redirects(
                c,
                "HEAD",
                "https://launchpad.net/ubuntu/file.dsc",
                frozenset({"launchpad.net", "launchpadlibrarian.net"}),
            )

    # 3. _get_with_retry rejects cross-host redirect outside per-call allowlist
    def watch_redir_handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "ubuntu.com":
            return httpx.Response(302, headers={"location": "https://169.254.169.254/latest/meta-data"})
        raise AssertionError(f"SSRF hop must never be requested: {request.url}")

    with httpx.Client(transport=httpx.MockTransport(watch_redir_handler)) as c:
        with pytest.raises(ValueError, match="not in allowed hosts"):
            _get_with_retry(
                c,
                "https://ubuntu.com/security/cves/CVE-2026-00001.json",
                allowed_hosts=ALLOWED_UBUNTU_SECURITY_HOSTS,
            )

    # 4. Cross-series & codename/suite mismatch blocked by Pydantic validators
    raw_nginx = yaml.safe_load((repo_root / "recipes/nginx/1.24.yaml").read_text(encoding="utf-8"))
    bad_ng_series = copy.deepcopy(raw_nginx)
    bad_ng_series["upstream"]["package_version"] = "1.26.0-1ubuntu1"
    with pytest.raises(ValidationError, match="must belong to series"):
        RECIPE_ADAPTER.validate_python(bad_ng_series)

    bad_ng_tag = copy.deepcopy(raw_nginx)
    bad_ng_tag["base_image"]["tag"] = "22.04"
    with pytest.raises(ValidationError, match="conflicts with upstream.series"):
        RECIPE_ADAPTER.validate_python(bad_ng_tag)

    raw_redis = yaml.safe_load((repo_root / "recipes/redis/7.0.yaml").read_text(encoding="utf-8"))
    bad_rd_series = copy.deepcopy(raw_redis)
    bad_rd_series["upstream"]["package_version"] = "5:7.2.0-1~deb12u1"
    with pytest.raises(ValidationError, match="must belong to series"):
        RECIPE_ADAPTER.validate_python(bad_rd_series)

    bad_rd_suite = copy.deepcopy(raw_redis)
    bad_rd_suite["base_image"]["tag"] = "trixie-slim"
    with pytest.raises(ValidationError, match="conflicts with upstream.suite"):
        RECIPE_ADAPTER.validate_python(bad_rd_suite)

    # 5. parse_debian_sources_stanza with series_prefix ignores cross-series stanzas
    mixed_sources = (
        "Package: redis\n"
        "Version: 5:7.2.1-1~deb12u1\n"
        "Directory: pool/updates/main/r/redis\n"
        "Checksums-Sha256:\n"
        f" {'9' * 64} 1234 redis_7.2.1-1~deb12u1.dsc\n\n"
        "Package: redis\n"
        "Version: 5:7.0.15-1~deb12u10\n"
        "Directory: pool/updates/main/r/redis\n"
        "Checksums-Sha256:\n"
        f" {'2' * 64} 2345 redis_7.0.15-1~deb12u10.dsc\n"
    )
    filtered = parse_debian_sources_stanza(mixed_sources, "redis", series_prefix="7.0")
    assert filtered is not None and filtered[0] == "5:7.0.15-1~deb12u10"

    # 6. Numeric DLA sorting puts DLA-999-1 before DLA-4682-1
    dlas = ["DLA-4682-1", "DLA-999-1", "DLA-4682-2", "DLA-1000-1"]
    assert sorted(dlas, key=_dla_sort_key) == ["DLA-999-1", "DLA-1000-1", "DLA-4682-1", "DLA-4682-2"]

    # 7. Duplicate recipe_path in WatchReport rejected before any file write
    dup_item = DebianWatchResult(
        recipe_path="recipes/redis/7.0.yaml",
        series="7.0",
        suite="bookworm-security",
        component="main",
        current_version="5:7.0.15-1~deb12u10",
        latest_version="5:7.0.15-1~deb12u10",
        evaluated_version="5:7.0.15-1~deb12u10",
        update_available=False,
    )
    with pytest.raises(ValueError, match="Duplicate recipe_path"):
        apply_watch_report(tmp_path, WatchReport(checked_at="2026-12-16T00:00:00Z", redis=[dup_item, dup_item]))

    # 8. validate_repo_references enforces Nginx/Redis legal documents presence
    (tmp_path / "images" / "common").mkdir(parents=True)
    (tmp_path / "images" / "common" / "openels-guard.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    nginx_recipe = load_recipe(repo_root / "recipes/nginx/1.24.yaml")
    redis_recipe = load_recipe(repo_root / "recipes/redis/7.0.yaml")
    with pytest.raises(FileNotFoundError, match="Nginx legal document"):
        validate_repo_references(tmp_path, nginx_recipe)
    with pytest.raises(FileNotFoundError, match="Redis legal document"):
        validate_repo_references(tmp_path, redis_recipe)


def test_api_v1_contract_and_ssot_doc_consistency(repo_root: Path) -> None:
    api_dir = repo_root / "api" / "v1"
    catalog_path = api_dir / "catalog.json"
    assert catalog_path.is_file(), "Missing rendered api/v1/catalog.json"

    # 1. Machine-readable catalog.json contract matches web-casa/pkgswork-els + pkgs.work/els
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    assert catalog["schema_version"] == 1
    assert catalog["project"] == "Pkgs.Work ELS"
    assert catalog["powered_by"] == "OpenELS"
    assert catalog["portal"] == "https://pkgs.work/els"
    assert catalog["organization"] == "https://github.com/web-casa"
    assert catalog["repository"] == "https://github.com/web-casa/pkgswork-els"
    assert catalog["releases_url"] == "https://github.com/web-casa/pkgswork-els/releases"
    assert "web-casa/pkgswork-els" in catalog["oidc_identity_regex"]

    stacks = catalog["stacks"]
    assert len(stacks) == 17
    expected_slugs = {
        "mysql-5.7",
        "mysql-8.0",
        "mysql-backup-8.0",
        "mysql-cluster-8.0",
        "nginx-1.24",
        "postgres-12",
        "postgres-13",
        "python-3.9",
        "redis-6.0",
        "redis-6.2",
        "redis-7.0",
        "ruby-3.0",
        "php-5.6",
        "php-7.4",
        "php-8.0",
        "php-8.1",
        "php-8.2",
    }
    assert {s["slug"] for s in stacks} == expected_slugs

    for entry in stacks:
        assert entry["repository"].startswith("ghcr.io/web-casa/")
        assert entry["detail_api"].startswith("/api/els/v1/")
        data_file = (repo_root / entry["repo_data_path"]).resolve()
        assert data_file.is_relative_to(api_dir.resolve())
        assert data_file.is_file(), f"Missing stack API contract file: {data_file}"
        detail = json.loads(data_file.read_text(encoding="utf-8"))
        assert detail["schema_version"] == 1
        assert detail["slug"] == entry["slug"]
        assert detail["repository"] == entry["repository"]
        assert detail["product_type"] == entry["product_type"]
        assert detail["series"] == entry["series"]

    # 2. Redundant standalone website/ directory is retired (portal lives in web-casa/pkgswork)
    assert not (repo_root / "website").exists()

    # 3. SSoT documentation consistency across legal, README, workflows, and phase2-4 roadmap
    legal_md = (repo_root / "docs" / "LEGAL_AND_COMPLIANCE.md").read_text(encoding="utf-8")
    phase2_md = (repo_root / "docs" / "PHASE2_4_MULTI_ELS_PLAN.md").read_text(encoding="utf-8")
    readme_md = (repo_root / "README.md").read_text(encoding="utf-8")
    release_yml = (repo_root / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    pr_verify_yml = (repo_root / ".github" / "workflows" / "pr-verify.yml").read_text(encoding="utf-8")
    assert "ghcr.io/web-casa/els-for-php" in legal_md
    assert "OpenELS for PHP" in legal_md
    assert "https://pkgs.work/els" in legal_md
    assert "https://github.com/web-casa/pkgswork-els" in legal_md
    assert "### Released Phase 2 Stacks" in legal_md
    assert "### Planned Phase 3–4 Stacks" in legal_md
    assert "images/mysql/8.0/SOURCE-OFFER.txt" in legal_md
    assert "images/mysql/5.7/SOURCE-OFFER.txt" in legal_md
    assert "images/mysql-backup/8.0/SOURCE-OFFER.txt" in legal_md
    assert "images/mysql-cluster/8.0/SOURCE-OFFER.txt" in legal_md
    assert "images/ruby/3.0/SOURCE-OFFER.txt" in legal_md
    assert "images/redis/6.0/SOURCE-OFFER.txt" in legal_md
    assert "images/runtime-php/common/SOURCE-OFFER.txt" in legal_md
    assert "PHASE2_4_MULTI_ELS_PLAN.md" in legal_md
    assert "LEGAL_AND_COMPLIANCE.md" in phase2_md
    assert "https://pkgs.work/els" in phase2_md
    assert "https://github.com/web-casa/pkgswork-els" in phase2_md
    assert "archive-srpms" in readme_md
    assert "archive-el-srpms" not in readme_md
    assert "/api/els/v1/" in readme_md
    # Pin parity: release.yml and pr-verify.yml must reference the exact same multi-arch MySQL QA digest
    rel_pin = re.search(r'PINNED_MYSQL_QA_IMAGE:\s*"(ghcr\.io/web-casa/mysql-compat@sha256:[0-9a-f]{64})"', release_yml)
    pr_pin = re.search(r'OPENELS_MYSQL80_IMAGE:\s*"(ghcr\.io/web-casa/mysql-compat@sha256:[0-9a-f]{64})"', pr_verify_yml)
    assert rel_pin and pr_pin and rel_pin.group(1) == pr_pin.group(1)
    # Never leak local workstation paths into public docs
    assert "/home/" not in phase2_md and "/home/" not in legal_md

    phase01_path = repo_root / "OPENELS_ARCHITECTURE_AND_PHASE0_1_PLAN.md"
    if phase01_path.is_file():
        phase01_md = phase01_path.read_text(encoding="utf-8")
        assert "Superseded" in phase01_md
        assert "docs/LEGAL_AND_COMPLIANCE.md" in phase01_md
        assert "docs/PHASE2_4_MULTI_ELS_PLAN.md" in phase01_md


def test_rpmvercmp_and_evr_semantics() -> None:
    # Standard numeric vs lexical ordering (11.el9_9 > 2.el9_9!)
    assert compare_rpm_evr("0:13.23-11.el9_9", "0:13.23-2.el9_9") == 1
    assert compare_rpm_evr("0:13.23-11.el9_9", "0:13.23-11.el9_9") == 0
    assert compare_rpm_evr("0:13.23-6.el9_8", "0:13.23-11.el9_9") == -1
    # Epoch precedence
    assert compare_rpm_evr("1:1.0-1.el9", "0:99.0-99.el9") == 1
    assert compare_rpm_evr("13.23-11.el9_9", "0:13.23-11.el9_9") == 0
    # Tilde (~) sorts strictly before EOS; caret (^) sorts after EOS and before any char
    assert rpmvercmp("13.23~rc1", "13.23") == -1
    assert rpmvercmp("13.23", "13.23^git20261201") == -1
    assert rpmvercmp("13.23^git20261201", "13.23.1") == -1
    # Leading zeros & numeric > alpha
    assert rpmvercmp("001", "1") == 0
    assert rpmvercmp("1", "a") == 1
    # Immutable tag formatting
    assert format_el_immutable_tag("0:13.23-11.el9_9", 1) == "13.23-11.el9_9-r1"
    assert format_el_immutable_tag("2:6.2.24-2.el9_9", 2) == "2.6.2.24-2.el9_9-r2"


def test_spdx_fedora_license_expression_ast_parser() -> None:
    # Critical regression: SPDX '-or-later' must NEVER be tokenized as boolean OR!
    r_glibc = evaluate_rpm_license(
        "LGPL-2.1-or-later AND BSD-3-Clause AND LGPL-2.1-or-later WITH GCC-exception-2.0 AND MIT"
    )
    assert r_glibc.requires_copyleft is True
    assert r_glibc.parse_error is None

    r_ca = evaluate_rpm_license("MIT AND GPL-2.0-or-later")
    assert r_ca.requires_copyleft is True

    # Genuine dual-licensed OR with permissive alternative (e.g. Perl, libcap)
    r_perl = evaluate_rpm_license("GPL+ or Artistic")
    assert r_perl.requires_copyleft is False
    assert r_perl.contains_any_copyleft is True

    r_libcap = evaluate_rpm_license("BSD or GPLv2")
    assert r_libcap.requires_copyleft is False
    assert r_libcap.contains_any_copyleft is True

    # OR where BOTH branches are Copyleft still requires Copyleft
    r_unistring = evaluate_rpm_license("GPLv2+ or LGPLv3+")
    assert r_unistring.requires_copyleft is True

    # AND binds tighter than OR, plus parenthesized dual-license AND mandatory MPLv2.0
    r_ssl_pm = evaluate_rpm_license("(GPL+ or Artistic) and MPLv2.0")
    assert r_ssl_pm.requires_copyleft is True

    # SPDX 2.x '+' suffixes, GFDL '-no-invariants-or-later', and case-insensitive 'with' exceptions
    for copyleft_expr in (
        "GPL-2.0+",
        "LGPL-2.1+",
        "GFDL-1.3-no-invariants-or-later",
        "LGPL-2.1-or-later with GCC-exception-2.0",
    ):
        res = evaluate_rpm_license(copyleft_expr)
        assert res.requires_copyleft is True, f"Expected copyleft for {copyleft_expr!r}, got {res}"
        assert res.parse_error is None

    # Real AlmaLinux dbus expression: '(GPLv2+ or AFL) and GPLv2+' -> copyleft with zero warnings
    r_dbus = evaluate_rpm_license("(GPLv2+ or AFL) and GPLv2+")
    assert r_dbus.requires_copyleft is True
    assert r_dbus.parse_error is None

    # Purely permissive licenses (including legacy Fedora 'BSD with advertising' and AFL)
    for perm in (
        "PostgreSQL",
        "Apache-2.0",
        "AFL-2.1",
        "MIT",
        "BSD",
        "BSD with advertising",
        "Public Domain",
        "Python",
        "zlib and Boost",
    ):
        res = evaluate_rpm_license(perm)
        assert res.requires_copyleft is False, f"Expected permissive for {perm!r}, got {res}"
        assert res.parse_error is None

    # Unrecognized / unknown atoms MUST fail closed as copyleft (P1-1)
    for unknown in ("CustomUnknown-1.0", "MIT AND MysteryLicense-2.0"):
        res = evaluate_rpm_license(unknown)
        assert res.requires_copyleft is True, f"Unrecognized atom must fail closed: {unknown!r}"
        assert res.parse_error is not None and "unrecognized license atom" in res.parse_error.lower()

    # Malformed or empty expressions must fail closed (requires_copyleft=True)
    for bad in ("", "   ", "(GPLv2 and", "MIT AND"):
        res = evaluate_rpm_license(bad)
        assert res.requires_copyleft is True
        assert res.parse_error is not None


def test_almalinux_oval_and_errata_cross_stream_isolation_and_openvex(repo_root: Path) -> None:
    recipe = load_recipe(repo_root / "recipes/postgres/13.yaml")
    assert isinstance(recipe, PostgresRecipe)

    # Errata feed contains:
    #  1) Non-modular PG 13 ALSA-2026:106276 (CVE-2026-6460 verified in OVAL, CVE-2026-99991 errata-only!)
    #  2) Modular PG 15 ALSA-2026:105231 (MUST NOT bleed into PG 13!)
    #  3) Pre-EOL baseline ALSA-2026:0491 (0:13.23-1.el9_7 == eol_baseline_evr, MUST be excluded!)
    fake_errata = {
        "schema_version": 1,
        "data": [
            {
                "id": "ALSA-2026:0491",
                "type": "security",
                "references": [{"type": "cve", "id": "CVE-2025-12817"}],
                "packages": [
                    {"name": "postgresql-server", "epoch": "0", "version": "13.23", "release": "1.el9_7", "arch": "x86_64", "module": None},
                    {"name": "postgresql-server", "epoch": "0", "version": "13.23", "release": "1.el9_7", "arch": "aarch64", "module": None},
                ],
            },
            {
                "id": "ALSA-2026:105231",
                "type": "security",
                "references": [{"type": "cve", "id": "CVE-2026-55555"}],
                "packages": [
                    {"name": "postgresql-server", "epoch": "0", "version": "15.20", "release": "1.module_el9.9.0+379+ba2165e5", "arch": "x86_64", "module": "postgresql:15:90500"},
                    {"name": "postgresql-server", "epoch": "0", "version": "15.20", "release": "1.module_el9.9.0+379+ba2165e5", "arch": "aarch64", "module": "postgresql:15:90500"},
                ],
            },
            {
                "id": "ALSA-2026:106276",
                "type": "security",
                "references": [
                    {"type": "cve", "id": "CVE-2026-6460"},
                    {"type": "cve", "id": "CVE-2026-99991"},
                ],
                "packages": [
                    {"name": "postgresql-server", "epoch": "0", "version": "13.23", "release": "11.el9_9", "arch": "x86_64", "module": None},
                    {"name": "postgresql-server", "epoch": "0", "version": "13.23", "release": "11.el9_9", "arch": "aarch64", "module": None},
                ],
            },
        ],
    }

    fake_oval = b"""<?xml version="1.0" encoding="UTF-8"?>
<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"
                  xmlns:linux="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux">
  <definitions>
    <definition id="oval:org.almalinux.alsa:def:2026106276" version="1" class="patch">
      <metadata>
        <title>ALSA-2026:106276: postgresql security update (Important)</title>
        <reference ref_id="CVE-2026-6460" source="CVE"/>
      </metadata>
      <criteria>
        <criterion test_ref="oval:t:1"/>
        <criterion test_ref="oval:t:neg" negate="true"/>
      </criteria>
    </definition>
    <definition id="oval:org.almalinux.alsa:def:202610627602" version="1" class="patch">
      <metadata>
        <title>ALSA-2026:106276: postgresql duplicate definition merge check</title>
        <reference ref_id="CVE-2026-6461" source="CVE"/>
      </metadata>
      <criteria>
        <criterion test_ref="oval:t:1"/>
      </criteria>
    </definition>
    <definition id="oval:org.almalinux.alsa:def:2026105231" version="1" class="patch">
      <metadata>
        <title>ALSA-2026:105231: postgresql:15 security update (Important)</title>
        <reference ref_id="CVE-2026-55555" source="CVE"/>
      </metadata>
      <criteria>
        <criterion test_ref="oval:t:2"/>
      </criteria>
    </definition>
  </definitions>
  <tests>
    <linux:rpminfo_test id="oval:t:1"><linux:object object_ref="oval:o:1"/><linux:state state_ref="oval:s:1"/></linux:rpminfo_test>
    <linux:rpminfo_test id="oval:t:neg"><linux:object object_ref="oval:o:1"/><linux:state state_ref="oval:s:neg"/></linux:rpminfo_test>
    <linux:rpminfo_test id="oval:t:2"><linux:object object_ref="oval:o:1"/><linux:state state_ref="oval:s:2"/></linux:rpminfo_test>
  </tests>
  <objects>
    <linux:rpminfo_object id="oval:o:1"><linux:name>postgresql-server</linux:name></linux:rpminfo_object>
  </objects>
  <states>
    <linux:rpminfo_state id="oval:s:1"><linux:evr operation="less than">0:13.23-11.el9_9</linux:evr><linux:arch>x86_64|aarch64</linux:arch></linux:rpminfo_state>
    <linux:rpminfo_state id="oval:s:neg"><linux:evr operation="less than">0:13.23-99.el9_9</linux:evr><linux:arch>x86_64|aarch64</linux:arch></linux:rpminfo_state>
    <linux:rpminfo_state id="oval:s:2"><linux:evr operation="less than">0:15.20-1.module_el9.9.0+379+ba2165e5</linux:evr><linux:arch>x86_64|aarch64</linux:arch></linux:rpminfo_state>
  </states>
</oval_definitions>"""

    parsed_oval = parse_almalinux_oval_xml(fake_oval, {"postgresql-server"}, module_stream=None)
    assert list(parsed_oval.keys()) == ["ALSA-2026:106276"]
    # Duplicate ALSA definitions must merge CVEs and negated criterion (0:13.23-99.el9_9) must be skipped
    assert parsed_oval["ALSA-2026:106276"].cves == ("CVE-2026-6460", "CVE-2026-6461")
    assert parsed_oval["ALSA-2026:106276"].package_fixes == (
        ("postgresql-server", "0:13.23-11.el9_9", ("x86_64", "aarch64")),
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "errata.almalinux.org":
            return httpx.Response(200, json=fake_errata)
        if request.url.host == "security.almalinux.org":
            return httpx.Response(200, content=fake_oval)
        raise AssertionError(f"Unexpected URL: {request.url}")

    client = httpx.Client(transport=httpx.MockTransport(handler))
    res = watch_almalinux_recipe(client, "recipes/postgres/13.yaml", recipe, pinned_only=True)
    assert res.recent_alsas == ["ALSA-2026:106276"]
    assert res.post_eol_cves == ["CVE-2026-6460", "CVE-2026-99991"]
    # Only OVAL + Errata dual-confirmed CVE enters verified_fixed_cves
    assert res.verified_fixed_cves == ["CVE-2026-6460"]

    vex = generate_openvex(
        recipe=recipe,
        image_ref=f"{recipe.full_image_repo()}:{recipe.tags.immutable}",
        image_digest="sha256:" + "e" * 64,
        vuln_ids=res.post_eol_cves,
        verified_fixed_ids=set(res.verified_fixed_cves),
        advisory_details=res.oval_cross_check,
    )
    by_id = {s["vulnerability"]["name"]: s for s in vex["statements"]}
    assert by_id["CVE-2026-6460"]["status"] == "fixed"
    assert by_id["CVE-2026-99991"]["status"] == "under_investigation"
    assert "pkg:rpm/almalinux/postgresql@" in by_id["CVE-2026-6460"]["products"][0]["subcomponents"][0]["@id"]


def test_rpm_copyleft_manifest_enforces_100pct_archive_coverage(repo_root: Path) -> None:
    recipe = load_recipe(repo_root / "recipes/postgres/13.yaml")
    assert isinstance(recipe, PostgresRecipe)

    tsv = "\n".join(
        [
            "gpg-pubkey\t0:d36cb86c-61e69359\t(none)\t(none)\tpubkey",
            "postgresql-server\t0:13.23-11.el9_9\tx86_64\tpostgresql-13.23-11.el9_9.src.rpm\tPostgreSQL",
            "glibc\t0:2.34-290.el9_9.3\tx86_64\tglibc-2.34-290.el9_9.3.src.rpm\tLGPL-2.1-or-later AND BSD-3-Clause",
            "bash\t0:5.1.8-9.el9\tx86_64\tbash-5.1.8-9.el9.src.rpm\tGPLv3+",
            "perl-Carp\t0:1.50-460.el9\tnoarch\tperl-Carp-1.50-460.el9.src.rpm\tGPL+ or Artistic",
        ]
    )
    pkgs = parse_rpm_inspection_tsv(tsv)
    assert len(pkgs) == 4  # gpg-pubkey skipped

    # Missing bash SRPM must fail Gate G5 when require_complete_archive=True
    incomplete_index = {
        "schema_version": 1,
        "base_image_digest": recipe.base_image.digest,
        "base_release_tag": recipe.base_srpm_release_tag(),
        "base_bundle_sha256": "a" * 64,
        "incremental_bundle_sha256": "b" * 64,
        "base_bundle_reused": False,
        "srpms": [
            {
                "filename": "glibc-2.34-290.el9_9.3.src.rpm",
                "sha256": "1" * 64,
                "size_bytes": 1234,
                "repo_id": "baseos",
                "layer": "incremental",
                "downloaded_and_bundled": True,
                "archive_release_tag": "postgres-13.23-11.el9_9-r1",
                "archive_asset_name": "postgres-13.23-11.el9_9-r1-incremental-copyleft-srpms.tar",
                "upstream_url": "https://vault.almalinux.org/9.9/BaseOS/Source/Packages/glibc-2.34-290.el9_9.3.src.rpm",
            }
        ],
    }
    with pytest.raises(RuntimeError, match="Gate G5 failure"):
        build_rpm_copyleft_source_manifest(
            recipe=recipe,
            recipe_rel_path="recipes/postgres/13.yaml",
            image_ref=f"{recipe.full_image_repo()}:{recipe.tags.immutable}",
            image_digest="sha256:" + "f" * 64,
            packages=pkgs,
            srpm_archive_index=incomplete_index,
            require_complete_archive=True,
        )

    # Complete archive passes Gate G5 and reports dual-licensed perl-Carp separately
    complete_index = copy.deepcopy(incomplete_index)
    complete_index["srpms"].append(
        {
            "filename": "bash-5.1.8-9.el9.src.rpm",
            "sha256": "2" * 64,
            "size_bytes": 5678,
            "repo_id": "baseos",
            "layer": "base",
            "downloaded_and_bundled": True,
            "archive_release_tag": recipe.base_srpm_release_tag(),
            "archive_asset_name": f"{recipe.base_srpm_release_tag()}-copyleft-srpms.tar",
            "upstream_url": "https://vault.almalinux.org/9.9/BaseOS/Source/Packages/bash-5.1.8-9.el9.src.rpm",
        }
    )
    manifest = build_rpm_copyleft_source_manifest(
        recipe=recipe,
        recipe_rel_path="recipes/postgres/13.yaml",
        image_ref=f"{recipe.full_image_repo()}:{recipe.tags.immutable}",
        image_digest="sha256:" + "f" * 64,
        packages=pkgs,
        srpm_archive_index=complete_index,
        require_complete_archive=True,
    )
    assert manifest["gpl_lgpl_source_package_count"] == 2
    assert manifest["copyleft_srpms_archived_count"] == 2
    assert manifest["copyleft_srpms_missing_archive_count"] == 0
    assert manifest["gate_g5_complete_archive_enforced"] is True
    assert [e["sourcerpm"] for e in manifest["dual_licensed_permissive_elected_packages"]] == [
        "perl-Carp-1.50-460.el9.src.rpm"
    ]

    # Metadata-only index (downloaded_and_bundled=False) MUST fail Gate G5 (P1-3)
    metadata_only_index = copy.deepcopy(complete_index)
    metadata_only_index["srpms"][0]["downloaded_and_bundled"] = False
    with pytest.raises(RuntimeError, match="Gate G5 failure"):
        build_rpm_copyleft_source_manifest(
            recipe=recipe,
            recipe_rel_path="recipes/postgres/13.yaml",
            image_ref=f"{recipe.full_image_repo()}:{recipe.tags.immutable}",
            image_digest="sha256:" + "f" * 64,
            packages=pkgs,
            srpm_archive_index=metadata_only_index,
            require_complete_archive=True,
        )

    # Missing base_bundle_sha256 MUST fail Gate G5 even when all SRPM filenames exist (P1-3)
    missing_bundle_sha = copy.deepcopy(complete_index)
    missing_bundle_sha["base_bundle_sha256"] = None
    with pytest.raises(RuntimeError, match="Gate G5 failure"):
        build_rpm_copyleft_source_manifest(
            recipe=recipe,
            recipe_rel_path="recipes/postgres/13.yaml",
            image_ref=f"{recipe.full_image_repo()}:{recipe.tags.immutable}",
            image_digest="sha256:" + "f" * 64,
            packages=pkgs,
            srpm_archive_index=missing_bundle_sha,
            require_complete_archive=True,
        )


def test_postgres_watch_apply_and_base_refresh_atomic(repo_root: Path, tmp_path: Path) -> None:
    pg_dir = tmp_path / "recipes" / "postgres"
    pg_dir.mkdir(parents=True)
    target = pg_dir / "13.yaml"
    target.write_text((repo_root / "recipes/postgres/13.yaml").read_text(encoding="utf-8"), encoding="utf-8")
    current = load_recipe(target)
    assert isinstance(current, PostgresRecipe)

    new_evr = "0:13.23-12.el9_9"
    new_srpm_name = "postgresql-13.23-12.el9_9.src.rpm"
    new_locked = [
        AlmalinuxLockedRpmRef(
            name=r.name,
            evr=new_evr,
            arch=r.arch,
            repo_id=r.repo_id,
            filename=r.filename.replace("11.el9_9", "12.el9_9"),
            sha256="9" * 64,
            srpm=new_srpm_name,
        )
        for r in current.upstream.locked_rpms
    ]
    new_srpm = AlmalinuxSrpmRef(
        filename=new_srpm_name,
        repo_id="appstream",
        url=f"https://vault.almalinux.org/9.9/AppStream/Source/Packages/{new_srpm_name}",
        sha256="8" * 64,
    )
    report = WatchReport(
        checked_at="2026-12-16T00:00:00Z",
        postgres=[
            AlmalinuxWatchResult(
                recipe_path="recipes/postgres/13.yaml",
                series="13",
                el_major=9,
                el_minor="9.9",
                module_stream=None,
                current_evr=current.upstream.package_evr,
                latest_evr=new_evr,
                evaluated_evr=new_evr,
                update_available=True,
                locked_rpms=new_locked,
                primary_srpm=new_srpm,
                recent_alsas=["ALSA-2026:109999"],
                post_eol_cves=["CVE-2026-6460"],
                verified_fixed_cves=["CVE-2026-6460"],
            )
        ],
    )
    updated = apply_watch_report(tmp_path, report)
    assert updated == [target]
    after = load_recipe(target)
    assert isinstance(after, PostgresRecipe)
    assert after.upstream.package_evr == new_evr
    assert after.tags.immutable == "13.23-12.el9_9-r1"

    # Base image digest refresh works cleanly with current_snapshot=None for AlmaLinux recipes
    base_report = BaseWatchReport(
        checked_at="2026-12-16T00:00:00Z",
        updates=[
            BaseImageUpdate(
                recipe_path="recipes/postgres/13.yaml",
                repository=after.base_image.repository,
                tag=after.base_image.tag,
                current_digest=after.base_image.digest,
                latest_digest="sha256:" + "7" * 64,
                current_snapshot=None,
                proposed_snapshot=None,
                update_available=True,
            )
        ],
    )
    updated_base = apply_base_report(tmp_path, base_report)
    assert updated_base == [target]
    after_base = load_recipe(target)
    assert isinstance(after_base, PostgresRecipe)
    assert after_base.revision == 2
    assert after_base.tags.immutable == "13.23-12.el9_9-r2"
    assert after_base.base_image.digest == "sha256:" + "7" * 64


def test_stage2b1_pi_review_hardening_gpg_decompress_dockerfile_and_srpm_archiver(
    repo_root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import gzip
    import lzma
    import openels.verify_source as vs

    # 1. Single primary GPG key parser extracts ONLY primary fingerprint and rejects multi-key / subkey-only
    single_with_sub = (
        "pub:-:4096:1:D36CB86CB86B3716:1642502489:::-:::scESC::::::23::0:\n"
        "fpr:::::::::BF18AC2876178908D6E71267D36CB86CB86B3716:\n"
        "uid:-::::1642502489::HASH::AlmaLinux OS 9 <packager@almalinux.org>::::::::::0:\n"
        "sub:-:4096:1:1111222233334444:1642502489::::::e::::::23:\n"
        "fpr:::::::::AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:\n"
    )
    assert (
        _parse_single_primary_gpg_fingerprint(single_with_sub)
        == "BF18AC2876178908D6E71267D36CB86CB86B3716"
    )

    multi_key_bundle = single_with_sub + (
        "pub:-:4096:1:9999888877776666:1642502489:::-:::scESC::::::23::0:\n"
        "fpr:::::::::BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB:\n"
    )
    with pytest.raises(RuntimeError, match="multiple public keys"):
        _parse_single_primary_gpg_fingerprint(multi_key_bundle)

    subkey_only = (
        "sub:-:4096:1:1111222233334444:1642502489::::::e::::::23:\n"
        "fpr:::::::::BF18AC2876178908D6E71267D36CB86CB86B3716:\n"
    )
    with pytest.raises(RuntimeError, match="pub_count=0"):
        _parse_single_primary_gpg_fingerprint(subkey_only)

    # 2. Bounded decompression rejects gzip/xz bombs and oversized XML
    big_gz = gzip.compress(b"A" * 2048)
    assert decompress_bounded(big_gz, "primary.xml.gz", max_bytes=2048) == b"A" * 2048
    with pytest.raises(ValueError, match="exceeds limit"):
        decompress_bounded(big_gz, "primary.xml.gz", max_bytes=1024)

    big_xz = lzma.compress(b"B" * 2048)
    assert decompress_bounded(big_xz, "primary.xml.xz", max_bytes=2048) == b"B" * 2048
    with pytest.raises(ValueError, match="exceeds limit"):
        decompress_bounded(big_xz, "primary.xml.xz", max_bytes=1024)

    # Full-buffer DOCTYPE rejection even past 64 KiB
    late_doctype = b"<?xml version='1.0'?>\n<!-- " + (b"x" * 70_000) + b" -->\n<!DOCTYPE foo><root/>"
    with pytest.raises(ValueError, match="DOCTYPE or ENTITY"):
        parse_almalinux_oval_xml(late_doctype, {"postgresql-server"})

    # 3. Rendered Postgres 13 Dockerfile enforces bash pipefail, rpm --test preflight, 0750 home dir, GPG sig presence, and full legal notices
    pg_df = (repo_root / "images" / "postgres" / "13" / "Dockerfile").read_text(encoding="utf-8")
    assert 'SHELL ["/bin/bash", "-o", "pipefail", "-c"]' in pg_df
    assert "chmod 0750 /var/lib/postgresql" in pg_df
    assert "chmod 1777 /var/lib/postgresql" not in pg_df
    assert "SIGPGP:pgpsig" in pg_df
    assert "rpm -Uvh --test /tmp/openels-rpms/*.rpm" in pg_df
    assert "COPY --chmod=0644 common/LICENSE-APACHE-2.0 /usr/share/doc/openels/LICENSE-APACHE-2.0" in pg_df
    assert "COPY --chmod=0644 postgres/13/DOCKER-POSTGRES-AUTHORS /usr/share/doc/openels/DOCKER-POSTGRES-AUTHORS" in pg_df

    # 3b. Truncated gzip stream rejected, non-numeric Debian epoch rejected, and non-pubkey RPM missing SOURCERPM fails closed in Gate G5
    with pytest.raises(ValueError, match="Truncated or incomplete gzip stream"):
        decompress_bounded(big_gz[:-8], "primary.xml.gz", max_bytes=4096)
    with pytest.raises(ValueError, match="Invalid non-numeric Debian epoch"):
        compare_deb_versions("abc:1.0-1", "1.0-1")
    orphan_pkgs = parse_rpm_inspection_tsv(
        "gpg-pubkey\t0:d36cb86c-61e69359\t(none)\t(none)\tpubkey\n"
        "custom-gpl-bin\t0:1.0-1.el9\tx86_64\t(none)\tGPLv3+\n"
    )
    assert len(orphan_pkgs) == 1 and orphan_pkgs[0].sourcerpm.startswith("<MISSING-SOURCERPM:")
    with pytest.raises(RuntimeError, match="no SOURCERPM recorded in rpmdb"):
        build_rpm_copyleft_source_manifest(
            recipe=load_recipe(repo_root / "recipes/postgres/13.yaml"),
            recipe_rel_path="recipes/postgres/13.yaml",
            image_ref="ghcr.io/web-casa/postgres-compat:13.23-11.el9_9-r1",
            image_digest="sha256:" + "d" * 64,
            packages=orphan_pkgs,
            srpm_archive_index={
                "base_image_digest": load_recipe(repo_root / "recipes/postgres/13.yaml").base_image.digest,
                "srpms": [],
            },
            require_complete_archive=True,
        )

    # 4. Offline archive_almalinux_copyleft_srpms test: path traversal rejection, deterministic tar,
    #    reused base index GPG cross-check, and tampered base index rejection
    recipe = load_recipe(repo_root / "recipes/postgres/13.yaml")
    assert isinstance(recipe, PostgresRecipe)

    with pytest.raises(ValueError, match="Invalid app_release_tag"):
        archive_almalinux_copyleft_srpms(
            recipe=recipe,
            image_copyleft_srpms={"bash-5.1.8-9.el9.src.rpm"},
            base_copyleft_srpms={"bash-5.1.8-9.el9.src.rpm"},
            out_dir=tmp_path / "bad",
            app_release_tag="../escape",
        )

    bash_bytes = b"FAKE-BASH-SRPM-PAYLOAD-v1"
    glibc_bytes = b"FAKE-GLIBC-SRPM-PAYLOAD-v2"
    bash_sha = hashlib.sha256(bash_bytes).hexdigest()
    glibc_sha = hashlib.sha256(glibc_bytes).hexdigest()

    fake_source_pkgs = [
        RpmRepoPackage(
            name="bash",
            arch="src",
            epoch=0,
            version="5.1.8",
            release="9.el9",
            evr="0:5.1.8-9.el9",
            checksum=bash_sha,
            checksum_type="sha256",
            location_href="Packages/bash-5.1.8-9.el9.src.rpm",
            sourcerpm="",
            size=len(bash_bytes),
            license_expr="GPLv3+",
            is_modular=False,
        ),
        RpmRepoPackage(
            name="glibc",
            arch="src",
            epoch=0,
            version="2.34",
            release="290.el9_9.3",
            evr="0:2.34-290.el9_9.3",
            checksum=glibc_sha,
            checksum_type="sha256",
            location_href="Packages/glibc-2.34-290.el9_9.3.src.rpm",
            sourcerpm="",
            size=len(glibc_bytes),
            license_expr="LGPL-2.1-or-later",
            is_modular=False,
        ),
    ]
    fetched_urls: list[str] = []

    def mock_handler(request: httpx.Request) -> httpx.Response:
        fetched_urls.append(str(request.url))
        if request.url.path.endswith("/bash-5.1.8-9.el9.src.rpm"):
            return httpx.Response(200, content=bash_bytes)
        if request.url.path.endswith("/glibc-2.34-290.el9_9.3.src.rpm"):
            return httpx.Response(200, content=glibc_bytes)
        return httpx.Response(404)

    real_httpx_client = httpx.Client
    monkeypatch.setattr(vs, "_prepare_almalinux_keyring", lambda client, rec, td: td / "mock.gpg")
    monkeypatch.setattr(
        vs,
        "_fetch_verified_rpm_primary_packages",
        lambda client, base, kr, require_gpg=True: fake_source_pkgs if "BaseOS" in base else [],
    )
    monkeypatch.setattr(
        vs.httpx,
        "Client",
        lambda **kwargs: real_httpx_client(transport=httpx.MockTransport(mock_handler)),
    )

    out1 = tmp_path / "run1"
    idx1 = archive_almalinux_copyleft_srpms(
        recipe=recipe,
        image_copyleft_srpms={"bash-5.1.8-9.el9.src.rpm", "glibc-2.34-290.el9_9.3.src.rpm"},
        base_copyleft_srpms={"bash-5.1.8-9.el9.src.rpm"},
        out_dir=out1,
        app_release_tag="postgres-13.23-11.el9_9-r1",
    )
    assert idx1["base_bundle_reused"] is False
    assert idx1["base_srpm_count"] == 1
    assert idx1["incremental_srpm_count"] == 1
    assert len(idx1["base_bundle_sha256"]) == 64
    assert len(idx1["incremental_bundle_sha256"]) == 64
    base_index_file = out1 / f"{recipe.base_srpm_release_tag()}-index.json"
    assert base_index_file.is_file()

    # Second identical fresh run produces bit-for-bit identical deterministic tar SHA-256
    out2 = tmp_path / "run2"
    idx2 = archive_almalinux_copyleft_srpms(
        recipe=recipe,
        image_copyleft_srpms={"bash-5.1.8-9.el9.src.rpm", "glibc-2.34-290.el9_9.3.src.rpm"},
        base_copyleft_srpms={"bash-5.1.8-9.el9.src.rpm"},
        out_dir=out2,
        app_release_tag="postgres-13.23-11.el9_9-r1",
    )
    assert idx2["base_bundle_sha256"] == idx1["base_bundle_sha256"]
    assert idx2["incremental_bundle_sha256"] == idx1["incremental_bundle_sha256"]

    # Reuse run with verified base_only_index skips downloading bash SRPM and passes Gate G5
    fetched_urls.clear()
    base_only_index = json.loads(base_index_file.read_text(encoding="utf-8"))
    out3 = tmp_path / "run3"
    idx3 = archive_almalinux_copyleft_srpms(
        recipe=recipe,
        image_copyleft_srpms={"bash-5.1.8-9.el9.src.rpm", "glibc-2.34-290.el9_9.3.src.rpm"},
        base_copyleft_srpms={"bash-5.1.8-9.el9.src.rpm"},
        out_dir=out3,
        app_release_tag="postgres-13.23-11.el9_9-r1",
        existing_base_index=base_only_index,
    )
    assert idx3["base_bundle_reused"] is True
    assert idx3["base_bundle_sha256"] == idx1["base_bundle_sha256"]
    assert not any("bash-5.1.8-9.el9.src.rpm" in u for u in fetched_urls)
    assert any("glibc-2.34-290.el9_9.3.src.rpm" in u for u in fetched_urls)

    # Gate G5 accepts the reused index cleanly
    pkgs = parse_rpm_inspection_tsv(
        "bash\t0:5.1.8-9.el9\tx86_64\tbash-5.1.8-9.el9.src.rpm\tGPLv3+\n"
        "glibc\t0:2.34-290.el9_9.3\tx86_64\tglibc-2.34-290.el9_9.3.src.rpm\tLGPL-2.1-or-later\n"
    )
    g5 = build_rpm_copyleft_source_manifest(
        recipe=recipe,
        recipe_rel_path="recipes/postgres/13.yaml",
        image_ref=f"{recipe.full_image_repo()}:{recipe.tags.immutable}",
        image_digest="sha256:" + "c" * 64,
        packages=pkgs,
        srpm_archive_index=idx3,
        require_complete_archive=True,
    )
    assert g5["copyleft_srpms_archived_count"] == 2
    assert g5["copyleft_srpms_missing_archive_count"] == 0

    # Tampered existing_base_index SHA-256 must fail closed against GPG-signed catalog (P1-4)
    tampered_sha = copy.deepcopy(base_only_index)
    tampered_sha["srpms"][0]["sha256"] = "0" * 64
    with pytest.raises(RuntimeError, match="SHA-256 mismatch against GPG-signed vault"):
        archive_almalinux_copyleft_srpms(
            recipe=recipe,
            image_copyleft_srpms={"bash-5.1.8-9.el9.src.rpm"},
            base_copyleft_srpms={"bash-5.1.8-9.el9.src.rpm"},
            out_dir=tmp_path / "tampered1",
            app_release_tag="postgres-13.23-11.el9_9-r1",
            existing_base_index=tampered_sha,
        )

    # Tampered existing_base_index with downloaded_and_bundled=False must fail closed (P1-4)
    tampered_bundled = copy.deepcopy(base_only_index)
    tampered_bundled["srpms"][0]["downloaded_and_bundled"] = False
    with pytest.raises(RuntimeError, match="downloaded_and_bundled=True"):
        archive_almalinux_copyleft_srpms(
            recipe=recipe,
            image_copyleft_srpms={"bash-5.1.8-9.el9.src.rpm"},
            base_copyleft_srpms={"bash-5.1.8-9.el9.src.rpm"},
            out_dir=tmp_path / "tampered2",
            app_release_tag="postgres-13.23-11.el9_9-r1",
            existing_base_index=tampered_bundled,
        )


def test_ubuntu_usn_oval_bulk_cross_check_bz2_bounds_and_xxe_guard(repo_root: Path) -> None:
    import bz2

    # 1. Bounded bz2 decompression enforces size cap and distinguishes truncated streams
    payload_bz2 = bz2.compress(b"C" * 2048)
    assert decompress_bounded(payload_bz2, "com.ubuntu.noble.usn.oval.xml.bz2", max_bytes=2048) == b"C" * 2048
    with pytest.raises(ValueError, match="exceeds limit"):
        decompress_bounded(payload_bz2, "com.ubuntu.noble.usn.oval.xml.bz2", max_bytes=1024)
    with pytest.raises(ValueError, match="Truncated or incomplete bz2 stream"):
        decompress_bounded(payload_bz2[:-6], "com.ubuntu.noble.usn.oval.xml.bz2", max_bytes=4096)

    # 2. Encoding-independent XXE / DOCTYPE / ENTITY rejection (UTF-8, UTF-16LE, UTF-16BE)
    dtd_text = "<?xml version='1.0'?><!DOCTYPE foo [<!ENTITY x 'boom'>]><root>&x;</root>"
    for encoded in (
        dtd_text.encode("utf-8"),
        dtd_text.encode("utf-16-le"),
        b"\xff\xfe" + dtd_text.encode("utf-16-le"),
        b"\xfe\xff" + dtd_text.encode("utf-16-be"),
    ):
        with pytest.raises(ValueError, match="DOCTYPE or ENTITY"):
            parse_ubuntu_usn_oval_xml(encoded)
        with pytest.raises(ValueError, match="DOCTYPE or ENTITY"):
            parse_almalinux_oval_xml(encoded, {"postgresql-server"})

    # 3. Compressed OVAL download cap enforced before decompression
    oversized_bz2 = bz2.compress(b"X" * 4096)
    with httpx.Client(
        transport=httpx.MockTransport(lambda _req: httpx.Response(200, content=oversized_bz2))
    ) as cap_client:
        with pytest.raises(ValueError, match="exceeds limit"):
            _fetch_ubuntu_usn_oval_index(cap_client, "noble", max_compressed_bytes=16)

    # 4. USN OVAL bulk cross-check:
    #    - CVE-2026-88888: fixed in USN-9532-1 (8.0.46-0ubuntu0.24.04.6) -> verified_fixed
    #    - CVE-2026-88889: dual USN regression (USN-9530-1 at .4 superseded by USN-9530-2 at .8),
    #      evaluated_version (.6) is between .4 and .8 -> MUST NOT be verified_fixed (P1-1)
    #    - CVE-2026-88890: unfixed (fixed only at .9 > .6) -> MUST NOT be verified_fixed
    #    - CVE-2026-88891: singular "package binary" + var_ref constant_variable -> verified_fixed
    #    - CVE-2026-88892: absent from OVAL, ubuntu.com times out -> conservative ubuntu_api_unavailable
    fake_usn_oval = b"""<?xml version="1.0" encoding="UTF-8"?>
<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"
                  xmlns:linux="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux">
  <definitions>
    <definition id="oval:com.ubuntu.noble:def:953210000000" class="patch" version="1">
      <metadata>
        <title>USN-9532-1 -- MySQL vulnerabilities</title>
        <reference source="USN" ref_id="USN-9532-1" />
        <reference source="CVE" ref_id="CVE-2026-88888" />
        <advisory><cve priority="high">CVE-2026-88888</cve></advisory>
      </metadata>
      <criteria>
        <criterion test_ref="oval:t:fixed" />
        <criterion test_ref="oval:t:neg" negate="true" />
      </criteria>
    </definition>
    <definition id="oval:com.ubuntu.noble:def:953010000000" class="patch" version="1">
      <metadata>
        <title>USN-9530-1 -- initial incomplete fix</title>
        <reference source="USN" ref_id="USN-9530-1" />
        <reference source="CVE" ref_id="CVE-2026-88889" />
        <advisory><cve priority="high">CVE-2026-88889</cve></advisory>
      </metadata>
      <criteria>
        <criterion test_ref="oval:t:older" />
      </criteria>
    </definition>
    <definition id="oval:com.ubuntu.noble:def:953020000000" class="patch" version="1">
      <metadata>
        <title>USN-9530-2 -- regression follow-up fix</title>
        <reference source="USN" ref_id="USN-9530-2" />
        <reference source="CVE" ref_id="CVE-2026-88889" />
        <advisory><cve priority="high">CVE-2026-88889</cve></advisory>
      </metadata>
      <criteria>
        <criterion test_ref="oval:t:newer" />
      </criteria>
    </definition>
    <definition id="oval:com.ubuntu.noble:def:953310000000" class="patch" version="1">
      <metadata>
        <title>USN-9533-1 -- newer unfixed advisory</title>
        <reference source="USN" ref_id="USN-9533-1" />
        <reference source="CVE" ref_id="CVE-2026-88890" />
        <advisory><cve priority="medium">CVE-2026-88890</cve></advisory>
      </metadata>
      <criteria>
        <criterion test_ref="oval:t:unfixed" />
      </criteria>
    </definition>
    <definition id="oval:com.ubuntu.noble:def:953410000000" class="patch" version="1">
      <metadata>
        <title>USN-9534-1 -- singular binary + var_ref</title>
        <reference source="USN" ref_id="USN-9534-1" />
        <reference source="CVE" ref_id="CVE-2026-88891" />
        <advisory><cve priority="low">CVE-2026-88891</cve></advisory>
      </metadata>
      <criteria>
        <criterion test_ref="oval:t:varref" />
      </criteria>
    </definition>
  </definitions>
  <tests>
    <linux:dpkginfo_test id="oval:t:fixed">
      <linux:object object_ref="oval:o:mysql" />
      <linux:state state_ref="oval:s:fixed" />
    </linux:dpkginfo_test>
    <linux:dpkginfo_test id="oval:t:neg">
      <linux:object object_ref="oval:o:mysql" />
      <linux:state state_ref="oval:s:future" />
    </linux:dpkginfo_test>
    <linux:dpkginfo_test id="oval:t:older">
      <linux:object object_ref="oval:o:mysql" />
      <linux:state state_ref="oval:s:older" />
    </linux:dpkginfo_test>
    <linux:dpkginfo_test id="oval:t:newer">
      <linux:object object_ref="oval:o:mysql" />
      <linux:state state_ref="oval:s:newer" />
    </linux:dpkginfo_test>
    <linux:dpkginfo_test id="oval:t:unfixed">
      <linux:object object_ref="oval:o:mysql" />
      <linux:state state_ref="oval:s:unfixed" />
    </linux:dpkginfo_test>
    <linux:dpkginfo_test id="oval:t:varref">
      <linux:object object_ref="oval:o:singular" />
      <linux:state state_ref="oval:s:fixed" />
    </linux:dpkginfo_test>
  </tests>
  <objects>
    <linux:dpkginfo_object id="oval:o:mysql" comment="The 'mysql-8.0' package binaries" />
    <linux:dpkginfo_object id="oval:o:singular" comment="The 'mysql-8.0' package binary.">
      <linux:name var_ref="oval:var:mysql_bins" />
    </linux:dpkginfo_object>
  </objects>
  <variables>
    <constant_variable id="oval:var:mysql_bins" datatype="string" version="1" comment="bins">
      <value>mysql-server-8.0</value>
    </constant_variable>
  </variables>
  <states>
    <linux:dpkginfo_state id="oval:s:older">
      <linux:evr operation="less than">8.0.46-0ubuntu0.24.04.4</linux:evr>
    </linux:dpkginfo_state>
    <linux:dpkginfo_state id="oval:s:fixed">
      <linux:evr operation="less than">8.0.46-0ubuntu0.24.04.6</linux:evr>
    </linux:dpkginfo_state>
    <linux:dpkginfo_state id="oval:s:newer">
      <linux:evr operation="less than">8.0.46-0ubuntu0.24.04.8</linux:evr>
    </linux:dpkginfo_state>
    <linux:dpkginfo_state id="oval:s:unfixed">
      <linux:evr operation="less than">8.0.46-0ubuntu0.24.04.9</linux:evr>
    </linux:dpkginfo_state>
    <linux:dpkginfo_state id="oval:s:future">
      <linux:evr operation="less than">8.0.46-0ubuntu0.24.04.99</linux:evr>
    </linux:dpkginfo_state>
  </states>
</oval_definitions>"""
    fake_usn_oval_bz2 = bz2.compress(fake_usn_oval)

    # Verify var_ref binary package name is also indexed alongside singular comment source name
    parsed_idx = parse_ubuntu_usn_oval_xml(fake_usn_oval)
    assert ("mysql-server-8.0", "CVE-2026-88891") in parsed_idx
    assert ("mysql-8.0", "CVE-2026-88891") in parsed_idx

    recipe = load_recipe(repo_root / "recipes/mysql/8.0.yaml")
    assert isinstance(recipe, MysqlRecipe)
    fake_changelog = (
        "mysql-8.0 (8.0.46-0ubuntu0.24.04.6) noble-security; urgency=medium\n\n"
        "  * SECURITY UPDATE: fix CVE-2026-88888, CVE-2026-88889, CVE-2026-88890, CVE-2026-88891, CVE-2026-88892\n\n"
        " -- Ubuntu Security Team <security@ubuntu.com>  Mon, 15 Dec 2026 12:00:00 +0000\n\n"
        "mysql-8.0 (8.0.46-0ubuntu0.24.04.2) noble-security; urgency=medium\n\n"
        "  * Pre-EOL baseline\n"
    )

    ubuntu_fallback_calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "changelogs.ubuntu.com":
            return httpx.Response(200, text=fake_changelog)
        if request.url.host == "security-metadata.canonical.com":
            return httpx.Response(200, content=fake_usn_oval_bz2)
        if request.url.host == "ubuntu.com":
            ubuntu_fallback_calls.append(request.url.path)
            raise httpx.ReadTimeout("simulated slow ubuntu.com")
        raise AssertionError(f"Unexpected host: {request.url}")

    oval_cache: dict = {}
    with httpx.Client(transport=httpx.MockTransport(handler)) as c:
        res = watch_mysql_recipe(
            c,
            "recipes/mysql/8.0.yaml",
            recipe,
            cross_check_limit=0,
            pinned_only=True,
            ubuntu_usn_oval_cache=oval_cache,
        )
    assert res.verified_fixed_cves == ["CVE-2026-88888", "CVE-2026-88891"]
    assert "source=canonical_usn_oval" in res.canonical_cve_cross_check["CVE-2026-88888"]
    assert "USN-9532-1" in res.canonical_cve_cross_check["CVE-2026-88888"]
    # Dual-USN regression: MUST report highest fixed_version (.8), verified_fixed=false, and superseded_older_notices
    assert "fixed_version=8.0.46-0ubuntu0.24.04.8" in res.canonical_cve_cross_check["CVE-2026-88889"]
    assert "verified_fixed=false" in res.canonical_cve_cross_check["CVE-2026-88889"]
    assert "superseded_older_notices=USN-9530-1" in res.canonical_cve_cross_check["CVE-2026-88889"]
    # Unfixed CVE
    assert "fixed_version=8.0.46-0ubuntu0.24.04.9" in res.canonical_cve_cross_check["CVE-2026-88890"]
    assert "verified_fixed=false" in res.canonical_cve_cross_check["CVE-2026-88890"]
    # OVAL miss conservatively falls back to ubuntu.com and fails closed on timeout
    assert ubuntu_fallback_calls == [
        "/security/cves/CVE-2026-88892.json",
        "/security/cves/CVE-2026-88892.json",
    ]
    assert "ubuntu_api_unavailable (ReadTimeout)" in res.canonical_cve_cross_check["CVE-2026-88892"]
    assert "noble" in oval_cache


def test_stage2b2_el9_redis62_and_dual_variant_python39_models_render_watch_and_vex(
    repo_root: Path, tmp_path: Path
) -> None:
    # 1. Verify committed EL9 Redis 6.2 & dual-variant Python 3.9 recipes and rendered artifacts
    r62 = load_recipe(repo_root / "recipes/redis/6.2.yaml")
    assert isinstance(r62, RedisRecipe) and is_almalinux_recipe(r62)
    assert r62.base_srpm_release_tag() == "srpms-almalinux9-4af44be4e5e2"

    py39 = load_recipe(repo_root / "recipes/python/3.9.yaml")
    assert isinstance(py39, PythonRecipe) and is_almalinux_recipe(py39)
    assert py39.base_srpm_release_tag() == "srpms-almalinux9-4af44be4e5e2"
    assert py39.immutable_tag("standard") == "3.9.25-17.el9_9.1-r1"
    assert py39.immutable_tag("dev") == "3.9.25-17.el9_9.1-dev-r1"
    assert format_el_variant_immutable_tag("0:3.9.25-17.el9_9.1", "standard", 2) == "3.9.25-17.el9_9.1-r2"
    assert format_el_variant_immutable_tag("0:3.9.25-17.el9_9.1", "dev", 2) == "3.9.25-17.el9_9.1-dev-r2"

    r62_df = (repo_root / "images/redis/6.2/Dockerfile").read_text(encoding="utf-8")
    assert "rpmkeys --checksig" in r62_df and "redis-6.2.24-2.el9_9" in r62_df
    assert "LICENSE.REDIS-BSD3" in r62_df and "DOCKER-REDIS-LICENSE" in r62_df

    py_std_df = (repo_root / "images/python/3.9/standard/Dockerfile").read_text(encoding="utf-8")
    py_dev_df = (repo_root / "images/python/3.9/dev/Dockerfile").read_text(encoding="utf-8")
    assert "excludepkgs=python3,python3-libs,python3-devel" in py_std_df
    assert "python3-devel-3.9.25" not in py_std_df
    assert "python3-devel-3.9.25" in py_dev_df
    assert "gcc" in py_dev_df and "make" in py_dev_df

    # 2. Schema guards: mismatched Debian/AlmaLinux base vs upstream and duplicate Python tags must fail
    bad_redis = yaml.safe_load((repo_root / "recipes/redis/6.2.yaml").read_text(encoding="utf-8"))
    bad_redis["base_image"] = yaml.safe_load((repo_root / "recipes/redis/7.0.yaml").read_text(encoding="utf-8"))["base_image"]
    with pytest.raises(ValidationError):
        RECIPE_ADAPTER.validate_python(bad_redis)

    bad_py = yaml.safe_load((repo_root / "recipes/python/3.9.yaml").read_text(encoding="utf-8"))
    bad_py["tags"]["dev"]["floating"] = ["3.9"]
    with pytest.raises(ValidationError, match="Duplicate OCI tag"):
        RECIPE_ADAPTER.validate_python(bad_py)

    # 3. SPDX + OpenVEX + CLI watch matching for both EL9 Redis 6.2 and Python 3.9 dev variant
    digest = "sha256:" + "c" * 64
    syft_path = tmp_path / "syft.spdx.json"
    syft_path.write_text(
        json.dumps({"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "packages": [], "relationships": []}),
        encoding="utf-8",
    )
    watch_doc = WatchReport(
        checked_at="2026-12-17T00:00:00Z",
        redis=[
            AlmalinuxWatchResult(
                recipe_path="recipes/redis/6.2.yaml",
                series="6.2",
                el_major=9,
                el_minor="9.9",
                module_stream=None,
                current_evr=r62.upstream.package_evr,
                latest_evr=r62.upstream.package_evr,
                evaluated_evr=r62.upstream.package_evr,
                update_available=False,
                post_eol_cves=["CVE-2026-136156"],
                verified_fixed_cves=["CVE-2026-136156"],
                oval_cross_check={"CVE-2026-136156": "ALSA-2026:112713 verified"},
            )
        ],
        python=[
            AlmalinuxWatchResult(
                recipe_path="recipes/python/3.9.yaml",
                series="3.9",
                el_major=9,
                el_minor="9.9",
                module_stream=None,
                current_evr=py39.upstream.package_evr,
                latest_evr=py39.upstream.package_evr,
                evaluated_evr=py39.upstream.package_evr,
                update_available=False,
                post_eol_cves=["CVE-2026-116566", "CVE-2026-82049"],
                verified_fixed_cves=["CVE-2026-116566"],
                oval_cross_check={
                    "CVE-2026-116566": "ALSA-2026:104736 verified",
                    "CVE-2026-82049": "ALSA-2026:109345 pending OVAL",
                },
            )
        ],
    )
    watch_path = tmp_path / "watch.json"
    watch_path.write_text(json.dumps(watch_doc.model_dump()), encoding="utf-8")

    parser = build_parser()
    for rec_rel, img_ref, var, expected_fixed in (
        ("recipes/redis/6.2.yaml", f"{r62.full_image_repo()}:{r62.tags.immutable}", None, 1),
        ("recipes/python/3.9.yaml", f"{py39.full_image_repo()}:{py39.immutable_tag('dev')}", "dev", 1),
    ):
        out_spdx = tmp_path / f"{Path(rec_rel).stem}-{var or 'std'}.spdx.json"
        out_vex = tmp_path / f"{Path(rec_rel).stem}-{var or 'std'}.vex.json"
        argv = [
            "sbom-vex",
            "--recipe",
            str(repo_root / rec_rel),
            "--image-ref",
            img_ref,
            "--image-digest",
            digest,
            "--syft-spdx",
            str(syft_path),
            "--watch-report",
            str(watch_path),
            "--out-spdx",
            str(out_spdx),
            "--out-vex",
            str(out_vex),
        ]
        if var:
            argv.extend(["--variant", var])
        args = parser.parse_args(argv)
        assert args.func(args) == 0
        vex = json.loads(out_vex.read_text(encoding="utf-8"))
        assert sum(1 for s in vex["statements"] if s["status"] == "fixed") == expected_fixed

    # 4. Atomic apply_watch_report & apply_base_report for EL9 Redis 6.2 and dual-variant Python 3.9
    work = tmp_path / "repo"
    for rel in ("recipes/redis/6.2.yaml", "recipes/python/3.9.yaml"):
        dst = work / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text((repo_root / rel).read_text(encoding="utf-8"), encoding="utf-8")

    new_py_evr = "0:3.9.25-18.el9_9"
    new_py_srpm = "python3.9-3.9.25-18.el9_9.src.rpm"
    upd_report = WatchReport(
        checked_at="2026-12-18T00:00:00Z",
        python=[
            AlmalinuxWatchResult(
                recipe_path="recipes/python/3.9.yaml",
                series="3.9",
                el_major=9,
                el_minor="9.9",
                module_stream=None,
                current_evr=py39.upstream.package_evr,
                latest_evr=new_py_evr,
                evaluated_evr=new_py_evr,
                update_available=True,
                locked_rpms=[
                    AlmalinuxLockedRpmRef(
                        name=name,
                        evr=new_py_evr,
                        arch=arch,
                        repo_id="appstream" if name == "python3-devel" else "baseos",
                        filename=f"{name}-3.9.25-18.el9_9.{arch}.rpm",
                        sha256="1" * 64,
                        srpm=new_py_srpm,
                    )
                    for arch in ("x86_64", "aarch64")
                    for name in ("python3", "python3-libs", "python3-devel")
                ],
                primary_srpm=AlmalinuxSrpmRef(
                    filename=new_py_srpm,
                    repo_id="baseos",
                    url=f"https://vault.almalinux.org/9.9/BaseOS/Source/Packages/{new_py_srpm}",
                    sha256="2" * 64,
                ),
                recent_alsas=["ALSA-2026:120000"],
                post_eol_cves=["CVE-2026-99999"],
            )
        ],
    )
    updated = apply_watch_report(work, upd_report)
    assert len(updated) == 1
    reloaded_py = load_recipe(work / "recipes/python/3.9.yaml")
    assert isinstance(reloaded_py, PythonRecipe)
    assert reloaded_py.upstream.package_evr == new_py_evr
    assert reloaded_py.immutable_tag("standard") == "3.9.25-18.el9_9-r1"
    assert reloaded_py.immutable_tag("dev") == "3.9.25-18.el9_9-dev-r1"

    base_rep = BaseWatchReport(
        checked_at="2026-12-19T00:00:00Z",
        updates=[
            BaseImageUpdate(
                recipe_path="recipes/redis/6.2.yaml",
                repository="docker.io/library/almalinux",
                tag="9-minimal",
                current_digest=r62.base_image.digest,
                latest_digest="sha256:" + "9" * 64,
                current_snapshot=None,
                proposed_snapshot=None,
                update_available=True,
            ),
            BaseImageUpdate(
                recipe_path="recipes/python/3.9.yaml",
                repository="docker.io/library/almalinux",
                tag="9-minimal",
                current_digest=reloaded_py.base_image.digest,
                latest_digest="sha256:" + "9" * 64,
                current_snapshot=None,
                proposed_snapshot=None,
                update_available=True,
            ),
        ],
    )
    base_updated = apply_base_report(work, base_rep)
    assert len(base_updated) == 2
    r62_b = load_recipe(work / "recipes/redis/6.2.yaml")
    py39_b = load_recipe(work / "recipes/python/3.9.yaml")
    assert isinstance(r62_b, RedisRecipe) and r62_b.tags.immutable == "6.2.24-2.el9_9-r2"
    assert isinstance(py39_b, PythonRecipe) and py39_b.immutable_tag("standard") == "3.9.25-18.el9_9-r2"
    assert py39_b.immutable_tag("dev") == "3.9.25-18.el9_9-dev-r2"


def test_stage2b3_el8_postgres12_modular_recipe_gpg_bundle_and_render(
    repo_root: Path, tmp_path: Path
) -> None:
    from openels.verify_source import _select_active_primary_gpg_fingerprint

    # 1. PostgreSQL 12 EL8 modular recipe validation & deduplicated EL8 SRPM tag
    pg12 = load_recipe(repo_root / "recipes" / "postgres" / "12.yaml")
    assert isinstance(pg12, PostgresRecipe)
    assert pg12.base_image.el_major == 8
    assert pg12.base_image.el_minor == "8.10"
    assert pg12.base_image.glibc_version == "2.28"
    assert pg12.base_image.openssl_series == "1.1"
    assert pg12.upstream.module_stream == "postgresql:12"
    assert pg12.base_srpm_release_tag() == "srpms-almalinux8-771e3223b490"
    assert len(pg12.upstream.locked_rpms) == 6
    assert {r.name for r in pg12.upstream.locked_rpms} == {
        "postgresql",
        "postgresql-contrib",
        "postgresql-server",
    }

    # 2. Rendered API contract truthfully reports classical OpenSSL 1.1.x (NO PQC claim) & PG 12 collation rules
    api_pg12 = json.loads((repo_root / "api" / "v1" / "postgres" / "12.json").read_text(encoding="utf-8"))
    assert api_pg12["slug"] == "postgres-12"
    assert api_pg12["upstream"]["module_stream"] == "postgresql:12"
    assert api_pg12["deduplicated_base_srpm_release_tag"] == "srpms-almalinux8-771e3223b490"
    lim_text = " ".join(api_pg12["known_limitations"])
    assert "OpenSSL 1.1.x (classical TLS 1.3 only" in lim_text
    assert "X25519MLKEM768" not in lim_text
    assert "REINDEX INDEX CONCURRENTLY" in lim_text

    # 3. Rendered PG 12 Dockerfile installs EL8 runtime deps (shadow-utils, findutils, util-linux, libpq) & checks GPG
    pg12_df = (repo_root / "images" / "postgres" / "12" / "Dockerfile").read_text(encoding="utf-8")
    assert "FROM docker.io/library/almalinux:8-minimal@sha256:771e3223b490" in pg12_df
    assert "rpm --import /etc/pki/rpm-gpg/RPM-GPG-KEY-AlmaLinux;" in pg12_df
    for dep in ("shadow-utils", "findutils", "util-linux", "libpq", "rpm -Uvh --test"):
        assert dep in pg12_df

    # 4. Active GPG primary key selector handles AlmaLinux 8 (1 expired historical + 1 active key) and fails closed otherwise
    el8_bundle = (
        "pub:e:4096:1:488FCF7C3ABB34F8:1610451214:1705059214::-:::c::::::23::0:\n"
        "fpr:::::::::5E9B8F5617B5066CE92057C3488FCF7C3ABB34F8:\n"
        "uid:e::::1610451214::HASH1::AlmaLinux <packager@almalinux.org>::::::::::0:\n"
        "pub:-:4096:1:2AE81E8ACED7258B:1696928879:::-:::scSC::::::23::0:\n"
        "fpr:::::::::BC5EDDCADF502C077F1582882AE81E8ACED7258B:\n"
        "uid:-::::1696928879::HASH2::AlmaLinux OS 8 <packager@almalinux.org>::::::::::0:\n"
    )
    assert _select_active_primary_gpg_fingerprint(el8_bundle) == (
        "BC5EDDCADF502C077F1582882AE81E8ACED7258B",
        2,
    )

    two_active = el8_bundle.replace("pub:e:", "pub:-:")
    with pytest.raises(RuntimeError, match="2 active primary key"):
        _select_active_primary_gpg_fingerprint(two_active)

    only_expired = (
        "pub:e:4096:1:488FCF7C3ABB34F8:1610451214:1705059214::-:::c::::::23::0:\n"
        "fpr:::::::::5E9B8F5617B5066CE92057C3488FCF7C3ABB34F8:\n"
    )
    with pytest.raises(RuntimeError, match="0 active primary key"):
        _select_active_primary_gpg_fingerprint(only_expired)

    # 5. Atomic apply_watch_report & apply_base_report for modular EL8 PG 12
    work = tmp_path / "repo"
    dst = work / "recipes/postgres/12.yaml"
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text((repo_root / "recipes/postgres/12.yaml").read_text(encoding="utf-8"), encoding="utf-8")

    new_evr = "0:12.22-14.module_el8.10.0+4500+deadbeef"
    new_srpm = "postgresql-12.22-14.module_el8.10.0+4500+deadbeef.src.rpm"
    upd_report = WatchReport(
        checked_at="2026-12-18T00:00:00Z",
        postgres=[
            AlmalinuxWatchResult(
                recipe_path="recipes/postgres/12.yaml",
                series="12",
                el_major=8,
                el_minor="8.10",
                module_stream="postgresql:12",
                current_evr=pg12.upstream.package_evr,
                latest_evr=new_evr,
                evaluated_evr=new_evr,
                update_available=True,
                locked_rpms=[
                    AlmalinuxLockedRpmRef(
                        name=name,
                        evr=new_evr,
                        arch=arch,
                        repo_id="appstream",
                        filename=f"{name}-12.22-14.module_el8.10.0+4500+deadbeef.{arch}.rpm",
                        sha256="3" * 64,
                        srpm=new_srpm,
                    )
                    for arch in ("x86_64", "aarch64")
                    for name in ("postgresql", "postgresql-contrib", "postgresql-server")
                ],
                primary_srpm=AlmalinuxSrpmRef(
                    filename=new_srpm,
                    repo_id="appstream",
                    url=f"https://vault.almalinux.org/8.10/AppStream/Source/Packages/{new_srpm}",
                    sha256="4" * 64,
                ),
                recent_alsas=["ALSA-2026:123456"],
                post_eol_cves=["CVE-2026-99998"],
            )
        ],
    )
    assert len(apply_watch_report(work, upd_report)) == 1
    reloaded = load_recipe(dst)
    assert isinstance(reloaded, PostgresRecipe)
    assert reloaded.upstream.package_evr == new_evr
    assert reloaded.tags.immutable == "12.22-14.module_el8.10.0-4500-deadbeef-r1"


def test_wave2_mysql57_percona_recipe_watch_spdx_vex_and_el8_srpm_manifest(
    repo_root: Path, tmp_path: Path
) -> None:
    from openels.models import PerconaMysqlUpstreamSpec, has_almalinux_base_image
    from openels.watch import (
        PerconaMysqlWatchResult,
        format_percona_immutable_tag,
        parse_percona_release_notes_index,
        watch_percona_mysql_recipe,
    )

    m57 = load_recipe(repo_root / "recipes" / "mysql" / "5.7.yaml")
    assert isinstance(m57, MysqlRecipe)
    assert m57.is_percona_source()
    assert has_almalinux_base_image(m57)
    assert not is_almalinux_recipe(m57)
    assert isinstance(m57.upstream, PerconaMysqlUpstreamSpec)
    assert m57.architectures == ["linux/amd64"]
    assert m57.base_srpm_release_tag() == "srpms-almalinux8-771e3223b490"
    assert m57.upstream.post_eol_cve_count == len(m57.upstream.explicit_cve_ids) == 7
    assert format_percona_immutable_tag("5.7.44-60", 8, 2) == "5.7.44-60-el8-r2"

    # Reject dishonest post_eol_cve_count mismatch or commit URL mismatch
    raw_m57 = yaml.safe_load((repo_root / "recipes" / "mysql" / "5.7.yaml").read_text(encoding="utf-8"))
    bad_cnt = copy.deepcopy(raw_m57)
    bad_cnt["upstream"]["post_eol_cve_count"] = 74
    with pytest.raises(ValidationError, match="honest CVE reporting"):
        RECIPE_ADAPTER.validate_python(bad_cnt)

    bad_url = copy.deepcopy(raw_m57)
    bad_url["upstream"]["source_archive"]["url"] = "https://github.com/percona/percona-server/archive/0000000000000000000000000000000000000000.tar.gz"
    with pytest.raises(ValidationError, match="must pin exact commit SHA"):
        RECIPE_ADAPTER.validate_python(bad_url)

    # Rendered API contract & Dockerfile assertions
    api_m57 = json.loads((repo_root / "api" / "v1" / "mysql" / "5.7.json").read_text(encoding="utf-8"))
    assert api_m57["slug"] == "mysql-5.7"
    assert api_m57["architectures"] == ["linux/amd64"]
    assert api_m57["deduplicated_base_srpm_release_tag"] == "srpms-almalinux8-771e3223b490"
    assert "source_lag_days" not in api_m57["upstream"]
    lim_text = " ".join(api_m57["known_limitations"])
    assert "quarterly" in lim_text.lower()
    assert "TokuDB and RocksDB disabled" in lim_text
    assert "OpenSSL 1.1.x" in lim_text
    assert "mysql.ibd" in lim_text

    df_m57 = (repo_root / "images" / "mysql" / "5.7" / "Dockerfile").read_text(encoding="utf-8")
    assert "FROM docker.io/library/almalinux:8@sha256:768bedc30fe0a536" in df_m57
    assert "FROM docker.io/library/almalinux:8-minimal@sha256:771e3223b490" in df_m57
    assert "-DWITHOUT_TOKUDB=1" in df_m57
    assert "-DWITH_ROCKSDB=0" in df_m57
    assert "-DWITH_SSL=system" in df_m57
    assert "PERCONA-NOTICE" in df_m57

    # Dynamic Percona release notes index parser & pinned watch (mocked HTTP)
    sample_index = '<a href="5.7.44-62.html">5.7.44-62</a><a href="5.7.44-61.html">5.7.44-61</a><a href="5.7.44-60.html">5.7.44-60</a>'
    assert parse_percona_release_notes_index(sample_index, "5.7.44") == [
        (62, "5.7.44-62"),
        (61, "5.7.44-61"),
        (60, "5.7.44-60"),
    ]

    def pub_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("release-notes_index.html"):
            return httpx.Response(200, text=sample_index)
        if request.url.path.endswith("5.7.44-62.html"):
            return httpx.Response(200, text="<p>Release date: December 16, 2026</p>")
        return httpx.Response(404)

    gh_client = httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(500)))
    pub_client = httpx.Client(transport=httpx.MockTransport(pub_handler))
    res = watch_percona_mysql_recipe(gh_client, pub_client, "recipes/mysql/5.7.yaml", m57, pinned_only=True)
    assert isinstance(res, PerconaMysqlWatchResult)
    assert res.update_available is False
    assert res.upstream_commercial_status == "ok"
    assert res.latest_commercial_version == "5.7.44-62"
    assert res.latest_commercial_date == "2026-12-16"
    assert res.commercial_releases_ahead == 2
    assert res.source_lag_days == 78
    assert len(res.verified_fixed_cves) == 7

    # Custom SPDX + OpenVEX + EL8 RPM Copyleft manifest for Percona MySQL 5.7
    digest = "sha256:" + "d" * 64
    base_spdx = {
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "documentDescribes": ["SPDXRef-Image"],
        "packages": [],
        "relationships": [],
    }
    merged = merge_custom_spdx(base_spdx, m57, "ghcr.io/web-casa/mysql-compat:5.7.44-60-el8-r1", digest)
    assert any(p["SPDXID"] == "SPDXRef-OpenELS-mysql-compat-5-7" for p in merged["packages"])
    vex = generate_openvex(
        recipe=m57,
        image_ref="ghcr.io/web-casa/mysql-compat:5.7.44-60-el8-r1",
        image_digest=digest,
        vuln_ids=res.explicit_cve_ids,
        verified_fixed_ids=set(res.verified_fixed_cves),
        advisory_details=res.advisory_details,
    )
    assert len(vex["statements"]) == 7
    assert all(s["status"] == "fixed" for s in vex["statements"])

    rpm_tsv = "bash\t0:4.4.20-6.el8_10\tx86_64\tbash-4.4.20-6.el8_10.src.rpm\tGPLv3+\n"
    pkgs = parse_rpm_inspection_tsv(rpm_tsv)
    srpm_idx = {
        "base_image_digest": m57.base_image.digest,
        "base_release_tag": m57.base_srpm_release_tag(),
        "base_bundle_name": f"{m57.base_srpm_release_tag()}-copyleft-srpms.tar",
        "base_bundle_sha256": "a" * 64,
        "base_bundle_reused": True,
        "app_release_tag": "mysql-5.7.44-60-el8-r1",
        "incremental_bundle_name": None,
        "incremental_bundle_sha256": None,
        "srpms": [
            {
                "filename": "bash-4.4.20-6.el8_10.src.rpm",
                "sha256": "b" * 64,
                "size_bytes": 1234,
                "repo_id": "baseos",
                "layer": "base",
                "downloaded_and_bundled": True,
                "archive_release_tag": m57.base_srpm_release_tag(),
                "archive_asset_name": f"{m57.base_srpm_release_tag()}-copyleft-srpms.tar",
                "upstream_url": "https://vault.almalinux.org/8.10/BaseOS/Source/Packages/bash-4.4.20-6.el8_10.src.rpm",
            }
        ],
    }
    manifest = build_rpm_copyleft_source_manifest(
        recipe=m57,
        recipe_rel_path="recipes/mysql/5.7.yaml",
        image_ref="ghcr.io/web-casa/mysql-compat:5.7.44-60-el8-r1",
        image_digest=digest,
        packages=pkgs,
        srpm_archive_index=srpm_idx,
        primary_source_sha256s={
            m57.upstream.source_archive.filename: m57.upstream.source_archive.sha256,
            m57.upstream.boost_archive.filename: m57.upstream.boost_archive.sha256,
        },
        require_complete_archive=True,
    )
    assert manifest["copyleft_srpms_archived_count"] == 1
    assert manifest["copyleft_srpms_missing_archive_count"] == 0
    assert len(manifest["primary_source_archives"]) == 2
    assert manifest["deduplicated_base_srpm_release_tag"] == "srpms-almalinux8-771e3223b490"

    # Base image update increments EL8 Percona tag cleanly
    work = tmp_path / "repo_m57"
    dst = work / "recipes/mysql/5.7.yaml"
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text((repo_root / "recipes/mysql/5.7.yaml").read_text(encoding="utf-8"), encoding="utf-8")
    base_rep = BaseWatchReport(
        checked_at="2026-12-18T00:00:00Z",
        updates=[
            BaseImageUpdate(
                recipe_path="recipes/mysql/5.7.yaml",
                repository="docker.io/library/almalinux",
                tag="8-minimal",
                current_digest=m57.base_image.digest,
                latest_digest="sha256:" + "9" * 64,
                current_snapshot=None,
                proposed_snapshot=None,
                update_available=True,
            )
        ],
    )
    assert len(apply_base_report(work, base_rep)) == 1
    m57_b = load_recipe(dst)
    assert isinstance(m57_b, MysqlRecipe) and m57_b.tags.immutable == "5.7.44-60-el8-r2"


def test_wave2_el9_ruby30_dual_variant_models_render_watch_and_vex(
    repo_root: Path, tmp_path: Path
) -> None:
    from openels.models import AlmalinuxLockedRpmRef, AlmalinuxSrpmRef, RubyRecipe, is_almalinux_recipe
    from openels.watch import (
        AlmalinuxWatchResult,
        BaseImageUpdate,
        BaseWatchReport,
        WatchReport,
        apply_base_report,
        apply_watch_report,
    )

    rb30 = load_recipe(repo_root / "recipes" / "ruby" / "3.0.yaml")
    assert isinstance(rb30, RubyRecipe)
    assert is_almalinux_recipe(rb30)
    assert rb30.base_image.el_major == 9
    assert rb30.base_image.openssl_series == "3.5"
    assert rb30.variants == ["standard", "dev"]
    assert rb30.base_srpm_release_tag() == "srpms-almalinux9-4af44be4e5e2"
    assert rb30.licensing.primary_license == "Ruby OR BSD-2-Clause"

    # Rendered Dockerfiles isolate ruby-devel strictly to -dev variant
    rb_std_df = (repo_root / "images" / "ruby" / "3.0" / "standard" / "Dockerfile").read_text(encoding="utf-8")
    rb_dev_df = (repo_root / "images" / "ruby" / "3.0" / "dev" / "Dockerfile").read_text(encoding="utf-8")
    assert "excludepkgs=ruby,ruby-libs,ruby-devel" in rb_std_df
    assert "ruby-devel-3.0.7" not in rb_std_df
    assert "ruby-devel-3.0.7" in rb_dev_df
    assert "redhat-rpm-config" in rb_dev_df
    assert "redhat-rpm-config" not in rb_std_df

    # Reject missing ruby-devel when dev variant is declared
    bad_rb = yaml.safe_load((repo_root / "recipes" / "ruby" / "3.0.yaml").read_text(encoding="utf-8"))
    bad_rb["upstream"]["locked_rpms"] = [
        r for r in bad_rb["upstream"]["locked_rpms"] if r["name"] != "ruby-devel"
    ]
    with pytest.raises(ValidationError, match="missing required package"):
        RECIPE_ADAPTER.validate_python(bad_rb)

    # OpenVEX & custom SPDX annotation for both variants
    digest = "sha256:" + "e" * 64
    base_spdx = {
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "documentDescribes": ["SPDXRef-Image"],
        "packages": [],
        "relationships": [],
    }
    for variant in ("standard", "dev"):
        ref = f"{rb30.full_image_repo()}:{rb30.immutable_tag(variant)}"
        merged = merge_custom_spdx(base_spdx, rb30, ref, digest, variant=variant)
        assert any(f"OpenELS ruby 3.0 [{variant}] Compat" in a["comment"] for a in merged["annotations"])
        vex = generate_openvex(
            recipe=rb30,
            image_ref=ref,
            image_digest=digest,
            vuln_ids=["CVE-2026-132825", "CVE-2026-80212"],
            verified_fixed_ids={"CVE-2026-132825"},
            advisory_details={"CVE-2026-132825": "ALSA-2026:102854 (OVAL verified)"},
            variant=variant,
        )
        by_id = {s["vulnerability"]["name"]: s["status"] for s in vex["statements"]}
        assert by_id == {"CVE-2026-132825": "fixed", "CVE-2026-80212": "under_investigation"}

    # apply_watch_report & apply_base_report update both standard + dev immutable tags
    work = tmp_path / "repo_rb30"
    dst = work / "recipes" / "ruby" / "3.0.yaml"
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text((repo_root / "recipes" / "ruby" / "3.0.yaml").read_text(encoding="utf-8"), encoding="utf-8")

    new_evr = "0:3.0.7-172.el9_9"
    new_srpm = "ruby-3.0.7-172.el9_9.src.rpm"
    wrep = WatchReport(
        checked_at="2026-12-18T00:00:00Z",
        ruby=[
            AlmalinuxWatchResult(
                recipe_path="recipes/ruby/3.0.yaml",
                series="3.0",
                el_major=9,
                el_minor="9.9",
                module_stream=None,
                current_evr=rb30.upstream.package_evr,
                latest_evr=new_evr,
                evaluated_evr=new_evr,
                update_available=True,
                locked_rpms=[
                    AlmalinuxLockedRpmRef(
                        name=name,
                        evr=new_evr,
                        arch=arch,
                        repo_id="appstream",
                        filename=f"{name}-3.0.7-172.el9_9.{arch}.rpm",
                        sha256="a" * 64,
                        srpm=new_srpm,
                    )
                    for arch in ("x86_64", "aarch64")
                    for name in ("ruby", "ruby-libs", "ruby-devel")
                ],
                primary_srpm=AlmalinuxSrpmRef(
                    filename=new_srpm,
                    repo_id="appstream",
                    url=f"https://vault.almalinux.org/9.9/AppStream/Source/Packages/{new_srpm}",
                    sha256="b" * 64,
                ),
                recent_alsas=["ALSA-2026:109999", *rb30.upstream.recent_alsas],
                post_eol_cves=["CVE-2026-132825"],
                verified_fixed_cves=["CVE-2026-132825"],
                oval_cross_check={"CVE-2026-132825": "ALSA-2026:109999"},
            )
        ],
    )
    assert len(apply_watch_report(work, wrep)) == 1
    rb_up = load_recipe(dst)
    assert isinstance(rb_up, RubyRecipe)
    assert rb_up.immutable_tag("standard") == "3.0.7-172.el9_9-r1"
    assert rb_up.immutable_tag("dev") == "3.0.7-172.el9_9-dev-r1"

    base_rep = BaseWatchReport(
        checked_at="2026-12-19T00:00:00Z",
        updates=[
            BaseImageUpdate(
                recipe_path="recipes/ruby/3.0.yaml",
                repository="docker.io/library/almalinux",
                tag="9-minimal",
                current_digest=rb_up.base_image.digest,
                latest_digest="sha256:" + "8" * 64,
                current_snapshot=None,
                proposed_snapshot=None,
                update_available=True,
            )
        ],
    )
    assert len(apply_base_report(work, base_rep)) == 1
    rb_b = load_recipe(dst)
    assert isinstance(rb_b, RubyRecipe)
    assert rb_b.immutable_tag("standard") == "3.0.7-172.el9_9-r2"
    assert rb_b.immutable_tag("dev") == "3.0.7-172.el9_9-dev-r2"


def test_mysql_backup_80_recipe_trademark_sbom_vex_copyleft_and_watch(repo_root: Path, tmp_path: Path) -> None:
    mb_path = repo_root / "recipes" / "mysql-backup" / "8.0.yaml"
    mb = load_recipe(mb_path, validate_filename=True)
    assert isinstance(mb, MysqlBackupRecipe)
    assert mb.full_image_repo() == "ghcr.io/web-casa/mysql-backup-compat"
    assert mb.base_srpm_release_tag() == "srpms-almalinux9-4af44be4e5e2"
    assert mb.architectures == ["linux/amd64", "linux/arm64"]
    assert mb.upstream.tag == "percona-xtrabackup-8.0.35-36"
    validate_repo_references(repo_root, mb)

    # Gate G5 trademark guard: forbid percona/xtrabackup in image_repo or org
    raw = yaml.safe_load(mb_path.read_text(encoding="utf-8"))
    for bad_repo in ("percona-xtrabackup", "xtrabackup-compat", "percona-backup"):
        bad = copy.deepcopy(raw)
        bad["image_repo"] = bad_repo
        with pytest.raises(ValidationError, match="Trademark policy violation"):
            RECIPE_ADAPTER.validate_python(bad)

    # Custom SPDX component injection
    digest = "sha256:" + "d" * 64
    ref = f"{mb.full_image_repo()}:{mb.tags.immutable}"
    syft_stub = {"SPDXID": "SPDXRef-DOCUMENT", "documentDescribes": ["SPDXRef-Root"], "packages": [], "relationships": []}
    merged = merge_custom_spdx(syft_stub, mb, ref, digest)
    spdx_ids = [p["SPDXID"] for p in merged["packages"]]
    assert "SPDXRef-OpenELS-mysql-backup-compat-8-0" in spdx_ids
    pkg = merged["packages"][0]
    assert pkg["versionInfo"] == "8.0.35-36"
    assert pkg["licenseDeclared"] == "GPL-2.0-only"

    # Honest empty OpenVEX (zero fabricated CVEs for frozen 8.0.35-36)
    vex = generate_openvex(recipe=mb, image_ref=ref, image_digest=digest, vuln_ids=[])
    assert vex["statements"] == []

    # RPM Copyleft manifest includes all 3 primary archives (PXB + libkmip + Boost) + 100% EL9 SRPMs
    rpm_rows = parse_rpm_inspection_tsv(
        "glibc\t0:2.34-290.el9_9.3\tx86_64\tglibc-2.34-290.el9_9.3.src.rpm\tLGPL-2.1-or-later\n"
        "libev\t0:4.33-6.el9\tx86_64\tlibev-4.33-6.el9.src.rpm\tBSD-2-Clause OR GPL-2.0-or-later\n"
    )
    srpm_idx = {
        "base_image_digest": mb.base_image.digest,
        "base_release_tag": mb.base_srpm_release_tag(),
        "base_bundle_name": f"{mb.base_srpm_release_tag()}-copyleft-srpms.tar",
        "base_bundle_sha256": "1" * 64,
        "base_bundle_reused": True,
        "app_release_tag": f"mysql-backup-{mb.tags.immutable}",
        "incremental_bundle_name": None,
        "incremental_bundle_sha256": None,
        "srpms": [
            {
                "filename": "glibc-2.34-290.el9_9.3.src.rpm",
                "sha256": "2" * 64,
                "size_bytes": 1000,
                "repo_id": "baseos",
                "layer": "base",
                "downloaded_and_bundled": True,
                "archive_release_tag": mb.base_srpm_release_tag(),
                "archive_asset_name": f"{mb.base_srpm_release_tag()}-copyleft-srpms.tar",
                "upstream_url": "https://vault.almalinux.org/9.9/BaseOS/Source/Packages/glibc-2.34-290.el9_9.3.src.rpm",
            }
        ],
    }
    manifest = build_rpm_copyleft_source_manifest(
        recipe=mb,
        recipe_rel_path="recipes/mysql-backup/8.0.yaml",
        image_ref=ref,
        image_digest=digest,
        packages=rpm_rows,
        srpm_archive_index=srpm_idx,
        primary_source_sha256s={
            mb.upstream.source_archive.filename: mb.upstream.source_archive.sha256,
            mb.upstream.libkmip_archive.filename: mb.upstream.libkmip_archive.sha256,
            mb.upstream.boost_archive.filename: mb.upstream.boost_archive.sha256,
        },
        require_complete_archive=True,
    )
    assert len(manifest["primary_source_archives"]) == 3
    assert manifest["copyleft_srpms_archived_count"] == 1
    assert manifest["copyleft_srpms_missing_archive_count"] == 0

    # apply_watch_report fails closed on new Percona XtraBackup tag (manual SHA-256 pinning required)
    work = tmp_path / "repo_mb80"
    dst = work / "recipes" / "mysql-backup" / "8.0.yaml"
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(mb_path.read_text(encoding="utf-8"), encoding="utf-8")

    wrep = WatchReport(
        checked_at="2026-12-18T00:00:00Z",
        mysql_backup=[
            PerconaXtrabackupWatchResult(
                recipe_path="recipes/mysql-backup/8.0.yaml",
                series="8.0",
                current_tag=mb.upstream.tag,
                latest_tag="percona-xtrabackup-8.0.35-37",
                evaluated_tag="percona-xtrabackup-8.0.35-37",
                current_commit=mb.upstream.commit,
                latest_commit="e" * 40,
                evaluated_commit="e" * 40,
                tag_date="2026-12-18T00:00:00Z",
                percona_version="8.0.35-37",
                update_available=True,
            )
        ],
    )
    with pytest.raises(RuntimeError, match="Percona XtraBackup public source update detected"):
        apply_watch_report(work, wrep)

    # apply_base_report cleanly bumps revision on EL9 base digest rotation
    base_rep = BaseWatchReport(
        checked_at="2026-12-19T00:00:00Z",
        updates=[
            BaseImageUpdate(
                recipe_path="recipes/mysql-backup/8.0.yaml",
                repository="docker.io/library/almalinux",
                tag="9-minimal",
                current_digest=mb.base_image.digest,
                latest_digest="sha256:" + "9" * 64,
                current_snapshot=None,
                proposed_snapshot=None,
                update_available=True,
            )
        ],
    )
    assert len(apply_base_report(work, base_rep)) == 1
    mb_b = load_recipe(dst)
    assert isinstance(mb_b, MysqlBackupRecipe)
    assert mb_b.tags.immutable == "8.0.35-36-el9-r2"


def test_mysql_cluster_80_recipe_trademark_sbom_vex_copyleft_and_watch(repo_root: Path, tmp_path: Path) -> None:
    mc_path = repo_root / "recipes" / "mysql-cluster" / "8.0.yaml"
    mc = load_recipe(mc_path, validate_filename=True)
    assert isinstance(mc, MysqlClusterRecipe)
    assert mc.full_image_repo() == "ghcr.io/web-casa/mysql-cluster-compat"
    assert mc.base_srpm_release_tag() == "srpms-almalinux9-4af44be4e5e2"
    assert mc.architectures == ["linux/amd64", "linux/arm64"]
    assert mc.upstream.tag == "Percona-XtraDB-Cluster-8.0.46-37.1"
    assert mc.upstream.percona_version == "8.0.46-38"
    assert mc.upstream.galera_version == "4.27"
    assert len(mc.upstream.all_archives()) == 7
    validate_repo_references(repo_root, mc)

    # Gate G5 trademark guard: forbid percona/xtradb/galera/codership in image_repo or org
    raw = yaml.safe_load(mc_path.read_text(encoding="utf-8"))
    for bad_repo in ("percona-xtradb-cluster", "xtradb-compat", "galera-mysql", "codership-cluster"):
        bad = copy.deepcopy(raw)
        bad["image_repo"] = bad_repo
        with pytest.raises(ValidationError, match="Trademark policy violation"):
            RECIPE_ADAPTER.validate_python(bad)

    # Custom SPDX component injection
    digest = "sha256:" + "c" * 64
    ref = f"{mc.full_image_repo()}:{mc.tags.immutable}"
    syft_stub = {"SPDXID": "SPDXRef-DOCUMENT", "documentDescribes": ["SPDXRef-Root"], "packages": [], "relationships": []}
    merged = merge_custom_spdx(syft_stub, mc, ref, digest)
    spdx_ids = [p["SPDXID"] for p in merged["packages"]]
    assert "SPDXRef-OpenELS-mysql-cluster-compat-8-0" in spdx_ids
    pkg = merged["packages"][0]
    assert pkg["versionInfo"] == "8.0.46-38"
    assert pkg["licenseDeclared"] == "GPL-2.0-only"

    # Honest empty OpenVEX (zero fabricated CVEs for baseline public 8.0.46-37.1 tag)
    vex = generate_openvex(recipe=mc, image_ref=ref, image_digest=digest, vuln_ids=[])
    assert vex["statements"] == []

    # RPM Copyleft manifest includes all 7 primary archives + 100% EL9 SRPMs
    rpm_rows = parse_rpm_inspection_tsv(
        "glibc\t0:2.34-290.el9_9.3\tx86_64\tglibc-2.34-290.el9_9.3.src.rpm\tLGPL-2.1-or-later\n"
        "socat\t0:1.7.4.1-6.el9\tx86_64\tsocat-1.7.4.1-6.el9.src.rpm\tGPLv2\n"
    )
    srpm_idx = {
        "base_image_digest": mc.base_image.digest,
        "base_release_tag": mc.base_srpm_release_tag(),
        "base_bundle_name": f"{mc.base_srpm_release_tag()}-copyleft-srpms.tar",
        "base_bundle_sha256": "1" * 64,
        "base_bundle_reused": True,
        "app_release_tag": f"mysql-cluster-{mc.tags.immutable}",
        "incremental_bundle_name": f"mysql-cluster-{mc.tags.immutable}-incremental-copyleft-srpms.tar",
        "incremental_bundle_sha256": "3" * 64,
        "srpms": [
            {
                "filename": "glibc-2.34-290.el9_9.3.src.rpm",
                "sha256": "2" * 64,
                "size_bytes": 1000,
                "repo_id": "baseos",
                "layer": "base",
                "downloaded_and_bundled": True,
                "archive_release_tag": mc.base_srpm_release_tag(),
                "archive_asset_name": f"{mc.base_srpm_release_tag()}-copyleft-srpms.tar",
                "upstream_url": "https://vault.almalinux.org/9.9/BaseOS/Source/Packages/glibc-2.34-290.el9_9.3.src.rpm",
            },
            {
                "filename": "socat-1.7.4.1-6.el9.src.rpm",
                "sha256": "4" * 64,
                "size_bytes": 2000,
                "repo_id": "appstream",
                "layer": "incremental",
                "downloaded_and_bundled": True,
                "archive_release_tag": f"mysql-cluster-{mc.tags.immutable}",
                "archive_asset_name": f"mysql-cluster-{mc.tags.immutable}-incremental-copyleft-srpms.tar",
                "upstream_url": "https://vault.almalinux.org/9.9/AppStream/Source/Packages/socat-1.7.4.1-6.el9.src.rpm",
            },
        ],
    }
    manifest = build_rpm_copyleft_source_manifest(
        recipe=mc,
        recipe_rel_path="recipes/mysql-cluster/8.0.yaml",
        image_ref=ref,
        image_digest=digest,
        packages=rpm_rows,
        srpm_archive_index=srpm_idx,
        primary_source_sha256s={arc.filename: arc.sha256 for arc in mc.upstream.all_archives()},
        require_complete_archive=True,
    )
    assert len(manifest["primary_source_archives"]) == 7
    assert manifest["copyleft_srpms_archived_count"] == 2
    assert manifest["copyleft_srpms_missing_archive_count"] == 0

    # apply_watch_report fails closed on new Percona XtraDB Cluster tag (manual SHA-256 pinning required)
    work = tmp_path / "repo_mc80"
    dst = work / "recipes" / "mysql-cluster" / "8.0.yaml"
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(mc_path.read_text(encoding="utf-8"), encoding="utf-8")

    wrep = WatchReport(
        checked_at="2026-12-18T00:00:00Z",
        mysql_cluster=[
            PerconaClusterWatchResult(
                recipe_path="recipes/mysql-cluster/8.0.yaml",
                series="8.0",
                current_tag=mc.upstream.tag,
                latest_tag="Percona-XtraDB-Cluster-8.0.46-39.1",
                evaluated_tag="Percona-XtraDB-Cluster-8.0.46-39.1",
                current_commit=mc.upstream.commit,
                latest_commit="f" * 40,
                evaluated_commit="f" * 40,
                tag_date="2026-12-18T00:00:00Z",
                percona_version="8.0.46-39",
                pxc_tag_version="8.0.46-39.1",
                update_available=True,
            )
        ],
    )
    with pytest.raises(RuntimeError, match="Percona XtraDB Cluster public source update detected"):
        apply_watch_report(work, wrep)

    # apply_base_report cleanly bumps revision on EL9 base digest rotation
    base_rep = BaseWatchReport(
        checked_at="2026-12-19T00:00:00Z",
        updates=[
            BaseImageUpdate(
                recipe_path="recipes/mysql-cluster/8.0.yaml",
                repository="docker.io/library/almalinux",
                tag="9-minimal",
                current_digest=mc.base_image.digest,
                latest_digest="sha256:" + "8" * 64,
                current_snapshot=None,
                proposed_snapshot=None,
                update_available=True,
            )
        ],
    )
    assert len(apply_base_report(work, base_rep)) == 1
    mc_b = load_recipe(dst)
    assert isinstance(mc_b, MysqlClusterRecipe)
    assert mc_b.tags.immutable == "8.0.46-37.1-el9-r2"


def test_redis_60_freexian_elts_recipe_sbom_vex_copyleft_and_watch(repo_root: Path, tmp_path: Path) -> None:
    r60_path = repo_root / "recipes" / "redis" / "6.0.yaml"
    r60 = load_recipe(r60_path, validate_filename=True)
    assert isinstance(r60, RedisRecipe)
    assert r60.is_freexian_elts_source()
    assert not is_almalinux_recipe(r60)
    assert r60.full_image_repo() == "ghcr.io/web-casa/redis-compat"
    assert r60.base_srpm_release_tag() == "srpms-almalinux9-4af44be4e5e2"
    assert r60.tags.immutable == "6.0.16-deb11u10-el9-r2"
    assert r60.upstream.package_version == "5:6.0.16-1+deb11u10"
    assert len(r60.upstream.source_files) == 3
    assert len(r60.upstream.explicit_cve_ids) == 16
    assert len(r60.upstream.expected_skipped_debian_patches) == 8
    assert len(r60.upstream.expected_security_patches) == 16
    assert len(r60.upstream.known_open_cves) >= 6
    validate_repo_references(repo_root, r60)

    # Formatter + Freexian Sources.gz stanza parser (+ path traversal guard)
    assert format_freexian_elts_immutable_tag("5:6.0.16-1+deb11u10", 9, 1) == "6.0.16-deb11u10-el9-r1"
    assert format_freexian_elts_immutable_tag("5:6.0.16-1+deb11u11", 9, 2) == "6.0.16-deb11u11-el9-r2"
    sample_sources = """Package: other
Version: 1.0-1

Package: redis
Version: 5:6.0.16-1+deb11u10
Directory: pool/main/r/redis
Checksums-Sha256:
 83cf166e3d355689b6e0d4137b1224f9b0b1279b9c7a495055f236d313ef7e2a 2289 redis_6.0.16-1+deb11u10.dsc
 424d587f6814925783be8261be31bf4426707827d42989e894be1fb6b44b19ef 2441406 redis_6.0.16.orig.tar.gz
 c70e719897797d19be9c1009996f6270e5f23210b376fb9797875df9e964b0a9 54444 redis_6.0.16-1+deb11u10.debian.tar.xz
"""
    parsed = parse_freexian_sources_stanza(
        sample_sources, "redis", "https://deb.freexian.com/extended-lts", series_prefix="6.0"
    )
    assert parsed is not None
    parsed_ver, parsed_files = parsed
    assert parsed_ver == "5:6.0.16-1+deb11u10"
    assert len(parsed_files) == 3
    assert parsed_files[0].url.startswith("https://deb.freexian.com/extended-lts/pool/main/r/redis/")

    traversal_sources = sample_sources.replace("Directory: pool/main/r/redis", "Directory: pool/main/r/../../etc")
    with pytest.raises(ValueError, match="Unsafe Directory path"):
        parse_freexian_sources_stanza(
            traversal_sources, "redis", "https://deb.freexian.com/extended-lts", series_prefix="6.0"
        )

    # Custom SPDX + OpenVEX: PURL parity + honest verification tier + affected open CVE disclosure
    digest = "sha256:" + "d" * 64
    ref = f"{r60.full_image_repo()}:{r60.tags.immutable}"
    syft_stub = {"SPDXID": "SPDXRef-DOCUMENT", "documentDescribes": ["SPDXRef-Root"], "packages": [], "relationships": []}
    merged = merge_custom_spdx(syft_stub, r60, ref, digest)
    custom_pkg = next(p for p in merged["packages"] if p["SPDXID"] == "SPDXRef-OpenELS-redis-compat-6-0")
    spdx_purl = custom_pkg["externalRefs"][0]["referenceLocator"]
    assert "distro=almalinux-9" in spdx_purl
    vex = generate_openvex(
        recipe=r60,
        image_ref=ref,
        image_digest=digest,
        vuln_ids=["CVE-2026-81934", "CVE-2026-66373"],
        verified_fixed_ids={"CVE-2026-81934", "CVE-2026-66373"},
        affected_ids=set(r60.upstream.known_open_cves),
    )
    fixed_stmts = [s for s in vex["statements"] if s["status"] == "fixed"]
    affected_stmts = [s for s in vex["statements"] if s["status"] == "affected"]
    assert len(fixed_stmts) == 2
    assert len(affected_stmts) == len(r60.upstream.known_open_cves)
    assert all(
        s["products"][0]["subcomponents"][0]["@id"] == spdx_purl for s in vex["statements"]
    ), "OpenVEX subcomponent PURL must exactly match SPDX package PURL"
    assert all(
        "verified_gpg_signed_upstream_source_patch_archive" in s["status_notes"] for s in fixed_stmts
    )
    assert all(s.get("action_statement") for s in affected_stmts)

    # RPM Copyleft manifest includes 3 Freexian ELTS primary archives + 100% EL9 SRPMs
    rpm_rows = parse_rpm_inspection_tsv(
        "glibc\t0:2.34-290.el9_9.3\tx86_64\tglibc-2.34-290.el9_9.3.src.rpm\tLGPL-2.1-or-later\n"
    )
    srpm_idx = {
        "base_image_digest": r60.base_image.digest,
        "base_release_tag": r60.base_srpm_release_tag(),
        "base_bundle_name": f"{r60.base_srpm_release_tag()}-copyleft-srpms.tar",
        "base_bundle_sha256": "1" * 64,
        "base_bundle_reused": True,
        "app_release_tag": f"redis-{r60.tags.immutable}",
        "incremental_bundle_name": None,
        "incremental_bundle_sha256": None,
        "srpms": [
            {
                "filename": "glibc-2.34-290.el9_9.3.src.rpm",
                "sha256": "2" * 64,
                "size_bytes": 1000,
                "repo_id": "baseos",
                "layer": "base",
                "downloaded_and_bundled": True,
                "archive_release_tag": r60.base_srpm_release_tag(),
                "archive_asset_name": f"{r60.base_srpm_release_tag()}-copyleft-srpms.tar",
                "upstream_url": "https://vault.almalinux.org/9.9/BaseOS/Source/Packages/glibc-2.34-290.el9_9.3.src.rpm",
            }
        ],
    }
    manifest = build_rpm_copyleft_source_manifest(
        recipe=r60,
        recipe_rel_path="recipes/redis/6.0.yaml",
        image_ref=ref,
        image_digest=digest,
        packages=rpm_rows,
        srpm_archive_index=srpm_idx,
        primary_source_sha256s={sf.filename: sf.sha256 for sf in r60.upstream.source_files},
        require_complete_archive=True,
    )
    assert len(manifest["primary_source_archives"]) == 3
    assert manifest["copyleft_srpms_archived_count"] == 1
    assert manifest["copyleft_srpms_missing_archive_count"] == 0

    # apply_watch_report fails closed for Freexian ELTS updates (must audit series/changelog/CVEs manually)
    work = tmp_path / "repo_r60"
    dst = work / "recipes" / "redis" / "6.0.yaml"
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(r60_path.read_text(encoding="utf-8"), encoding="utf-8")
    wrep = WatchReport(
        checked_at="2026-12-20T00:00:00Z",
        redis=[
            FreexianEltsWatchResult(
                recipe_path="recipes/redis/6.0.yaml",
                series="6.0",
                suite="bullseye",
                component="main",
                current_version="5:6.0.16-1+deb11u10",
                latest_version="5:6.0.16-1+deb11u11",
                evaluated_version="5:6.0.16-1+deb11u11",
                update_available=True,
                source_files=[
                    {
                        "url": "https://deb.freexian.com/extended-lts/pool/main/r/redis/redis_6.0.16-1+deb11u11.dsc",
                        "filename": "redis_6.0.16-1+deb11u11.dsc",
                        "sha256": "a" * 64,
                    },
                    {
                        "url": "https://deb.freexian.com/extended-lts/pool/main/r/redis/redis_6.0.16.orig.tar.gz",
                        "filename": "redis_6.0.16.orig.tar.gz",
                        "sha256": "b" * 64,
                    },
                    {
                        "url": "https://deb.freexian.com/extended-lts/pool/main/r/redis/redis_6.0.16-1+deb11u11.debian.tar.xz",
                        "filename": "redis_6.0.16-1+deb11u11.debian.tar.xz",
                        "sha256": "c" * 64,
                    },
                ],
                recent_elas=["ELA-1999-1"],
            )
        ],
    )
    with pytest.raises(RuntimeError, match="Refusing automatic apply-watch for Freexian ELTS"):
        apply_watch_report(work, wrep)

    # URL path traversal is rejected in Freexian ELTS source_files.url
    raw_r60 = yaml.safe_load(r60_path.read_text(encoding="utf-8"))
    bad_url = copy.deepcopy(raw_r60)
    bad_url["upstream"]["source_files"][0]["url"] = (
        "https://deb.freexian.com/extended-lts/pool/main/r/../../redis/redis_6.0.16-1+deb11u10.dsc"
    )
    with pytest.raises(ValidationError, match="path traversal"):
        RECIPE_ADAPTER.validate_python(bad_url)

    # apply_base_report cleanly bumps revision on EL9 base digest rotation
    base_rep = BaseWatchReport(
        checked_at="2026-12-21T00:00:00Z",
        updates=[
            BaseImageUpdate(
                recipe_path="recipes/redis/6.0.yaml",
                repository="docker.io/library/almalinux",
                tag="9-minimal",
                current_digest=r60.base_image.digest,
                latest_digest="sha256:" + "7" * 64,
                current_snapshot=None,
                proposed_snapshot=None,
                update_available=True,
            )
        ],
    )
    assert len(apply_base_report(work, base_rep)) == 1
    r60_b = load_recipe(dst)
    assert isinstance(r60_b, RedisRecipe)
    assert r60_b.tags.immutable == "6.0.16-deb11u10-el9-r3"


def test_runtime_php_56_el8_recipe_clause4_sbom_copyleft_and_watch(repo_root: Path, tmp_path: Path) -> None:
    p56_path = repo_root / "recipes" / "runtime-php" / "5.6.yaml"
    p56 = load_recipe(p56_path, validate_filename=True)
    assert isinstance(p56, RuntimePhpRecipe)
    assert p56.is_almalinux()
    assert not is_almalinux_recipe(p56)
    assert p56.full_image_repo() == "ghcr.io/web-casa/els-for-php"
    assert p56.base_srpm_release_tag() == "srpms-almalinux8-771e3223b490"
    assert p56.variants == ["cli", "fpm", "apache"]
    assert p56.immutable_tag("cli") == "5.6.40-sec20261204-cli-r2"
    assert p56.floating_tag("apache") == "5.6-apache"
    validate_repo_references(repo_root, p56)

    # Gate G5 PHP License 3.01 Clause 4 still enforced on EL8 PHP 5.6 (including prefix php-for-php)
    raw = yaml.safe_load(p56_path.read_text(encoding="utf-8"))
    for bad_repo in ("php-56-els", "php-for-php", "my-php-for-php"):
        bad = copy.deepcopy(raw)
        bad["image_repo"] = bad_repo
        with pytest.raises(ValidationError, match="PHP License 3.01 Clause 4"):
            RECIPE_ADAPTER.validate_python(bad)

    # RPM Copyleft manifest for EL8 PHP 5.6
    digest = "sha256:" + "5" * 64
    ref = f"{p56.full_image_repo()}:{p56.immutable_tag('cli')}"
    rpm_rows = parse_rpm_inspection_tsv(
        "glibc\t0:2.28-251.el8_10.30\tx86_64\tglibc-2.28-251.el8_10.30.src.rpm\tLGPLv2+ and LGPLv2+ with exceptions\n"
    )
    srpm_idx = {
        "base_image_digest": p56.base_image.digest,
        "base_release_tag": p56.base_srpm_release_tag(),
        "base_bundle_name": f"{p56.base_srpm_release_tag()}-copyleft-srpms.tar",
        "base_bundle_sha256": "1" * 64,
        "base_bundle_reused": True,
        "app_release_tag": "runtime-5.6.40-sec20261204",
        "incremental_bundle_name": None,
        "incremental_bundle_sha256": None,
        "srpms": [
            {
                "filename": "glibc-2.28-251.el8_10.30.src.rpm",
                "sha256": "2" * 64,
                "size_bytes": 1000,
                "repo_id": "baseos",
                "layer": "base",
                "downloaded_and_bundled": True,
                "archive_release_tag": p56.base_srpm_release_tag(),
                "archive_asset_name": f"{p56.base_srpm_release_tag()}-copyleft-srpms.tar",
                "upstream_url": "https://vault.almalinux.org/8.10/BaseOS/Source/Packages/glibc-2.28-251.el8_10.30.src.rpm",
            }
        ],
    }
    manifest = build_rpm_copyleft_source_manifest(
        recipe=p56,
        recipe_rel_path="recipes/runtime-php/5.6.yaml",
        image_ref=ref,
        image_digest=digest,
        packages=rpm_rows,
        srpm_archive_index=srpm_idx,
        require_complete_archive=True,
    )
    assert manifest["package_manager"] == "rpm"
    assert manifest["copyleft_srpms_archived_count"] == 1
    assert manifest["copyleft_srpms_missing_archive_count"] == 0

    # apply_watch_report updates commit/patch_level WITHOUT injecting apt_snapshot on EL8 base_image
    work = tmp_path / "repo_p56"
    dst = work / "recipes" / "runtime-php" / "5.6.yaml"
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(p56_path.read_text(encoding="utf-8"), encoding="utf-8")
    wrep = WatchReport(
        checked_at="2026-12-20T00:00:00Z",
        runtime_php=[
            RuntimePhpWatchResult(
                recipe_path="recipes/runtime-php/5.6.yaml",
                series="5.6",
                branch="PHP-5.6-security-backports-openssl11",
                current_commit=p56.upstream.commit,
                latest_commit="a" * 40,
                evaluated_commit="a" * 40,
                commit_date="2026-12-20T10:00:00Z",
                patch_level="sec20261220",
                ancestor_status="ahead",
                history_rewritten=False,
                update_available=True,
            )
        ],
    )
    assert len(apply_watch_report(work, wrep)) == 1
    p56_u = load_recipe(dst)
    assert isinstance(p56_u, RuntimePhpRecipe)
    assert p56_u.is_almalinux()
    assert p56_u.upstream.commit == "a" * 40
    assert p56_u.upstream.patch_level == "sec20261220"
    assert "apt_snapshot" not in yaml.safe_load(dst.read_text(encoding="utf-8"))["base_image"]

    # apply_base_report cleanly bumps revision on EL8 base digest rotation
    base_rep = BaseWatchReport(
        checked_at="2026-12-21T00:00:00Z",
        updates=[
            BaseImageUpdate(
                recipe_path="recipes/runtime-php/5.6.yaml",
                repository="docker.io/library/almalinux",
                tag="8-minimal",
                current_digest=p56_u.base_image.digest,
                latest_digest="sha256:" + "6" * 64,
                current_snapshot=None,
                proposed_snapshot=None,
                update_available=True,
            )
        ],
    )
    assert len(apply_base_report(work, base_rep)) == 1
    p56_b = load_recipe(dst)
    assert isinstance(p56_b, RuntimePhpRecipe)
    assert p56_b.revision == 2
    assert p56_b.immutable_tag("cli") == "5.6.40-sec20261220-cli-r2"





from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from openels.models import (
    AlmalinuxBaseImageSpec,
    AlmalinuxRpmUpstreamSpec,
    FreexianEltsSourceUpstreamSpec,
    MysqlBackupRecipe,
    MysqlClusterRecipe,
    MysqlRecipe,
    NginxRecipe,
    PerconaMysqlUpstreamSpec,
    PostgresRecipe,
    PythonRecipe,
    RedisRecipe,
    RubyRecipe,
    RuntimePhpRecipe,
    atomic_write_text,
    load_all_recipes,
    validate_repo_references,
)

PORTAL_URL = "https://pkgs.work/els"
GITHUB_ORG_URL = "https://github.com/web-casa"
GITHUB_REPO_URL = "https://github.com/web-casa/pkgswork-els"
GITHUB_RELEASES_URL = f"{GITHUB_REPO_URL}/releases"
OIDC_IDENTITY_REGEX = (
    r"^https://github\.com/web-casa/pkgswork-els/\.github/workflows/release\.yml@refs/heads/main$"
)


@dataclass(frozen=True)
class RenderedArtifact:
    path: Path
    content: str


def _make_jinja_env(template_dir: Path) -> Environment:
    return Environment(
        loader=FileSystemLoader(str(template_dir)),
        undefined=StrictUndefined,
        keep_trailing_newline=True,
        trim_blocks=True,
        lstrip_blocks=True,
        autoescape=False,
    )


def _json_dumps(data: object) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def _assert_inside_repo(repo_root: Path, target: Path) -> Path:
    resolved_root = repo_root.resolve()
    resolved_target = target.resolve()
    if not resolved_target.is_relative_to(resolved_root):
        raise ValueError(f"Rendered artifact path escapes repository root: {target}")
    return target


def compute_rendered_artifacts(repo_root: Path) -> list[RenderedArtifact]:
    repo_root = repo_root.resolve()
    artifacts: list[RenderedArtifact] = []
    catalog_entries: list[dict[str, object]] = []

    mysql_env = _make_jinja_env(repo_root / "images" / "mysql" / "templates")
    runtime_env = _make_jinja_env(repo_root / "images" / "runtime-php" / "templates")
    nginx_tmpl_dir = repo_root / "images" / "nginx" / "templates"
    nginx_env = _make_jinja_env(nginx_tmpl_dir) if nginx_tmpl_dir.is_dir() else None
    redis_tmpl_dir = repo_root / "images" / "redis" / "templates"
    redis_env = _make_jinja_env(redis_tmpl_dir) if redis_tmpl_dir.is_dir() else None
    postgres_tmpl_dir = repo_root / "images" / "postgres" / "templates"
    postgres_env = _make_jinja_env(postgres_tmpl_dir) if postgres_tmpl_dir.is_dir() else None
    python_tmpl_dir = repo_root / "images" / "python" / "templates"
    python_env = _make_jinja_env(python_tmpl_dir) if python_tmpl_dir.is_dir() else None
    ruby_tmpl_dir = repo_root / "images" / "ruby" / "templates"
    ruby_env = _make_jinja_env(ruby_tmpl_dir) if ruby_tmpl_dir.is_dir() else None
    mysql_backup_tmpl_dir = repo_root / "images" / "mysql-backup" / "templates"
    mysql_backup_env = (
        _make_jinja_env(mysql_backup_tmpl_dir) if mysql_backup_tmpl_dir.is_dir() else None
    )
    mysql_cluster_tmpl_dir = repo_root / "images" / "mysql-cluster" / "templates"
    mysql_cluster_env = (
        _make_jinja_env(mysql_cluster_tmpl_dir) if mysql_cluster_tmpl_dir.is_dir() else None
    )

    for recipe_path, recipe in load_all_recipes(repo_root):
        validate_repo_references(repo_root, recipe)
        rel_recipe = recipe_path.relative_to(repo_root).as_posix()

        if isinstance(recipe, MysqlRecipe):
            is_percona = recipe.is_percona_source()
            tmpl = mysql_env.get_template("Dockerfile.percona57.j2" if is_percona else "Dockerfile.j2")
            dockerfile_content = tmpl.render(recipe=recipe)
            dockerfile_path = _assert_inside_repo(
                repo_root, repo_root / "images" / "mysql" / recipe.series / "Dockerfile"
            )
            artifacts.append(RenderedArtifact(path=dockerfile_path, content=dockerfile_content))

            slug = f"mysql-{recipe.series}"
            repo_data_path = f"api/v1/mysql/{recipe.series}.json"
            if is_percona:
                assert isinstance(recipe.base_image, AlmalinuxBaseImageSpec)
                assert isinstance(recipe.upstream, PerconaMysqlUpstreamSpec)
                assert recipe.builder_image is not None
                api_payload = {
                    "schema_version": 1,
                    "slug": slug,
                    "product_type": recipe.product_type,
                    "series": recipe.series,
                    "recipe": rel_recipe,
                    "repository": recipe.full_image_repo(),
                    "architectures": recipe.architectures,
                    "tags": {
                        "immutable": recipe.tags.immutable,
                        "floating": recipe.tags.floating,
                    },
                    "builder_image": recipe.builder_image.model_dump(),
                    "base_image": recipe.base_image.model_dump(),
                    "upstream": {
                        "provider": recipe.upstream.provider,
                        "maintenance_tier": recipe.upstream.maintenance_tier,
                        "maintenance_note": recipe.upstream.maintenance_note,
                        "repository": recipe.upstream.repository,
                        "release_notes_index_url": recipe.upstream.release_notes_index_url,
                        "tag": recipe.upstream.tag,
                        "commit": recipe.upstream.commit,
                        "tag_date": recipe.upstream.tag_date,
                        "percona_version": recipe.upstream.percona_version,
                        "upstream_base_version": recipe.upstream.upstream_base_version,
                        "eol_baseline_version": recipe.upstream.eol_baseline_version,
                        "source_archive": recipe.upstream.source_archive.model_dump(),
                        "boost_archive": recipe.upstream.boost_archive.model_dump(),
                        "post_eol_release_count": recipe.upstream.post_eol_release_count,
                        "explicit_cve_ids": recipe.upstream.explicit_cve_ids,
                        "post_eol_cve_count": recipe.upstream.post_eol_cve_count,
                        "tracked_bug_fix_count": recipe.upstream.tracked_bug_fix_count,
                    },
                    "deduplicated_base_srpm_release_tag": recipe.base_srpm_release_tag(),
                    "known_limitations": [
                        (
                            "Built strictly from verified public GitHub source tags in percona/percona-server, "
                            "which Percona publishes quarterly after commercial Post-EOL subscription binaries. "
                            "Commercial releases may be ahead by up to ~1 quarter (run `openels watch --target mysql` "
                            "to check live commercial lag); no SLA parity with paid Percona Post-EOL subscriptions is implied."
                        ),
                        (
                            "Compiled with TokuDB and RocksDB disabled (-DWITHOUT_TOKUDB=1 -DWITH_ROCKSDB=0) to preserve "
                            "1:1 standard MySQL 5.7 storage engine parity (InnoDB/XtraDB, MyISAM, Memory, CSV, Archive, "
                            "Blackhole, Partition, plus X Plugin). Formal v1 production channel targets linux/amd64 only."
                        ),
                        (
                            f"Linked against AlmaLinux {recipe.base_image.el_minor} system OpenSSL "
                            f"{recipe.base_image.openssl_series}.x (classical TLS 1.2/1.3 only; default container config sets "
                            "tls_version=TLSv1.2,TLSv1.3 to disable deprecated TLS 1.0/1.1; does not include NIST "
                            "ML-KEM/ML-DSA post-quantum algorithms)."
                        ),
                        (
                            "Includes an unconditional reverse MySQL 8.0+ data-dictionary guard: refuses to start against "
                            "any data directory containing mysql.ibd or 8.0 doublewrite files to prevent accidental corruption."
                        ),
                    ],
                    "licensing": recipe.licensing.model_dump(),
                    "disclaimer": (
                        "Independent community build of publicly available Percona Server for MySQL 5.7 post-EOL "
                        "source code; not affiliated with or endorsed by Percona, Oracle, AlmaLinux OS Foundation, "
                        "or Red Hat, Inc."
                    ),
                }
            else:
                api_payload = {
                    "schema_version": 1,
                    "slug": slug,
                    "product_type": recipe.product_type,
                    "series": recipe.series,
                    "recipe": rel_recipe,
                    "repository": recipe.full_image_repo(),
                    "architectures": recipe.architectures,
                    "tags": {
                        "immutable": recipe.tags.immutable,
                        "floating": recipe.tags.floating,
                    },
                    "base_image": recipe.base_image.model_dump(),
                    "upstream": {
                        "provider": recipe.upstream.provider,
                        "maintenance_note": recipe.upstream.maintenance_note,
                        "support_until": recipe.upstream.support_until,
                        "source_name": recipe.upstream.source_name,
                        "series": recipe.upstream.series,
                        "pocket": recipe.upstream.pocket,
                        "component": recipe.upstream.component,
                        "package_version": recipe.upstream.package_version,
                        "upstream_base_version": recipe.upstream.upstream_base_version,
                        "eol_baseline_version": recipe.upstream.eol_baseline_version,
                        "date_published": recipe.upstream.date_published,
                        "changelog_url": recipe.upstream.changelog_url,
                        "security_patches": recipe.upstream.security_patches,
                        "post_eol_cve_count": recipe.upstream.post_eol_cve_count,
                    },
                    "licensing": recipe.licensing.model_dump(),
                    "disclaimer": (
                        "Independent community build; not affiliated with or endorsed by "
                        "Oracle or Canonical."
                    ),
                }
            api_path = _assert_inside_repo(repo_root, repo_root / repo_data_path)
            artifacts.append(RenderedArtifact(path=api_path, content=_json_dumps(api_payload)))
            catalog_entries.append(
                {
                    "slug": slug,
                    "product_type": recipe.product_type,
                    "series": recipe.series,
                    "repository": recipe.full_image_repo(),
                    "immutable_tags": [recipe.tags.immutable],
                    "floating_tags": recipe.tags.floating,
                    "upstream_provider": recipe.upstream.provider,
                    "detail_api": f"/api/els/v1/mysql/{recipe.series}.json",
                    "repo_data_path": repo_data_path,
                }
            )

        elif isinstance(recipe, RuntimePhpRecipe):
            tmpl = runtime_env.get_template(
                "Dockerfile.el8.j2" if recipe.is_almalinux() else "Dockerfile.j2"
            )
            variants_meta: list[dict[str, object]] = []
            immutable_tags: list[str] = []
            floating_tags: list[str] = []

            for variant in recipe.variants:
                imm_tag = recipe.immutable_tag(variant)
                flt_tag = recipe.floating_tag(variant)
                immutable_tags.append(imm_tag)
                floating_tags.append(flt_tag)

                dockerfile_content = tmpl.render(
                    recipe=recipe,
                    variant=variant,
                    immutable_tag=imm_tag,
                    floating_tag=flt_tag,
                )
                dockerfile_path = _assert_inside_repo(
                    repo_root,
                    repo_root / "images" / "runtime-php" / recipe.series / variant / "Dockerfile",
                )
                artifacts.append(RenderedArtifact(path=dockerfile_path, content=dockerfile_content))
                variants_meta.append(
                    {
                        "variant": variant,
                        "immutable_tag": imm_tag,
                        "floating_tag": flt_tag,
                        "dockerfile": f"images/runtime-php/{recipe.series}/{variant}/Dockerfile",
                    }
                )

            known_limitations: list[str] = []
            if recipe.is_almalinux():
                assert isinstance(recipe.base_image, AlmalinuxBaseImageSpec)
                known_limitations = [
                    (
                        f"Built on AlmaLinux {recipe.base_image.el_minor} minimal (glibc {recipe.base_image.glibc_version}) "
                        f"linked against Red Hat/AlmaLinux security-maintained OpenSSL {recipe.base_image.openssl_series}.1k "
                        "through 2029-05-31 (classical TLS 1.2/1.3 only; no NIST ML-KEM/ML-DSA post-quantum algorithms), "
                        "matching Remi's EL8 toolchain because PHP 5.6 does not support OpenSSL 3.x."
                    ),
                    (
                        "Security backports come from remicollet/php-src-security (branch "
                        f"{recipe.upstream.branch}) on a community best-effort basis and may trail newer "
                        "PHP 7.0–8.2 backport drops by 1–2 weeks; migrate legacy apps to supported PHP 8.2+ when feasible."
                    ),
                    (
                        "The apache variant runs AlmaLinux 8 httpd with mpm_prefork + mod_php5 (libphp5.so), "
                        "standard EL8 privilege separation (root:root /run/httpd 0711 & /var/log/httpd 0700; "
                        "UID/GID 82 www-data workers avoiding EL8 system group tape GID 33), /var/www/html DocumentRoot, "
                        "and a drop-in apache2-foreground wrapper (Apache configuration files live under /etc/httpd rather than Debian /etc/apache2)."
                    ),
                    (
                        "Includes a 1-line SHA-256-locked mysqlnd compatibility patch (5.6/0001-mysqlnd-use-tls-any-client.patch) "
                        "switching mysqlnd_net.c from STREAM_CRYPTO_METHOD_TLS_CLIENT (TLS 1.0 only in PHP 5.6) to "
                        "STREAM_CRYPTO_METHOD_TLS_ANY_CLIENT; under EL8 crypto-policies (MinProtocol=TLSv1.2), pdo_mysql/mysqli "
                        "negotiate TLS 1.2/1.3 cleanly with modern MySQL 5.7/8.0 servers without SSLv2/SSLv3/TLS 1.0 fallback."
                    ),
                    (
                        "Includes a PHP 5.6-compatible docker-php-ext-enable script that writes explicit .so suffixes "
                        "(required by PHP < 7.2) and intentionally preserves core -devel headers (openssl-devel, zlib-devel, "
                        "libxml2-devel, libcurl-devel, readline-devel, sqlite-devel) so `docker-php-ext-install` and `pecl` work drop-in."
                    ),
                ]
            elif not recipe.upstream.openssl3_native:
                known_limitations = [
                    "Built against Debian 12 OpenSSL 3.0 using two SHA256-pinned Debian Salsa compatibility patches (minimal OpenSSL 3.0 patch + bug 79589 EOF patch) because full legacy OpenSSL 3 patchsets conflict with newer remicollet security backports.",
                    "OpenSSL 3 default security policy disables legacy ciphers/protocols (RC4, Blowfish, RC2-40-CBC, TLS 1.0/1.1) unless a custom OPENSSL_CONF enables the legacy provider.",
                    "Bug-79589 compatibility patch sets SSL_OP_IGNORE_UNEXPECTED_EOF on OpenSSL 3 streams (matching upstream PHP 8.1.7+ default behavior for legacy peer compatibility), which means unexpected TLS EOF truncation is not treated as a fatal stream error.",
                    "Known minimal-patch limitation verified in Phase 0 PHPT testing: raw EC key-parameter import via openssl_pkey_new(['ec' => ...]) (ecc.phpt) is not backported. Standard EC key generation, openssl_pkey_get_details(), ECDSA sign/verify, modern TLS 1.3, AES-256-GCM, RSA-2048/CSR/X509, curl HTTPS, and PDO MySQL TLS 1.3 are tested and supported.",
                ]

            slug = f"php-{recipe.series}"
            repo_data_path = f"api/v1/runtime/{recipe.series}.json"
            api_payload = {
                "schema_version": 1,
                "slug": slug,
                "product_type": recipe.product_type,
                "series": recipe.series,
                "recipe": rel_recipe,
                "repository": recipe.full_image_repo(),
                "architectures": recipe.architectures,
                "variants": variants_meta,
                "base_image": recipe.base_image.model_dump(),
                "upstream": {
                    "provider": recipe.upstream.provider,
                    "maintenance_note": recipe.upstream.maintenance_note,
                    "repository": recipe.upstream.repository,
                    "branch": recipe.upstream.branch,
                    "commit": recipe.upstream.commit,
                    "commit_date": recipe.upstream.commit_date,
                    "upstream_base_version": recipe.upstream.upstream_base_version,
                    "patch_level": recipe.upstream.patch_level,
                    "backported_ghsa_count": recipe.upstream.backported_ghsa_count,
                    "backported_cve_count": recipe.upstream.backported_cve_count,
                    "openssl3_native": recipe.upstream.openssl3_native,
                    "extra_patches": [p.model_dump() for p in recipe.upstream.extra_patches],
                },
                **(
                    {"deduplicated_base_srpm_release_tag": recipe.base_srpm_release_tag()}
                    if recipe.is_almalinux()
                    else {}
                ),
                "known_limitations": known_limitations,
                "licensing": recipe.licensing.model_dump(),
                "disclaimer": (
                    "Independent community build named 'OpenELS for PHP' per PHP License 3.01 "
                    "Clause 4 ('Foo for PHP'); not affiliated with or endorsed by The PHP Group"
                    + (", AlmaLinux OS Foundation, or Red Hat, Inc." if recipe.is_almalinux() else ".")
                ),
            }
            api_path = _assert_inside_repo(repo_root, repo_root / repo_data_path)
            artifacts.append(RenderedArtifact(path=api_path, content=_json_dumps(api_payload)))
            catalog_entries.append(
                {
                    "slug": slug,
                    "product_type": recipe.product_type,
                    "series": recipe.series,
                    "repository": recipe.full_image_repo(),
                    "immutable_tags": immutable_tags,
                    "floating_tags": floating_tags,
                    "upstream_provider": recipe.upstream.provider,
                    "detail_api": f"/api/els/v1/runtime/{recipe.series}.json",
                    "repo_data_path": repo_data_path,
                }
            )

        elif isinstance(recipe, NginxRecipe):
            if nginx_env is None:
                raise FileNotFoundError(f"Missing Nginx Dockerfile template directory: {nginx_tmpl_dir}")
            tmpl = nginx_env.get_template("Dockerfile.j2")
            dockerfile_content = tmpl.render(recipe=recipe)
            dockerfile_path = _assert_inside_repo(
                repo_root, repo_root / "images" / "nginx" / recipe.series / "Dockerfile"
            )
            artifacts.append(RenderedArtifact(path=dockerfile_path, content=dockerfile_content))

            slug = f"nginx-{recipe.series}"
            repo_data_path = f"api/v1/nginx/{recipe.series}.json"
            api_payload = {
                "schema_version": 1,
                "slug": slug,
                "product_type": recipe.product_type,
                "series": recipe.series,
                "recipe": rel_recipe,
                "repository": recipe.full_image_repo(),
                "architectures": recipe.architectures,
                "tags": {
                    "immutable": recipe.tags.immutable,
                    "floating": recipe.tags.floating,
                },
                "base_image": recipe.base_image.model_dump(),
                "upstream": {
                    "provider": recipe.upstream.provider,
                    "maintenance_note": recipe.upstream.maintenance_note,
                    "support_until": recipe.upstream.support_until,
                    "source_name": recipe.upstream.source_name,
                    "series": recipe.upstream.series,
                    "pocket": recipe.upstream.pocket,
                    "component": recipe.upstream.component,
                    "package_version": recipe.upstream.package_version,
                    "upstream_base_version": recipe.upstream.upstream_base_version,
                    "eol_baseline_version": recipe.upstream.eol_baseline_version,
                    "date_published": recipe.upstream.date_published,
                    "changelog_url": recipe.upstream.changelog_url,
                    "security_patches": recipe.upstream.security_patches,
                    "post_eol_cve_count": recipe.upstream.post_eol_cve_count,
                },
                "known_limitations": [
                    f"Built against Ubuntu {recipe.base_image.tag} LTS OpenSSL 3.0.x (classical TLS 1.3 only; does not include NIST ML-KEM/ML-DSA post-quantum algorithms). For public edge TLS termination requiring hybrid post-quantum key exchange (X25519MLKEM768), terminate behind a PQC-capable OpenSSL 3.5+ proxy."
                ],
                "licensing": recipe.licensing.model_dump(),
                "disclaimer": (
                    "Independent community build; not affiliated with or endorsed by "
                    "F5, Inc., NGINX, or Canonical."
                ),
            }
            api_path = _assert_inside_repo(repo_root, repo_root / repo_data_path)
            artifacts.append(RenderedArtifact(path=api_path, content=_json_dumps(api_payload)))
            catalog_entries.append(
                {
                    "slug": slug,
                    "product_type": recipe.product_type,
                    "series": recipe.series,
                    "repository": recipe.full_image_repo(),
                    "immutable_tags": [recipe.tags.immutable],
                    "floating_tags": recipe.tags.floating,
                    "upstream_provider": recipe.upstream.provider,
                    "detail_api": f"/api/els/v1/nginx/{recipe.series}.json",
                    "repo_data_path": repo_data_path,
                }
            )

        elif isinstance(recipe, RedisRecipe):
            if redis_env is None:
                raise FileNotFoundError(f"Missing Redis Dockerfile template directory: {redis_tmpl_dir}")
            is_elts = recipe.is_freexian_elts_source()
            is_el = isinstance(recipe.base_image, AlmalinuxBaseImageSpec) and isinstance(
                recipe.upstream, AlmalinuxRpmUpstreamSpec
            )
            tmpl = redis_env.get_template(
                "Dockerfile.elts.j2" if is_elts else ("Dockerfile.el.j2" if is_el else "Dockerfile.j2")
            )
            dockerfile_content = tmpl.render(recipe=recipe)
            dockerfile_path = _assert_inside_repo(
                repo_root, repo_root / "images" / "redis" / recipe.series / "Dockerfile"
            )
            artifacts.append(RenderedArtifact(path=dockerfile_path, content=dockerfile_content))

            slug = f"redis-{recipe.series}"
            repo_data_path = f"api/v1/redis/{recipe.series}.json"
            if is_elts:
                assert isinstance(recipe.base_image, AlmalinuxBaseImageSpec)
                assert isinstance(recipe.upstream, FreexianEltsSourceUpstreamSpec)
                api_payload = {
                    "schema_version": 1,
                    "slug": slug,
                    "product_type": recipe.product_type,
                    "series": recipe.series,
                    "recipe": rel_recipe,
                    "repository": recipe.full_image_repo(),
                    "architectures": recipe.architectures,
                    "tags": {
                        "immutable": recipe.tags.immutable,
                        "floating": recipe.tags.floating,
                    },
                    "base_image": recipe.base_image.model_dump(),
                    "upstream": {
                        "provider": recipe.upstream.provider,
                        "maintenance_tier": recipe.upstream.maintenance_tier,
                        "maintenance_note": recipe.upstream.maintenance_note,
                        "support_until": recipe.upstream.support_until,
                        "source_name": recipe.upstream.source_name,
                        "suite": recipe.upstream.suite,
                        "component": recipe.upstream.component,
                        "package_version": recipe.upstream.package_version,
                        "upstream_base_version": recipe.upstream.upstream_base_version,
                        "archive_base_url": recipe.upstream.archive_base_url,
                        "advisory_feed_url": recipe.upstream.advisory_feed_url,
                        "security_tracker_url": recipe.upstream.security_tracker_url,
                        "recent_elas": recipe.upstream.recent_elas,
                        "explicit_cve_ids": recipe.upstream.explicit_cve_ids,
                        "known_open_cves": recipe.upstream.known_open_cves,
                        "post_eol_cve_count": recipe.upstream.post_eol_cve_count,
                        "expected_security_patches": recipe.upstream.expected_security_patches,
                    },
                    "deduplicated_base_srpm_release_tag": recipe.base_srpm_release_tag(),
                    "known_limitations": [
                        (
                            f"Source-compiled on Full-Life AlmaLinux {recipe.base_image.el_minor} minimal (EL{recipe.base_image.el_major} through 2032-05, "
                            f"zero EOL Debian {recipe.upstream.suite} runtime packages) by applying all {len(recipe.upstream.expected_security_patches)} "
                            f"allowlisted Freexian Debian {recipe.upstream.suite} ELTS security patches "
                            f"(cumulative through {recipe.upstream.package_version}; latest advisory {recipe.upstream.recent_elas[0] if recipe.upstream.recent_elas else 'N/A'}) "
                            f"with --fuzz=0 on top of pre-RSALv2 {recipe.licensing.primary_license} Redis {recipe.upstream.upstream_base_version}."
                        ),
                        (
                            f"{recipe.upstream.provider} is customer-driven best-effort maintenance through "
                            f"{recipe.upstream.support_until}; Freexian only backports fixes for packages covered by "
                            "participating ELTS customers and offers no commercial SLA to unsubscribed downstream users."
                        ),
                        *(
                            [
                                (
                                    f"Known upstream-open CVEs in Debian {recipe.upstream.suite} ELTS marked vulnerable "
                                    f"(no DSA, ignored/postponed) by Freexian tracker: {', '.join(recipe.upstream.known_open_cves)}. "
                                    "Mitigate by disabling Lua EVAL/EVALSHA via Redis ACLs for untrusted clients, enabling "
                                    "--tls-auth-clients yes when TLS is active, and isolating Redis to private networks."
                                )
                            ]
                            if recipe.upstream.known_open_cves
                            else []
                        ),
                        (
                            f"Linked against system OpenSSL {recipe.base_image.openssl_series}.x supporting hybrid "
                            "post-quantum TLS 1.3 key exchange (X25519MLKEM768) when TLS mode is enabled and peers "
                            "negotiate it, mitigating harvest-now-decrypt-later (HNDL) risk; does not constitute NSA CNSA 2.0 compliance."
                        ),
                    ],
                    "licensing": recipe.licensing.model_dump(),
                    "disclaimer": (
                        f"Independent community build of {recipe.licensing.primary_license} Redis {recipe.series} "
                        f"using publicly published Freexian Debian {recipe.upstream.suite} ELTS source patches on "
                        f"AlmaLinux {recipe.base_image.el_major}; not affiliated with or endorsed by Redis Ltd., "
                        "Freexian SARL, the Debian Project, AlmaLinux OS Foundation, or Red Hat, Inc."
                    ),
                }
            elif is_el:
                assert isinstance(recipe.base_image, AlmalinuxBaseImageSpec)
                assert isinstance(recipe.upstream, AlmalinuxRpmUpstreamSpec)
                api_payload = {
                    "schema_version": 1,
                    "slug": slug,
                    "product_type": recipe.product_type,
                    "series": recipe.series,
                    "recipe": rel_recipe,
                    "repository": recipe.full_image_repo(),
                    "architectures": recipe.architectures,
                    "tags": {
                        "immutable": recipe.tags.immutable,
                        "floating": recipe.tags.floating,
                    },
                    "base_image": recipe.base_image.model_dump(),
                    "upstream": {
                        "provider": recipe.upstream.provider,
                        "maintenance_tier": recipe.upstream.maintenance_tier,
                        "maintenance_note": recipe.upstream.maintenance_note,
                        "support_until": recipe.upstream.support_until,
                        "source_name": recipe.upstream.source_name,
                        "repo_ids": recipe.upstream.repo_ids,
                        "module_stream": recipe.upstream.module_stream,
                        "package_evr": recipe.upstream.package_evr,
                        "upstream_base_version": recipe.upstream.upstream_base_version,
                        "eol_baseline_evr": recipe.upstream.eol_baseline_evr,
                        "errata_feed_url": recipe.upstream.errata_feed_url,
                        "oval_url": recipe.upstream.oval_url,
                        "primary_srpm": recipe.upstream.primary_srpm.model_dump(),
                        "recent_alsas": recipe.upstream.recent_alsas,
                        "post_eol_cve_count": recipe.upstream.post_eol_cve_count,
                    },
                    "deduplicated_base_srpm_release_tag": recipe.base_srpm_release_tag(),
                    "known_limitations": [
                        f"Built on AlmaLinux {recipe.base_image.el_minor} Full-Life RPM packaging ({recipe.upstream.package_evr}, BSD-3-Clause COPYING verified). Security updates follow RHEL/AlmaLinux {recipe.base_image.el_major} Full-Life through {recipe.upstream.support_until}.",
                        f"Linked against system OpenSSL {recipe.base_image.openssl_series}.x supporting hybrid post-quantum TLS 1.3 key exchange (X25519MLKEM768) when TLS mode is enabled and peers negotiate it, mitigating harvest-now-decrypt-later (HNDL) risk; this does not constitute NSA CNSA 2.0 compliance.",
                    ],
                    "licensing": recipe.licensing.model_dump(),
                    "disclaimer": (
                        f"Independent community build of {recipe.licensing.primary_license} Redis {recipe.series}; "
                        "not affiliated with or endorsed by Redis Ltd., AlmaLinux OS Foundation, or Red Hat, Inc."
                    ),
                }
            else:
                api_payload = {
                    "schema_version": 1,
                    "slug": slug,
                    "product_type": recipe.product_type,
                    "series": recipe.series,
                    "recipe": rel_recipe,
                    "repository": recipe.full_image_repo(),
                    "architectures": recipe.architectures,
                    "tags": {
                        "immutable": recipe.tags.immutable,
                        "floating": recipe.tags.floating,
                    },
                    "base_image": recipe.base_image.model_dump(),
                    "upstream": {
                        "provider": recipe.upstream.provider,
                        "maintenance_note": recipe.upstream.maintenance_note,
                        "lts_support_tier": recipe.upstream.lts_support_tier,
                        "support_until": recipe.upstream.support_until,
                        "source_name": recipe.upstream.source_name,
                        "suite": recipe.upstream.suite,
                        "component": recipe.upstream.component,
                        "package_version": recipe.upstream.package_version,
                        "upstream_base_version": recipe.upstream.upstream_base_version,
                        "security_tracker_url": recipe.upstream.security_tracker_url,
                        "recent_dlas": recipe.upstream.recent_dlas,
                    },
                    "known_limitations": [
                        f"{recipe.upstream.provider} provides community {recipe.upstream.lts_support_tier} maintenance through {recipe.upstream.support_until}, monitored against debian-security-support; not equivalent to commercial vendor SLA. For a longer enterprise LTS horizon, consider AlmaLinux 9 Full-Life (2032-05) or Valkey."
                    ],
                    "licensing": recipe.licensing.model_dump(),
                    "disclaimer": (
                        f"Independent community build of {recipe.licensing.primary_license} Redis {recipe.series}; "
                        "not affiliated with or endorsed by Redis Ltd. or the Debian Project."
                    ),
                }
            api_path = _assert_inside_repo(repo_root, repo_root / repo_data_path)
            artifacts.append(RenderedArtifact(path=api_path, content=_json_dumps(api_payload)))
            catalog_entries.append(
                {
                    "slug": slug,
                    "product_type": recipe.product_type,
                    "series": recipe.series,
                    "repository": recipe.full_image_repo(),
                    "immutable_tags": [recipe.tags.immutable],
                    "floating_tags": recipe.tags.floating,
                    "upstream_provider": recipe.upstream.provider,
                    "detail_api": f"/api/els/v1/redis/{recipe.series}.json",
                    "repo_data_path": repo_data_path,
                }
            )

        elif isinstance(recipe, PostgresRecipe):
            if postgres_env is None:
                raise FileNotFoundError(
                    f"Missing PostgreSQL Dockerfile template directory: {postgres_tmpl_dir}"
                )
            tmpl = postgres_env.get_template("Dockerfile.j2")
            dockerfile_content = tmpl.render(recipe=recipe)
            dockerfile_path = _assert_inside_repo(
                repo_root, repo_root / "images" / "postgres" / recipe.series / "Dockerfile"
            )
            artifacts.append(RenderedArtifact(path=dockerfile_path, content=dockerfile_content))

            slug = f"postgres-{recipe.series}"
            repo_data_path = f"api/v1/postgres/{recipe.series}.json"
            if int(recipe.series) < 13:
                collation_note = (
                    f"Built on AlmaLinux {recipe.base_image.el_minor} (glibc {recipe.base_image.glibc_version}). "
                    f"Migrating an existing PostgreSQL {recipe.series} PGDATA volume from Debian/Ubuntu (e.g. glibc 2.31 or 2.36) "
                    "is blocked by default via the pre-start collation guard to prevent silent B-tree/UNIQUE index corruption; "
                    f"use logical pg_dumpall migration or follow the documented PostgreSQL {recipe.series} REINDEX INDEX CONCURRENTLY / "
                    "REINDEX DATABASE + openels-stamp-pgdata procedure (PostgreSQL 12 does not track libc collation versions and does not "
                    "support ALTER DATABASE ... REFRESH COLLATION VERSION; refresh ICU collations via ALTER COLLATION ... REFRESH VERSION if used)."
                )
            else:
                collation_note = (
                    f"Built on AlmaLinux {recipe.base_image.el_minor} (glibc {recipe.base_image.glibc_version}). "
                    f"Migrating an existing PostgreSQL {recipe.series} PGDATA volume from Debian/Ubuntu (e.g. glibc 2.31 or 2.36) "
                    "is blocked by default via the pre-start collation guard to prevent silent B-tree/UNIQUE index corruption; "
                    f"use logical pg_dumpall migration or follow the documented PostgreSQL {recipe.series} REINDEX + "
                    "ALTER COLLATION REFRESH VERSION + openels-stamp-pgdata procedure."
                )

            if recipe.base_image.openssl_series == "3.5":
                openssl_note = (
                    f"Includes system OpenSSL {recipe.base_image.openssl_series}.x supporting hybrid post-quantum TLS 1.3 "
                    "key exchange (X25519MLKEM768) when peers negotiate it, mitigating harvest-now-decrypt-later (HNDL) risk; "
                    "this does not constitute NSA CNSA 2.0 compliance."
                )
            else:
                openssl_note = (
                    f"Includes AlmaLinux {recipe.base_image.el_major} system OpenSSL {recipe.base_image.openssl_series}.x "
                    "(classical TLS 1.3 only; does not include NIST ML-KEM/ML-DSA post-quantum algorithms). "
                    "Keep database traffic inside private networks or terminate public PQC-sensitive TLS behind an OpenSSL 3.5+ proxy."
                )

            api_payload = {
                "schema_version": 1,
                "slug": slug,
                "product_type": recipe.product_type,
                "series": recipe.series,
                "recipe": rel_recipe,
                "repository": recipe.full_image_repo(),
                "architectures": recipe.architectures,
                "tags": {
                    "immutable": recipe.tags.immutable,
                    "floating": recipe.tags.floating,
                },
                "base_image": recipe.base_image.model_dump(),
                "upstream": {
                    "provider": recipe.upstream.provider,
                    "maintenance_tier": recipe.upstream.maintenance_tier,
                    "maintenance_note": recipe.upstream.maintenance_note,
                    "support_until": recipe.upstream.support_until,
                    "source_name": recipe.upstream.source_name,
                    "repo_ids": recipe.upstream.repo_ids,
                    "module_stream": recipe.upstream.module_stream,
                    "package_evr": recipe.upstream.package_evr,
                    "upstream_base_version": recipe.upstream.upstream_base_version,
                    "eol_baseline_evr": recipe.upstream.eol_baseline_evr,
                    "errata_feed_url": recipe.upstream.errata_feed_url,
                    "oval_url": recipe.upstream.oval_url,
                    "primary_srpm": recipe.upstream.primary_srpm.model_dump(),
                    "recent_alsas": recipe.upstream.recent_alsas,
                    "post_eol_cve_count": recipe.upstream.post_eol_cve_count,
                },
                "deduplicated_base_srpm_release_tag": recipe.base_srpm_release_tag(),
                "known_limitations": [
                    collation_note,
                    openssl_note,
                    "Includes postgresql-contrib extensions (pg_stat_statements, pgcrypto, uuid-ossp, pg_trgm, hstore); third-party binary extensions such as PostGIS or pgvector are not bundled.",
                ],
                "licensing": recipe.licensing.model_dump(),
                "disclaimer": (
                    f"Independent community build of PostgreSQL {recipe.series}; "
                    "not affiliated with or endorsed by the PostgreSQL Global Development Group (PGDG), "
                    "AlmaLinux OS Foundation, or Red Hat, Inc."
                ),
            }
            api_path = _assert_inside_repo(repo_root, repo_root / repo_data_path)
            artifacts.append(RenderedArtifact(path=api_path, content=_json_dumps(api_payload)))
            catalog_entries.append(
                {
                    "slug": slug,
                    "product_type": recipe.product_type,
                    "series": recipe.series,
                    "repository": recipe.full_image_repo(),
                    "immutable_tags": [recipe.tags.immutable],
                    "floating_tags": recipe.tags.floating,
                    "upstream_provider": recipe.upstream.provider,
                    "detail_api": f"/api/els/v1/postgres/{recipe.series}.json",
                    "repo_data_path": repo_data_path,
                }
            )

        elif isinstance(recipe, PythonRecipe):
            if python_env is None:
                raise FileNotFoundError(
                    f"Missing Python Dockerfile template directory: {python_tmpl_dir}"
                )
            tmpl = python_env.get_template("Dockerfile.j2")
            variants_meta: list[dict[str, object]] = []
            immutable_tags: list[str] = []
            floating_tags: list[str] = []

            for variant in recipe.variants:
                imm_tag = recipe.immutable_tag(variant)
                flt_tags = recipe.floating_tags(variant)
                immutable_tags.append(imm_tag)
                floating_tags.extend(flt_tags)

                dockerfile_content = tmpl.render(
                    recipe=recipe,
                    variant=variant,
                    immutable_tag=imm_tag,
                    floating_tags=flt_tags,
                )
                dockerfile_path = _assert_inside_repo(
                    repo_root,
                    repo_root / "images" / "python" / recipe.series / variant / "Dockerfile",
                )
                artifacts.append(RenderedArtifact(path=dockerfile_path, content=dockerfile_content))
                variants_meta.append(
                    {
                        "variant": variant,
                        "immutable_tag": imm_tag,
                        "floating_tag": flt_tags[0],
                        "floating_tags": flt_tags,
                        "dockerfile": f"images/python/{recipe.series}/{variant}/Dockerfile",
                    }
                )

            slug = f"python-{recipe.series}"
            repo_data_path = f"api/v1/python/{recipe.series}.json"
            api_payload = {
                "schema_version": 1,
                "slug": slug,
                "product_type": recipe.product_type,
                "series": recipe.series,
                "recipe": rel_recipe,
                "repository": recipe.full_image_repo(),
                "architectures": recipe.architectures,
                "variants": variants_meta,
                "base_image": recipe.base_image.model_dump(),
                "upstream": {
                    "provider": recipe.upstream.provider,
                    "maintenance_tier": recipe.upstream.maintenance_tier,
                    "maintenance_note": recipe.upstream.maintenance_note,
                    "support_until": recipe.upstream.support_until,
                    "source_name": recipe.upstream.source_name,
                    "repo_ids": recipe.upstream.repo_ids,
                    "module_stream": recipe.upstream.module_stream,
                    "package_evr": recipe.upstream.package_evr,
                    "upstream_base_version": recipe.upstream.upstream_base_version,
                    "eol_baseline_evr": recipe.upstream.eol_baseline_evr,
                    "errata_feed_url": recipe.upstream.errata_feed_url,
                    "oval_url": recipe.upstream.oval_url,
                    "primary_srpm": recipe.upstream.primary_srpm.model_dump(),
                    "recent_alsas": recipe.upstream.recent_alsas,
                    "post_eol_cve_count": recipe.upstream.post_eol_cve_count,
                },
                "deduplicated_base_srpm_release_tag": recipe.base_srpm_release_tag(),
                "known_limitations": [
                    f"Built from AlmaLinux {recipe.base_image.el_minor} system Python {recipe.series} ({recipe.upstream.package_evr}); security backports follow RHEL/AlmaLinux {recipe.base_image.el_major} Full-Life through {recipe.upstream.support_until}. Third-party PyPI wheels compiled with manylinux/C extensions should be built with the `-dev` variant (includes python3-devel, gcc, make) and copied into the slim runtime stage.",
                    f"Linked against system OpenSSL {recipe.base_image.openssl_series}.x (`ssl.OPENSSL_VERSION`) supporting hybrid post-quantum TLS 1.3 key exchange (X25519MLKEM768) when peers negotiate it, mitigating harvest-now-decrypt-later (HNDL) risk; this does not constitute NSA CNSA 2.0 compliance.",
                    "Ships system-maintained `python3-pip` and `venv`; standard variant omits C compiler toolchains (`gcc`/`make`/`python3-devel`) to minimize runtime attack surface.",
                ],
                "licensing": recipe.licensing.model_dump(),
                "disclaimer": (
                    f"Independent community build of Python {recipe.series}; "
                    "not affiliated with or endorsed by the Python Software Foundation (PSF), "
                    "AlmaLinux OS Foundation, or Red Hat, Inc."
                ),
            }
            api_path = _assert_inside_repo(repo_root, repo_root / repo_data_path)
            artifacts.append(RenderedArtifact(path=api_path, content=_json_dumps(api_payload)))
            catalog_entries.append(
                {
                    "slug": slug,
                    "product_type": recipe.product_type,
                    "series": recipe.series,
                    "repository": recipe.full_image_repo(),
                    "immutable_tags": immutable_tags,
                    "floating_tags": floating_tags,
                    "upstream_provider": recipe.upstream.provider,
                    "detail_api": f"/api/els/v1/python/{recipe.series}.json",
                    "repo_data_path": repo_data_path,
                }
            )

        elif isinstance(recipe, RubyRecipe):
            if ruby_env is None:
                raise FileNotFoundError(
                    f"Missing Ruby Dockerfile template directory: {ruby_tmpl_dir}"
                )
            tmpl = ruby_env.get_template("Dockerfile.j2")
            variants_meta = []
            immutable_tags = []
            floating_tags = []

            for variant in recipe.variants:
                imm_tag = recipe.immutable_tag(variant)
                flt_tags = recipe.floating_tags(variant)
                immutable_tags.append(imm_tag)
                floating_tags.extend(flt_tags)

                dockerfile_content = tmpl.render(
                    recipe=recipe,
                    variant=variant,
                    immutable_tag=imm_tag,
                    floating_tags=flt_tags,
                )
                dockerfile_path = _assert_inside_repo(
                    repo_root,
                    repo_root / "images" / "ruby" / recipe.series / variant / "Dockerfile",
                )
                artifacts.append(RenderedArtifact(path=dockerfile_path, content=dockerfile_content))
                variants_meta.append(
                    {
                        "variant": variant,
                        "immutable_tag": imm_tag,
                        "floating_tag": flt_tags[0],
                        "floating_tags": flt_tags,
                        "dockerfile": f"images/ruby/{recipe.series}/{variant}/Dockerfile",
                    }
                )

            slug = f"ruby-{recipe.series}"
            repo_data_path = f"api/v1/ruby/{recipe.series}.json"
            api_payload = {
                "schema_version": 1,
                "slug": slug,
                "product_type": recipe.product_type,
                "series": recipe.series,
                "recipe": rel_recipe,
                "repository": recipe.full_image_repo(),
                "architectures": recipe.architectures,
                "variants": variants_meta,
                "base_image": recipe.base_image.model_dump(),
                "upstream": {
                    "provider": recipe.upstream.provider,
                    "maintenance_tier": recipe.upstream.maintenance_tier,
                    "maintenance_note": recipe.upstream.maintenance_note,
                    "support_until": recipe.upstream.support_until,
                    "source_name": recipe.upstream.source_name,
                    "repo_ids": recipe.upstream.repo_ids,
                    "module_stream": recipe.upstream.module_stream,
                    "package_evr": recipe.upstream.package_evr,
                    "upstream_base_version": recipe.upstream.upstream_base_version,
                    "eol_baseline_evr": recipe.upstream.eol_baseline_evr,
                    "errata_feed_url": recipe.upstream.errata_feed_url,
                    "oval_url": recipe.upstream.oval_url,
                    "primary_srpm": recipe.upstream.primary_srpm.model_dump(),
                    "recent_alsas": recipe.upstream.recent_alsas,
                    "post_eol_cve_count": recipe.upstream.post_eol_cve_count,
                },
                "deduplicated_base_srpm_release_tag": recipe.base_srpm_release_tag(),
                "known_limitations": [
                    f"Built from AlmaLinux {recipe.base_image.el_minor} system Ruby {recipe.series} ({recipe.upstream.package_evr}); security backports follow RHEL/AlmaLinux {recipe.base_image.el_major} Full-Life through {recipe.upstream.support_until}. Native C-extension gems (such as pg, mysql2, nokogiri, or puma) should be compiled in the `-dev` variant (includes ruby-devel, gcc, make, redhat-rpm-config) and copied into the slim runtime stage.",
                    f"Linked against system OpenSSL {recipe.base_image.openssl_series}.x (`OpenSSL::OPENSSL_LIBRARY_VERSION`) supporting hybrid post-quantum TLS 1.3 key exchange (X25519MLKEM768) when peers negotiate it, mitigating harvest-now-decrypt-later (HNDL) risk; this does not constitute NSA CNSA 2.0 compliance.",
                    "Ships system-maintained RubyGems, Bundler, and core stdlib gems (`bigdecimal`, `io-console`, `irb`, `json`, `psych`, `rake`); standard variant omits C compiler toolchains (`gcc`/`make`/`ruby-devel`) to minimize runtime attack surface.",
                ],
                "licensing": recipe.licensing.model_dump(),
                "disclaimer": (
                    f"Independent community build of Ruby {recipe.series}; "
                    "not affiliated with or endorsed by the Ruby Association, Yukihiro Matsumoto, "
                    "AlmaLinux OS Foundation, or Red Hat, Inc."
                ),
            }
            api_path = _assert_inside_repo(repo_root, repo_root / repo_data_path)
            artifacts.append(RenderedArtifact(path=api_path, content=_json_dumps(api_payload)))
            catalog_entries.append(
                {
                    "slug": slug,
                    "product_type": recipe.product_type,
                    "series": recipe.series,
                    "repository": recipe.full_image_repo(),
                    "immutable_tags": immutable_tags,
                    "floating_tags": floating_tags,
                    "upstream_provider": recipe.upstream.provider,
                    "detail_api": f"/api/els/v1/ruby/{recipe.series}.json",
                    "repo_data_path": repo_data_path,
                }
            )

        elif isinstance(recipe, MysqlBackupRecipe):
            if mysql_backup_env is None:
                raise FileNotFoundError(
                    f"Missing MySQL Backup Dockerfile template directory: {mysql_backup_tmpl_dir}"
                )
            tmpl = mysql_backup_env.get_template("Dockerfile.j2")
            dockerfile_content = tmpl.render(recipe=recipe)
            dockerfile_path = _assert_inside_repo(
                repo_root, repo_root / "images" / "mysql-backup" / recipe.series / "Dockerfile"
            )
            artifacts.append(RenderedArtifact(path=dockerfile_path, content=dockerfile_content))

            slug = f"mysql-backup-{recipe.series}"
            repo_data_path = f"api/v1/mysql-backup/{recipe.series}.json"
            api_payload = {
                "schema_version": 1,
                "slug": slug,
                "product_type": recipe.product_type,
                "series": recipe.series,
                "recipe": rel_recipe,
                "repository": recipe.full_image_repo(),
                "architectures": recipe.architectures,
                "tags": {
                    "immutable": recipe.tags.immutable,
                    "floating": recipe.tags.floating,
                },
                "builder_image": recipe.builder_image.model_dump(),
                "base_image": recipe.base_image.model_dump(),
                "upstream": {
                    "provider": recipe.upstream.provider,
                    "maintenance_tier": recipe.upstream.maintenance_tier,
                    "maintenance_note": recipe.upstream.maintenance_note,
                    "repository": recipe.upstream.repository,
                    "release_notes_index_url": recipe.upstream.release_notes_index_url,
                    "tag": recipe.upstream.tag,
                    "commit": recipe.upstream.commit,
                    "tag_date": recipe.upstream.tag_date,
                    "percona_version": recipe.upstream.percona_version,
                    "upstream_base_version": recipe.upstream.upstream_base_version,
                    "eol_baseline_version": recipe.upstream.eol_baseline_version,
                    "source_archive": recipe.upstream.source_archive.model_dump(),
                    "libkmip_archive": recipe.upstream.libkmip_archive.model_dump(),
                    "boost_archive": recipe.upstream.boost_archive.model_dump(),
                    "post_eol_release_count": recipe.upstream.post_eol_release_count,
                    "explicit_cve_ids": recipe.upstream.explicit_cve_ids,
                    "post_eol_cve_count": recipe.upstream.post_eol_cve_count,
                },
                "deduplicated_base_srpm_release_tag": recipe.base_srpm_release_tag(),
                "known_limitations": [
                    (
                        f"Upstream Percona XtraBackup {recipe.series} reached EOL in June 2026; "
                        f"`{recipe.upstream.tag}` is currently the final publicly tagged release with no "
                        "subsequent Post-EOL C++ source tags published yet. OpenELS does NOT self-patch "
                        "XtraBackup C++ internals: security maintenance currently covers the AlmaLinux "
                        f"{recipe.base_image.el_minor} runtime OS and linked shared libraries (OpenSSL "
                        f"{recipe.base_image.openssl_series}.x, libcurl, libzstd, lz4-libs, libev, libaio, "
                        "libgcrypt, glibc through 2032-05), while `openels watch --target mysql-backup` "
                        "monitors GitHub tags automatically if Percona publishes Post-EOL source tags later."
                    ),
                    (
                        "Verified end-to-end in CI via live hot physical backup (native default check "
                        "without `--no-server-version-check` plus `--stream=xbstream --compress=zstd`), "
                        "`--decompress`, `--prepare`, wipe + `--copy-back` (UID/GID 999 parity), and "
                        "byte-for-byte `CHECKSUM TABLE` against `ghcr.io/web-casa/mysql-compat:8.0` (8.0.46). "
                        "If future MySQL 8.0.47+ updates exceed XtraBackup 8.0.35-36's server version table, "
                        "`--no-server-version-check` and fresh backup-restore verification are required."
                    ),
                    (
                        f"Linked against AlmaLinux {recipe.base_image.el_minor} system OpenSSL "
                        f"{recipe.base_image.openssl_series}.x (`libssl.so.3` / `libcrypto.so.3`), supporting "
                        "hybrid post-quantum TLS 1.3 key exchange (`X25519MLKEM768`) for TLS database and "
                        "xbcloud object-storage connections when peers negotiate it (mitigates HNDL; does not "
                        "constitute NSA CNSA 2.0 compliance)."
                    ),
                ],
                "licensing": recipe.licensing.model_dump(),
                "disclaimer": (
                    f"Independent community container image compiled from publicly available Percona XtraBackup "
                    f"{recipe.upstream.percona_version} GPL-2.0 source code; not affiliated with or endorsed by "
                    "Percona LLC, Oracle Corporation, AlmaLinux OS Foundation, or Red Hat, Inc."
                ),
            }
            api_path = _assert_inside_repo(repo_root, repo_root / repo_data_path)
            artifacts.append(RenderedArtifact(path=api_path, content=_json_dumps(api_payload)))
            catalog_entries.append(
                {
                    "slug": slug,
                    "product_type": recipe.product_type,
                    "series": recipe.series,
                    "repository": recipe.full_image_repo(),
                    "immutable_tags": [recipe.tags.immutable],
                    "floating_tags": recipe.tags.floating,
                    "upstream_provider": recipe.upstream.provider,
                    "detail_api": f"/api/els/v1/mysql-backup/{recipe.series}.json",
                    "repo_data_path": repo_data_path,
                }
            )

        elif isinstance(recipe, MysqlClusterRecipe):
            if mysql_cluster_env is None:
                raise FileNotFoundError(
                    f"Missing MySQL Cluster Dockerfile template directory: {mysql_cluster_tmpl_dir}"
                )
            tmpl = mysql_cluster_env.get_template("Dockerfile.j2")
            dockerfile_content = tmpl.render(recipe=recipe)
            dockerfile_path = _assert_inside_repo(
                repo_root, repo_root / "images" / "mysql-cluster" / recipe.series / "Dockerfile"
            )
            artifacts.append(RenderedArtifact(path=dockerfile_path, content=dockerfile_content))

            slug = f"mysql-cluster-{recipe.series}"
            repo_data_path = f"api/v1/mysql-cluster/{recipe.series}.json"
            api_payload = {
                "schema_version": 1,
                "slug": slug,
                "product_type": recipe.product_type,
                "series": recipe.series,
                "recipe": rel_recipe,
                "repository": recipe.full_image_repo(),
                "architectures": recipe.architectures,
                "tags": {
                    "immutable": recipe.tags.immutable,
                    "floating": recipe.tags.floating,
                },
                "builder_image": recipe.builder_image.model_dump(),
                "pxb_image": recipe.pxb_image.model_dump(),
                "base_image": recipe.base_image.model_dump(),
                "upstream": {
                    "provider": recipe.upstream.provider,
                    "maintenance_tier": recipe.upstream.maintenance_tier,
                    "maintenance_note": recipe.upstream.maintenance_note,
                    "repository": recipe.upstream.repository,
                    "release_notes_index_url": recipe.upstream.release_notes_index_url,
                    "tag": recipe.upstream.tag,
                    "commit": recipe.upstream.commit,
                    "tag_date": recipe.upstream.tag_date,
                    "percona_version": recipe.upstream.percona_version,
                    "pxc_tag_version": recipe.upstream.pxc_tag_version,
                    "upstream_base_version": recipe.upstream.upstream_base_version,
                    "eol_baseline_version": recipe.upstream.eol_baseline_version,
                    "galera_version": recipe.upstream.galera_version,
                    "source_archive": recipe.upstream.source_archive.model_dump(),
                    "galera_archive": recipe.upstream.galera_archive.model_dump(),
                    "wsrep_lib_archive": recipe.upstream.wsrep_lib_archive.model_dump(),
                    "wsrep_api_archive": recipe.upstream.wsrep_api_archive.model_dump(),
                    "coredumper_archive": recipe.upstream.coredumper_archive.model_dump(),
                    "libkmip_archive": recipe.upstream.libkmip_archive.model_dump(),
                    "boost_archive": recipe.upstream.boost_archive.model_dump(),
                    "post_eol_release_count": recipe.upstream.post_eol_release_count,
                    "explicit_cve_ids": recipe.upstream.explicit_cve_ids,
                    "post_eol_cve_count": recipe.upstream.post_eol_cve_count,
                },
                "deduplicated_base_srpm_release_tag": recipe.base_srpm_release_tag(),
                "known_limitations": [
                    (
                        f"Quarterly public-source lag: Percona publishes Post-EOL Percona XtraDB Cluster {recipe.series} "
                        "commercial binaries privately first and releases corresponding public source code quarterly on GitHub. "
                        f"Currently pinned to verified public tag `{recipe.upstream.tag}` (`MYSQL_VERSION={recipe.upstream.percona_version}`); "
                        "commercial Post-EOL releases (8.0.46-39+) may lead public GitHub tags by up to ~1 quarter and are tracked "
                        "continuously by `openels watch --target mysql-cluster`."
                    ),
                    (
                        f"Bundles Percona XtraDB Cluster `{recipe.upstream.percona_version}` + Galera `{recipe.upstream.galera_version}` "
                        f"(`libgalera_smm.so` + `garbd`) and reuses verified EL9 ABI `xtrabackup` `{recipe.pxb_image.percona_version}` "
                        f"from `{recipe.pxb_image.repository}:{recipe.pxb_image.tag}` for `xtrabackup-v2` SST. "
                        "Verified end-to-end in CI on both `amd64` and `arm64` via a 3-node TLS-encrypted Galera cluster "
                        "(`pxc_encrypt_cluster_traffic=ON`), XtraBackup-v2 TLS SST join, multi-master write sync (`CHECKSUM TABLE` parity), "
                        "and `SIGKILL` crash + `--wsrep-recover` IST auto-recovery."
                    ),
                    (
                        "Ships fixed UID/GID 999:999 (matching OpenELS `mysql-compat` and `mysql-backup-compat`) with "
                        "group-writable directories for OpenShift arbitrary-UID compatibility; legacy PXB 2.4 rolling-upgrade "
                        "check (5.7 -> 8.0 SST) is bypassed for pure 8.0 clusters, and silent <= 5.7 datadir upgrades or "
                        "blind recursive chown on foreign-owned volumes are refused by default."
                    ),
                    (
                        f"Linked against AlmaLinux {recipe.base_image.el_minor} system OpenSSL "
                        f"{recipe.base_image.openssl_series}.x (`libssl.so.3` / `libcrypto.so.3`) for client TLS, "
                        "Galera replication, and SST streams (hybrid post-quantum TLS 1.3 `X25519MLKEM768` mitigates "
                        "HNDL when peers negotiate it; does not constitute NSA CNSA 2.0 compliance)."
                    ),
                ],
                "licensing": recipe.licensing.model_dump(),
                "disclaimer": (
                    f"Independent community container image compiled from publicly available Percona XtraDB Cluster "
                    f"{recipe.upstream.percona_version} (tag {recipe.upstream.tag}) and Galera {recipe.upstream.galera_version} "
                    "GPL-2.0 source code; not affiliated with or endorsed by Percona LLC, Codership Oy, Oracle Corporation, "
                    "AlmaLinux OS Foundation, or Red Hat, Inc."
                ),
            }
            api_path = _assert_inside_repo(repo_root, repo_root / repo_data_path)
            artifacts.append(RenderedArtifact(path=api_path, content=_json_dumps(api_payload)))
            catalog_entries.append(
                {
                    "slug": slug,
                    "product_type": recipe.product_type,
                    "series": recipe.series,
                    "repository": recipe.full_image_repo(),
                    "immutable_tags": [recipe.tags.immutable],
                    "floating_tags": recipe.tags.floating,
                    "upstream_provider": recipe.upstream.provider,
                    "detail_api": f"/api/els/v1/mysql-cluster/{recipe.series}.json",
                    "repo_data_path": repo_data_path,
                }
            )

    catalog_payload = {
        "schema_version": 1,
        "project": "Pkgs.Work ELS",
        "powered_by": "OpenELS",
        "portal": PORTAL_URL,
        "organization": GITHUB_ORG_URL,
        "repository": GITHUB_REPO_URL,
        "releases_url": GITHUB_RELEASES_URL,
        "oidc_identity_regex": OIDC_IDENTITY_REGEX,
        "stacks": catalog_entries,
    }
    catalog_path = _assert_inside_repo(repo_root, repo_root / "api" / "v1" / "catalog.json")
    artifacts.append(RenderedArtifact(path=catalog_path, content=_json_dumps(catalog_payload)))
    return artifacts


def render_all(repo_root: Path, check_only: bool = False) -> list[Path]:
    """Render all Dockerfiles and static machine-readable API contract files.

    Returns the list of files that were written (when check_only=False)
    or that drifted / were missing (when check_only=True).
    """
    artifacts = compute_rendered_artifacts(repo_root)
    changed_or_drifted: list[Path] = []

    for artifact in artifacts:
        _assert_inside_repo(repo_root, artifact.path)
        existing = artifact.path.read_text(encoding="utf-8") if artifact.path.exists() else None
        if existing != artifact.content:
            changed_or_drifted.append(artifact.path)
            if not check_only:
                atomic_write_text(artifact.path, artifact.content)

    return changed_or_drifted

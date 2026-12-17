# OpenELS Legal, Licensing & Trademark Compliance Policy

> Last updated: 2026-12-17  
> Project repository: `https://github.com/web-casa/pkgswork-els` | Portal: `https://pkgs.work/els`  
> **Single Source of Truth (SSoT)**: This document is the authoritative governance policy for OpenELS naming, trademarks, licensing, and source-code archival across all phases (superseding the earlier Phase 0 draft L1 naming text in the internal Phase 0/1 baseline document). For the active Phase 2–4 product matrix and upstream lifecycle roadmap, see [`docs/PHASE2_4_MULTI_ELS_PLAN.md`](./PHASE2_4_MULTI_ELS_PLAN.md).

---

## 1. Non-Affiliation Disclaimer

OpenELS is an independent community open-source build project. It is **not affiliated with, sponsored by, or endorsed by** Oracle Corporation, Canonical Ltd., Debian Project, Freexian SARL, Red Hat Inc., AlmaLinux OS Foundation, PostgreSQL Global Development Group (PGDG), Python Software Foundation (PSF), Ruby Association, F5 Inc. / NGINX, Redis Ltd., Percona LLC, The PHP Group, or CloudLinux / TuxCare. All third-party product names and trademarks remain the property of their respective owners and are used strictly for descriptive compatibility reference.

---

## 2. PHP License 3.01 Clauses 4 & 6 Naming and Acknowledgment Compliance

Section 4 of the [PHP License 3.01](https://opensource.org/license/PHP-3.01) states:

> *"Products derived from this software may not be called 'PHP', nor may 'PHP' appear in their name, without prior written permission from group@php.net. You may indicate that your software works in conjunction with PHP by saying 'Foo for PHP' instead of calling it 'PHP Foo' or 'phpfoo'."*

Section 6 of the PHP License 3.01 states:

> *"Redistributions of any form whatsoever must retain the following acknowledgment: 'This product includes PHP software, freely available from `<http://www.php.net/software/>`'."*

Because OpenELS builds its EOL runtime from `remicollet/php-src-security` (and, for 7.4/8.0, Debian Salsa OpenSSL 3 compatibility patches), the resulting images follow both Clauses 4 and 6:

1. **Repository & Product Naming**: Unless written permission from `group@php.net` is obtained and archived in this repository (`php_group_written_permission_ref` in `recipes/runtime-php/*.yaml`), OCI image repositories may **never** be named `php`, `php-*`, or `phpfoo` (and `org` may not contain `php`) — they must either follow the explicit `*-for-php` pattern (`ghcr.io/web-casa/els-for-php`, product title **`OpenELS for PHP`**) or omit `php` entirely.
2. **Automated Gate G5**: `openels validate` fails CI if any `runtime-php` recipe uses `php`, `php-*`, or `phpfoo` in `image_repo` (or `php` in `org` or tags) without a structured `php_group_written_permission_ref` (`path` under `docs/permissions/`, verified `sha256`, and `granted_at` date) pointing to a non-empty archived permission file in this repository.
3. **Preserved License Texts & Clause 6 Acknowledgment (PHP-Derived Images)**: Every PHP-derived image (`ghcr.io/web-casa/els-for-php`) includes verbatim copies of `PHP-LICENSE-3.01`, `ZEND-LICENSE`, `UPSTREAM-NEWS`, `DOCKER-SCRIPTS-LICENSE.MIT`, `SOURCE-OFFER.txt` (carrying the Clause 6 acknowledgment), and (for 7.4/8.0) `PATCH-MANIFEST.json` under `/usr/share/doc/openels/`.

> **Clause 6 Acknowledgment**: This product includes PHP software, freely available from `<http://www.php.net/software/>`.

---

## 3. Oracle MySQL & Upstream Trademark Boundaries

- `MySQL` is a registered trademark of Oracle and/or its affiliates; `Percona`, `Percona Server`, `Percona XtraDB Cluster`, and `Percona XtraBackup` are trademarks of Percona LLC; `Galera` is a trademark of Codership Oy. OpenELS uses neutral repository names `ghcr.io/web-casa/mysql-compat`, `ghcr.io/web-casa/mysql-backup-compat`, and `ghcr.io/web-casa/mysql-cluster-compat` with descriptive phrases such as *"community container image compatible with MySQL 8.0 / 5.7"*, *"MySQL 8.0 physical hot backup companion"*, and *"MySQL 8.0 multi-master cluster container"* without implying Oracle, Percona, Codership, or Ubuntu endorsement or using upstream logos.
- **Preserved License Texts (MySQL, MySQL Backup & MySQL Cluster Images)**: Every `mysql-compat`, `mysql-backup-compat`, and `mysql-cluster-compat` image includes verbatim copies of `LICENSE.GPLv2` and `SOURCE-OFFER.txt` under `/usr/share/doc/openels/`; `mysql-compat:5.7`, `mysql-backup-compat:8.0`, and `mysql-cluster-compat:8.0` additionally ship `PERCONA-NOTICE` and `LICENSE-APACHE-2.0` (and `mysql-cluster-compat:8.0` ships verbatim `LICENSE.galera` and `LICENSE.asio`).

---

## 4. Full-Image GPLv2 / LGPL Corresponding Source Compliance

Distributing an OCI container image distributes all binaries inside its rootfs, including GPLv2/LGPL system packages (such as `bash`, `coreutils`, `glibc`, `dpkg`, `mysql-server-8.0`) as well as modified entrypoint scripts.

OpenELS fulfills GPLv2 §2(a) and §3 obligations through three mandatory release artifacts:

1. **Modified Entrypoint Notice (GPLv2 §2(a))**: `images/mysql/8.0/docker-entrypoint.sh` is derived from `docker-library/mysql` (GPL-2.0-only). Its header explicitly preserves upstream copyright, upstream commit SHA, modification date, and a summary of OpenELS modifications.
2. **Primary Source Code Archival**: Each GitHub Release archives the exact Ubuntu source package files (`.dsc`, `.orig.tar.gz`, `.debian.tar.xz`) for `mysql-server-8.0`, exact build scripts, Dockerfiles, and patch files, verified by SHA256.
3. **Full-Image Copyleft Component Manifest & 3-Year Written Offer (GPLv2 §3(b) / LGPL / Copyleft)**:
   - For Debian/Ubuntu-based images, each release generates `gpl-source-manifest.json` from the built image's `dpkg-query` database, listing every installed GPL/LGPL Debian/Ubuntu source package, exact version, and the locked `snapshot.ubuntu.com` / `snapshot.debian.org` timestamp from which its verbatim source archive can be retrieved.
   - For AlmaLinux RPM-based images (`almalinux_rpm`), each release inspects `rpm -qa`, evaluates every `%{LICENSE}` via structured SPDX/Fedora AST parsing, and immutably archives 100% of mandatory Copyleft (`GPL`/`LGPL`/`AGPL`/`MPL`/`GFDL`) SRPMs per §5.1 below (with deduplicated base-layer SRPM releases + per-stack incremental SRPM bundles).
   - Every image embeds `/usr/share/doc/openels/SOURCE-OFFER.txt` containing the written offer valid for **at least 3 years** from the image release date, plus license copies for all distributed OpenELS Apache-2.0 guard/helper scripts (`/usr/share/doc/openels/LICENSE-APACHE-2.0` where Apache-2.0 scripts are shipped) and upstream entrypoint/runtime notices. The verbatim canonical written offer texts embedded into production images are maintained as single sources of truth at:
     - MySQL Compat images: [`images/mysql/8.0/SOURCE-OFFER.txt`](../images/mysql/8.0/SOURCE-OFFER.txt), [`images/mysql/5.7/SOURCE-OFFER.txt`](../images/mysql/5.7/SOURCE-OFFER.txt)
     - MySQL Backup Compat images: [`images/mysql-backup/8.0/SOURCE-OFFER.txt`](../images/mysql-backup/8.0/SOURCE-OFFER.txt)
     - MySQL Cluster Compat images: [`images/mysql-cluster/8.0/SOURCE-OFFER.txt`](../images/mysql-cluster/8.0/SOURCE-OFFER.txt)
     - OpenELS for PHP images: [`images/runtime-php/common/SOURCE-OFFER.txt`](../images/runtime-php/common/SOURCE-OFFER.txt)
     - Nginx Compat images: [`images/nginx/1.24/SOURCE-OFFER.txt`](../images/nginx/1.24/SOURCE-OFFER.txt)
     - Redis Compat images: [`images/redis/6.0/SOURCE-OFFER.txt`](../images/redis/6.0/SOURCE-OFFER.txt), [`images/redis/6.2/SOURCE-OFFER.txt`](../images/redis/6.2/SOURCE-OFFER.txt), [`images/redis/7.0/SOURCE-OFFER.txt`](../images/redis/7.0/SOURCE-OFFER.txt)
     - PostgreSQL Compat images: [`images/postgres/12/SOURCE-OFFER.txt`](../images/postgres/12/SOURCE-OFFER.txt), [`images/postgres/13/SOURCE-OFFER.txt`](../images/postgres/13/SOURCE-OFFER.txt)
     - Python Compat images: [`images/python/3.9/SOURCE-OFFER.txt`](../images/python/3.9/SOURCE-OFFER.txt)
     - Ruby Compat images: [`images/ruby/3.0/SOURCE-OFFER.txt`](../images/ruby/3.0/SOURCE-OFFER.txt)

---

## 5. Phase 2–4 Multi-Stack Licensing, RPM Copyleft SRPM Archival & PQC Policy

All new stacks introduced under [`docs/PHASE2_4_MULTI_ELS_PLAN.md`](./PHASE2_4_MULTI_ELS_PLAN.md) inherit the non-affiliation disclaimer, 3-year written source offer, and automated Gate G5 validation:

### Released Phase 2 Stacks

| Released Stack | Primary License | Entrypoint Upstream & License | Required Image Repo & Trademark Boundary |
| --- | --- | --- | --- |
| **OpenELS for PHP 8.2** | `PHP-3.01` + `Zend` | `docker-library/php` (`MIT`) + `openels-guard.sh` (`Apache-2.0`) | `ghcr.io/web-casa/els-for-php` (PHP-3.01 Clauses 4 & 6; identical to 7.4/8.0/8.1) |
| **OpenELS for PHP 5.6** *(AlmaLinux 8 minimal, OpenSSL 1.1.1k)* | `PHP-3.01` + `Zend` | `docker-library/php` (`MIT`) + EL8 `httpd`/`docker-php-ext-enable` scripts | `ghcr.io/web-casa/els-for-php` (PHP-3.01 Clauses 4 & 6; `remicollet/php-src-security` `PHP-5.6-security-backports-openssl11` + 100% EL8 Copyleft SRPM archive) |
| **Nginx 1.24** | `BSD-2-Clause` | `nginxinc/docker-nginx` (`BSD-2-Clause`) + `openels-guard.sh` | `ghcr.io/web-casa/nginx-compat` (no F5/NGINX endorsement or logo) |
| **Redis 7.0** | `BSD-3-Clause` | `docker-library/redis` (`BSD-3-Clause`) + `openels-guard.sh` | `ghcr.io/web-casa/redis-compat` (pre-SSPL/RSALv2/AGPLv3 BSD-3 series only; no Redis Ltd. endorsement) |
| **Redis 6.2** *(AlmaLinux 9 Full-Life)* | `BSD-3-Clause` | `docker-library/redis` (`BSD-3-Clause`) + `openels-guard.sh` | `ghcr.io/web-casa/redis-compat` (verified BSD-3-Clause `COPYING`; no Redis Ltd. endorsement) |
| **Redis 6.0** *(Freexian Debian 11 ELTS public source on AlmaLinux 9 Full-Life)* | `BSD-3-Clause` | `docker-library/redis` (`BSD-3-Clause`) + `openels-guard.sh` | `ghcr.io/web-casa/redis-compat` (verified pre-license-change BSD-3-Clause source from public `deb.freexian.com/extended-lts` pool + 100% EL9 Copyleft SRPM archive; no Redis Ltd. or Freexian endorsement) |
| **PostgreSQL 13** *(AlmaLinux 9 Full-Life)* | `PostgreSQL` | `docker-library/postgres` (`MIT`) + `openels-guard.sh` | `ghcr.io/web-casa/postgres-compat` (no PGDG endorsement or logo) |
| **PostgreSQL 12** *(AlmaLinux 8 `postgresql:12` Full-Life)* | `PostgreSQL` | `docker-library/postgres` (`MIT`) + `openels-guard.sh` | `ghcr.io/web-casa/postgres-compat` (no PGDG endorsement or logo) |
| **Python 3.9** *(AlmaLinux 9 Full-Life, `standard` + `dev`)* | `PSF-2.0` | Direct `CMD ["python3"]` (no custom entrypoint; `LICENSE.PSF` + `LICENSE-APACHE-2.0` shipped) | `ghcr.io/web-casa/python-compat` (no PSF endorsement or logo) |
| **Ruby 3.0** *(AlmaLinux 9 Full-Life, `standard` + `dev`)* | `Ruby OR BSD-2-Clause` | Direct `CMD ["irb"]` (no custom entrypoint; `LICENSE.RUBY` + `LICENSE-APACHE-2.0` shipped) | `ghcr.io/web-casa/ruby-compat` (no Ruby Association endorsement or logo) |
| **MySQL 5.7** *(Percona Post-EOL public source on AlmaLinux 8 minimal, `linux/amd64`)* | `GPL-2.0-only` | `docker-library/mysql` (`GPL-2.0-only`, GPLv2 §2(a) modified header with `setpriv` + reverse 8.0 guard) | `ghcr.io/web-casa/mysql-compat:5.7` (no Oracle/Percona endorsement or logo; full Percona 5.7.44-60 + Boost 1.59.0 + 100% EL8 Copyleft SRPM archive) |
| **MySQL 8.0 Physical Hot Backup** *(Percona XtraBackup 8.0 public source on AlmaLinux 9 minimal, `amd64` + `arm64`)* | `GPL-2.0-only` (`libkmip`: `Apache-2.0 OR BSD-3-Clause`, Boost: `BSL-1.0`) | Direct `ENTRYPOINT ["/usr/bin/xtrabackup"]` (`USER 999`; `LICENSE.GPLv2` + `PERCONA-NOTICE` + `SOURCE-OFFER.txt` + `LICENSE-APACHE-2.0` shipped) | `ghcr.io/web-casa/mysql-backup-compat:8.0` (no Percona/XtraBackup trademarks in repo; full PXB 8.0.35-36 + libkmip + Boost 1.77.0 + 100% EL9 Copyleft SRPM archive) |
| **MySQL 8.0 Multi-Master Cluster** *(Percona XtraDB Cluster 8.0 + Galera 4 public source on AlmaLinux 9 minimal, `amd64` + `arm64`)* | `GPL-2.0-only` (PXC + Galera + wsrep + SST PXB; `coredumper`: `BSD-3-Clause`, `libkmip`: `Apache-2.0 OR BSD-3-Clause`, Boost/Asio: `BSL-1.0`) | OpenELS `docker-entrypoint.sh` (`Apache-2.0`, `setpriv` UID/GID 999 drop, TLS Galera + XtraBackup-v2 SST, `--wsrep-recover`, `LICENSE.GPLv2` + `LICENSE.galera` + `LICENSE.asio` + `PERCONA-NOTICE` + `SOURCE-OFFER.txt` + `LICENSE-APACHE-2.0` shipped) | `ghcr.io/web-casa/mysql-cluster-compat:8.0` (no Percona/XtraDB/Galera/Codership trademarks in repo; all 7 source tarballs + cross-referenced `mysql-backup-8.0.35-36-el9-r1` SST source + 100% EL9 Copyleft SRPM archive) |

### Planned Phase 3–4 Stacks

| Planned Stack | Primary License | Entrypoint Upstream & License | Required Image Repo & Trademark Boundary |
| --- | --- | --- | --- |
| *(Wave 3 candidates pending feasibility & license gate)* | — | — | See [`docs/PHASE2_4_MULTI_ELS_PLAN.md`](./PHASE2_4_MULTI_ELS_PLAN.md) |

### 5.1 Full-Image RPM Copyleft SRPM Archival Obligation (`almalinux_rpm`)
- Even when an application binary carries a permissive license (`MIT`, `BSD`, `PSF-2.0`, `PostgreSQL`), the container rootfs distributes Copyleft (`GPL`/`LGPL`/`AGPL`/`MPL`/`GFDL`) OS packages from AlmaLinux/Debian/Ubuntu.
- Because AlmaLinux `repo.almalinux.org` supersedes intermediate errata NVRAs and `vault.almalinux.org` only freezes final minor snapshots, **every `almalinux_rpm` release must immutably archive 100% of installed Copyleft packages' exact `.src.rpm` files** (deduplicated by `base_image_digest`) with verified SHA-256 checksums, rather than relying on mutable upstream repository URLs.
- Copyleft detection must parse RPM `%{LICENSE}` via a structured SPDX/Fedora license expression parser (never naive substring matching), and Gate G5 must assert that every Copyleft package listed in `gpl-source-manifest.json` maps to an archived SRPM SHA-256.

### 5.2 Wave 3B `openssl-compat` Free-Source, Single-ABI & Non-PQC Disclosure Rule
- If standalone transition images for OpenSSL 1.1.1 / 3.0 are built in Wave 3B, they may consume **only free public upstreams** (AlmaLinux 8 `baseos` `openssl-1.1.1k` SRPM through `2029-05-31`; Ubuntu 24.04 `noble/main` `openssl 3.0.13` through `2029-05-31`) — paywalled or subscription-gated commercial feeds are strictly prohibited. (Where public, unauthenticated, GPG-signed Freexian Debian 11 ELTS source archives at `deb.freexian.com/extended-lts` are consumed for BSD-3-Clause Redis 6.0 security patches, their customer-driven `best_effort` scope is explicitly disclosed and every source file is GPG + SHA-256 verified and immutably archived.)
- `openssl-compat` is **forbidden as a shared base layer for other OpenELS stacks**; any prefixed `/opt/openels/openssl/<ver>` image must pass `ldd`/`readelf` Single-ABI verification and carry a prominent warning stating that OpenSSL 1.1.1 / 3.0 do **not** implement NIST PQC (`ML-KEM` / `ML-DSA`) and must not terminate long-confidentiality public TLS traffic (public edge termination must upgrade to OpenSSL 3.5 LTS or equivalent PQC-capable TLS stacks).

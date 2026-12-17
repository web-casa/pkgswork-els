# Pkgs.Work ELS *(powered by OpenELS)*

> Independent, free, publicly verifiable community container builds of end-of-life (EOL) open-source infrastructure software, built exclusively from publicly available upstream security backports.  
> **Organization**: `https://github.com/web-casa` | **Repository**: `https://github.com/web-casa/pkgswork-els` | **Portal**: `https://pkgs.work/els`

> **Non-Affiliation Notice**: Pkgs.Work ELS / OpenELS is an independent community project and is **not affiliated with, sponsored by, or endorsed by** Oracle, Canonical, Debian, Red Hat, AlmaLinux, PostgreSQL Global Development Group (PGDG), Python Software Foundation (PSF), Ruby Association, F5/NGINX, Redis Ltd., Percona, The PHP Group, or CloudLinux/TuxCare.

---

## Active Production Stacks (15 Series)

| Stack | Floating Tags | Immutable Tags (Recommended for Prod) | Upstream Security Source | Architectures |
| --- | --- | --- | --- | --- |
| **MySQL 8.0** *(compatible)* | `ghcr.io/web-casa/mysql-compat:8.0`<br>`ghcr.io/web-casa/mysql-compat:8.0-ubuntu24.04` | `ghcr.io/web-casa/mysql-compat:8.0.46-ubuntu24.04.6-r2` | Canonical Ubuntu 24.04 LTS (`noble/main`, Standard Support through `2029-05`) | `linux/amd64`, `linux/arm64` |
| **MySQL 5.7** *(compatible, Percona public source)* | `ghcr.io/web-casa/mysql-compat:5.7`<br>`ghcr.io/web-casa/mysql-compat:5.7.44` | `ghcr.io/web-casa/mysql-compat:5.7.44-60-el8-r1` | Percona Server 5.7 Post-EOL Public Source (`Percona-Server-5.7.44-60` quarterly GitHub tag on AlmaLinux 8 minimal, OpenSSL `1.1.1k`) | `linux/amd64` |
| **MySQL 8.0 Physical Hot Backup** *(compatible, Percona XtraBackup 8.0 public source)* | `ghcr.io/web-casa/mysql-backup-compat:8.0`<br>`ghcr.io/web-casa/mysql-backup-compat:8.0.35` | `ghcr.io/web-casa/mysql-backup-compat:8.0.35-36-el9-r1` | Frozen final public tag `percona-xtrabackup-8.0.35-36` on Full-Life AlmaLinux 9 minimal (through `2032-05`, OpenSSL `3.5.x`, automated Post-EOL tag watch) | `linux/amd64`, `linux/arm64` |
| **MySQL 8.0 Multi-Master Cluster** *(compatible, Percona XtraDB Cluster 8.0 + Galera 4 public source)* | `ghcr.io/web-casa/mysql-cluster-compat:8.0`<br>`ghcr.io/web-casa/mysql-cluster-compat:8.0.46` | `ghcr.io/web-casa/mysql-cluster-compat:8.0.46-37.1-el9-r1` | Percona XtraDB Cluster 8.0 Post-EOL Public Source (`Percona-XtraDB-Cluster-8.0.46-37.1`, `MYSQL_VERSION=8.0.46-38`, Galera `4.27`) on Full-Life AlmaLinux 9 minimal (through `2032-05`, OpenSSL `3.5.x`, quarterly Post-EOL lag watch) | `linux/amd64`, `linux/arm64` |
| **PostgreSQL 13** *(compatible)* | `ghcr.io/web-casa/postgres-compat:13`<br>`ghcr.io/web-casa/postgres-compat:13.23` | `ghcr.io/web-casa/postgres-compat:13.23-11.el9_9-r1` | AlmaLinux 9 Full-Life `appstream` RPM (`postgresql-13.23-11.el9_9`, through `2032-05-31`, OpenSSL `3.5.x`) | `linux/amd64`, `linux/arm64` |
| **PostgreSQL 12** *(compatible, EL8)* | `ghcr.io/web-casa/postgres-compat:12`<br>`ghcr.io/web-casa/postgres-compat:12.22` | `ghcr.io/web-casa/postgres-compat:12.22-13.module_el8.10.0-4399-a5f6e026-r1` | AlmaLinux 8 Full-Life `postgresql:12` module stream (`postgresql-12.22-13.module_el8.10.0+4399+a5f6e026`, through `2029-05-31`, OpenSSL `1.1.1k`) | `linux/amd64`, `linux/arm64` |
| **Redis 6.2** *(BSD-3-Clause, EL9)* | `ghcr.io/web-casa/redis-compat:6.2`<br>`ghcr.io/web-casa/redis-compat:6.2-el9` | `ghcr.io/web-casa/redis-compat:6.2.24-2.el9_9-r1` | AlmaLinux 9 Full-Life `appstream` RPM (`redis-6.2.24-2.el9_9`, through `2032-05-31`, OpenSSL `3.5.x`) | `linux/amd64`, `linux/arm64` |
| **Redis 7.0** *(BSD-3-Clause)* | `ghcr.io/web-casa/redis-compat:7.0`<br>`ghcr.io/web-casa/redis-compat:7.0-bookworm` | `ghcr.io/web-casa/redis-compat:7.0.15-deb12u10-r2` | Debian 12 LTS `bookworm-security` (`best_effort` through `2028-06-30`) | `linux/amd64`, `linux/arm64` |
| **Nginx 1.24** *(compatible)* | `ghcr.io/web-casa/nginx-compat:1.24`<br>`ghcr.io/web-casa/nginx-compat:1.24-ubuntu24.04` | `ghcr.io/web-casa/nginx-compat:1.24.0-2ubuntu7.23-r1` | Canonical Ubuntu 24.04 LTS (`noble/main`, Standard Support through `2029-05`) | `linux/amd64`, `linux/arm64` |
| **Python 3.9** *(compatible, `standard` + `dev`)* | `ghcr.io/web-casa/python-compat:3.9`<br>`ghcr.io/web-casa/python-compat:3.9-dev` | `ghcr.io/web-casa/python-compat:3.9.25-17.el9_9.1-r1`<br>`ghcr.io/web-casa/python-compat:3.9.25-17.el9_9.1-dev-r1` | AlmaLinux 9 Full-Life `baseos` + `appstream` RPM (`python3.9-3.9.25-17.el9_9.1`, through `2032-05-31`, OpenSSL `3.5.x`) | `linux/amd64`, `linux/arm64` |
| **Ruby 3.0** *(compatible, `standard` + `dev`)* | `ghcr.io/web-casa/ruby-compat:3.0`<br>`ghcr.io/web-casa/ruby-compat:3.0-dev` | `ghcr.io/web-casa/ruby-compat:3.0.7-171.el9_9-r1`<br>`ghcr.io/web-casa/ruby-compat:3.0.7-171.el9_9-dev-r1` | AlmaLinux 9 Full-Life `appstream` RPM (`ruby-3.0.7-171.el9_9`, through `2032-05-31`, OpenSSL `3.5.x`) | `linux/amd64`, `linux/arm64` |
| **OpenELS for PHP 8.2** | `ghcr.io/web-casa/els-for-php:8.2-{cli,fpm,apache}` | `ghcr.io/web-casa/els-for-php:8.2.36-sec20261117-{cli,fpm,apache}-r2` | `php/php-src` (`PHP-8.2`, switching to `remicollet/php-src-security` post-EOL, native OpenSSL 3) | `linux/amd64`, `linux/arm64` |
| **OpenELS for PHP 8.1** | `ghcr.io/web-casa/els-for-php:8.1-{cli,fpm,apache}` | `ghcr.io/web-casa/els-for-php:8.1.34-sec20261204-{cli,fpm,apache}-r3` | `remicollet/php-src-security` (`PHP-8.1-security-backports`, native OpenSSL 3) | `linux/amd64`, `linux/arm64` |
| **OpenELS for PHP 8.0** | `ghcr.io/web-casa/els-for-php:8.0-{cli,fpm,apache}` | `ghcr.io/web-casa/els-for-php:8.0.30-sec20261204-{cli,fpm,apache}-r2` | `remicollet/php-src-security` (`PHP-8.0-security-backports`) + 2 Debian Salsa OpenSSL 3 patches | `linux/amd64`, `linux/arm64` |
| **OpenELS for PHP 7.4** | `ghcr.io/web-casa/els-for-php:7.4-{cli,fpm,apache}` | `ghcr.io/web-casa/els-for-php:7.4.33-sec20261204-{cli,fpm,apache}-r2` | `remicollet/php-src-security` (`PHP-7.4-security-backports`) + 2 Debian Salsa OpenSSL 3 patches | `linux/amd64`, `linux/arm64` |

*(No cross-major `latest` tags are published to prevent accidental major-version upgrades.)*

### Why `els-for-php` instead of `php` or `php-els`?
Under [PHP License 3.01 Clause 4](https://opensource.org/license/PHP-3.01), derivative builds may not be called `"PHP"` or `"PHP Foo"` without written permission from `group@php.net`, but the clause explicitly permits naming products using the **`"Foo for PHP"`** pattern (*"OpenELS for PHP"* / `ghcr.io/web-casa/els-for-php`). See [docs/LEGAL_AND_COMPLIANCE.md](docs/LEGAL_AND_COMPLIANCE.md).

> **PHP License 3.01 Clause 6 Acknowledgment**: This product includes PHP software, freely available from `<http://www.php.net/software/>`.

---

## Quick Verification (Mandatory Identity Binding)

Always verify signatures against this repository's exact OIDC workflow identity before deploying:

```bash
# 1. Verify Sigstore Cosign keyless signature (bound to release.yml on main)
cosign verify \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --certificate-identity-regexp "^https://github\.com/web-casa/pkgswork-els/\.github/workflows/release\.yml@refs/heads/main$" \
  "ghcr.io/web-casa/mysql-compat@sha256:<DIGEST>"

# 2. Verify GitHub SLSA Build Level 2 Provenance & SBOM Attestation
gh attestation verify "oci://ghcr.io/web-casa/mysql-compat@sha256:<DIGEST>" \
  --repo "web-casa/pkgswork-els" \
  --signer-workflow "web-casa/pkgswork-els/.github/workflows/release.yml"
```

---

## Documented Compatibility & Known Differences

### MySQL 8.0 (`ghcr.io/web-casa/mysql-compat:8.0`)
- **Drop-in tested against `mysql:8.0.46`**: Fixed `UID/GID 999:999`, `/var/run/mysqld` (`1777`), `/etc/mysql/conf.d/` highest override priority, all 8 official environment variables (`MYSQL_ROOT_PASSWORD(_FILE)`, `MYSQL_DATABASE`, `MYSQL_USER`, `MYSQL_PASSWORD(_FILE)`, `MYSQL_ROOT_HOST`, `MYSQL_RANDOM_ROOT_PASSWORD`, `MYSQL_ALLOW_EMPTY_PASSWORD`, `MYSQL_ONETIME_PASSWORD` — note: matching official entrypoint behavior, `MYSQL_ONETIME_PASSWORD` expires remote root when `MYSQL_ROOT_HOST != localhost` and logs a warning if only `localhost` root exists; passwords with unescaped SQL quotes `'` or `\` are not supported during env-var bootstrap), all `/docker-entrypoint-initdb.d/` formats (`.sh`, `.sql`, `.sql.gz`, `.sql.bz2`, `.sql.xz`, `.sql.zst`).
- **Safety guards**: Refuses silent irreversible MySQL `<= 5.7` data-dictionary upgrades unless `OPENELS_ALLOW_LEGACY_UPGRADE=1`; refuses blind recursive `chown` on foreign-owned volumes (e.g. Oracle `UID 27`) or pre-existing auxiliary directories (such as mounted `/var/lib/mysql-files`) unless `OPENELS_CHOWN_EXISTING_DATADIR=1`.
- **Snapshot bootstrap note**: During image build, `ca-certificates` is bootstrapped from Ubuntu's archive to enable HTTPS against `snapshot.ubuntu.com`; all subsequent OS upgrades and MySQL packages are pinned to the exact recipe `apt_snapshot` timestamp.
- **Known default differences vs official `mysql:8.0.46`** (all `ACTIVE` plugins, `sql_mode`, `utf8mb4`, `caching_sha2_password`, `log_bin` match 100%):
  - `key_buffer_size`: `16M` (Ubuntu default) vs `8M` (official)
  - `max_binlog_size`: `100M` (Ubuntu default) vs `1024M` (official)
  - `myisam_recover_options`: `BACKUP` (Ubuntu default) vs `OFF` (official)
  - Disabled `ndbcluster`/`ndbinfo` plugins are not compiled in Ubuntu's package.

### MySQL 5.7 (`ghcr.io/web-casa/mysql-compat:5.7`)
- **Drop-in tested against official `mysql:5.7.44` (`linux/amd64` v1)**: Compiled from verified public GitHub tags of `percona/percona-server` (`Percona-Server-5.7.44-60`, commit `2b0a7f32ac4a42ed348e0ab7f5b436726a87a292`) + Boost `1.59.0` on AlmaLinux 8 minimal. Fixed `UID/GID 999:999`, `setpriv` privilege drop, `/etc/mysql/conf.d/` highest override priority, all 8 official `MYSQL_*` env vars, all 6 `/docker-entrypoint-initdb.d/` formats, standard MySQL 5.7 storage engines (InnoDB/XtraDB, MyISAM, Memory, CSV, Archive, Blackhole, Partition + X Plugin; TokuDB and RocksDB disabled).
- **Quarterly Source Lag Disclosure**: Percona publishes Post-EOL 5.7 source code to GitHub quarterly after its commercial subscription binaries; public source tags may trail commercial releases by up to ~1 quarter. Run `openels watch --target mysql` for live commercial lag metrics. OpenVEX marks only the 7 explicitly enumerated CVEs in Percona 5.7.44-49..60 release notes as `fixed` (while 74 `Bug#`/`PS-*` fixes are tracked separately).
- **Safety Guards & Cryptographic Boundary**: Unconditional reverse MySQL 8.0+ data-dictionary guard blocks starting against any data directory containing `mysql.ibd` or 8.0 doublewrite files (no bypass flag). Foreign-UID datadirs (e.g. Oracle UID 27) are protected unless `OPENELS_CHOWN_EXISTING_DATADIR=1`. Linked against AlmaLinux 8 maintained OpenSSL `1.1.1k` with `tls_version = TLSv1.2,TLSv1.3` default (classical TLS 1.2/1.3 only; no NIST ML-KEM/ML-DSA PQC algorithms). Every release immutably archives Percona 5.7 source, Boost 1.59.0, and 100% of installed EL8 Copyleft SRPMs (reusing `srpms-almalinux8-771e3223b490`).

### MySQL 8.0 Physical Hot Backup (`ghcr.io/web-casa/mysql-backup-compat:8.0`)
- **Upstream Boundary & Value Proposition**: Compiled from verified public GPL-2.0 source tag `percona-xtrabackup-8.0.35-36` (`7233322c3bd27f0482a2a4e67edec97de887c14a`) + `Percona-Lab/libkmip` (`00496b5f329f`) + Boost `1.77.0` on Full-Life AlmaLinux 9 minimal (`linux/amd64` + `linux/arm64`). Upstream XtraBackup 8.0 reached EOL in June 2026 and `8.0.35-36` is currently the final public tag; OpenELS does not self-patch XtraBackup C++ internals, but rebuilds on AlmaLinux 9 (through `2032-05`) dynamically linked against maintained EL9 system `openssl-libs` (`3.5.x`, hybrid PQC `X25519MLKEM768`, not CNSA 2.0), `libcurl`, `libzstd`, `lz4-libs`, `libev`, `libaio`, `libgcrypt`, and `glibc` (0 fixable CRITICAL/HIGH OS CVEs), while `openels watch --target mysql-backup` monitors GitHub for any future Post-EOL source tags.
- **Verified Companion to `mysql-compat:8.0` (`8.0.46`)**: Ships `xtrabackup`, `xbcloud`, `xbcloud_osenv`, `xbstream`, `xbcrypt`, and keyring plugins (`component_keyring_{file,kmip,kms}.so`, `keyring_{file,vault}.so`), running as fixed `UID/GID 999:999` (`mysql:mysql`) with `/backup` (`0775`) for zero-`chown` datadir parity. Tested end-to-end in CI on both `amd64` and `arm64` via native `--backup` (works natively without `--no-server-version-check` against `8.0.46`), `--stream=xbstream --compress=zstd`, `--decompress`, `--prepare`, wipe + `--copy-back`, and byte-for-byte `CHECKSUM TABLE` verification. Every release immutably archives Percona XtraBackup source, `libkmip`, Boost `1.77.0`, and 100% of installed EL9 Copyleft SRPMs (reusing `srpms-almalinux9-4af44be4e5e2`).

### MySQL 8.0 Multi-Master Cluster (`ghcr.io/web-casa/mysql-cluster-compat:8.0`)
- **Public Source & Quarterly Lag Disclosure**: Compiled from verified public GPL-2.0 source tag `Percona-XtraDB-Cluster-8.0.46-37.1` (`947005d5e9f5337b7c89777ae530c18bdf5a7baf`, `MYSQL_VERSION=8.0.46-38`) + pinned submodules (`percona/galera` `4.27`, `percona/wsrep-lib`, `percona/wsrep-API`, `Percona-Lab/coredumper`, `Percona-Lab/libkmip`) + Boost `1.77.0` on Full-Life AlmaLinux 9 minimal (`linux/amd64` + `linux/arm64`, OpenSSL `3.5.x` through `2032-05`, zero telemetry). Percona publishes Post-EOL PXC 8.0 source quarterly after commercial releases (`8.0.46-39+`); `openels watch --target mysql-cluster` tracks live commercial-vs-public-source lag continuously.
- **Built-in XtraBackup-v2 TLS SST & 3-Node CI Verification**: Reuses verified EL9 ABI `xtrabackup` `8.0.35-36` / `xbstream` / `xbcrypt` from `ghcr.io/web-casa/mysql-backup-compat:8.0.35-36-el9-r1`, ships `libgalera_smm.so` + `garbd` (Galera Arbitrator), fixed `UID/GID 999:999` (`chmod g=u` for OpenShift compatibility), automatic `--wsrep-recover` on `seqno: -1` restarts, and safety guards against empty bootstrap passwords, blind recursive `chown`, and silent `<= 5.7` upgrades. Verified end-to-end in CI on both `amd64` and `arm64` via a **3-node TLS-encrypted Galera cluster** (`pxc_encrypt_cluster_traffic=ON`), XtraBackup-v2 TLS SST join, multi-master synchronous writes (`CHECKSUM TABLE` parity across all 3 nodes), and `SIGKILL` crash + IST auto-recovery. Every release immutably archives all 7 source tarballs and 100% of installed EL9 Copyleft SRPMs (reusing `srpms-almalinux9-4af44be4e5e2`).

### PostgreSQL 13 & 12 (`ghcr.io/web-casa/postgres-compat:{13,12}`)
- **Drop-in tested against `postgres:13` and `postgres:12`**: Fixed `UID/GID 999:999` (avoiding AlmaLinux default `UID 26` conflicts), `PGDATA=/var/lib/postgresql/data`, `postgresql-contrib` (`pg_stat_statements`, `pgcrypto`, `uuid-ossp`, `pg_trgm`, `hstore`), and full `/docker-entrypoint-initdb.d/` support.
- **Pre-start `glibc` / ICU Collation Guard**: Records `{pg_major, distro_id, os_family, glibc_version, icu_version}` in `$PGDATA/.openels-pgdata-meta.json`. Mounting an existing PGDATA volume initialized on a different `glibc` (e.g. Debian 11 `2.31` or Debian 12 `2.36` into AlmaLinux 9 `2.34` or AlmaLinux 8 `2.28`) is blocked by default to prevent silent B-tree / `UNIQUE` index corruption; use `pg_dumpall` (recommended) or `OPENELS_ALLOW_COLLATION_MIGRATION=1` + version-specific `REINDEX` (`REINDEX INDEX CONCURRENTLY` / `REINDEX DATABASE`, plus `ALTER COLLATION ... REFRESH VERSION` for tracked collations on PG 13 or ICU collations on PG 12) + `openels-stamp-pgdata`.
- **Cryptographic Boundaries & 100% Copyleft SRPM Archival**: PostgreSQL 13 (AlmaLinux 9, through `2032-05`) includes OpenSSL `3.5.x` (supports hybrid post-quantum TLS 1.3 key exchange `X25519MLKEM768` when peers negotiate it, mitigating HNDL risk; does not constitute NSA CNSA 2.0 compliance). PostgreSQL 12 (AlmaLinux 8 `postgresql:12` module stream, through `2029-05`) uses OpenSSL `1.1.1k` (classical TLS 1.3 only; does not include NIST ML-KEM/ML-DSA algorithms — keep inside isolated networks or behind an OpenSSL 3.5+ proxy). Every release immutably archives 100% of installed Copyleft SRPMs (base-layer deduplicated + incremental bundle) enforced by Gate G5.

### Nginx 1.24 (`ghcr.io/web-casa/nginx-compat:1.24`), Redis 6.2 / 7.0 (`ghcr.io/web-casa/redis-compat:{6.2,7.0}`), Python 3.9 (`ghcr.io/web-casa/python-compat:{3.9,3.9-dev}`) & Ruby 3.0 (`ghcr.io/web-casa/ruby-compat:{3.0,3.0-dev}`)
- **Nginx 1.24**: Fixed `nginx` (`101:101`), `/docker-entrypoint.d/` (`10-listen-on-ipv6-by-default.sh`, `20-envsubst-on-templates.sh`, `30-tune-worker-processes.sh`, `.envsh`), stdout/stderr logs, Ubuntu 24.04 OpenSSL `3.0.x` (for public edge TLS requiring hybrid PQC `X25519MLKEM768`, terminate behind an OpenSSL 3.5+ proxy).
- **Redis 6.2 (EL9 Full-Life)**: Verified **`BSD-3-Clause`** (`COPYING`), fixed `redis` (`999:999`), `/data`, `setpriv` privilege drop, AlmaLinux 9 Full-Life enterprise support through `2032-05-31`, linked against EL9 OpenSSL `3.5.x` (hybrid PQC TLS 1.3 `X25519MLKEM768`; does not claim CNSA 2.0), with 100% deduplicated Copyleft SRPM archival.
- **Redis 7.0 (Debian 12 LTS)**: Pure pre-license-change **`BSD-3-Clause`**, fixed `redis` (`999:999`), `/data`, `setpriv` privilege drop, Debian 12 LTS `best_effort` support through `2028-06-30` monitored against `debian-security-support`.
- **Python 3.9 (EL9 Full-Life, `standard` + `dev`)**: **`PSF-2.0`**, AlmaLinux 9 Full-Life enterprise backports through `2032-05-31`, linked against EL9 OpenSSL `3.5.x` (`ssl.OPENSSL_VERSION`), drop-in `/usr/local/bin/{python,pip,pydoc}` symlinks + `venv`. The slim `3.9` (`standard`) runtime omits compiler toolchains; the `3.9-dev` variant adds `python3-devel`, `gcc`, and `make` for building C-extension wheels in multi-stage builds. 100% of Copyleft SRPMs across both variants are immutably archived.
- **Ruby 3.0 (EL9 Full-Life, `standard` + `dev`)**: **`Ruby OR BSD-2-Clause`**, AlmaLinux 9 Full-Life non-modular default stream (`ruby-3.0.7-171.el9_9`) with enterprise security backports through `2032-05-31`, linked against EL9 OpenSSL `3.5.x` (`OpenSSL::OPENSSL_LIBRARY_VERSION`), shipping RubyGems, Bundler, and core stdlib gems (`bigdecimal`, `io-console`, `irb`, `json`, `psych`, `rake`). The slim `3.0` (`standard`) runtime omits compiler toolchains; the `3.0-dev` variant adds `ruby-devel`, `gcc`, `make`, and `redhat-rpm-config` for compiling native C-extension gems in multi-stage builds. 100% of Copyleft SRPMs across both variants are immutably archived (reusing `srpms-almalinux9-4af44be4e5e2`).

### OpenELS for PHP 7.4 / 8.0 / 8.1 / 8.2 (`ghcr.io/web-casa/els-for-php:{7.4,8.0,8.1,8.2}-{cli,fpm,apache}`)
- **Drop-in tested against official `php:{7.4,8.0,8.1,8.2}-{cli,fpm,apache}`**: Preserves `$PHPIZE_DEPS`, `/usr/local/etc/php`, `/usr/src/php.tar.xz` (patched source), `docker-php-entrypoint`, `docker-php-ext-install`, `docker-php-ext-enable`, `docker-php-ext-configure`, `docker-php-source`, `apache2-foreground` (`mpm_prefork`), and `pecl` (pinned official `pear/pearweb_phars` commit + unconditional SHA-256 verification).
- **Single OpenSSL 3 ABI**: All binaries, Apache `mod_php` (`libphp*.so`), and compiled extensions link exclusively against Debian 12's maintained OpenSSL 3.0. For 7.4 and 8.0, exactly **2 SHA256-locked Debian Salsa patches** are applied (Ondřej Surý's minimal OpenSSL 3.0 patch `0047`/`0041` + Jakub Zelenka's bug-79589 `ssl3_read_n` EOF fix `0050`/`0043`, recorded in `images/runtime-php/common/patches/MANIFEST.json`).
- **Known OpenSSL 3.0 Compatibility Boundaries for 7.4 & 8.0** *(verified against official `ext/openssl` PHPT suite)*:
  - Modern TLS 1.3, AES-256-GCM, RSA-2048 sign/verify/export, CSR/X.509 parsing, `curl` HTTPS, and `pdo_mysql` TLS 1.3 are tested and supported.
  - **OpenSSL 3 default security policy**: Debian 12 disables weak/legacy ciphers (`RC4`, `Blowfish`, `RC2-40-CBC`, legacy PKCS12) and `TLS 1.0/1.1` by default (`MinProtocol = TLSv1.2`, `@SECLEVEL=2`). Legacy workloads needing those algorithms must mount a custom `OPENSSL_CONF` enabling the OpenSSL 3 `legacy` provider.
  - **Unexpected TLS EOF compatibility (`SSL_OP_IGNORE_UNEXPECTED_EOF`)**: The Debian Salsa bug-79589 patch sets `SSL_OP_IGNORE_UNEXPECTED_EOF` on OpenSSL 3 streams (matching upstream PHP 8.1.7+ default behavior for legacy peer compatibility), so premature TLS EOF truncation without a `close_notify` alert is treated like OpenSSL 1.1.1 EOF rather than raising a fatal stream read error.
  - **Minimal-patch caveat**: Under the minimal Debian Salsa patch (chosen because older full OpenSSL 3 backport patchsets conflict with newer `remicollet` security backports), raw EC parameter import via `openssl_pkey_new(['ec' => ...])` (`ecc.phpt`) is not backported. Standard EC key generation, `openssl_pkey_get_details()`, ECDSA sign/verify, RSA-2048/CSR/X.509, AES-256-GCM, and TLS 1.3 are tested and pass; users requiring full native OpenSSL 3 `ext/openssl` parity should migrate to **OpenELS for PHP 8.1 / 8.2** (native OpenSSL 3).
- **Two-Layer Transparency**: Trivy scans the OS layer on both `amd64` and `arm64` (failing on any fixable `CRITICAL`/`HIGH` OS CVE); the source-compiled runtime layer is tracked via custom SPDX 2.3 JSON SBOM + OpenVEX v0.2.0 (evaluated strictly against the built recipe commit/version, marking only cross-verified advisories as `fixed` and unverified mentions as `under_investigation`) published in every GitHub Release.

---

## Repository Layout

- `recipes/` — Declarative YAML lockfiles (single source of truth, Pydantic validated)
- `images/` — Production Dockerfiles, Jinja2 templates, entrypoints, license texts
- `api/v1/` — Deterministically rendered machine-readable JSON contract (`api/v1/catalog.json` + per-stack JSON files `repo_data_path`, synced and published by the unified portal at `https://pkgs.work/api/els/v1/*` (`detail_api`) alongside [`https://pkgs.work/els`](https://pkgs.work/els))
- `tools/` — Python (`uv`) automation CLI (`openels validate|render|watch|apply-watch|check-base|apply-base|sbom-vex|gpl-manifest|verify-source|archive-srpms`)
- `tests/` — 1:1 `pytest` compatibility, migration, ABI, and security test suite
- `.github/workflows/` — Hardened watch, PR verify, atomic release, and weekly base rebuild workflows
- `docs/` — Legal, licensing, trademark SSoT ([`docs/LEGAL_AND_COMPLIANCE.md`](docs/LEGAL_AND_COMPLIANCE.md)) and Phase 2–4 multi-stack ELS roadmap ([`docs/PHASE2_4_MULTI_ELS_PLAN.md`](docs/PHASE2_4_MULTI_ELS_PLAN.md))

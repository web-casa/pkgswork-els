from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

import pytest

from openels.models import RubyRecipe, load_recipe
from openels.sbom_vex import (
    build_rpm_copyleft_source_manifest,
    inspect_image_rpm_packages,
    merge_custom_spdx,
)
from tests.conftest import REPO_ROOT, run_cmd

pytestmark = pytest.mark.container


def test_g1_standard_and_dev_cleanliness_evr_openssl35_and_licenses(
    ruby30_standard_image: str, ruby30_dev_image: str
) -> None:
    recipe = load_recipe(REPO_ROOT / "recipes" / "ruby" / "3.0.yaml")
    assert isinstance(recipe, RubyRecipe)

    for variant, image in (("standard", ruby30_standard_image), ("dev", ruby30_dev_image)):
        dev_checks = (
            f'test "$(rpm -q --qf \'%{{EPOCHNUM}}:%{{VERSION}}-%{{RELEASE}}\\n\' ruby-devel)" = "{recipe.upstream.package_evr}"\n'
            "command -v gcc >/dev/null\n"
            "command -v make >/dev/null\n"
            "rpm -q redhat-rpm-config >/dev/null\n"
            if variant == "dev"
            else "! command -v gcc >/dev/null 2>&1\n! rpm -q ruby-devel >/dev/null 2>&1\n"
        )
        check_script = f"""
        set -eu
        test -f /usr/share/doc/openels/LICENSE.RUBY
        test -f /usr/share/doc/openels/LICENSE-APACHE-2.0
        test -f /usr/share/doc/openels/SOURCE-OFFER.txt
        grep -q "three (3) years" /usr/share/doc/openels/SOURCE-OFFER.txt
        grep -q "Ruby OR BSD-2-Clause" /usr/share/doc/openels/SOURCE-OFFER.txt
        test "$RUBY_MAJOR" = "{recipe.series}"
        test "$RUBY_VERSION" = "{recipe.upstream.upstream_base_version}"
        test "$OPENELS_PACKAGE_EVR" = "{recipe.upstream.package_evr}"
        test "$OPENELS_VARIANT" = "{variant}"
        test "$(rpm -q --qf '%{{EPOCHNUM}}:%{{VERSION}}-%{{RELEASE}}\\n' ruby)" = "{recipe.upstream.package_evr}"
        test "$(rpm -q --qf '%{{EPOCHNUM}}:%{{VERSION}}-%{{RELEASE}}\\n' ruby-libs)" = "{recipe.upstream.package_evr}"
        getconf GNU_LIBC_VERSION | grep -Eq '^glibc {recipe.base_image.glibc_version.replace(".", "\\.")}$'
        rpm -q --qf '%{{VERSION}}\\n' openssl-libs | grep -Eq '^{recipe.base_image.openssl_series.replace(".", "\\.")}\\.'
        {dev_checks}
        ruby --version
        gem --version
        bundle --version
        """
        res = run_cmd(["docker", "run", "--rm", image, "/bin/sh", "-c", check_script])
        assert f"ruby {recipe.upstream.upstream_base_version}" in res.stdout

        labels = json.loads(
            run_cmd(["docker", "inspect", "-f", "{{json .Config.Labels}}", image]).stdout
        )
        assert labels["org.opencontainers.image.licenses"] == "Ruby OR BSD-2-Clause"
        assert labels["org.openels.variant"] == variant
        assert labels["org.openels.upstream.maintenance-tier"] == "tier1_enterprise_lts"
        assert labels["org.openels.upstream.glibc-version"] == recipe.base_image.glibc_version
        assert labels["org.openels.upstream.openssl-series"] == recipe.base_image.openssl_series


def test_g2_stdlib_openssl35_tls13_rubygems_and_bundler(
    ruby30_standard_image: str, tmp_path: Path
) -> None:
    recipe = load_recipe(REPO_ROOT / "recipes" / "ruby" / "3.0.yaml")
    assert isinstance(recipe, RubyRecipe)

    # 1. Core stdlib + JSON/YAML/Zlib/BigDecimal/Digest + OpenSSL 3.5 verification (as unprivileged UID 65534)
    rb_script = f"""
require 'json'
require 'yaml'
require 'zlib'
require 'bigdecimal'
require 'digest'
require 'openssl'
require 'rake'
require 'bundler'

raise "wrong ruby version: #{{RUBY_VERSION}}" unless RUBY_VERSION == "{recipe.upstream.upstream_base_version}"
ossl_ver = OpenSSL::OPENSSL_LIBRARY_VERSION
raise "unexpected OpenSSL: #{{ossl_ver}}" unless ossl_ver.start_with?("OpenSSL {recipe.base_image.openssl_series}.")

payload = "openels-ruby-3.0-el9" * 64
raise "zlib mismatch" unless Zlib::Inflate.inflate(Zlib::Deflate.deflate(payload)) == payload
raise "digest mismatch" unless Digest::SHA256.hexdigest(payload).length == 64

data = {{ "series" => "3.0", "el" => 9, "until" => 2032 }}
raise "json mismatch" unless JSON.parse(JSON.generate(data)) == data
raise "yaml mismatch" unless YAML.safe_load(YAML.dump(data)) == data
raise "bigdecimal mismatch" unless (BigDecimal("0.1") + BigDecimal("0.2")) == BigDecimal("0.3")

# Verify AES-256-GCM authenticated encryption works through OpenSSL 3.5
cipher = OpenSSL::Cipher.new('aes-256-gcm').encrypt
key = cipher.random_key
iv = cipher.random_iv
ct = cipher.update("openels-ruby-secret") + cipher.final
tag = cipher.auth_tag

dec = OpenSSL::Cipher.new('aes-256-gcm').decrypt
dec.key = key
dec.iv = iv
dec.auth_tag = tag
pt = dec.update(ct) + dec.final
raise "aes-gcm mismatch" unless pt == "openels-ruby-secret"

puts JSON.generate({{ "openssl" => ossl_ver, "bundler" => Bundler::VERSION, "status" => "ok" }})
"""
    res = run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--user",
            "65534:65534",
            "-e",
            "HOME=/tmp",
            ruby30_standard_image,
            "ruby",
            "-e",
            rb_script,
        ]
    )
    parsed = json.loads(res.stdout.strip().splitlines()[-1])
    assert parsed["status"] == "ok"
    assert parsed["openssl"].startswith(f"OpenSSL {recipe.base_image.openssl_series}.")

    # 2. Loopback TLS 1.3 handshake via Ruby OpenSSL::SSL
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
                "/CN=127.0.0.1",
                "-addext",
                "subjectAltName=IP:127.0.0.1",
            ]
        )
        (cert_dir / "server.key").chmod(0o644)
        (cert_dir / "server.crt").chmod(0o644)

        tls_script = r"""
require 'socket'
require 'openssl'

srv_ctx = OpenSSL::SSL::SSLContext.new
srv_ctx.min_version = OpenSSL::SSL::TLS1_3_VERSION
srv_ctx.cert = OpenSSL::X509::Certificate.new(File.read('/certs/server.crt'))
srv_ctx.key = OpenSSL::PKey.read(File.read('/certs/server.key'))

tcp = TCPServer.new('127.0.0.1', 0)
port = tcp.addr[1]
ssl_srv = OpenSSL::SSL::SSLServer.new(tcp, srv_ctx)

th = Thread.new do
  conn = ssl_srv.accept
  msg = conn.gets
  conn.puts("echo:#{msg.strip}")
  conn.close
  ssl_srv.close
end

cli_ctx = OpenSSL::SSL::SSLContext.new
cli_ctx.min_version = OpenSSL::SSL::TLS1_3_VERSION
cli_ctx.verify_mode = OpenSSL::SSL::VERIFY_PEER
cli_ctx.ca_file = '/certs/server.crt'

raw = TCPSocket.new('127.0.0.1', port)
cli = OpenSSL::SSL::SSLSocket.new(raw, cli_ctx)
cli.hostname = '127.0.0.1'
cli.connect
raise "expected TLSv1.3, got #{cli.ssl_version}" unless cli.ssl_version == 'TLSv1.3'
cli.puts('openels')
resp = cli.gets.strip
raise "unexpected echo: #{resp}" unless resp == 'echo:openels'
cli.close
th.join(5)
puts 'TLS1.3_OK'
"""
        tls_res = run_cmd(
            [
                "docker",
                "run",
                "--rm",
                "--user",
                "65534:65534",
                "-v",
                f"{cert_dir}:/certs:ro",
                ruby30_standard_image,
                "ruby",
                "-e",
                tls_script,
            ]
        )
        assert "TLS1.3_OK" in tls_res.stdout


def test_g3_dev_variant_compiles_and_requires_native_c_extension(ruby30_dev_image: str) -> None:
    compile_script = r"""
set -eu
WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT

cat > "${WORKDIR}/openels_cext.c" <<'EOF'
#include <ruby.h>

static VALUE rb_add_vals(VALUE self, VALUE a, VALUE b) {
    return LONG2NUM(NUM2LONG(a) + NUM2LONG(b));
}

void Init_openels_cext(void) {
    VALUE mod = rb_define_module("OpenelsCext");
    rb_define_singleton_method(mod, "add_vals", rb_add_vals, 2);
}
EOF

cat > "${WORKDIR}/extconf.rb" <<'EOF'
require 'mkmf'
create_makefile('openels_cext')
EOF

cd "${WORKDIR}"
ruby extconf.rb
make
ruby -I"${WORKDIR}" -ropenels_cext -e 'raise "bad sum" unless OpenelsCext.add_vals(2000, 32) == 2032; puts "CEXT_OK"'
"""
    res = run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--user",
            "65534:65534",
            "-e",
            "HOME=/tmp",
            ruby30_dev_image,
            "/bin/bash",
            "-c",
            compile_script,
        ]
    )
    assert "CEXT_OK" in res.stdout


def test_g5_trivy_syft_and_rpm_copyleft_manifest_both_variants(
    ruby30_standard_image: str, ruby30_dev_image: str, tmp_path: Path
) -> None:
    require = os.environ.get("OPENELS_REQUIRE_SUPPLYCHAIN") == "1"
    trivy = shutil.which("trivy")
    syft = shutil.which("syft")
    if not trivy or not syft:
        if require:
            pytest.fail("OPENELS_REQUIRE_SUPPLYCHAIN=1 but trivy or syft is missing")
        pytest.skip("trivy/syft not installed locally")

    recipe = load_recipe(REPO_ROOT / "recipes" / "ruby" / "3.0.yaml")
    assert isinstance(recipe, RubyRecipe)

    for variant, image in (("standard", ruby30_standard_image), ("dev", ruby30_dev_image)):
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
                image,
            ]
        )
        report = json.loads(trivy_out.stdout)
        vulns = [
            v
            for r in report.get("Results", [])
            for v in (r.get("Vulnerabilities") or [])
        ]
        assert vulns == [], f"Fixable CRITICAL/HIGH OS CVEs detected in {variant}: {[v.get('VulnerabilityID') for v in vulns]}"

        spdx_file = tmp_path / f"ruby30-{variant}.spdx.json"
        run_cmd([syft, f"docker:{image}", "-o", f"spdx-json={spdx_file}"])
        merged = merge_custom_spdx(
            syft_spdx=json.loads(spdx_file.read_text(encoding="utf-8")),
            recipe=recipe,
            image_ref=f"{recipe.full_image_repo()}:{recipe.immutable_tag(variant)}",
            image_digest="sha256:" + "f" * 64,
            variant=variant,
        )
        assert any(
            f"OpenELS ruby 3.0 [{variant}] Compat" in a.get("comment", "")
            for a in merged.get("annotations", [])
        )

        pkgs = inspect_image_rpm_packages(image)
        manifest = build_rpm_copyleft_source_manifest(
            recipe=recipe,
            recipe_rel_path="recipes/ruby/3.0.yaml",
            image_ref=f"{recipe.full_image_repo()}:{recipe.immutable_tag(variant)}",
            image_digest="sha256:" + "f" * 64,
            packages=pkgs,
        )
        assert manifest["package_manager"] == "rpm"
        assert manifest["gpl_lgpl_source_package_count"] >= 45
        srpm_names = {entry["sourcerpm"] for entry in manifest["gpl_lgpl_source_packages"]}
        assert any(s.startswith("glibc-") for s in srpm_names)
        if variant == "dev":
            assert any(s.startswith("gcc-") for s in srpm_names), "dev variant must track GCC Copyleft SRPM"
        assert any(s["filename"].startswith("ruby-3.0.") for s in manifest["primary_source_archives"])

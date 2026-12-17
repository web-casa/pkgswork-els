from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from openels.models import (
    DIGEST_RE,
    SAFE_TAG_RE,
    SHA256_HEX_RE,
    AlmalinuxBaseImageSpec,
    AlmalinuxRpmUpstreamSpec,
    MysqlBackupRecipe,
    MysqlClusterRecipe,
    MysqlRecipe,
    NginxRecipe,
    PerconaClusterUpstreamSpec,
    PerconaMysqlUpstreamSpec,
    PerconaXtrabackupUpstreamSpec,
    PostgresRecipe,
    PythonRecipe,
    RedisRecipe,
    RubyRecipe,
    RuntimePhpRecipe,
    atomic_write_text,
    has_almalinux_base_image,
    is_almalinux_recipe,
    load_all_recipes,
    load_recipe,
    validate_repo_references,
)
from openels.render import render_all
from openels.sbom_vex import (
    build_gpl_source_manifest,
    build_rpm_copyleft_source_manifest,
    generate_openvex,
    inspect_image_dpkg_packages,
    inspect_image_rpm_packages,
    merge_custom_spdx,
    parse_dpkg_inspection_tsv,
    parse_rpm_inspection_tsv,
)
from openels.verify_source import (
    archive_almalinux_copyleft_srpms,
    verify_almalinux_sources,
    verify_debian_sources,
    verify_freexian_elts_sources,
    verify_mysql_sources,
    verify_percona_mysql_sources,
)
from openels.watch import (
    AlmalinuxWatchResult,
    BaseWatchReport,
    DebianWatchResult,
    FreexianEltsWatchResult,
    MysqlWatchResult,
    PerconaClusterWatchResult,
    PerconaMysqlWatchResult,
    PerconaXtrabackupWatchResult,
    WatchReport,
    apply_base_report,
    apply_watch_report,
    run_check_base,
    run_watch,
)


def _cmd_validate(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    recipes = load_all_recipes(repo_root)
    if not recipes:
        print(f"ERROR: No recipe YAML files found under {repo_root / 'recipes'}", file=sys.stderr)
        return 1
    for path, recipe in recipes:
        rel = path.relative_to(repo_root).as_posix()
        validate_repo_references(repo_root, recipe)
        print(f"OK  {rel}  [{recipe.product_type} {recipe.series} -> {recipe.full_image_repo()}]")
    print(
        f"Validated {len(recipes)} recipe(s) successfully "
        "(all schema, patch SHA256, permission archive & G5 compliance gates passed)."
    )
    return 0


def _cmd_render(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    changed = render_all(repo_root, check_only=args.check)
    if args.check:
        if changed:
            print("ERROR: Rendered artifacts are out of sync with recipes/templates:", file=sys.stderr)
            for p in changed:
                print(f"  DRIFT: {p.relative_to(repo_root).as_posix()}", file=sys.stderr)
            print("Run `openels render` and commit the updated files.", file=sys.stderr)
            return 1
        print("OK: All rendered Dockerfiles and static API files match recipes/templates.")
        return 0
    for p in changed:
        print(f"WROTE {p.relative_to(repo_root).as_posix()}")
    if not changed:
        print("No changes needed; all rendered files are already up to date.")
    return 0


def _cmd_watch(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    report = run_watch(
        repo_root,
        target=args.target,
        cross_check_limit=args.cross_check_limit,
        pinned_only=args.pinned,
    )
    payload = json.dumps(report.model_dump(), indent=2, ensure_ascii=False) + "\n"
    if args.output:
        out_path = Path(args.output)
        atomic_write_text(out_path, payload)
        print(f"Wrote watch report to {out_path} (pinned={args.pinned}, has_updates={report.has_updates})")
    else:
        print(payload, end="")
    return 0


def _cmd_apply_watch(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    raw = json.loads(Path(args.report).read_text(encoding="utf-8"))
    report = WatchReport.model_validate(raw)
    updated = apply_watch_report(repo_root, report, apt_snapshot=args.apt_snapshot)
    if updated:
        render_all(repo_root, check_only=False)
        for p in updated:
            print(f"UPDATED {p.relative_to(repo_root).as_posix()}")
    else:
        print("No recipe updates to apply.")
    return 0


def _cmd_check_base(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    report = run_check_base(repo_root)
    payload = json.dumps(report.model_dump(), indent=2, ensure_ascii=False) + "\n"
    if args.output:
        out_path = Path(args.output)
        atomic_write_text(out_path, payload)
        print(f"Wrote base image report to {out_path} (has_updates={report.has_updates})")
    else:
        print(payload, end="")
    return 0


def _cmd_apply_base(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    raw = json.loads(Path(args.report).read_text(encoding="utf-8"))
    report = BaseWatchReport.model_validate(raw)
    updated = apply_base_report(repo_root, report)
    if updated:
        render_all(repo_root, check_only=False)
        for p in updated:
            print(f"UPDATED {p.relative_to(repo_root).as_posix()}")
    else:
        print("No base image updates to apply.")
    return 0


def _cmd_sbom_vex(args: argparse.Namespace) -> int:
    if not DIGEST_RE.match(args.image_digest):
        raise ValueError(f"--image-digest must match sha256:<64hex>, got: {args.image_digest!r}")
    recipe = load_recipe(Path(args.recipe))
    syft_spdx = json.loads(Path(args.syft_spdx).read_text(encoding="utf-8"))

    merged = merge_custom_spdx(
        syft_spdx=syft_spdx,
        recipe=recipe,
        image_ref=args.image_ref,
        image_digest=args.image_digest,
        variant=args.variant,
    )

    vuln_ids: list[str] = []
    verified_fixed_ids: set[str] = set()
    not_affected_ids: set[str] = set()
    affected_ids: set[str] = set()
    advisory_details: dict[str, str] = {}
    if args.watch_report:
        wdata = WatchReport.model_validate(json.loads(Path(args.watch_report).read_text(encoding="utf-8")))
        matched = False
        if isinstance(recipe, MysqlRecipe):
            if recipe.is_percona_source():
                assert isinstance(recipe.upstream, PerconaMysqlUpstreamSpec)
                for m_p in wdata.mysql:
                    if not isinstance(m_p, PerconaMysqlWatchResult):
                        continue
                    if m_p.series == recipe.series:
                        matched = True
                        if (
                            m_p.current_commit != recipe.upstream.commit
                            or m_p.evaluated_commit != recipe.upstream.commit
                        ):
                            raise ValueError(
                                f"Refusing OpenVEX generation for mysql/{recipe.series}: watch report "
                                f"evaluated_commit={m_p.evaluated_commit!r} / current_commit={m_p.current_commit!r} "
                                f"does not match recipe commit={recipe.upstream.commit!r}. "
                                "Run `openels watch --pinned` to anchor VEX strictly to the built recipe."
                            )
                        vuln_ids.extend(m_p.explicit_cve_ids)
                        verified_fixed_ids.update(m_p.verified_fixed_cves)
                        advisory_details.update(m_p.advisory_details)
            else:
                for m in wdata.mysql:
                    if not isinstance(m, MysqlWatchResult):
                        continue
                    if m.series == recipe.series:
                        matched = True
                        if (
                            m.current_version != recipe.upstream.package_version
                            or m.evaluated_version != recipe.upstream.package_version
                        ):
                            raise ValueError(
                                f"Refusing OpenVEX generation for mysql/{recipe.series}: watch report "
                                f"evaluated_version={m.evaluated_version!r} / current_version={m.current_version!r} "
                                f"does not match recipe package_version={recipe.upstream.package_version!r}. "
                                "Run `openels watch --pinned` to anchor VEX strictly to the built recipe."
                            )
                        vuln_ids.extend(m.post_eol_cves)
                        verified_fixed_ids.update(m.verified_fixed_cves)
                        not_affected_ids.update(m.not_affected_cves)
                        advisory_details.update(m.canonical_cve_cross_check)
        elif isinstance(recipe, MysqlBackupRecipe):
            assert isinstance(recipe.upstream, PerconaXtrabackupUpstreamSpec)
            for mb in wdata.mysql_backup:
                if not isinstance(mb, PerconaXtrabackupWatchResult):
                    continue
                if mb.series == recipe.series:
                    matched = True
                    if (
                        mb.current_commit != recipe.upstream.commit
                        or mb.evaluated_commit != recipe.upstream.commit
                    ):
                        raise ValueError(
                            f"Refusing OpenVEX generation for mysql-backup/{recipe.series}: watch report "
                            f"evaluated_commit={mb.evaluated_commit!r} / current_commit={mb.current_commit!r} "
                            f"does not match recipe commit={recipe.upstream.commit!r}. "
                            "Run `openels watch --pinned` to anchor VEX strictly to the built recipe."
                        )
                    vuln_ids.extend(mb.explicit_cve_ids)
                    verified_fixed_ids.update(mb.verified_fixed_cves)
                    advisory_details.update(mb.advisory_details)
        elif isinstance(recipe, MysqlClusterRecipe):
            assert isinstance(recipe.upstream, PerconaClusterUpstreamSpec)
            for mc in wdata.mysql_cluster:
                if not isinstance(mc, PerconaClusterWatchResult):
                    continue
                if mc.series == recipe.series:
                    matched = True
                    if (
                        mc.current_commit != recipe.upstream.commit
                        or mc.evaluated_commit != recipe.upstream.commit
                    ):
                        raise ValueError(
                            f"Refusing OpenVEX generation for mysql-cluster/{recipe.series}: watch report "
                            f"evaluated_commit={mc.evaluated_commit!r} / current_commit={mc.current_commit!r} "
                            f"does not match recipe commit={recipe.upstream.commit!r}. "
                            "Run `openels watch --pinned` to anchor VEX strictly to the built recipe."
                        )
                    vuln_ids.extend(mc.explicit_cve_ids)
                    verified_fixed_ids.update(mc.verified_fixed_cves)
                    advisory_details.update(mc.advisory_details)
        elif isinstance(recipe, NginxRecipe):
            for n in wdata.nginx:
                if n.series == recipe.series:
                    matched = True
                    if (
                        n.current_version != recipe.upstream.package_version
                        or n.evaluated_version != recipe.upstream.package_version
                    ):
                        raise ValueError(
                            f"Refusing OpenVEX generation for nginx/{recipe.series}: watch report "
                            f"evaluated_version={n.evaluated_version!r} does not match recipe "
                            f"package_version={recipe.upstream.package_version!r}."
                        )
                    vuln_ids.extend(n.post_eol_cves)
                    verified_fixed_ids.update(n.verified_fixed_cves)
                    not_affected_ids.update(n.not_affected_cves)
                    advisory_details.update(n.canonical_cve_cross_check)
        elif isinstance(recipe, RedisRecipe):
            recipe_path_norm = Path(args.recipe).as_posix()
            if recipe.is_freexian_elts_source():
                for r_elts in wdata.redis:
                    if not isinstance(r_elts, FreexianEltsWatchResult):
                        continue
                    if r_elts.series == recipe.series:
                        matched = True
                        if (
                            r_elts.current_version != recipe.upstream.package_version
                            or r_elts.evaluated_version != recipe.upstream.package_version
                        ):
                            raise ValueError(
                                f"Refusing OpenVEX generation for redis/{recipe.series}: watch report "
                                f"evaluated_version={r_elts.evaluated_version!r} does not match recipe "
                                f"package_version={recipe.upstream.package_version!r}."
                            )
                        vuln_ids.extend(r_elts.explicit_cve_ids)
                        verified_fixed_ids.update(r_elts.verified_fixed_cves)
                        affected_ids.update(recipe.upstream.known_open_cves)
                        advisory_details.update(r_elts.advisory_details)
            elif is_almalinux_recipe(recipe):
                assert isinstance(recipe.upstream, AlmalinuxRpmUpstreamSpec)
                for r_el in wdata.redis:
                    if not isinstance(r_el, AlmalinuxWatchResult):
                        continue
                    path_matches = recipe_path_norm.endswith(r_el.recipe_path)
                    if r_el.series == recipe.series and r_el.module_stream == recipe.upstream.module_stream and path_matches:
                        matched = True
                        if (
                            r_el.current_evr != recipe.upstream.package_evr
                            or r_el.evaluated_evr != recipe.upstream.package_evr
                        ):
                            raise ValueError(
                                f"Refusing OpenVEX generation for redis/{recipe.series}: watch report "
                                f"evaluated_evr={r_el.evaluated_evr!r} / current_evr={r_el.current_evr!r} "
                                f"does not match recipe package_evr={recipe.upstream.package_evr!r}. "
                                "Run `openels watch --pinned` to anchor VEX strictly to the built recipe."
                            )
                        vuln_ids.extend(r_el.post_eol_cves)
                        verified_fixed_ids.update(r_el.verified_fixed_cves)
                        advisory_details.update(r_el.oval_cross_check)
            else:
                for r in wdata.redis:
                    if not isinstance(r, DebianWatchResult):
                        continue
                    if r.series == recipe.series:
                        matched = True
                        if (
                            r.current_version != recipe.upstream.package_version
                            or r.evaluated_version != recipe.upstream.package_version
                        ):
                            raise ValueError(
                                f"Refusing OpenVEX generation for redis/{recipe.series}: watch report "
                                f"evaluated_version={r.evaluated_version!r} does not match recipe "
                                f"package_version={recipe.upstream.package_version!r}."
                            )
        elif isinstance(recipe, PostgresRecipe):
            recipe_path_norm = Path(args.recipe).as_posix()
            for pg in wdata.postgres:
                path_matches = recipe_path_norm.endswith(pg.recipe_path)
                if pg.series == recipe.series and pg.module_stream == recipe.upstream.module_stream and path_matches:
                    matched = True
                    if (
                        pg.current_evr != recipe.upstream.package_evr
                        or pg.evaluated_evr != recipe.upstream.package_evr
                    ):
                        raise ValueError(
                            f"Refusing OpenVEX generation for postgres/{recipe.series}: watch report "
                            f"evaluated_evr={pg.evaluated_evr!r} / current_evr={pg.current_evr!r} "
                            f"does not match recipe package_evr={recipe.upstream.package_evr!r}. "
                            "Run `openels watch --pinned` to anchor VEX strictly to the built recipe."
                        )
                    vuln_ids.extend(pg.post_eol_cves)
                    verified_fixed_ids.update(pg.verified_fixed_cves)
                    advisory_details.update(pg.oval_cross_check)
        elif isinstance(recipe, PythonRecipe):
            recipe_path_norm = Path(args.recipe).as_posix()
            for py in wdata.python:
                path_matches = recipe_path_norm.endswith(py.recipe_path)
                if py.series == recipe.series and py.module_stream == recipe.upstream.module_stream and path_matches:
                    matched = True
                    if (
                        py.current_evr != recipe.upstream.package_evr
                        or py.evaluated_evr != recipe.upstream.package_evr
                    ):
                        raise ValueError(
                            f"Refusing OpenVEX generation for python/{recipe.series}: watch report "
                            f"evaluated_evr={py.evaluated_evr!r} / current_evr={py.current_evr!r} "
                            f"does not match recipe package_evr={recipe.upstream.package_evr!r}. "
                            "Run `openels watch --pinned` to anchor VEX strictly to the built recipe."
                        )
                    vuln_ids.extend(py.post_eol_cves)
                    verified_fixed_ids.update(py.verified_fixed_cves)
                    advisory_details.update(py.oval_cross_check)
        elif isinstance(recipe, RubyRecipe):
            recipe_path_norm = Path(args.recipe).as_posix()
            for rb in wdata.ruby:
                path_matches = recipe_path_norm.endswith(rb.recipe_path)
                if rb.series == recipe.series and rb.module_stream == recipe.upstream.module_stream and path_matches:
                    matched = True
                    if (
                        rb.current_evr != recipe.upstream.package_evr
                        or rb.evaluated_evr != recipe.upstream.package_evr
                    ):
                        raise ValueError(
                            f"Refusing OpenVEX generation for ruby/{recipe.series}: watch report "
                            f"evaluated_evr={rb.evaluated_evr!r} / current_evr={rb.current_evr!r} "
                            f"does not match recipe package_evr={recipe.upstream.package_evr!r}. "
                            "Run `openels watch --pinned` to anchor VEX strictly to the built recipe."
                        )
                    vuln_ids.extend(rb.post_eol_cves)
                    verified_fixed_ids.update(rb.verified_fixed_cves)
                    advisory_details.update(rb.oval_cross_check)
        elif isinstance(recipe, RuntimePhpRecipe):
            for p in wdata.runtime_php:
                if p.series == recipe.series:
                    matched = True
                    if (
                        p.current_commit != recipe.upstream.commit
                        or p.evaluated_commit != recipe.upstream.commit
                    ):
                        raise ValueError(
                            f"Refusing OpenVEX generation for runtime-php/{recipe.series}: watch report "
                            f"evaluated_commit={p.evaluated_commit!r} / current_commit={p.current_commit!r} "
                            f"does not match recipe commit={recipe.upstream.commit!r}. "
                            "Run `openels watch --pinned` to anchor VEX strictly to the built recipe."
                        )
                    vuln_ids.extend(p.ghsa_ids)
                    vuln_ids.extend(p.cve_ids)
                    verified_fixed_ids.update(p.verified_advisory_ids)
                    advisory_details.update(p.ghsa_cross_check)
        if not matched:
            raise ValueError(
                f"Watch report {args.watch_report!r} contains no matching entry for "
                f"{recipe.product_type} series {recipe.series!r}"
            )

    vex = generate_openvex(
        recipe=recipe,
        image_ref=args.image_ref,
        image_digest=args.image_digest,
        vuln_ids=vuln_ids,
        verified_fixed_ids=verified_fixed_ids,
        not_affected_ids=not_affected_ids,
        affected_ids=affected_ids,
        advisory_details=advisory_details,
        variant=args.variant,
    )
    out_spdx = Path(args.out_spdx)
    out_vex = Path(args.out_vex)
    # Write both artifacts atomically only after both SPDX and OpenVEX succeeded in memory
    atomic_write_text(out_spdx, json.dumps(merged, indent=2, ensure_ascii=False) + "\n")
    atomic_write_text(out_vex, json.dumps(vex, indent=2, ensure_ascii=False) + "\n")
    fixed_cnt = sum(1 for s in vex["statements"] if s["status"] == "fixed")
    print(
        f"Wrote merged SPDX ({len(merged.get('packages', []))} packages) -> {out_spdx} "
        f"and OpenVEX ({len(vex['statements'])} statements, {fixed_cnt} verified fixed) -> {out_vex}"
    )
    return 0


def _parse_sha256sums(path: Path) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2 or not SHA256_HEX_RE.match(parts[0]):
            raise ValueError(f"Malformed SHA256SUMS line in {path}: {line!r}")
        mapping[parts[1].strip()] = parts[0]
    return mapping


def _cmd_gpl_manifest(args: argparse.Namespace) -> int:
    if not DIGEST_RE.match(args.image_digest):
        raise ValueError(f"--image-digest must match sha256:<64hex>, got: {args.image_digest!r}")
    repo_root = Path(args.repo_root).resolve()
    recipe_path = Path(args.recipe).resolve()
    recipe = load_recipe(recipe_path)
    try:
        rel_recipe = recipe_path.relative_to(repo_root).as_posix()
    except ValueError:
        rel_recipe = recipe_path.name

    primary_sha256s = (
        _parse_sha256sums(Path(args.primary_sha256sums)) if args.primary_sha256sums else None
    )

    if has_almalinux_base_image(recipe):
        assert isinstance(
            recipe,
            (
                PostgresRecipe,
                RedisRecipe,
                PythonRecipe,
                RubyRecipe,
                MysqlRecipe,
                MysqlBackupRecipe,
                MysqlClusterRecipe,
                RuntimePhpRecipe,
            ),
        )
        if args.rpm_tsv:
            rpm_packages = parse_rpm_inspection_tsv(Path(args.rpm_tsv).read_text(encoding="utf-8"))
        elif args.image_local_tag:
            rpm_packages = inspect_image_rpm_packages(args.image_local_tag)
        else:
            print("ERROR: Must supply either --image-local-tag or --rpm-tsv", file=sys.stderr)
            return 1
        srpm_index = (
            json.loads(Path(args.srpm_archive_index).read_text(encoding="utf-8"))
            if args.srpm_archive_index
            else None
        )
        manifest = build_rpm_copyleft_source_manifest(
            recipe=recipe,
            recipe_rel_path=rel_recipe,
            image_ref=args.image_ref,
            image_digest=args.image_digest,
            packages=rpm_packages,
            srpm_archive_index=srpm_index,
            primary_source_sha256s=primary_sha256s,
            require_complete_archive=args.require_complete_archive,
        )
        out_path = Path(args.out)
        atomic_write_text(out_path, json.dumps(manifest, indent=2, ensure_ascii=False) + "\n")
        print(
            f"Wrote RPM Copyleft source manifest ({manifest['gpl_lgpl_source_package_count']} Copyleft SRPMs, "
            f"{manifest['copyleft_srpms_archived_count']} archived, out of "
            f"{manifest['total_rpm_packages_inspected']} RPMs) -> {out_path}"
        )
        return 0

    if args.dpkg_tsv:
        packages = parse_dpkg_inspection_tsv(Path(args.dpkg_tsv).read_text(encoding="utf-8"))
    elif args.image_local_tag:
        packages = inspect_image_dpkg_packages(args.image_local_tag)
    else:
        print("ERROR: Must supply either --image-local-tag or --dpkg-tsv", file=sys.stderr)
        return 1

    manifest = build_gpl_source_manifest(
        recipe=recipe,
        recipe_rel_path=rel_recipe,
        image_ref=args.image_ref,
        image_digest=args.image_digest,
        packages=packages,
        primary_source_sha256s=primary_sha256s,
    )
    out_path = Path(args.out)
    atomic_write_text(out_path, json.dumps(manifest, indent=2, ensure_ascii=False) + "\n")
    print(
        f"Wrote GPL/LGPL source manifest ({manifest['gpl_lgpl_source_package_count']} GPL/LGPL source pkgs "
        f"out of {manifest['total_dpkg_packages_inspected']} binary pkgs) -> {out_path}"
    )
    return 0


def _cmd_archive_srpms(args: argparse.Namespace) -> int:
    if not SAFE_TAG_RE.match(args.app_release_tag) or "/" in args.app_release_tag or ".." in args.app_release_tag:
        raise ValueError(f"Invalid --app-release-tag (must match SAFE_TAG_RE): {args.app_release_tag!r}")
    recipe = load_recipe(Path(args.recipe))
    if not has_almalinux_base_image(recipe):
        raise ValueError(f"archive-srpms supports AlmaLinux-backed recipes only, got {recipe.product_type!r}")
    assert isinstance(
        recipe,
        (
            PostgresRecipe,
            RedisRecipe,
            PythonRecipe,
            RubyRecipe,
            MysqlRecipe,
            MysqlBackupRecipe,
            MysqlClusterRecipe,
            RuntimePhpRecipe,
        ),
    )
    assert isinstance(recipe.base_image, AlmalinuxBaseImageSpec)

    img_pkgs = []
    if args.rpm_tsv:
        for tsv_path in args.rpm_tsv:
            img_pkgs.extend(parse_rpm_inspection_tsv(Path(tsv_path).read_text(encoding="utf-8")))
    elif args.image_local_tag:
        for local_tag in args.image_local_tag:
            img_pkgs.extend(inspect_image_rpm_packages(local_tag))
    else:
        raise ValueError("Must supply either --image-local-tag or --rpm-tsv")

    if args.base_rpm_tsv:
        base_pkgs = parse_rpm_inspection_tsv(Path(args.base_rpm_tsv).read_text(encoding="utf-8"))
    else:
        base_ref = f"{recipe.base_image.repository}:{recipe.base_image.tag}@{recipe.base_image.digest}"
        base_pkgs = inspect_image_rpm_packages(base_ref)

    img_copyleft = {p.sourcerpm for p in img_pkgs if p.requires_copyleft}
    base_copyleft = {p.sourcerpm for p in base_pkgs if p.requires_copyleft}
    existing_base_index = (
        json.loads(Path(args.existing_base_index).read_text(encoding="utf-8"))
        if args.existing_base_index and Path(args.existing_base_index).is_file()
        else None
    )

    index_payload = archive_almalinux_copyleft_srpms(
        recipe=recipe,
        image_copyleft_srpms=img_copyleft,
        base_copyleft_srpms=base_copyleft,
        out_dir=Path(args.out_dir),
        app_release_tag=args.app_release_tag,
        existing_base_index=existing_base_index,
        download_base=not args.no_download_base,
        download_incremental=not args.no_download_incremental,
    )
    print(
        f"Archived AlmaLinux Copyleft SRPMs: total={index_payload['total_copyleft_srpm_count']} "
        f"(base={index_payload['base_srpm_count']} reused={index_payload['base_bundle_reused']}, "
        f"incremental={index_payload['incremental_srpm_count']}) -> {args.out_dir}"
    )
    return 0


def _cmd_verify_source(args: argparse.Namespace) -> int:
    recipe = load_recipe(Path(args.recipe))
    if (
        (isinstance(recipe, MysqlRecipe) and recipe.is_percona_source())
        or isinstance(recipe, (MysqlBackupRecipe, MysqlClusterRecipe))
    ):
        results = verify_percona_mysql_sources(
            recipe=recipe,
            out_dir=Path(args.out_dir) if args.out_dir else None,
            download=args.download,
        )
    elif isinstance(recipe, (MysqlRecipe, NginxRecipe)):
        results = verify_mysql_sources(
            recipe=recipe,
            out_dir=Path(args.out_dir) if args.out_dir else None,
            download=args.download,
            ubuntu_keyring=Path(args.ubuntu_keyring) if args.ubuntu_keyring else None,
            require_gpg=args.require_gpg,
        )
    elif is_almalinux_recipe(recipe):
        assert isinstance(recipe, (PostgresRecipe, RedisRecipe, PythonRecipe, RubyRecipe))
        results = verify_almalinux_sources(
            recipe=recipe,
            out_dir=Path(args.out_dir) if args.out_dir else None,
            download=args.download,
            require_gpg=args.require_gpg,
            download_rpms=args.download_rpms,
        )
    elif isinstance(recipe, RedisRecipe) and recipe.is_freexian_elts_source():
        results = verify_freexian_elts_sources(
            recipe=recipe,
            out_dir=Path(args.out_dir) if args.out_dir else None,
            download=args.download,
            require_gpg=args.require_gpg,
        )
    elif isinstance(recipe, RedisRecipe):
        results = verify_debian_sources(
            recipe=recipe,
            out_dir=Path(args.out_dir) if args.out_dir else None,
            download=args.download,
            debian_keyring=Path(args.debian_keyring) if args.debian_keyring else None,
            require_gpg=args.require_gpg,
        )
    else:
        print(f"Skipping Debian/Ubuntu/AlmaLinux archive check for {recipe.product_type} (git-pinned upstream).")
        return 0
    for fname, info in sorted(results.items()):
        print(f"VERIFIED  {fname}  {info}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="openels",
        description="OpenELS declarative recipe, renderer, watcher, and compliance CLI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate", help="Validate all recipe YAML files and G5 legal gates.")
    p_val.add_argument("--repo-root", default=".", help="Path to OpenELS repository root.")
    p_val.set_defaults(func=_cmd_validate)

    p_ren = sub.add_parser("render", help="Render Dockerfiles and static API JSON from recipes.")
    p_ren.add_argument("--repo-root", default=".", help="Path to OpenELS repository root.")
    p_ren.add_argument("--check", action="store_true", help="Fail if rendered files drift from disk.")
    p_ren.set_defaults(func=_cmd_render)

    p_watch = sub.add_parser("watch", help="Query upstream security feeds (read-only).")
    p_watch.add_argument("--repo-root", default=".", help="Path to OpenELS repository root.")
    p_watch.add_argument(
        "--target",
        choices=[
            "all",
            "mysql",
            "mysql-backup",
            "mysql-cluster",
            "runtime-php",
            "nginx",
            "redis",
            "postgres",
            "python",
            "ruby",
        ],
        default="all",
    )
    p_watch.add_argument(
        "--cross-check-limit",
        type=int,
        default=25,
        help="Max CVEs/GHSAs to cross-check per recipe (0 = unlimited).",
    )
    p_watch.add_argument(
        "--pinned",
        action="store_true",
        help="Evaluate CVEs/GHSAs strictly against pinned recipe version/commit (for OpenVEX accuracy).",
    )
    p_watch.add_argument("--output", help="Optional path to save WatchReport JSON.")
    p_watch.set_defaults(func=_cmd_watch)

    p_apply_w = sub.add_parser("apply-watch", help="Apply a validated WatchReport JSON to recipes.")
    p_apply_w.add_argument("--repo-root", default=".", help="Path to OpenELS repository root.")
    p_apply_w.add_argument("--report", required=True, help="Path to WatchReport JSON.")
    p_apply_w.add_argument(
        "--apt-snapshot",
        help="Optional new UTC apt snapshot timestamp (YYYYMMDDTHHMMSSZ) or 'auto' to resolve fresh snapshot.",
    )
    p_apply_w.set_defaults(func=_cmd_apply_watch)

    p_cb = sub.add_parser("check-base", help="Check latest base image digests and APT snapshots.")
    p_cb.add_argument("--repo-root", default=".", help="Path to OpenELS repository root.")
    p_cb.add_argument("--output", help="Optional path to save BaseWatchReport JSON.")
    p_cb.set_defaults(func=_cmd_check_base)

    p_ab = sub.add_parser("apply-base", help="Apply a validated BaseWatchReport JSON to recipes.")
    p_ab.add_argument("--repo-root", default=".", help="Path to OpenELS repository root.")
    p_ab.add_argument("--report", required=True, help="Path to BaseWatchReport JSON.")
    p_ab.set_defaults(func=_cmd_apply_base)

    p_sv = sub.add_parser("sbom-vex", help="Merge custom SPDX component and generate OpenVEX v0.2.0.")
    p_sv.add_argument("--recipe", required=True)
    p_sv.add_argument("--image-ref", required=True)
    p_sv.add_argument("--image-digest", required=True)
    p_sv.add_argument("--variant", default=None)
    p_sv.add_argument("--syft-spdx", required=True)
    p_sv.add_argument("--out-spdx", required=True)
    p_sv.add_argument("--out-vex", required=True)
    p_sv.add_argument("--watch-report", default=None)
    p_sv.set_defaults(func=_cmd_sbom_vex)

    p_gpl = sub.add_parser("gpl-manifest", help="Generate full-image GPL/LGPL/Copyleft source manifest.")
    p_gpl.add_argument("--repo-root", default=".")
    p_gpl.add_argument("--recipe", required=True)
    p_gpl.add_argument("--image-ref", required=True)
    p_gpl.add_argument("--image-digest", required=True)
    p_gpl.add_argument("--image-local-tag", default=None)
    p_gpl.add_argument("--dpkg-tsv", default=None)
    p_gpl.add_argument("--rpm-tsv", default=None)
    p_gpl.add_argument("--srpm-archive-index", default=None)
    p_gpl.add_argument(
        "--require-complete-archive",
        action="store_true",
        help="Fail Gate G5 if any installed RPM Copyleft SRPM lacks an archived SHA-256 entry.",
    )
    p_gpl.add_argument("--primary-sha256sums", default=None)
    p_gpl.add_argument("--out", required=True)
    p_gpl.set_defaults(func=_cmd_gpl_manifest)

    p_arch = sub.add_parser(
        "archive-srpms",
        help="Resolve, GPG-verify, and archive deduplicated AlmaLinux Copyleft SRPM bundles.",
    )
    p_arch.add_argument("--recipe", required=True)
    p_arch.add_argument("--image-local-tag", action="append", default=None)
    p_arch.add_argument("--rpm-tsv", action="append", default=None)
    p_arch.add_argument("--base-rpm-tsv", default=None)
    p_arch.add_argument("--app-release-tag", required=True)
    p_arch.add_argument("--existing-base-index", default=None)
    p_arch.add_argument("--out-dir", required=True)
    p_arch.add_argument("--no-download-base", action="store_true")
    p_arch.add_argument("--no-download-incremental", action="store_true")
    p_arch.set_defaults(func=_cmd_archive_srpms)

    p_vs = sub.add_parser("verify-source", help="Verify/download upstream source archives.")
    p_vs.add_argument("--recipe", required=True)
    p_vs.add_argument("--out-dir", default=None)
    p_vs.add_argument("--download", action="store_true")
    p_vs.add_argument("--download-rpms", action="store_true")
    p_vs.add_argument("--ubuntu-keyring", default=None)
    p_vs.add_argument("--debian-keyring", default=None)
    p_vs.add_argument(
        "--require-gpg",
        action="store_true",
        help="Fail if archive keyring/signature verification cannot complete.",
    )
    p_vs.set_defaults(func=_cmd_verify_source)

    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        rc = args.func(args)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
    sys.exit(rc)


if __name__ == "__main__":
    main()

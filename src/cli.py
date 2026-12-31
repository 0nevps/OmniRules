"""CLI entry point for Ruleset Hub (build / validate / diff)."""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Sequence

from src.emitters import emit_target
from src.emitters.mihomo import MihomoCompileError
from src.emitters.singbox import SingboxCompileError
from src.fetcher import FetchError, Fetcher
from src.manifest import (
    RulesetArtifactMeta,
    sha256_file,
    write_manifest,
    write_ruleset_readme,
    write_web_ui,
)
from src.models import (
    VALID_TARGETS,
    ConfigError,
    ExcludeEntry,
    HubConfig,
    Rule,
    RulesetConfig,
    load_config,
)
from src.parsers import ParseError, parse_exclude_lines, parse_include_lines, parse_rules
from src.processor import CircuitBreakerError, process_rules

logger = logging.getLogger("ruleset_hub")


def _detect_github_repo(base_dir: Path) -> str:
    env_repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if env_repo:
        return env_repo
    try:
        proc = subprocess.run(
            ["git", "-C", str(base_dir), "remote", "get-url", "origin"],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            url = proc.stdout.strip()
            m = re.search(r"github\.com[:/]([^/]+/[^/.]+?)(?:\.git)?$", url)
            if m:
                return m.group(1)
    except OSError:
        pass
    return "<USER>/<REPO>"


def _resolve_custom_file(base_dir: Path, rel_path: str) -> Path:
    p = Path(rel_path)
    return p if p.is_absolute() else (base_dir / p)


def _load_excludes(rs: RulesetConfig, base_dir: Path, strict: bool) -> list[ExcludeEntry]:
    entries: list[ExcludeEntry] = []
    for rel in rs.exclude.files:
        file_path = _resolve_custom_file(base_dir, rel)
        if not file_path.is_file():
            raise ConfigError(f"rulesets.{rs.name}.exclude.files: file not found: {file_path}")
        lines = file_path.read_text(encoding="utf-8-sig").splitlines()
        parsed, warns = parse_exclude_lines(lines, source_name=str(file_path), strict=strict)
        for w in warns:
            logger.warning("%s", w)
        entries.extend(parsed)

    if rs.exclude.inline:
        parsed, warns = parse_exclude_lines(
            rs.exclude.inline,
            source_name=f"rulesets.{rs.name}.exclude.inline",
            strict=strict,
        )
        for w in warns:
            logger.warning("%s", w)
        entries.extend(parsed)

    return entries


def _load_includes(rs: RulesetConfig, base_dir: Path, strict: bool) -> set[Rule]:
    rules: set[Rule] = set()
    for rel in rs.include.files:
        file_path = _resolve_custom_file(base_dir, rel)
        if not file_path.is_file():
            raise ConfigError(f"rulesets.{rs.name}.include.files: file not found: {file_path}")
        lines = file_path.read_text(encoding="utf-8-sig").splitlines()
        parsed, warns = parse_include_lines(lines, source_name=str(file_path), strict=strict)
        for w in warns:
            logger.warning("%s", w)
        rules.update(parsed)

    if rs.include.inline:
        parsed, warns = parse_include_lines(
            rs.include.inline,
            source_name=f"rulesets.{rs.name}.include.inline",
            strict=strict,
        )
        for w in warns:
            logger.warning("%s", w)
        rules.update(parsed)

    return rules


def cmd_validate(args: argparse.Namespace) -> int:
    config_path = Path(args.config)
    errors: list[str] = []

    try:
        cfg = load_config(config_path)
    except ConfigError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    for name, rs in cfg.rulesets.items():
        try:
            excludes = _load_excludes(rs, cfg.base_dir, strict=True)
        except (ConfigError, ParseError) as exc:
            errors.append(str(exc))
            excludes = []

        try:
            includes = _load_includes(rs, cfg.base_dir, strict=True)
        except (ConfigError, ParseError) as exc:
            errors.append(str(exc))
            includes = set()

        if not errors:
            print(
                f"OK  {name}: {len(rs.sources)} source(s), "
                f"{len(excludes)} exclude(s), {len(includes)} include(s), "
                f"targets={','.join(rs.targets)}"
            )

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(f"Validation passed ({len(cfg.rulesets)} ruleset(s)).")
    return 0


def _select_rulesets(cfg: HubConfig, only_args: list[str] | None) -> list[RulesetConfig]:
    if not only_args:
        return list(cfg.rulesets.values())

    wanted: list[str] = []
    for item in only_args:
        for part in item.split(","):
            name = part.strip()
            if name and name not in wanted:
                wanted.append(name)

    unknown = [n for n in wanted if n not in cfg.rulesets]
    if unknown:
        raise ConfigError(
            f"Unknown ruleset(s) in --only: {', '.join(unknown)} "
            f"(available: {', '.join(cfg.rulesets.keys())})"
        )
    return [cfg.rulesets[n] for n in wanted]


def cmd_build(args: argparse.Namespace) -> int:
    config_path = Path(args.config)
    out_dir = Path(args.out).resolve()

    try:
        cfg = load_config(config_path)
        selected = _select_rulesets(cfg, args.only)
    except ConfigError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    # On full builds, clear previous target directories to avoid stale outputs
    if not args.only:
        for subdir in VALID_TARGETS:
            target_dir = out_dir / subdir
            if target_dir.exists():
                shutil.rmtree(target_dir)

    out_dir.mkdir(parents=True, exist_ok=True)

    cache_dir = Path(args.cache_dir).resolve() if args.cache_dir else None
    fetcher = Fetcher(cache_dir=cache_dir, cache_ttl=args.cache_ttl)
    compile_mrs = not args.no_mrs
    mihomo_bin = args.mihomo_bin
    compile_srs = not args.no_srs
    singbox_bin = args.singbox_bin

    metas: list[RulesetArtifactMeta] = []

    for rs in selected:
        logger.info("Building ruleset %r ...", rs.name)
        upstream_rules: set[Rule] = set()

        for src in rs.sources:
            try:
                raw_text = fetcher.fetch(src.url)
                parsed, parse_warns = parse_rules(
                    raw_text, fmt=src.format, source_hint=src.url, strict=False
                )
                for w in parse_warns[:10]:
                    logger.debug("%s", w)
                if len(parse_warns) > 10:
                    logger.debug(
                        "... and %d more parse warnings for %s",
                        len(parse_warns) - 10,
                        src.url,
                    )
                logger.info("  fetched %d rules from %s", len(parsed), src.url)
                upstream_rules.update(parsed)
            except (FetchError, ParseError) as exc:
                if rs.on_source_error == "warn":
                    logger.warning(
                        "Skipping failed source for %r (on_source_error=warn): %s",
                        rs.name,
                        exc,
                    )
                else:
                    print(f"ERROR: [{rs.name}] {exc}", file=sys.stderr)
                    return 1

        try:
            excludes = _load_excludes(rs, cfg.base_dir, strict=True)
            includes = _load_includes(rs, cfg.base_dir, strict=True)
            result = process_rules(
                upstream_rules,
                excludes=excludes,
                includes=includes,
                do_collapse_domain=rs.collapse_domain,
                do_collapse_cidr=rs.collapse_cidr,
                min_rules=rs.min_rules,
                ruleset_name=rs.name,
            )
        except (ConfigError, ParseError, CircuitBreakerError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1

        emitted_files: list[Path] = []
        for target in rs.targets:
            try:
                emit_res = emit_target(
                    target,
                    rs.name,
                    result.rules,
                    out_dir,
                    compile_mrs=compile_mrs,
                    mihomo_bin=mihomo_bin,
                    compile_srs=compile_srs,
                    singbox_bin=singbox_bin,
                )
            except (MihomoCompileError, SingboxCompileError) as exc:
                print(f"ERROR: {exc}", file=sys.stderr)
                return 1

            for w in emit_res.warnings:
                logger.warning("%s", w)
            emitted_files.extend(emit_res.files)

        st = result.stats
        print(
            f"BUILT {rs.name}: final={st.final_count} "
            f"(upstream={st.upstream_count}, excluded=-{st.excluded_count}, "
            f"included=+{st.included_count}, collapsed_domain=-{st.collapsed_domains}, "
            f"collapsed_cidr=-{st.collapsed_cidrs})"
        )

        metas.append(
            RulesetArtifactMeta(
                name=rs.name,
                description=rs.description,
                group=rs.group,
                rules=result.rules,
                files=emitted_files,
            )
        )

    repo = args.repo or _detect_github_repo(cfg.base_dir)
    manifest_path = write_manifest(out_dir, metas, repo=repo, branch=args.branch)
    readme_path = write_ruleset_readme(out_dir, metas, repo=repo, branch=args.branch)
    ui_path = write_web_ui(out_dir, cfg.base_dir)
    if ui_path is not None:
        logger.info("Wrote %s, %s, and %s", manifest_path, readme_path, ui_path)
    else:
        logger.info("Wrote %s and %s", manifest_path, readme_path)
    return 0


def _collect_files(root: Path) -> dict[str, Path]:
    if not root.exists():
        return {}
    result: dict[str, Path] = {}
    for p in sorted(root.rglob("*")):
        if p.is_file() and ".git" not in p.parts:
            rel = p.relative_to(root).as_posix()
            result[rel] = p
    return result


def cmd_diff(args: argparse.Namespace) -> int:
    old_dir = Path(args.old).resolve()
    new_dir = Path(args.new).resolve()

    old_files = _collect_files(old_dir)
    new_files = _collect_files(new_dir)
    all_keys = sorted(set(old_files) | set(new_files))

    changes: list[dict[str, object]] = []

    for rel in all_keys:
        if rel in ("README.md", "manifest.json", "index.html", "_headers"):
            continue
        old_p = old_files.get(rel)
        new_p = new_files.get(rel)
        is_binary = rel.endswith((".mrs", ".srs"))

        if old_p is None and new_p is not None:
            if is_binary:
                changes.append({"file": rel, "status": "added", "binary": True})
            else:
                lines = [ln for ln in new_p.read_text(encoding="utf-8").splitlines() if ln]
                changes.append({"file": rel, "status": "added", "added": len(lines), "removed": 0})
            continue

        if new_p is None and old_p is not None:
            if is_binary:
                changes.append({"file": rel, "status": "removed", "binary": True})
            else:
                lines = [ln for ln in old_p.read_text(encoding="utf-8").splitlines() if ln]
                changes.append({"file": rel, "status": "removed", "added": 0, "removed": len(lines)})
            continue

        assert old_p is not None and new_p is not None
        if sha256_file(old_p) == sha256_file(new_p):
            continue

        if is_binary:
            changes.append({"file": rel, "status": "modified", "binary": True})
        else:
            old_set = set(old_p.read_text(encoding="utf-8").splitlines())
            new_set = set(new_p.read_text(encoding="utf-8").splitlines())
            added = sorted(new_set - old_set)
            removed = sorted(old_set - new_set)
            changes.append(
                {
                    "file": rel,
                    "status": "modified",
                    "added": len(added),
                    "removed": len(removed),
                    "sample_added": added[:5],
                    "sample_removed": removed[:5],
                }
            )

    if args.json:
        print(json.dumps({"changed_files": len(changes), "changes": changes}, indent=2))
        return 0

    if not changes:
        print("No rule changes detected.")
        return 0

    print(f"Detected changes in {len(changes)} file(s):")
    for ch in changes:
        rel = ch["file"]
        status = ch["status"]
        if ch.get("binary"):
            print(f"  [{status:8s}] {rel} (binary)")
        else:
            print(f"  [{status:8s}] {rel} (+{ch['added']} / -{ch['removed']})")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m src.cli",
        description="Ruleset Hub — Multi-client proxy ruleset builder",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose logging")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # build
    p_build = subparsers.add_parser("build", help="Fetch, process, and emit rulesets")
    p_build.add_argument(
        "-v", "--verbose", action="store_true", default=argparse.SUPPRESS, help="Enable verbose logging"
    )
    p_build.add_argument("--config", default="rulesets.yaml", help="Path to rulesets.yaml")
    p_build.add_argument("--out", default="dist", help="Output directory")
    p_build.add_argument(
        "--only",
        action="append",
        help="Build only specified ruleset name(s) (comma-separated or repeatable)",
    )
    p_build.add_argument("--no-mrs", action="store_true", help="Skip compiling Mihomo .mrs files")
    p_build.add_argument(
        "--mihomo-bin",
        default=os.environ.get("MIHOMO_BIN", "mihomo"),
        help="Path or name of mihomo binary (default: mihomo)",
    )
    p_build.add_argument("--no-srs", action="store_true", help="Skip compiling sing-box .srs files")
    p_build.add_argument(
        "--singbox-bin",
        default=os.environ.get("SINGBOX_BIN", "sing-box"),
        help="Path or name of sing-box binary (default: sing-box)",
    )
    p_build.add_argument(
        "--cache-dir",
        default=None,
        help="Optional local cache directory for upstream HTTP downloads",
    )
    p_build.add_argument(
        "--cache-ttl",
        type=int,
        default=3600,
        help="Cache TTL in seconds (default: 3600; 0 = never expire)",
    )
    p_build.add_argument(
        "--repo",
        default=None,
        help="GitHub repository slug (owner/repo) for generated README links",
    )
    p_build.add_argument(
        "--branch",
        default="ruleset",
        help="Published artifact branch name for README links (default: ruleset)",
    )
    p_build.set_defaults(func=cmd_build)

    # validate
    p_val = subparsers.add_parser("validate", help="Validate rulesets.yaml and local custom files")
    p_val.add_argument(
        "-v", "--verbose", action="store_true", default=argparse.SUPPRESS, help="Enable verbose logging"
    )
    p_val.add_argument("--config", default="rulesets.yaml", help="Path to rulesets.yaml")
    p_val.set_defaults(func=cmd_validate)

    # diff
    p_diff = subparsers.add_parser("diff", help="Diff two build output directories")
    p_diff.add_argument(
        "-v", "--verbose", action="store_true", default=argparse.SUPPRESS, help="Enable verbose logging"
    )
    p_diff.add_argument("--old", required=True, help="Previous build directory")
    p_diff.add_argument("--new", required=True, help="New build directory")
    p_diff.add_argument("--json", action="store_true", help="Output diff summary as JSON")
    p_diff.set_defaults(func=cmd_diff)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(levelname)s: %(message)s",
    )

    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())

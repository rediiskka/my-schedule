"""Sync reusable engine updates from upstream Work-Life-Schedule into Vika's repo.

Keeps Vika's domain layer intact (UNI_URL, PASSWORD_HASH, MY_SUBGROUP, teacher/uni
filters, PNG export, 10 themes, PAIRS/PLACED/replan in tools/vault.py, and her
encrypted index.json / my-data.json vault).

Usage:
    python tools/sync-from-upstream.py --upstream "../Work-Life-Schedule" --check
    python tools/sync-from-upstream.py --upstream "../Work-Life-Schedule" --dry-run
    python tools/sync-from-upstream.py --upstream "../Work-Life-Schedule" --apply
"""

from __future__ import annotations

import argparse
import ast
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile


ENGINE_TRACKED_PATHS = ("index.html", "tools/vault.py", "docs/how-it-works.md", "docs/model.md")


def repo_root() -> pathlib.Path:
    return pathlib.Path(__file__).resolve().parent.parent


def load_config(root: pathlib.Path) -> dict:
    cfg_path = root / "tools" / "domain-config.json"
    if not cfg_path.exists():
        raise SystemExit(f"Domain config not found: {cfg_path}")
    return json.loads(cfg_path.read_text(encoding="utf-8"))


def save_config(root: pathlib.Path, cfg: dict) -> None:
    cfg_path = root / "tools" / "domain-config.json"
    cfg_path.write_text(
        json.dumps(cfg, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def run_git(cwd: pathlib.Path, *args: str) -> tuple[int, str]:
    proc = subprocess.run(
        ["git", "-C", str(cwd), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return proc.returncode, proc.stdout.strip()


def normalize_src(text: str) -> str:
    return "\n".join(line.rstrip() for line in text.strip().splitlines())


def parse_python_nodes(source: str) -> tuple[dict[str, tuple[int, int, str]], dict[str, tuple[int, int, str]]]:
    """Return (functions_map, assignments_map) with 1-based inclusive line spans."""
    tree = ast.parse(source)
    lines = source.splitlines()
    funcs: dict[str, tuple[int, int, str]] = {}
    assigns: dict[str, tuple[int, int, str]] = {}

    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.end_lineno:
            snippet = "\n".join(lines[node.lineno - 1 : node.end_lineno])
            funcs[node.name] = (node.lineno, node.end_lineno, snippet)
        elif isinstance(node, ast.Assign) and node.end_lineno:
            if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                name = node.targets[0].id
                snippet = "\n".join(lines[node.lineno - 1 : node.end_lineno])
                assigns[name] = (node.lineno, node.end_lineno, snippet)
    return funcs, assigns


def format_types_tuple(types: list[str]) -> str:
    first = ", ".join(f'"{t}"' for t in types[:6])
    second = ", ".join(f'"{t}"' for t in types[6:])
    if second:
        return f"TYPES = (\n    {first},\n    {second},\n)"
    return f"TYPES = ({first},)"


def sync_vault_py(
    local_vault: pathlib.Path,
    upstream_vault: pathlib.Path,
    cfg: dict,
    apply: bool,
) -> tuple[list[str], list[str]]:
    """Compare and optionally sync pure engine constants/functions + TYPES in tools/vault.py."""
    changes: list[str] = []
    errors: list[str] = []

    local_src = local_vault.read_text(encoding="utf-8")
    upstream_src = upstream_vault.read_text(encoding="utf-8")

    local_funcs, local_assigns = parse_python_nodes(local_src)
    up_funcs, up_assigns = parse_python_nodes(upstream_src)

    replacements: list[tuple[int, int, str, str]] = []

    for const_name in cfg.get("vault_engine_constants", []):
        if const_name not in up_assigns:
            errors.append(f"upstream tools/vault.py missing constant {const_name}")
            continue
        if const_name not in local_assigns:
            errors.append(f"local tools/vault.py missing constant {const_name}")
            continue
        l_start, l_end, l_text = local_assigns[const_name]
        _, _, u_text = up_assigns[const_name]
        if normalize_src(l_text) != normalize_src(u_text):
            changes.append(f"vault.py constant {const_name}: differs from upstream")
            replacements.append((l_start, l_end, u_text, f"constant {const_name}"))

    for fn_name in cfg.get("vault_engine_functions", []):
        if fn_name not in up_funcs:
            errors.append(f"upstream tools/vault.py missing function {fn_name}()")
            continue
        if fn_name not in local_funcs:
            errors.append(f"local tools/vault.py missing function {fn_name}()")
            continue
        l_start, l_end, l_text = local_funcs[fn_name]
        _, _, u_text = up_funcs[fn_name]
        if normalize_src(l_text) != normalize_src(u_text):
            changes.append(f"vault.py function {fn_name}(): differs from upstream")
            replacements.append((l_start, l_end, u_text, f"function {fn_name}()"))

    expected_types = tuple(cfg["types"])
    if "TYPES" not in local_assigns:
        errors.append("local tools/vault.py missing TYPES definition")
    else:
        t_start, t_end, t_text = local_assigns["TYPES"]
        parsed_types = ast.literal_eval(t_text.split("=", 1)[1].strip())
        if tuple(parsed_types) != expected_types:
            changes.append("vault.py TYPES: does not match tools/domain-config.json")
            replacements.append((t_start, t_end, format_types_tuple(cfg["types"]), "TYPES"))

    for marker in cfg.get("vault_domain_markers", []):
        if marker not in local_src:
            errors.append(f"local tools/vault.py missing Vika domain marker: {marker!r}")

    if apply and replacements and not errors:
        lines = local_src.splitlines()
        for start, end, new_text, _ in sorted(replacements, key=lambda r: r[0], reverse=True):
            lines[start - 1 : end] = new_text.splitlines()
        local_vault.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")

    return changes, errors


def check_index_html(local_index: pathlib.Path, cfg: dict) -> list[str]:
    """Verify all Vika domain invariants and ported engine features in index.html."""
    errors: list[str] = []
    text = local_index.read_text(encoding="utf-8")
    site = cfg["site"]

    if f"const PASSWORD_HASH = '{site['password_hash']}'" not in text:
        errors.append("index.html PASSWORD_HASH does not match domain-config.json")
    if f'const UNI_URL="{site["uni_url"]}"' not in text:
        errors.append("index.html UNI_URL does not match domain-config.json")
    if f'const MY_SUBGROUP="{site["my_subgroup"]}"' not in text:
        errors.append("index.html MY_SUBGROUP does not match domain-config.json")
    period = site.get("period")
    if period:
        expected_period = f'const PERIOD={{from:"{period["from"]}",to:"{period["to"]}"}};'
        if expected_period not in text:
            errors.append(f"index.html PERIOD does not match domain-config.json ({expected_period})")
    if site.get("uni_toggle_default") is False and 'st.uni=localStorage.getItem(UNI_TOGGLE_KEY)==="1";' not in text:
        errors.append("index.html #uni-toggle must default to false via UNI_TOGGLE_KEY")
    if f"<title>{site['title']}</title>" not in text:
        errors.append("index.html <title> does not match domain-config.json")
    if site["eyebrow"] not in text:
        errors.append("index.html eyebrow text does not match domain-config.json")

    for theme in cfg["types"]:
        if f'"{theme}":{{label:"{theme}"' not in text:
            errors.append(f"index.html MY_TYPE missing theme {theme!r}")

    for marker in cfg.get("index_domain_markers", []):
        if marker not in text:
            errors.append(f"index.html missing Vika domain feature marker: {marker!r}")

    for marker in cfg.get("index_engine_markers", []):
        if marker not in text:
            errors.append(f"index.html missing upstream engine marker: {marker!r}")

    return errors


def check_leaks(root: pathlib.Path, cfg: dict) -> list[str]:
    errors: list[str] = []
    forbidden = cfg.get("forbidden_upstream_strings", [])
    scan_files = [
        root / "index.html",
        root / "tools" / "vault.py",
        root / "README.md",
        root / "docs" / "how-it-works.md",
        root / "docs" / "model.md",
    ]
    for path in scan_files:
        if not path.exists():
            continue
        text = path.read_text(encoding="utf-8")
        for needle in forbidden:
            if needle in text:
                rel = path.relative_to(root).as_posix()
                errors.append(f"leak detected in {rel}: contains {needle!r}")
    return errors


def check_syntax(root: pathlib.Path) -> list[str]:
    errors: list[str] = []
    for py_file in (root / "tools" / "vault.py", root / "tools" / "sync-from-upstream.py"):
        if py_file.exists():
            try:
                compile(py_file.read_text(encoding="utf-8"), str(py_file), "exec")
            except SyntaxError as exc:
                errors.append(f"python syntax error in {py_file.name}: {exc}")

    node = shutil.which("node")
    index_path = root / "index.html"
    if node and index_path.exists():
        html = index_path.read_text(encoding="utf-8")
        scripts = re.findall(r"<script(?:\s[^>]*)?>(.*?)</script>", html, flags=re.S)
        for idx, body in enumerate(scripts, start=1):
            if not body.strip():
                continue
            with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=False) as tmp:
                tmp.write(body)
                tmp_path = pathlib.Path(tmp.name)
            try:
                proc = subprocess.run([node, "--check", str(tmp_path)], capture_output=True, text=True)
                if proc.returncode != 0:
                    errors.append(f"index.html <script> #{idx} JS syntax error: {proc.stderr.strip()}")
            finally:
                tmp_path.unlink(missing_ok=True)
    return errors


def check_upstream_commits(upstream: pathlib.Path, cfg: dict) -> tuple[str, list[str]]:
    rc, latest_engine_sha = run_git(upstream, "log", "-n", "1", "--format=%H", "--", *ENGINE_TRACKED_PATHS)
    if rc != 0 or not latest_engine_sha:
        return "", []
    synced = cfg.get("upstream_synced_commit", "")
    if not synced or synced == latest_engine_sha:
        return latest_engine_sha, []
    rc, log_out = run_git(
        upstream,
        "log",
        "--oneline",
        f"{synced}..HEAD",
        "--",
        *ENGINE_TRACKED_PATHS,
    )
    if rc != 0:
        return latest_engine_sha, [f"(unable to diff from {synced[:7]} to {latest_engine_sha[:7]})"]
    return latest_engine_sha, [line for line in log_out.splitlines() if line.strip()]


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")

    root = repo_root()
    default_upstream = root.parent / "Work-Life-Schedule"

    parser = argparse.ArgumentParser(
        description="Check or apply engine updates from upstream Work-Life-Schedule preserving Vika's domain layer."
    )
    parser.add_argument(
        "--upstream",
        type=pathlib.Path,
        default=default_upstream,
        help=f"Path to upstream Work-Life-Schedule repo (default: {default_upstream})",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Report engine drift and verify all Vika invariants (default)")
    mode.add_argument("--dry-run", action="store_true", help="Show what --apply would change without modifying files")
    mode.add_argument("--apply", action="store_true", help="Sync pure engine blocks + TYPES in tools/vault.py and verify invariants")
    parser.add_argument(
        "--record-sync",
        action="store_true",
        help="With --apply, update upstream_synced_commit in tools/domain-config.json after clean verification",
    )
    args = parser.parse_args()

    upstream = args.upstream.resolve()
    if not (upstream / "tools" / "vault.py").exists() or not (upstream / "index.html").exists():
        raise SystemExit(f"Upstream Work-Life-Schedule repo not valid at: {upstream}")

    cfg = load_config(root)
    apply_mode = bool(args.apply)

    latest_engine_sha, pending_commits = check_upstream_commits(upstream, cfg)
    vault_changes, vault_errors = sync_vault_py(
        root / "tools" / "vault.py",
        upstream / "tools" / "vault.py",
        cfg,
        apply=apply_mode,
    )
    index_errors = check_index_html(root / "index.html", cfg)
    leak_errors = check_leaks(root, cfg)
    syntax_errors = check_syntax(root)

    all_errors = vault_errors + index_errors + leak_errors + syntax_errors

    print(f"Upstream: {upstream}")
    print(f"Synced engine commit:   {cfg.get('upstream_synced_commit', '(none)')[:12]}")
    print(f"Upstream engine commit: {latest_engine_sha[:12] if latest_engine_sha else '(unknown)'}")

    if pending_commits:
        print(f"\nUpstream engine commits not yet recorded ({len(pending_commits)}):")
        for line in pending_commits:
            print(f"  - {line}")
    else:
        print("Upstream engine commits: up to date (0 pending)")

    if vault_changes:
        verb = "Applied" if apply_mode else "Detected"
        print(f"\n{verb} tools/vault.py engine updates ({len(vault_changes)}):")
        for item in vault_changes:
            print(f"  - {item}")
    else:
        print("tools/vault.py engine parity: OK (0 drift, TYPES & domain layer intact)")

    if all_errors:
        print(f"\nFAILED ({len(all_errors)} issue(s)):")
        for err in all_errors:
            print(f"  [!] {err}")
        return 1

    if apply_mode and args.record_sync and latest_engine_sha:
        cfg["upstream_synced_commit"] = latest_engine_sha
        save_config(root, cfg)
        print(f"Recorded upstream_synced_commit = {latest_engine_sha[:12]}")

    if not apply_mode and (pending_commits or vault_changes):
        print("\nDRIFT DETECTED: run with --apply to sync tools/vault.py and port any listed index.html commits.")
        return 2

    print("\nOK: zero engine drift, all Vika invariants verified, zero upstream personal leaks.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

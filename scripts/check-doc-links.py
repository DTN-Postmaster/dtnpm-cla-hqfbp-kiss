#!/usr/bin/env python3
"""
Check Markdown documentation links for GitHub compatibility and broken targets.

Features:
- Zero external dependencies (Python 3 stdlib only).
- Preserves exact line numbers while ignoring fenced code blocks and inline code.
- Checks local relative links, repo-root-relative `/...` links, and heading anchors
  using GitHub's heading slugification rules.
- Flags `file://` URIs, OS-absolute paths (`/home/...`, `C:\\...`), relative links
  that escape the git repository root (`../...`), and links to untracked or
  gitignored files (all of which 404 when published on GitHub).
- Optional `--check-external` to validate `http://` / `https://` URLs concurrently.
- Optional `--staged-only` for git `pre-commit` hook integration.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import ipaddress
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

SKIP_DIRS = {
    ".git",
    "target",
    "node_modules",
    ".venv",
    "venv",
    "dist",
    "build",
    ".cargo",
    ".pnpm-store",
    ".pytest_cache",
    "__pycache__",
}

IGNORED_SCHEMES = (
    "mailto:",
    "tel:",
    "dtn:",
    "ipn:",
    "gemini:",
    "ssh:",
    "javascript:",
    "data:",
    "irc:",
    "ircs:",
)

OS_ABS_PREFIXES = (
    "/home/",
    "/Users/",
    "/tmp/",
    "/etc/",
    "/var/",
    "/usr/",
    "/opt/",
    "/bin/",
    "/sbin/",
    "/root/",
)

IGNORED_EXTERNAL_HOSTS = {
    "localhost",
    "127.0.0.1",
    "0.0.0.0",
    "::1",
    "example.com",
    "example.org",
    "example.net",
}

USER_AGENT = "dtnpm-doc-link-checker/1.0 (+https://github.com/DTN-Postmaster/dtnpm)"

# Regexes
REF_DEF_RE = re.compile(
    r"^[ ]{0,3}\[([^\]]+)\]:[ \t]*(?:<([^>\s]+)>|(\S+))(?:[ \t]+.*)?$",
    re.MULTILINE,
)
HTML_ATTR_RE = re.compile(
    r"""<(?:a|img|source)\b[^>]*?\b(?:href|src)\s*=\s*(?:"([^"]*)"|'([^']*)')""",
    re.IGNORECASE,
)
ATX_HEADING_RE = re.compile(r"^[ ]{0,3}(#{1,6})[ \t]+(.+?)(?:[ \t]+#*)?[ \t]*$")
HTML_ID_RE = re.compile(r"""\b(?:id|name)\s*=\s*(?:"([^"]+)"|'([^']+)')""", re.IGNORECASE)
LINE_ANCHOR_RE = re.compile(r"^L\d+(?:-L?\d+)?$")
WINDOWS_ABS_RE = re.compile(r"^[A-Za-z]:[\\/]")


@dataclass
class LinkRef:
    file: Path
    line: int
    raw_target: str
    kind: str  # "inline", "ref", "html"


@dataclass
class LinkError:
    file: Path
    line: int
    target: str
    reason: str


def strip_code_preserving_lines(text: str) -> str:
    """Replace fenced code blocks and inline code spans with spaces, keeping newlines."""
    lines = text.splitlines(keepends=True)
    out_lines: list[str] = []
    in_fence = False
    fence_char = ""
    fence_len = 0

    for line in lines:
        stripped = line.lstrip(" ")
        indent = len(line) - len(stripped)
        if not in_fence and indent <= 3:
            m = re.match(r"^(`{3,}|~{3,})(.*)$", stripped.rstrip("\r\n"))
            if m:
                ch = m.group(1)[0]
                info = m.group(2)
                # Backtick fence info string cannot contain backticks
                if ch == "~" or "`" not in info:
                    in_fence = True
                    fence_char = ch
                    fence_len = len(m.group(1))
                    out_lines.append("\n" if line.endswith("\n") else "")
                    continue
        elif in_fence and indent <= 3:
            m = re.match(r"^(`{3,}|~{3,})[ \t]*$", stripped.rstrip("\r\n"))
            if m and m.group(1)[0] == fence_char and len(m.group(1)) >= fence_len:
                in_fence = False
                out_lines.append("\n" if line.endswith("\n") else "")
                continue

        if in_fence:
            out_lines.append("\n" if line.endswith("\n") else "")
        else:
            out_lines.append(line)

    no_fences = "".join(out_lines)

    # Strip inline code spans (`...`, ``...``, etc.) while preserving newlines
    result: list[str] = []
    i = 0
    n = len(no_fences)
    while i < n:
        if no_fences[i] == "`":
            j = i
            while j < n and no_fences[j] == "`":
                j += 1
            tick_len = j - i
            close_idx = no_fences.find("`" * tick_len, j)
            # Ensure exact match (not part of longer backtick run)
            while close_idx != -1:
                after = close_idx + tick_len
                if after < n and no_fences[after] == "`":
                    while after < n and no_fences[after] == "`":
                        after += 1
                    close_idx = no_fences.find("`" * tick_len, after)
                    continue
                break
            if close_idx != -1:
                span = no_fences[i : close_idx + tick_len]
                # Replace with spaces, keeping any newlines
                result.append("".join("\n" if c == "\n" else " " for c in span))
                i = close_idx + tick_len
                continue
            else:
                result.append(no_fences[i:j])
                i = j
                continue
        result.append(no_fences[i])
        i += 1

    return "".join(result)


def extract_inline_links(text: str, file_path: Path) -> list[LinkRef]:
    """Extract `[text](target)` and `![alt](target)` with balanced parens support."""
    links: list[LinkRef] = []
    n = len(text)
    i = 0
    line = 1

    while i < n:
        ch = text[i]
        if ch == "\n":
            line += 1
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            if text[i + 1] == "\n":
                line += 1
            i += 2
            continue

        if ch == "]":
            # Check if immediately followed by '('
            if i + 1 < n and text[i + 1] == "(":
                # Verify it's not a reference definition or escaped
                # Parse target inside (...)
                p = i + 2
                # Skip leading whitespace
                while p < n and text[p] in " \t":
                    p += 1
                if p >= n:
                    i += 1
                    continue

                link_line = line
                target = ""
                valid = False

                if text[p] == "<":
                    end_angle = text.find(">", p + 1)
                    if end_angle != -1 and "\n" not in text[p + 1 : end_angle]:
                        target = text[p + 1 : end_angle].strip()
                        q = end_angle + 1
                        while q < n and text[q] in " \t":
                            q += 1
                        if q < n and text[q] == ")":
                            valid = True
                        elif q < n and text[q] in ('"', "'", "("):
                            # Optional title after target; find closing ')'
                            close_p = text.find(")", q)
                            if close_p != -1 and "\n" not in text[q:close_p]:
                                valid = True
                else:
                    depth = 1
                    start = p
                    while p < n and depth > 0:
                        c = text[p]
                        if c == "\n":
                            break
                        if c == "\\":
                            p += 2
                            continue
                        if c == "(":
                            depth += 1
                        elif c == ")":
                            depth -= 1
                            if depth == 0:
                                break
                        elif c in (" ", "\t") and depth == 1:
                            # End of URL; remainder may be optional title
                            break
                        p += 1
                    if depth == 0:
                        target = text[start:p].strip()
                        valid = True
                    elif p < n and text[p] in (" ", "\t"):
                        candidate = text[start:p].strip()
                        rest_end = text.find("\n", p)
                        if rest_end == -1:
                            rest_end = n
                        rest = text[p:rest_end].lstrip()
                        if rest.startswith(('"', "'", "(")) and ")" in rest:
                            target = candidate
                            valid = True

                if valid and target:
                    links.append(LinkRef(file=file_path, line=link_line, raw_target=target, kind="inline"))
        i += 1

    return links


def extract_links(file_path: Path) -> list[LinkRef]:
    raw = file_path.read_text(encoding="utf-8", errors="replace")
    cleaned = strip_code_preserving_lines(raw)
    links = extract_inline_links(cleaned, file_path)

    # Reference definitions: [id]: target
    for m in REF_DEF_RE.finditer(cleaned):
        target = (m.group(2) or m.group(3) or "").strip()
        if target:
            line_num = cleaned.count("\n", 0, m.start()) + 1
            links.append(LinkRef(file=file_path, line=line_num, raw_target=target, kind="ref"))

    # HTML <a href="..."> and <img src="...">
    for m in HTML_ATTR_RE.finditer(cleaned):
        target = (m.group(1) if m.group(1) is not None else m.group(2) or "").strip()
        if target:
            line_num = cleaned.count("\n", 0, m.start()) + 1
            links.append(LinkRef(file=file_path, line=line_num, raw_target=target, kind="html"))

    return links


def github_slugify(heading_text: str) -> str:
    """Convert a Markdown heading into GitHub's anchor slug."""
    # Strip inline links [text](url) -> text
    s = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", heading_text)
    # Strip inline code backticks
    s = s.replace("`", "")
    # Strip HTML tags
    s = re.sub(r"<[^>]+>", "", s)
    # Strip emphasis markers (*, _) when used around words
    s = re.sub(r"(\*\*|__|\*|_)", "", s)
    s = s.strip().lower()
    # Keep alphanumeric, spaces, and hyphens (GitHub strips other punctuation)
    chars: list[str] = []
    for ch in s:
        if ch.isalnum() or ch in (" ", "-"):
            chars.append(ch)
    return "".join(chars).replace(" ", "-")


def collect_markdown_anchors(md_path: Path, cache: dict[Path, set[str]]) -> set[str]:
    """Return all valid GitHub anchor slugs and explicit HTML ids in a Markdown file."""
    resolved = md_path.resolve()
    if resolved in cache:
        return cache[resolved]

    anchors: set[str] = set()
    counts: dict[str, int] = {}
    raw = resolved.read_text(encoding="utf-8", errors="replace")
    cleaned = strip_code_preserving_lines(raw)

    for line in cleaned.splitlines():
        m = ATX_HEADING_RE.match(line)
        if m:
            base = github_slugify(m.group(2))
            if base:
                idx = counts.get(base, 0)
                slug = base if idx == 0 else f"{base}-{idx}"
                counts[base] = idx + 1
                anchors.add(slug)

    # Also collect explicit HTML id="..." / name="..."
    for m in HTML_ID_RE.finditer(cleaned):
        val = (m.group(1) if m.group(1) is not None else m.group(2) or "").strip()
        if val:
            anchors.add(val)
            anchors.add(val.lower())

    cache[resolved] = anchors
    return anchors


def find_git_root(path: Path) -> Path | None:
    cur = path.resolve()
    if cur.is_file():
        cur = cur.parent
    for p in [cur, *cur.parents]:
        if (p / ".git").exists():
            return p
    return None


def get_tracked_files(repo_root: Path, cache: dict[Path, tuple[set[Path], set[Path]]]) -> tuple[set[Path], set[Path]]:
    """Return (tracked_files, tracked_dirs) for a git repo root."""
    root = repo_root.resolve()
    if root in cache:
        return cache[root]
    try:
        res = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z"],
            capture_output=True,
            check=True,
        )
    except (subprocess.SubprocessError, OSError):
        cache[root] = (set(), set())
        return cache[root]

    files: set[Path] = set()
    dirs: set[Path] = {root}
    for entry in res.stdout.split(b"\x00"):
        if not entry:
            continue
        rel = entry.decode("utf-8", errors="replace")
        full = (root / rel).resolve()
        files.add(full)
        parent = full.parent
        while parent != root and root in parent.parents:
            dirs.add(parent)
            parent = parent.parent
    cache[root] = (files, dirs)
    return cache[root]


def is_placeholder_target(target: str) -> bool:
    if any(tok in target for tok in ("{{", "}}", "${", "<", ">")):
        return True
    if "*" in target and not target.startswith(("http://", "https://")):
        return True
    return False


def is_private_or_placeholder_url(url: str) -> bool:
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").lower()
    if not host:
        return True
    if host in IGNORED_EXTERNAL_HOSTS or host.endswith((".local", ".internal", ".example", ".test")):
        return True
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified:
            return True
    except ValueError:
        pass
    return False


def check_external_url(url: str, timeout: float = 10.0) -> tuple[bool, str]:
    m_crate = re.match(r"^https?://crates\.io/crates/([A-Za-z0-9_-]+)(?:/.*)?$", url)
    probe_url = f"https://crates.io/api/v1/crates/{m_crate.group(1)}" if m_crate else url
    headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    for method in ("HEAD", "GET"):
        req = urllib.request.Request(probe_url, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                code = resp.getcode() or 200
                if 200 <= code < 400:
                    return True, f"HTTP {code}"
                return False, f"HTTP {code}"
        except urllib.error.HTTPError as e:
            if method == "HEAD" and e.code in (403, 405, 501):
                continue
            return False, f"HTTP {e.code} ({e.reason})"
        except urllib.error.URLError as e:
            return False, f"URL error: {e.reason}"
        except Exception as e:  # noqa: BLE001
            return False, f"Request failed: {e}"
    return False, "Unknown HTTP error"


def collect_markdown_files(inputs: list[Path], staged_only: bool) -> list[Path]:
    md_files: list[Path] = []
    seen: set[Path] = set()

    if staged_only:
        for inp in inputs:
            root = find_git_root(inp)
            if not root:
                continue
            try:
                res = subprocess.run(
                    ["git", "-C", str(root), "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z", "--", "*.md"],
                    capture_output=True,
                    check=True,
                )
                for entry in res.stdout.split(b"\x00"):
                    if not entry:
                        continue
                    p = (root / entry.decode("utf-8", errors="replace")).resolve()
                    if p.is_file() and p not in seen:
                        seen.add(p)
                        md_files.append(p)
            except (subprocess.SubprocessError, OSError):
                pass
        return sorted(md_files)

    for inp in inputs:
        if inp.is_file():
            if inp.suffix.lower() == ".md":
                r = inp.resolve()
                if r not in seen:
                    seen.add(r)
                    md_files.append(r)
        elif inp.is_dir():
            for root_dir, dirnames, filenames in os.walk(inp):
                dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
                for fn in sorted(filenames):
                    if fn.lower().endswith(".md"):
                        r = (Path(root_dir) / fn).resolve()
                        if r not in seen:
                            seen.add(r)
                            md_files.append(r)
    return md_files


def validate_local_link(
    link: LinkRef,
    repo_root: Path | None,
    check_git_tracked: bool,
    tracked_cache: dict[Path, tuple[set[Path], set[Path]]],
    anchor_cache: dict[Path, set[str]],
) -> LinkError | None:
    target = link.raw_target

    # Forbidden local-only URIs
    if target.lower().startswith("file://"):
        return LinkError(link.file, link.line, target, "uses file:// URI (invalid on GitHub)")
    if WINDOWS_ABS_RE.match(target):
        return LinkError(link.file, link.line, target, "uses Windows absolute path (invalid on GitHub)")
    if target.startswith(OS_ABS_PREFIXES):
        return LinkError(link.file, link.line, target, "uses OS-absolute path (invalid on GitHub)")

    # Split fragment (#anchor) and query (?...)
    path_part, _, fragment = target.partition("#")
    path_part, _, _query = path_part.partition("?")
    path_part = urllib.parse.unquote(path_part)
    fragment = urllib.parse.unquote(fragment)

    # Same-file anchor (#heading)
    if not path_part:
        if not fragment:
            return None
        if LINE_ANCHOR_RE.match(fragment):
            return None
        anchors = collect_markdown_anchors(link.file, anchor_cache)
        if fragment not in anchors and fragment.lower() not in anchors:
            return LinkError(link.file, link.line, target, f"broken heading anchor '#{fragment}' in {link.file.name}")
        return None

    # Resolve target path
    if path_part.startswith("/"):
        if repo_root is None:
            return LinkError(link.file, link.line, target, "repo-root-relative '/' path used outside a git repository")
        resolved = (repo_root / path_part.lstrip("/")).resolve()
    else:
        resolved = (link.file.parent / path_part).resolve()

    # Check repository escape
    if repo_root is not None:
        root_resolved = repo_root.resolve()
        if resolved != root_resolved and root_resolved not in resolved.parents:
            return LinkError(
                link.file,
                link.line,
                target,
                f"escapes git repository root ({root_resolved.name}); will 404 on GitHub (use a full https://github.com/... URL)",
            )

    if not resolved.exists():
        return LinkError(link.file, link.line, target, f"target does not exist: {path_part}")

    # Verify target is tracked by git (so it won't 404 on GitHub due to .gitignore / untracked status)
    if check_git_tracked and repo_root is not None:
        tracked_files, tracked_dirs = get_tracked_files(repo_root, tracked_cache)
        if tracked_files:
            if resolved.is_dir():
                if resolved not in tracked_dirs:
                    return LinkError(
                        link.file,
                        link.line,
                        target,
                        "directory has no git-tracked files; will 404 on GitHub",
                    )
            elif resolved not in tracked_files:
                return LinkError(
                    link.file,
                    link.line,
                    target,
                    "target exists locally but is untracked or gitignored; will 404 on GitHub",
                )

    # Check fragment anchor on target Markdown file
    if fragment:
        if LINE_ANCHOR_RE.match(fragment):
            return None
        if resolved.is_file() and resolved.suffix.lower() == ".md":
            anchors = collect_markdown_anchors(resolved, anchor_cache)
            if fragment not in anchors and fragment.lower() not in anchors:
                return LinkError(
                    link.file,
                    link.line,
                    target,
                    f"broken heading anchor '#{fragment}' in {resolved.name}",
                )

    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify Markdown documentation links for GitHub compatibility."
    )
    parser.add_argument(
        "paths",
        nargs="*",
        default=["."],
        help="Markdown files or directories to scan (default: .)",
    )
    parser.add_argument(
        "--staged-only",
        action="store_true",
        help="Only check git-staged .md files (for pre-commit hooks).",
    )
    parser.add_argument(
        "--check-external",
        action="store_true",
        help="Also verify http:// and https:// URLs over the network.",
    )
    parser.add_argument(
        "--no-git-tracked",
        action="store_true",
        help="Do not require local targets to be tracked by git.",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=None,
        help="Explicit git repository root override.",
    )
    parser.add_argument(
        "--ignore-pattern",
        action="append",
        default=[],
        help="Regex pattern for targets/URLs to ignore (repeatable).",
    )
    args = parser.parse_args(argv)

    ignore_res = [re.compile(p) for p in args.ignore_pattern]
    input_paths = [Path(p) for p in args.paths]
    md_files = collect_markdown_files(input_paths, staged_only=args.staged_only)

    if not md_files:
        print("No Markdown files to check.")
        return 0

    tracked_cache: dict[Path, tuple[set[Path], set[Path]]] = {}
    anchor_cache: dict[Path, set[str]] = {}
    errors: list[LinkError] = []
    external_links: dict[str, list[LinkRef]] = {}
    total_links = 0

    for md in md_files:
        repo_root = args.repo_root.resolve() if args.repo_root else find_git_root(md)
        for link in extract_links(md):
            target = link.raw_target
            if not target or target.lower().startswith(IGNORED_SCHEMES):
                continue
            if is_placeholder_target(target):
                continue
            if any(rx.search(target) for rx in ignore_res):
                continue

            total_links += 1
            if target.startswith(("http://", "https://")):
                if args.check_external and not is_private_or_placeholder_url(target):
                    # Strip fragment for HTTP check (HTTP servers don't evaluate #fragments)
                    http_url = target.split("#", 1)[0]
                    external_links.setdefault(http_url, []).append(link)
            else:
                err = validate_local_link(
                    link,
                    repo_root=repo_root,
                    check_git_tracked=not args.no_git_tracked,
                    tracked_cache=tracked_cache,
                    anchor_cache=anchor_cache,
                )
                if err:
                    errors.append(err)

    if args.check_external and external_links:
        print(f"Checking {len(external_links)} unique external URL(s)...")
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
            future_map = {pool.submit(check_external_url, url): url for url in external_links}
            for fut in concurrent.futures.as_completed(future_map):
                url = future_map[fut]
                ok, detail = fut.result()
                if not ok:
                    for link in external_links[url]:
                        errors.append(
                            LinkError(
                                link.file,
                                link.line,
                                link.raw_target,
                                f"external URL unreachable ({detail})",
                            )
                        )

    cwd = Path.cwd().resolve()
    errors.sort(key=lambda e: (str(e.file), e.line, e.target))
    for err in errors:
        try:
            rel_file = err.file.relative_to(cwd)
        except ValueError:
            rel_file = err.file
        print(f"ERROR: {rel_file}:{err.line}: [{err.target}] -> {err.reason}", file=sys.stderr)

    print(
        f"Scanned {len(md_files)} Markdown file(s), {total_links} link(s): {len(errors)} error(s)."
    )
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())

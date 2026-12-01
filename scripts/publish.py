#!/usr/bin/env python3
"""Copy a note folder into content/posts/<slug>/ and add Hugo frontmatter.

Usage:
  python scripts/publish.py "E:\\data\\Web安全渗透学习笔记\\漏洞学习\\ssrf-guide" \
      --slug ssrf-guide --tags "SSRF,Web安全" --categories "漏洞学习"
"""
from __future__ import annotations

import argparse
import datetime
import re
import shutil
import sys
from pathlib import Path

BLOG_ROOT = Path(__file__).resolve().parent.parent
POSTS = BLOG_ROOT / "content" / "posts"


def first_h1(text: str) -> str | None:
    for line in text.splitlines():
        if line.startswith("# "):
            return line[2:].strip()
    return None


def yaml_string(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def yaml_list(items: list[str]) -> str:
    if not items:
        return "[]"
    return "[" + ", ".join(yaml_string(i) for i in items) + "]"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("source", help="note folder containing index.md")
    parser.add_argument("--slug", help="URL slug; defaults to the folder name")
    parser.add_argument("--title", help="post title; defaults to the first H1")
    parser.add_argument("--tags", default="", help="comma separated tags")
    parser.add_argument("--categories", default="", help="comma separated categories")
    parser.add_argument("--description", default="", help="post description")
    parser.add_argument("--force", action="store_true", help="overwrite existing post")
    args = parser.parse_args()

    src = Path(args.source).resolve()
    md_src = src / "index.md"
    if not md_src.exists():
        sys.exit(f"not a note folder (missing index.md): {src}")

    slug = args.slug or src.name
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", slug).strip("-")
    if not slug:
        sys.exit("cannot derive a slug; pass --slug")

    dst = POSTS / slug
    if dst.exists() and not args.force:
        sys.exit(f"destination exists: {dst} (use --force to overwrite)")
    if dst.exists():
        shutil.rmtree(dst)

    shutil.copytree(src, dst)
    md_dst = dst / "index.md"
    text = md_dst.read_text(encoding="utf-8")

    if text.startswith("---\n") or text.startswith("---\r\n"):
        print(f"copied (source already has frontmatter): {dst}")
        print("edit the frontmatter, set draft: false, then commit/push")
        return

    title = args.title or first_h1(text) or slug

    # Remove the first H1 so the theme title is not duplicated.
    lines = text.splitlines()
    body_lines = []
    removed = False
    for line in lines:
        if not removed and line.startswith("# "):
            removed = True
            continue
        body_lines.append(line)
    body = "\n".join(body_lines).lstrip("\n")

    tags = [x.strip() for x in args.tags.split(",") if x.strip()]
    categories = [x.strip() for x in args.categories.split(",") if x.strip()]
    today = datetime.date.today().isoformat()

    frontmatter = (
        "---\n"
        f"title: {yaml_string(title)}\n"
        f"date: {today}\n"
        "draft: true\n"
        f"tags: {yaml_list(tags)}\n"
        f"categories: {yaml_list(categories)}\n"
        f"description: {yaml_string(args.description)}\n"
        "---\n\n"
    )
    md_dst.write_text(frontmatter + body + "\n", encoding="utf-8")

    print(f"created: {dst}")
    print("next: edit frontmatter, set draft: false, then git add/commit/push")


if __name__ == "__main__":
    main()

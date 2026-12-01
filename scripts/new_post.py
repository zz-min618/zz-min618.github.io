#!/usr/bin/env python3
"""Create a new empty Hugo post bundle.

Usage:
  python scripts/new_post.py my-post --title "文章标题"
"""
from __future__ import annotations

import argparse
import datetime
import re
import sys
from pathlib import Path

BLOG_ROOT = Path(__file__).resolve().parent.parent
POSTS = BLOG_ROOT / "content" / "posts"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("slug", help="URL slug, e.g. ssrf-basics")
    parser.add_argument("--title", default="", help="post title")
    args = parser.parse_args()

    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", args.slug).strip("-")
    if not slug:
        sys.exit("invalid slug")

    dst = POSTS / slug
    if dst.exists():
        sys.exit(f"already exists: {dst}")

    (dst / "images").mkdir(parents=True)
    title = args.title or slug
    content = f"""---
title: "{title}"
date: {datetime.date.today().isoformat()}
draft: true
tags: []
categories: []
description: ""
---

## 背景

## 过程

## 总结
"""
    (dst / "index.md").write_text(content, encoding="utf-8")
    print(f"created: {dst}")
    print("put images in images/ and reference them as ![说明](images/01.png)")


if __name__ == "__main__":
    main()

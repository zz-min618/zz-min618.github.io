---
title: "示例文章：发布前请修改或删除"
date: 2026-11-21
draft: true
tags: ["示例", "Hugo"]
categories: ["公告"]
description: "这是一篇示例文章，用来验证博客脚手架、代码块、表格和目录。"
---

这是一篇 `draft: true` 的示例文章，不会出现在正式构建中。发布第一篇博客前，可以修改它或直接删除。

## 代码块

```bash
python sqlmap.py -u "http://target/?id=1" --batch --dbs
```

## 表格

| 类型 | 特点 | 场景 |
| --- | --- | --- |
| 反射型 XSS | 一次性、需诱导点击 | 搜索框、错误页 |
| 存储型 XSS | 入库、访问即触发 | 评论、留言 |
| DOM 型 XSS | 前端 JS 触发 | location.hash、innerHTML |

## 引用

> 所有测试仅用于授权范围内的安全测试与学习。

## 图片

把图片放在同一目录的 `images/` 下，用标准 Markdown 引用：

```markdown
![说明](images/01.png)
```

## 发布

1. 修改 frontmatter 的 `title`、`date`、`tags`、`categories`、`description`。
2. 把 `draft: true` 改成 `draft: false`。
3. `git add/commit/push`，GitHub Actions 会自动构建并发布。

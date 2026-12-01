# Web安全渗透博客

> 详细使用说明见 [使用说明书.md](使用说明书.md)。

基于 Hugo + PaperMod 的 GitHub Pages 博客。内容来自 `E:\data\Web安全渗透学习笔记`，发布时把笔记文件夹复制到 `content/posts/`。

## 为什么是一个项目

建议**只建一个博客项目**，不要拆成几个同等级项目：

- 一个站点、一个 RSS、一个搜索、一个主题，维护成本最低。
- 基础、漏洞、靶场、比赛、writeup、工具都用 `categories` / `tags` 区分即可。
- 拆成多个项目会导致 SEO、搜索、主题配置、导航分散。
- 以后如果真需要“知识库 / 博客”分开，可以在同一个 Hugo 项目里加 `content/notes/`，不需要新仓库。

## 目录结构

```
blog/
├── .github/workflows/hugo.yml   # GitHub Pages 自动部署
├── archetypes/default.md        # hugo new 的模板
├── assets/css/extended/         # 自定义样式
├── content/
│   ├── _index.md
│   ├── about/index.md
│   ├── archives.md
│   ├── search.md
│   └── posts/
│       ├── _index.md
│       └── <slug>/
│           ├── index.md         # 文章
│           └── images/          # 文章图片
├── scripts/
│   ├── publish.py               # 从学习笔记复制一篇到博客
│   └── new_post.py              # 新建空文章
├── static/favicon.svg
├── themes/PaperMod/             # git submodule
├── hugo.toml
└── README.md
```

## 第一次配置

1. 安装 Hugo extended（本机已装）。
2. 初始化主题子模块：

```bash
git submodule update --init --recursive
```

3. 修改 `hugo.toml`：
   - `baseURL`：改成你的站点地址，例如 `https://你的用户名.github.io/blog/`
   - `params.author`
   - `params.socialIcons` 里的 GitHub 地址
   - `params.editPost.URL` 里的 GitHub 用户名和仓库名
4. 本地预览：

```bash
hugo server -D
```

打开 `http://localhost:1313/`。`-D` 会显示 `draft: true` 的文章。

## 发布一篇笔记

假设要发布 `E:\data\Web安全渗透学习笔记\漏洞学习\ssrf-guide`：

```bash
python scripts/publish.py "E:\data\Web安全渗透学习笔记\漏洞学习\ssrf-guide" --slug ssrf-guide --tags "SSRF,Web安全" --categories "漏洞学习" --description "SSRF 原理、协议、绕过与靶场记录"
```

脚本会：

- 把整个笔记文件夹复制到 `content/posts/<slug>/`，图片一起复制
- 自动读取第一个 H1 作为标题
- 在文章开头添加 frontmatter
- 删除正文里重复的 H1（主题会显示标题）
- 默认 `draft: true`

然后：

1. 打开 `content/posts/<slug>/index.md`，检查标题、日期、标签、分类、描述。
2. 把 `draft: true` 改成 `draft: false`。
3. `git add . && git commit -m "post: <slug>" && git push`。
4. GitHub Actions 会自动构建并发布。

## 新建空文章

```bash
python scripts/new_post.py my-post --title "文章标题"
```

会创建 `content/posts/my-post/index.md` 和 `images/`。

## Frontmatter 约定

```yaml
---
title: "文章标题"
date: 2026-11-21
draft: true
tags: ["SSRF", "Web安全"]
categories: ["漏洞学习"]
description: "一句话摘要"
---
```

- `draft: true` 时不会出现在正式站点。
- `categories` 建议用：`基础`、`漏洞学习`、`靶场`、`比赛`、`Writeup`、`工具`。
- `tags` 用具体技术：`SQL注入`、`XSS`、`SSRF`、`DVWA`、`sqli-labs`、`upload-labs`。

## 部署到 GitHub Pages

1. 在 GitHub 新建仓库，例如 `blog`（public）。
2. 推送本项目：

```bash
git add .
git commit -m "init: hugo blog"
git branch -M main
git remote add origin https://github.com/你的用户名/blog.git
git push -u origin main
```

3. 仓库 Settings → Pages → Build and deployment → Source 选择 **GitHub Actions**。
4. 之后每次 push 到 `main`，`.github/workflows/hugo.yml` 会自动构建并发布。
5. 站点地址通常是 `https://你的用户名.github.io/blog/`。

如果使用自定义域名，在 Pages 设置里绑定域名，并把 `hugo.toml` 的 `baseURL` 改成域名。

## 迁移到其他平台 / 公众号

### 可以迁移，成本不高

文章是标准 Markdown + frontmatter，图片是相对路径。迁移到 Hexo、Astro、VitePress、Hugo 都能用，主要改 frontmatter 字段和图片路径。

### 迁移到 CSDN / 掘金 / 知乎 / 博客园

- 这些平台大多支持 Markdown 导入。
- 相对图片路径会失效，需要：
  - 重新上传图片；或
  - 使用已发布站点的绝对图片地址。
- frontmatter 通常会被忽略，复制正文即可。
- 建议在文末加一句“原文链接：<你的 GitHub Pages 文章地址>”。

### 迁移到微信公众号

公众号是成本最高的平台，因为：

- 不支持 Markdown，需要转成公众号 HTML。
- 图片必须上传到公众号素材库，或使用可公网访问的图床。
- 代码块、表格、外链、脚注需要转换或删减。

推荐流程：

1. 用 Markdown 转公众号工具，例如 `md2wechat`、`Doocs md`、墨滴、WeChat Markdown Editor。
2. 先上传图片到公众号素材库/图床，再替换图片地址。
3. 代码块很长时，考虑截图或精简；公众号对长代码不友好。
4. 文末保留原文链接。

### 为了可迁移，写作时注意

- 只用标准 Markdown：标题、列表、表格、围栏代码块、标准图片 `![说明](images/01.png)`。
- 不用 Obsidian 的 `![[...]]`、`==高亮==`。
- 尽量不用 Hugo shortcode；如果用了，迁移时要手动替换。
- 图片放文章同目录 `images/`，文件名用 `01.png` 这类简单名字。
- 不要把平台专属 HTML 写进正文。

## 内容来源

学习笔记在：

```
E:\data\Web安全渗透学习笔记
```

博客只放准备公开的文章；学习笔记里的 `private/`、`_unused/` 不要复制过来。

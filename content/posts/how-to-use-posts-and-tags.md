---
title: "Hugo Content Architecture: How to Use Posts, Tags, and Categories"
date: 2026-09-03T07:45:00Z
categories: ["blog"]
author: "DevOps Engineer"
showToc: true
TocOpen: true
draft: false
summary: "A complete hands-on guide explaining how posts and tags work in Hugo, their core architectural differences, frontmatter conventions, and practical content organization."
---

When building or managing a blog with Hugo, one of the most common points of confusion for beginners is understanding the distinction between **`posts`** and **`tags`**, and knowing exactly where to put files and how to organize content.

This guide provides a clear breakdown of how Hugo handles content sections vs. taxonomies, with practical examples and best practices.

---

## 1. Quick Summary: Posts vs. Tags

| Dimension | `content/posts/` (Content Section) | `content/tags/` (Taxonomy / Classification) |
| :--- | :--- | :--- |
| **Hugo Role** | **Content Section** | **Taxonomy Term** |
| **What it represents**| An individual article / blog post | A topic or label used to group articles |
| **Files you create** | `my-article.md` (Contains full text) | `_index.md` (Only metadata/description) |
| **URL Pattern** | `/posts/my-article/` | `/tags/kubernetes/` |
| **Frequency of edits**| **Frequently** (every time you write) | **Rarely** (one-time setup for category pages) |

---

## 2. What is `posts` in Hugo?

In Hugo, `posts` is a **Content Section**. A section represents a collection of standalone content pages.

### Where do files live?
Every article you write goes inside the [`content/posts/`](file:///home/ubuntu/app/hugo-blog/content/posts) directory:

```text
content/
└── posts/
    ├── _index.md                    <-- Section landing page (/posts/)
    ├── running-hugo-on-k8s.md       <-- Post 1
    └── how-to-use-posts-and-tags.md <-- Post 2
```

### Anatomy of a Post File
Each markdown file inside `content/posts/` contains two parts:
1. **Frontmatter** (at the top, delimited by `---` or `+++`): Metadata like title, date, author, categories, and tags.
2. **Body**: The actual Markdown content of your article.

Example (`content/posts/my-guide.md`):

```markdown
---
title: "Deep Dive into Linux Memory Management"
date: 2026-09-03T10:00:00Z
categories: ["blog"]
tags: ["linux", "kernel", "c"]
draft: false
---

## Introduction

Here is where the actual article text begins...
```

---

## 3. What is `tags` in Hugo?

In Hugo, `tags` (and `categories`) are **Taxonomies**. 

Taxonomies are not meant to store your articles. Instead, they are **classification systems** that Hugo uses to automatically index, filter, and group your articles.

### How do you use tags?
You **do not** write your blog posts inside `content/tags/`. 

To attach tags to an article, you simply list them inside the post's frontmatter:

```yaml
tags: ["kubernetes", "docker", "devops"]
```

When Hugo builds the site, it automatically:
1. Scans all posts for the tags listed in their frontmatter.
2. Generates an index page at `/tags/kubernetes/` that lists every article containing `"kubernetes"`.
3. Generates a global tag cloud at `/tags/`.

---

## 4. Why Does `content/tags/` Have Folders and `_index.md` Files?

You might notice folders inside your project like:

```text
content/
└── tags/
    ├── kubernetes/
    │   └── _index.md
    ├── linux/
    │   └── _index.md
    └── terraform/
        └── _index.md
```

### Why do these exist?
By default, Hugo generates tag pages dynamically in memory without needing files on disk. However, having an `_index.md` file under a tag folder provides two major benefits:

1. **Custom Titles and Descriptions**:
   Instead of just showing the word "Kubernetes", your `_index.md` can define a rich description:
   ```yaml
   ---
   title: "Kubernetes"
   description: "Engineering notes, cluster migrations, and CNI internals"
   ---
   ```
2. **Preventing 404s on Navigation Menus**:
   If your top navigation bar has links to `/tags/kubernetes/` or `/tags/terraform/`, but you have not written a post with that tag yet, Hugo will return a `404 Not Found`. Creating `_index.md` guarantees the page exists even before the first article is tagged.

---

## 5. Difference Between `categories` and `tags`

Hugo provides both `categories` and `tags` by default:

* **Categories (Broad / Hierarchical)**:
  * Used for the general theme or format of the content.
  * Examples: `categories: ["blog"]`, `categories: ["tutorials"]`, `categories: ["case-studies"]`.
  * Usually, an article belongs to **one** category.
* **Tags (Specific / Granular)**:
  * Used for specific topics, tools, libraries, or keywords mentioned in the post.
  * Examples: `tags: ["k3s", "nginx", "ingress", "cloudflare", "arm"]`.
  * An article can have **multiple** tags (or none at all).

---

## 6. Practical Workflow Cheat Sheet

### When Writing a New Article:
1. **Always create the file inside `content/posts/`**:
   ```bash
   hugo new content posts/my-new-post.md
   ```
2. **Set your frontmatter**:
   * If you want it categorized under `blog` without any tags:
     ```yaml
     ---
     title: "My New Article"
     date: 2026-09-03
     categories: ["blog"]
     draft: false
     ---
     ```
   * If you want to tag specific topics:
     ```yaml
     ---
     title: "My New Article"
     date: 2026-09-03
     categories: ["blog"]
     tags: ["linux", "networking"]
     draft: false
     ---
     ```
3. **Do not create files inside `content/tags/` for normal writing**. Leave that folder alone unless you want to customize a tag's display title or banner.

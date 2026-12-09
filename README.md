# HackLogs

Independent cybersecurity research, bug bounty writeups and security intelligence.

**Live site:** https://hacklogs.com  
**Repository:** https://github.com/prabhakarsharma0/hacklogs

## How publishing works

- The frontend is lightweight HTML, CSS and JavaScript.
- GitHub Actions publishes the site to GitHub Pages whenever `main` changes.
- The build generates clean writeup URLs, Security Intelligence pages, `archive.json`, `intelligence.json`, `writeups.json`, the XML sitemap and RSS feed.
- The homepage reads the generated JSON files from the same domain. It does not need to fetch every Markdown file from the GitHub API.
- Article pages use `post.html` as their shared template and load their Markdown source from the repository.

## Content

- `content/writeups/` — bug bounty and security research articles.
- `content/intelligence/` — CVE reports and broader security analysis.
- `index.html` — homepage and research archive.
- `post.html` — shared article template.
- `security-intelligence.html` — intelligence archive.
- `assets/hacklogs-shared-pages.css` — shared styling for secondary pages.
- `admin/` — Decap CMS interface and collection configuration.

## CMS and authentication

The Decap CMS configuration and OAuth support are retained separately from the GitHub Pages publishing workflow. The configured OAuth endpoint currently uses the Cloudflare Pages domain `hacklogs.pages.dev`; do not remove or change the Cloudflare OAuth service without testing the live `/admin` login and callback flow.

## Local preview

```bash
git clone https://github.com/prabhakarsharma0/hacklogs.git
cd hacklogs
python -m http.server 8000
```

Open http://localhost:8000. Generated article pages and JSON manifests are created by the GitHub Actions build, so run the generation step before expecting the full published archive locally.

## Responsible research

Only test systems where you have explicit authorization. Publish reproducible evidence, accurate impact and responsible disclosure details.

## Owner

Prabhakar Sharma  
https://www.linkedin.com/in/prabhakarsharmaps/

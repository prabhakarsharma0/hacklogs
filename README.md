# 🛡️ HackLogs — Bug Bounty Playbooks & Security Writeups


**HackLogs** is a blazing-fast, static bug bounty blog and security research hub built by **Prabhakar Sharma**. It is designed to share practical bug bounty methodologies, reconnaissance techniques, and real-world security writeups without the fluff.

Unlike traditional heavy WordPress blogs, HackLogs uses a modern **Git-based CMS** architecture, making it incredibly fast, secure, and 100% free to host.

## 🚀 Live Demo

👉 **[https://hacklogs.pages.dev](https://hacklogs.pages.dev)**

---

## ✨ Features

- **⚡ Lightning Fast:** Pure HTML/CSS/JS frontend. No heavy frameworks, no databases. Loads in milliseconds.
- **📝 Git-Based CMS:** Powered by **Decap CMS**. Write posts in Markdown directly from a Medium-like Admin Panel (`/admin`), and they automatically commit to GitHub.
- **🎨 Premium UI/UX:** Custom Dark Mode design with glassmorphism elements, subtle glowing accents, and an interactive HTML5 Canvas particle background.
- **📱 Fully Responsive:** Looks great on mobile, tablet, and desktop.
- **🔍 SEO Optimized:** Includes dynamic Open Graph tags, Twitter Cards, Canonical URLs, and JSON-LD Schema (BlogPosting) for better Google ranking.
- **💰 Integrated Ads:** Built-in Adsterra ad placements (Banner, Native, Popunder) with a smart `MutationObserver` that hides empty ad slots if an ad-blocker is active.
- **📖 Auto Table of Contents (TOC):** Automatically generates a sticky Table of Contents on the right sidebar for long writeups.
- **📋 Copy Code Snippets:** One-click "Copy" buttons for every code block in the articles.

---

## 🛠️ Tech Stack

- **Frontend:** Vanilla HTML5, CSS3, JavaScript (ES6+)
- **Styling:** Custom CSS (Manrope & DM Mono fonts)
- **Markdown Parsing:** [Marked.js](https://marked.js.org/)
- **XSS Sanitization:** [DOMPurify](https://github.com/cure53/DOMPurify)
- **Background Animation:** HTML5 Canvas (Vanilla JS)
- **CMS:** [Decap CMS](https://decapcms.org/) (Formerly Netlify CMS)
- **Authentication:** GitHub OAuth via Cloudflare Functions
- **Hosting:** Cloudflare Pages (100% Free)

---

## 📂 Project Structure

hacklogs/
├── admin/
│   ├── index.html          # Decap CMS Admin Panel UI
│   └── config.yml          # CMS Configuration (Fields, Media, etc.)
├── content/
│   └── writeups/           # Markdown (.md) files for all writeups
├── functions/
│   └── api/
│       ├── auth.js         # Cloudflare Function for GitHub OAuth Login
│       └── callback.js     # Cloudflare Function for OAuth Callback
├── index.html              # Homepage (Latest Research)
├── post.html               # Single Writeup Viewer
└── README.md               # You are here

---

## ⚙️ How It Works (Architecture)

1. Writing Content: You log into yourdomain.com/admin. Decap CMS authenticates you via GitHub.
2. Publishing: You write an article in Markdown. Decap CMS automatically creates a .md file in the content/writeups/ folder of your GitHub repo.
3. Deployment: Cloudflare Pages detects the new commit and automatically rebuilds the site.
4. Reading Content:
  - index.html fetches the list of .md files using the GitHub API and displays them as cards.
  - post.html reads the URL parameter (e.g., ?file=my-writeup.md), fetches the raw Markdown, parses it using marked.js, and renders it securely.

---

## 🚀 Local Development (Optional)

If you want to run this project locally:

1. Clone the repository:
git clone https://github.com/prabhakarsharma0/hacklogs.git

2. Navigate into the folder:
cd hacklogs

3. Serve the files using any local server (e.g., Python):
python -m http.server 8000

4. Open your browser:
Go to http://localhost:8000

---

## 🔐 Security & Ethical Guidelines

HackLogs is built for educational and ethical purposes. The writeups published here are based on authorized testing, CTF environments (like HackTheBox, PortSwigger Academy), or bug bounty programs where testing is explicitly in-scope.

Never test systems without explicit permission.

---

## 👨‍💻 Author

Prabhakar Sharma
Cybersecurity Expert & AI Engineer

- 🔗 [LinkedIn](https://www.linkedin.com/in/prabhakar-sharmaps/)
- 🐙 [GitHub](https://github.com/prabhakarsharma0)
- 📝 [HackLogs](https://hacklogs.pages.dev)

---

## 📄 License

This project is open-sourced under the MIT License. You are free to use, modify, and distribute it, provided you retain the original author's credit.

Built with passion for the security community. Happy Hunting! 🎯

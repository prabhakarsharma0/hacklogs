export async function onRequest(context) {
  const { request } = context;

  const OWNER = "prabhakarsharma0";
  const REPO = "hacklogs";
  const BRANCH = "main";
  const WRITEUPS_PATH = "content/writeups";

  try {
    const apiUrl = `https://api.github.com/repos/${OWNER}/${REPO}/contents/${WRITEUPS_PATH}?ref=${BRANCH}`;
    
    const response = await fetch(apiUrl, {
      headers: {
        "Accept": "application/vnd.github+json",
        "User-Agent": "HackLogs-Sitemap"
      }
    });

    if (!response.ok) {
      throw new Error(`GitHub API error: ${response.status}`);
    }

    const files = await response.json();
    
    const mdFiles = Array.isArray(files)
      ? files.filter(f => f.type === "file" && f.name.toLowerCase().endsWith(".md"))
      : [];

    const urls = [
      {
        loc: "https://hacklogs.pages.dev/",
        changefreq: "weekly",
        priority: "1.0",
        lastmod: new Date().toISOString().split("T")[0]
      }
    ];

    mdFiles.forEach(file => {
      const encodedFileName = encodeURIComponent(file.name);
      urls.push({
        loc: `https://hacklogs.pages.dev/post.html?file=${encodedFileName}`,
        changefreq: "monthly",
        priority: "0.8",
        lastmod: new Date().toISOString().split("T")[0]
      });
    });

    // Sort alphabetically for consistent output
    urls.sort((a, b) => a.loc.localeCompare(b.loc));

    let xml = `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n`;

    urls.forEach(url => {
      xml += `  <url>\n`;
      xml += `    <loc>${url.loc}</loc>\n`;
      xml += `    <changefreq>${url.changefreq}</changefreq>\n`;
      xml += `    <priority>${url.priority}</priority>\n`;
      xml += `    <lastmod>${url.lastmod}</lastmod>\n`;
      xml += `  </url>\n`;
    });

    xml += `</urlset>`;

    return new Response(xml, {
      headers: {
        "Content-Type": "application/xml",
        "Cache-Control": "public, max-age=3600"
      }
    });

  } catch (error) {
    console.error("Sitemap generation failed:", error);

    const fallback = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url>
    <loc>https://hacklogs.pages.dev/</loc>
    <changefreq>weekly</changefreq>
    <priority>1.0</priority>
    <lastmod>${new Date().toISOString().split("T")[0]}</lastmod>
  </url>
</urlset>`;

    return new Response(fallback, {
      headers: {
        "Content-Type": "application/xml"
      }
    });
  }
}

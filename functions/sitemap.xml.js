export async function onRequest(context) {
  const OWNER = "prabhakarsharma0";
  const REPO = "hacklogs";
  const BRANCH = "main";
  const WRITEUPS_PATH = "content/writeups";

  try {
    const apiUrl = `https://api.github.com/repos/${OWNER}/${REPO}/contents/${WRITEUPS_PATH}?ref=${BRANCH}`;

    const response = await fetch(apiUrl, {
      headers: {
        "Accept": "application/vnd.github+json",
        "User-Agent": "HackLogs-Sitemap-Generator"
      }
    });

    if (!response.ok) {
      throw new Error(`GitHub API error: ${response.status}`);
    }

    const files = await response.json();

    const mdFiles = Array.isArray(files)
      ? files.filter(f => f.type === "file" && f.name.toLowerCase().endsWith(".md"))
      : [];

    // Start building XML
    let xml = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url>
    <loc>https://hacklogs.pages.dev/</loc>
    <lastmod>${new Date().toISOString().split("T")[0]}</lastmod>
    <changefreq>weekly</changefreq>
    <priority>1.0</priority>
  </url>
`;

    // Add each writeup (correct tag order)
    for (const file of mdFiles) {
      const lastmod = file.updated_at
        ? file.updated_at.split("T")[0]
        : new Date().toISOString().split("T")[0];

      xml += `  <url>
    <loc>https://hacklogs.pages.dev/post.html?file=${encodeURIComponent(file.name)}</loc>
    <lastmod>${lastmod}</lastmod>
    <changefreq>monthly</changefreq>
    <priority>0.8</priority>
  </url>
`;
    }

    xml += `</urlset>`;

    return new Response(xml, {
      status: 200,
      headers: {
        "Content-Type": "application/xml; charset=utf-8",
        "Cache-Control": "public, max-age=1800"
      }
    });

  } catch (error) {
    console.error("Sitemap error:", error);

    // Minimal valid fallback
    const fallback = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url>
    <loc>https://hacklogs.pages.dev/</loc>
    <changefreq>weekly</changefreq>
    <priority>1.0</priority>
  </url>
</urlset>`;

    return new Response(fallback, {
      status: 200,
      headers: {
        "Content-Type": "application/xml; charset=utf-8"
      }
    });
  }
}

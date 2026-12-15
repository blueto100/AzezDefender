export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";

    // Proxy install.ps1 with clean text/plain so `irm https://defender.azezify.com/install.ps1 | iex` works seamlessly
    if (path === "/install.ps1") {
      const upstream = await fetch(
        "https://github.com/blueto100/AzezDefender/releases/latest/download/install.ps1",
        { redirect: "follow" }
      );
      return new Response(upstream.body, {
        status: upstream.status,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Cache-Control": "public, max-age=300",
        },
      });
    }

    if (path === "/download") {
      return Response.redirect(
        "https://github.com/blueto100/AzezDefender/releases/latest/download/AzezDefender-x86_64-pc-windows-msvc.zip",
        302
      );
    }

    if (path === "/sha256") {
      return Response.redirect(
        "https://github.com/blueto100/AzezDefender/releases/latest/download/SHA256SUMS.txt",
        302
      );
    }

    if (path === "/github") {
      return Response.redirect("https://github.com/blueto100/AzezDefender", 302);
    }

    // Serve dedicated AzezCloner page on clone.azezify.com
    if (url.hostname === "clone.azezify.com" && path === "/") {
      const cloneUrl = new URL("/clone.html", url.origin);
      return env.ASSETS.fetch(new Request(cloneUrl, request));
    }

    // Serve static assets (`website/public/index.html`, `clone.html`, etc.)
    return env.ASSETS.fetch(request);
  },
};

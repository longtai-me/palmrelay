/* PalmRelay Official Site & Docs — Progressive Enhancement (zero dependencies) */
(() => {
  // 1. Responsive navbar: switch between popover menu and inline links by measuring fit
  const header = document.querySelector(".site-header");
  const inner = header?.querySelector(".header-inner");
  const menu = document.getElementById("site-menu");

  if (header && inner && menu) {
    let lastHeaderWidth = 0;

    const updateNavLayout = () => {
      const currentWidth = header.clientWidth;
      const isCurrentlyWide = header.classList.contains("is-wide");
      if (!isCurrentlyWide && currentWidth <= lastHeaderWidth && lastHeaderWidth > 0) {
        return;
      }
      lastHeaderWidth = currentWidth;

      let wasOpen = false;
      if (menu.hasAttribute("popover")) {
        try {
          wasOpen = menu.matches(":popover-open");
        } catch {
          // No Popover API: the selector is unknown there and matches() throws
        }
      }
      header.classList.add("is-measuring", "is-wide");
      menu.removeAttribute("popover");

      const fits = inner.scrollWidth <= inner.clientWidth + 1;
      if (!fits) {
        header.classList.remove("is-wide");
        menu.setAttribute("popover", "auto");
        if (wasOpen && typeof menu.showPopover === "function") {
          try {
            menu.showPopover();
          } catch {
            // Ignore if browser rejects programmatic reopen
          }
        }
      }

      requestAnimationFrame(() => header.classList.remove("is-measuring"));
    };

    if ("ResizeObserver" in window) {
      // Its first report comes after the browser's own first layout, so the width is read without laying the page
      // out early (calling this at once read it before that layout and forced one). Trying the wide bar still lays
      // the bar out, as before.
      const ro = new ResizeObserver(updateNavLayout);
      ro.observe(header);
      ro.observe(menu);
    } else {
      window.addEventListener("resize", updateNavLayout);
      updateNavLayout();
    }

    // Close mobile popover when clicking a same-page hash link (e.g. "#features" or "/en#features")
    menu.addEventListener("click", (ev) => {
      const link = ev.target.closest("a[href*='#']");
      if (link && menu.hasAttribute("popover") && typeof menu.hidePopover === "function") {
        const dest = new URL(link.href, window.location.href);
        if (dest.origin === window.location.origin && dest.pathname === window.location.pathname) {
          try {
            menu.hidePopover();
          } catch {
            // Ignore
          }
        }
      }
    });

    // Progressive scroll-direction hide/show for header (covers browsers without @container scroll-state(scrolled: ...))
    {
      // The position is first read in a scroll event, not at load, where reading it forced an early layout.
      let lastY = null;
      window.addEventListener(
        "scroll",
        () => {
          const maxY = Math.max(0, document.documentElement.scrollHeight - window.innerHeight);
          const y = Math.max(0, Math.min(window.scrollY, maxY));
          if (lastY === null) {
            lastY = y;
            return;
          }
          if (y === lastY) return;
          header.classList.toggle("is-hidden", y > lastY && y > header.offsetHeight);
          lastY = y;
        },
        { passive: true },
      );
    }
  }

  // 2. Copy-to-clipboard buttons for code blocks with polite live-region announcement
  const announcer = document.getElementById("live-announcer");
  const en = document.documentElement.lang.startsWith("en");
  document.addEventListener("click", async (ev) => {
    const btn = ev.target.closest(".copy-btn");
    if (!btn) return;
    const pre = btn.closest(".code-wrap")?.querySelector("pre");
    const text = pre?.textContent?.trim();
    if (!text) return;

    if (!btn.dataset.origLabel) btn.dataset.origLabel = btn.textContent;
    if (btn._copyTimer) clearTimeout(btn._copyTimer);
    try {
      await navigator.clipboard.writeText(text);
      btn.textContent = en ? "Copied" : "已複製";
      if (announcer) {
        announcer.textContent = "";
        requestAnimationFrame(() => {
          announcer.textContent = en ? "Copied to the clipboard" : "程式碼已複製到剪貼簿";
        });
      }
      btn._copyTimer = setTimeout(() => {
        btn.textContent = btn.dataset.origLabel;
      }, 1800);
    } catch {
      btn.textContent = en ? "Copy manually" : "請手動複製";
      btn._copyTimer = setTimeout(() => {
        btn.textContent = btn.dataset.origLabel;
      }, 2400);
    }
  });

  // 3. Paid plans: the official relay says when they can be bought; otherwise keep "coming soon".
  if (document.querySelector("[data-paid-closed]")) {
    fetch("/api/app/version", { headers: { accept: "application/json" } })
      .then((r) => (r.ok ? r.json() : null))
      .then((v) => {
        if (!v || v.paid_plans_open !== true) return;
        document.querySelectorAll("[data-paid-closed]").forEach((el) => el.remove());
        document.querySelectorAll("[data-paid-open]").forEach((el) => el.removeAttribute("hidden"));
      })
      .catch(() => {});
  }
})();

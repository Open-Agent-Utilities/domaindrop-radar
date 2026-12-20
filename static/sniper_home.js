(function () {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const el = (tag, cls, text) => {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  };
  const clear = (node) => { while (node && node.firstChild) node.removeChild(node.firstChild); };

  let lastDossier = null;
  let activeOutTab = "authority";

  const MCP_SNIPPETS = {
    claude_code: "claude mcp add --transport http dropradar https://consensus-protocol-v4.org/mcp",
    cursor: JSON.stringify({
      mcpServers: {
        dropradar: { url: "https://consensus-protocol-v4.org/mcp" }
      }
    }, null, 2),
    claude_desktop: JSON.stringify({
      mcpServers: {
        dropradar: {
          command: "npx",
          args: ["-y", "mcp-remote", "https://consensus-protocol-v4.org/mcp"]
        }
      }
    }, null, 2),
    curl: [
      "curl -sS -X POST https://consensus-protocol-v4.org/mcp \\",
      "  -H 'Content-Type: application/json' \\",
      "  -H 'Accept: application/json, text/event-stream' \\",
      "  -d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"drop_evaluate_domain\",\"arguments\":{\"domain\":\"stripe.com\"}}}'"
    ].join("\n")
  };

  function setStatus(msg, isErr) {
    const box = $("sniper-status");
    if (!box) return;
    box.textContent = msg || "";
    box.className = isErr ? "status-msg err" : "status-msg";
  }

  function gradeTone(grade, verdict) {
    if (verdict === "REJECT_SPAM" || verdict === "REJECT_BRAND_COLLISION" || grade === "F" || grade === "D") return "bad";
    if (grade === "A" || verdict === "STRONG_CANDIDATE") return "good";
    return "warn";
  }

  function renderOutTabs() {
    document.querySelectorAll(".out-tab-btn").forEach((btn) => {
      const on = btn.dataset.tab === activeOutTab;
      btn.classList.toggle("active", on);
      btn.setAttribute("aria-selected", on ? "true" : "false");
    });
    const body = $("out-tab-panel");
    if (!body || !lastDossier) return;
    clear(body);

    const d = lastDossier;
    if (activeOutTab === "authority") {
      const grid = el("div", "kv-grid");
      const auth = d.authority || {};
      const wb = d.wayback_url_slug_screen || {};
      const av = d.availability || {};
      const items = [
        ["Tranco Top-1M Rank", auth.tranco_rank ? "#" + Number(auth.tranco_rank).toLocaleString() : "Unranked in Top 1M"],
        ["Wikipedia Citations (nofollow)", (auth.wikipedia_citation_count || 0) + ((auth.wikipedia && auth.wikipedia.at_least) ? "+" : "") + " article(s)"],
        ["Wayback URL Slug Screen", (wb.spam_flags && wb.spam_flags.length) ? "FLAGGED: " + wb.spam_flags.join(", ") : (wb.sampled_snapshots ? wb.sampled_snapshots + " clean URLs (since " + (wb.first_seen_year || "n/a") + ")" : wb.status || "n/a")],
        ["RDAP / DNS Lifecycle", av.status || "unknown"],
        ["Heuristic Liquidity Tier", d.liquidity_tier || "n/a"],
        ["Evidence Gaps", (d.evidence_gaps && d.evidence_gaps.length) ? d.evidence_gaps.join(", ") : "None"]
      ];
      items.forEach(([k, v]) => {
        const card = el("div", "kv-card");
        card.appendChild(el("div", "kv-k", k));
        card.appendChild(el("div", "kv-v", v));
        grid.appendChild(card);
      });
      body.appendChild(grid);

      const wikiArts = (auth.wikipedia && auth.wikipedia.articles) || [];
      if (wikiArts.length) {
        const sub = el("div", "sub-block");
        sub.appendChild(el("h4", "", "Sample Wikipedia Editorial References (rel=nofollow)"));
        const ul = el("ul", "clean-list");
        wikiArts.forEach((a) => {
          const li = el("li", "");
          li.appendChild(el("strong", "", a.title || "Article"));
          if (a.url) li.appendChild(el("span", "muted-inline", " (" + a.url + ")"));
          ul.appendChild(li);
        });
        sub.appendChild(ul);
        body.appendChild(sub);
      }
    } else if (activeOutTab === "wayback") {
      const wb = d.wayback_url_slug_screen || {};
      const av = d.availability || {};
      const grid = el("div", "kv-grid");
      [
        ["Screening Method", wb.method || "url_slug_anti_spam_screen"],
        ["Sampled URLs", String(wb.sampled_snapshots || 0)],
        ["Archive Span", wb.first_seen_year ? (wb.first_seen_year + " to " + (wb.last_seen_year || wb.first_seen_year)) : "No snapshots"],
        ["3xx Redirect Ratio", String(wb.redirect_ratio ?? 0)],
        ["Spam Slug Flags", (wb.spam_flags && wb.spam_flags.length) ? wb.spam_flags.join(", ") : "None detected"],
        ["RDAP HTTP / DNS", "RDAP " + (av.rdap_http_status ?? "n/a") + " | DNS resolves: " + (av.dns_resolves ? "Yes" : "No")],
        ["EPP Statuses", (av.epp_statuses && av.epp_statuses.length) ? av.epp_statuses.join(", ") : "None"],
        ["Expiration (UTC)", av.expiration_utc || "Not reported"]
      ].forEach(([k, v]) => {
        const card = el("div", "kv-card");
        card.appendChild(el("div", "kv-k", k));
        card.appendChild(el("div", "kv-v", v));
        grid.appendChild(card);
      });
      body.appendChild(grid);
      if (wb.flagged_url_samples && wb.flagged_url_samples.length) {
        const box = el("div", "alert-box bad");
        box.appendChild(el("strong", "", "Flagged archive URL slugs: "));
        box.appendChild(document.createTextNode(wb.flagged_url_samples.join(" | ")));
        body.appendChild(box);
      }
      if (wb.limitation) body.appendChild(el("p", "fine-note", wb.limitation));
      if (av.note) body.appendChild(el("p", "fine-note", av.note));
    } else if (activeOutTab === "brand") {
      const b = d.brandability || {};
      const tm = b.trademark_prescreen || {};
      const grid = el("div", "kv-grid");
      [
        ["Second-Level Label", b.sld || "n/a"],
        ["TLD", "." + (b.tld || d.tld || "")],
        ["Character Length", String(b.length ?? "n/a")],
        ["Pronounceable Heuristic", b.pronounceable ? "Yes" : "No"],
        ["Hyphens / Digits", (b.has_hyphen ? "Has hyphen" : "No hyphen") + " | " + (b.has_digit ? "Has digits" : "Alpha only")],
        ["Brandability Points", (b.brand_points ?? 0) + " / 45"],
        ["Trademark Pre-Screen", tm.collision_risk || "NONE_DETECTED_IN_SEED_LIST"],
        ["Matched Seed Terms", (tm.matched_seed_terms && tm.matched_seed_terms.length) ? tm.matched_seed_terms.join(", ") : "None"]
      ].forEach(([k, v]) => {
        const card = el("div", "kv-card");
        card.appendChild(el("div", "kv-k", k));
        card.appendChild(el("div", "kv-v", v));
        grid.appendChild(card);
      });
      body.appendChild(grid);
      if (tm.legal_notice) body.appendChild(el("p", "fine-note", tm.legal_notice));
    } else if (activeOutTab === "receipt") {
      const rcpt = d.signed_receipt || {};
      const meta = el("p", "rcpt-meta");
      meta.textContent = "Receipt ID: " + ((rcpt.payload && rcpt.payload.receipt_id) || "n/a") +
        " | Mode: " + ((rcpt.payload && rcpt.payload.mode) || "preview") +
        " | Key ID: " + (rcpt.kid || "n/a") +
        " | Issued: " + ((rcpt.payload && rcpt.payload.issued_at_utc) || "");
      body.appendChild(meta);

      const bar = el("div", "rcpt-actions");
      const vBtn = el("button", "btn-secondary", "Verify Signature Live");
      vBtn.type = "button";
      const dlBtn = el("button", "btn-secondary", "Download Dossier JSON");
      dlBtn.type = "button";
      const vRes = el("span", "verify-badge", "");
      vBtn.addEventListener("click", async () => {
        vRes.textContent = "Verifying...";
        vRes.className = "verify-badge";
        try {
          const resp = await fetch("/v1/receipts/verify", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ signed_receipt: rcpt })
          });
          const j = await resp.json();
          const out = j.data || j;
          if (out.valid && out.issuer_key_pinned) {
            vRes.textContent = "Signature Verified (Ed25519 Issuer Key Pinned)";
            vRes.className = "verify-badge ok";
          } else {
            vRes.textContent = "Verification failed: " + (out.reason || "invalid");
            vRes.className = "verify-badge bad";
          }
        } catch (err) {
          vRes.textContent = "Verification error";
          vRes.className = "verify-badge bad";
        }
      });
      dlBtn.addEventListener("click", () => {
        const blob = new Blob([JSON.stringify(d, null, 2)], { type: "application/json" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "dropradar-" + (d.domain || "dossier").replace(/[^a-z0-9.-]/gi, "_") + ".json";
        a.click();
        URL.revokeObjectURL(url);
      });
      bar.appendChild(vBtn);
      bar.appendChild(dlBtn);
      bar.appendChild(vRes);
      body.appendChild(bar);

      const pre = el("pre", "json-pre", JSON.stringify(rcpt, null, 2));
      body.appendChild(pre);
    }
  }

  function renderDossier(d) {
    lastDossier = d;
    const panel = $("sniper-result");
    if (!panel) return;
    panel.hidden = false;

    const banner = $("verdict-banner");
    clear(banner);
    const tone = gradeTone(d.grade, d.verdict);
    banner.className = "verdict-banner " + tone;

    const gBox = el("div", "grade-box", d.grade || "?");
    const info = el("div", "verdict-info");
    const prefix = d.synthetic_demo ? "[SYNTHETIC DEMO] " : "";
    info.appendChild(el("div", "verdict-title", prefix + d.domain + " (" + d.verdict + " | " + d.clean_authority_score + "/100)"));
    info.appendChild(el("div", "verdict-sub", d.liquidity_tier + " | Availability: " + ((d.availability && d.availability.status) || "unknown")));
    info.appendChild(el("div", "verdict-disc", d.disclaimer || ""));
    banner.appendChild(gBox);
    banner.appendChild(info);

    const list = $("reasons-list");
    clear(list);
    (d.reasons || []).forEach((r) => {
      list.appendChild(el("div", "reason-row", r));
    });

    renderOutTabs();
  }

  async function runEvaluate(domain, isDemo) {
    setStatus(isDemo ? "Loading synthetic Wayback spam-hijack demo..." : "Checking Tranco 1M, Wikipedia citations, Wayback slugs, and RDAP...", false);
    const btn = $("sniper-submit");
    if (btn) btn.disabled = true;
    try {
      const resp = await fetch("/api/public/sniper-evaluate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(isDemo ? { demo: true } : { domain: domain })
      });
      const j = await resp.json();
      if (!resp.ok) {
        const msg = (j.detail && (j.detail.message || j.detail.error)) || j.detail || "Evaluation failed";
        setStatus(String(msg), true);
        return;
      }
      renderDossier(j.data || j);
      setStatus("Evaluation ready.", false);
    } catch (err) {
      setStatus("Network error while evaluating domain.", true);
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function loadShortlist(tld) {
    const tbody = $("shortlist-tbody");
    const meta = $("shortlist-meta");
    if (!tbody) return;
    clear(tbody);
    const trLoad = el("tr");
    const tdLoad = el("td", "", "Loading live registry shortlist...");
    tdLoad.colSpan = 6;
    trLoad.appendChild(tdLoad);
    tbody.appendChild(trLoad);

    const qs = new URLSearchParams({ limit: "10", max_length: "8", min_score: "35" });
    if (tld && tld !== "all") qs.set("tld", tld);
    try {
      const resp = await fetch("/api/public/sniper-shortlist?" + qs.toString());
      const j = await resp.json();
      const d = j.data || j;
      if (meta) {
        const p = d.pool_counts || {};
        const trRows = (d.tranco_index && d.tranco_index.rows) ? Number(d.tranco_index.rows).toLocaleString() : "1,000,000";
        const cz = (d.czds && d.czds.status) || "awaiting_credentials_file";
        meta.textContent = "Live pool: " + Number(p.fr || 0).toLocaleString() + " Afnic .fr + " +
          Number(p.cl || 0).toLocaleString() + " NIC .cl + " + Number(p.ee || 0).toLocaleString() +
          " .ee | Tranco index: " + trRows + " domains | Tranco matches in current pool: " + (d.tranco_matches_in_pool || 0) +
          " | ICANN CZDS gTLD worker: " + cz + ".";
      }
      clear(tbody);
      const rows = d.shortlist || [];
      if (!rows.length) {
        const trE = el("tr");
        const tdE = el("td", "", "No candidates matched this filter.");
        tdE.colSpan = 6;
        trE.appendChild(tdE);
        tbody.appendChild(trE);
        return;
      }
      rows.forEach((item) => {
        const tr = el("tr");
        const th = el("th", "", item.domain);
        th.scope = "row";
        tr.appendChild(th);
        tr.appendChild(el("td", "", "." + item.tld));
        tr.appendChild(el("td", "", String(item.shortlist_score) + "/100"));
        tr.appendChild(el("td", "", item.tranco_rank ? "#" + Number(item.tranco_rank).toLocaleString() : "Brandable (" + item.length + " ch)"));
        tr.appendChild(el("td", "", item.source + " (" + item.observed_day + ")"));
        const tdAct = el("td");
        const b = el("button", "mini-btn", "Inspect Live");
        b.type = "button";
        b.addEventListener("click", () => {
          const inp = $("sniper-domain");
          if (inp) inp.value = item.domain;
          const sec = $("sniper");
          if (sec) sec.scrollIntoView({ behavior: "smooth", block: "start" });
          runEvaluate(item.domain, false);
        });
        tdAct.appendChild(b);
        tr.appendChild(tdAct);
        tbody.appendChild(tr);
      });
    } catch (err) {
      clear(tbody);
      const trErr = el("tr");
      const tdErr = el("td", "", "Unable to load live shortlist right now.");
      tdErr.colSpan = 6;
      trErr.appendChild(tdErr);
      tbody.appendChild(trErr);
    }
  }

  function initMcpTabs() {
    const pre = $("mcp-code");
    const copyBtn = $("mcp-copy");
    let cur = "claude_code";
    const render = () => {
      if (pre) pre.textContent = MCP_SNIPPETS[cur] || "";
      document.querySelectorAll(".mcp-tab-btn").forEach((b) => {
        b.classList.toggle("active", b.dataset.mcp === cur);
      });
    };
    document.querySelectorAll(".mcp-tab-btn").forEach((b) => {
      b.addEventListener("click", () => {
        cur = b.dataset.mcp;
        render();
      });
    });
    if (copyBtn) {
      copyBtn.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(MCP_SNIPPETS[cur] || "");
          copyBtn.textContent = "Copied";
          setTimeout(() => { copyBtn.textContent = "Copy snippet"; }, 1600);
        } catch (e) {
          copyBtn.textContent = "Copy manually";
        }
      });
    }
    render();
  }

  document.addEventListener("DOMContentLoaded", () => {
    const form = $("sniper-form");
    if (form) {
      form.addEventListener("submit", (e) => {
        e.preventDefault();
        const dom = ($("sniper-domain").value || "").trim();
        if (!dom) { setStatus("Enter a domain name such as stripe.com.", true); return; }
        runEvaluate(dom, false);
      });
    }

    const pLive = $("preset-live");
    if (pLive) {
      pLive.addEventListener("click", () => {
        $("sniper-domain").value = "stripe.com";
        activeOutTab = "authority";
        runEvaluate("stripe.com", false);
      });
    }

    const pSpam = $("preset-spam");
    if (pSpam) {
      pSpam.addEventListener("click", () => {
        $("sniper-domain").value = "legacy-fintech-demo.example";
        activeOutTab = "wayback";
        runEvaluate("", true);
      });
    }

    document.querySelectorAll(".out-tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        activeOutTab = btn.dataset.tab;
        renderOutTabs();
      });
    });

    document.querySelectorAll(".tld-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll(".tld-btn").forEach((x) => x.classList.remove("active"));
        btn.classList.add("active");
        loadShortlist(btn.dataset.tld);
      });
    });

    initMcpTabs();
    loadShortlist("all");

    const params = new URLSearchParams(window.location.search);
    const qDom = params.get("domain");
    if (qDom) {
      $("sniper-domain").value = qDom;
      runEvaluate(qDom, false);
    }
  });
})();

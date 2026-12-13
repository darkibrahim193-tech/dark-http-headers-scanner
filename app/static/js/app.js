/* DARK HTTP SECURITY HEADERS SCANNER v4.0.4 — DARK IBRAHIM
   Safe DOM rendering: every server-supplied value is inserted with
   textContent, never innerHTML. Progress is indeterminate and
   truthful — no invented percentages. */
(function () {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const form = $("scanForm"), input = $("urlInput"), btn = $("scanBtn");
  const progress = $("progress"), progressMsg = $("progressMsg");
  const errorBox = $("error"), results = $("results");
  const downloadError = $("downloadError");
  const REQUEST_TIMEOUT_MS = 35000;
  let scanning = false;
  let lastResult = null;

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }
  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }
  function showError(text) {
    errorBox.textContent = "⚠ " + text;
    errorBox.classList.remove("hidden");
  }
  function hideError() {
    errorBox.classList.add("hidden");
    errorBox.textContent = "";
  }
  function badge(status) {
    const map = { good: "GOOD", warning: "WEAK", missing: "MISSING",
                  bad: "BAD", "n/a": "N/A" };
    const cls = status === "n/a" ? "na" : status;
    return el("span", "badge " + cls,
              map[status] || String(status || "unknown").toUpperCase());
  }
  function meta(id, value) {
    $(id).textContent = value === undefined || value === null || value === ""
      ? "Not available" : String(value);
  }

  function renderTls(r) {
    const panel = $("tlsPanel");
    clear(panel);
    const tls = r.tls;
    if (!tls || typeof tls !== "object") {
      panel.appendChild(el("p", "muted",
        "TLS analysis is not available in this scan result."));
      return;
    }
    if (tls.disabled) {
      panel.appendChild(el("p", "muted",
        "TLS detail collection was disabled by configuration. " +
        "Certificate verification was still enforced."));
      return;
    }
    const grid = el("div", "tls-grid");
    function item(label, value) {
      const box = el("div");
      box.appendChild(el("div", "k", label));
      box.appendChild(el("div", "v",
        value === undefined || value === null || value === ""
          ? "Not available" : value));
      grid.appendChild(box);
    }
    item("HTTPS (final page)", tls.available ? "Yes" : "No");
    item("Negotiated TLS version", tls.negotiated_version);
    item("Cipher suite",
         tls.cipher_suite ? tls.cipher_suite.name : null);
    const cert = tls.certificate;
    if (cert) {
      item("Certificate subject", cert.subject);
      item("Certificate issuer", cert.issuer);
      item("Subject Alternative Names",
           (cert.san || []).join(", ") || null);
      item("Valid from", cert.not_before);
      item("Valid until", cert.not_after);
      item("Days remaining", cert.days_remaining);
      item("Hostname match", cert.hostname_match ? "Yes" : "No");
      item("Chain verified", cert.chain_verified ? "Yes" : "No");
      item("Signature algorithm", cert.signature_algorithm);
      item("Public key",
           [cert.public_key_type, cert.public_key_size,
            cert.public_key_curve].filter(Boolean).join(" ") || null);
    } else {
      item("Certificate", tls.available
        ? "Not available" : "No TLS connection on the final page");
    }
    panel.appendChild(grid);
    (tls.findings || []).forEach((f) => {
      panel.appendChild(findingBlock(f, f.description, f.remediation));
    });
    panel.appendChild(el("p", "muted small",
      "Certificate revocation (OCSP/CRL) was not checked. A valid " +
      "certificate alone does not prove a website is fully secure."));
  }

  function findingBlock(f, details, fix) {
    const severity = String(f.severity || "info").toLowerCase();
    const block = el("details", "finding " + severity);
    const summary = el("summary");
    summary.appendChild(el("span", "sev", severity + " severity"));
    summary.appendChild(document.createTextNode(
      String(f.title || "Finding")));
    block.appendChild(summary);
    if (details) block.appendChild(el("p", null, details));
    if (fix) {
      const p = el("p");
      p.appendChild(el("strong", null, "Fix: "));
      p.appendChild(document.createTextNode(String(fix)));
      block.appendChild(p);
    }
    return block;
  }

  function render(r) {
    lastResult = r;
    meta("metaTarget", r.target_url);
    meta("metaFinal", r.final_url);
    meta("metaStatus", r.status_code);
    meta("metaHttps", r.is_https ? "Yes (HTTPS)" : "No (HTTP)");
    meta("metaRedirects", r.redirect_count);
    meta("metaServer", r.server || "Not disclosed");
    meta("metaTime", r.scan_time
      ? new Date(r.scan_time).toLocaleString() : null);
    meta("metaElapsed",
         r.elapsed_ms !== undefined ? r.elapsed_ms + " ms" : null);

    const ring = $("scoreRing");
    $("scoreNum").textContent =
      r.score !== undefined ? r.score + "/100" : "—";
    $("scoreGrade").textContent = r.grade ? "Grade " + r.grade : "—";
    ring.setAttribute("aria-label",
      "Security score " + r.score + " out of 100, grade " + r.grade +
      " (" + (r.grade_label || "") + ")");
    ring.style.borderColor = r.score >= 80 ? "var(--green)"
      : r.score >= 50 ? "var(--yellow)" : "var(--red)";
    $("scoreGrade").style.color = ring.style.borderColor;
    meta("scoreLabel", r.grade_label);
    const present = (r.present_headers || []).length;
    const missing = (r.missing_headers || []).length;
    const weak = (r.misconfigured_headers || []).length;
    $("scoreSummary").textContent =
      present + " of 9 headers present · " + missing + " missing · " +
      weak + " weak/misconfigured";
    const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    (r.findings || []).concat((r.tls && r.tls.findings) || [])
      .forEach((f) => {
        const sev = String(f.severity || "info").toLowerCase();
        if (sev in counts) counts[sev] += 1;
      });
    $("riskSummary").textContent = "Risk summary — " +
      Object.keys(counts).map((k) => k + ": " + counts[k]).join(" · ");

    const dedList = $("dedList");
    clear(dedList);
    if (!(r.deductions || []).length) {
      dedList.appendChild(el("li", null,
        "No deductions — excellent header configuration."));
    }
    (r.deductions || []).forEach((d) => {
      const li = el("li");
      li.appendChild(el("strong", null,
        "-" + d.points_lost + " pts — " + d.header));
      li.appendChild(document.createTextNode(": " + (d.reason || "")));
      dedList.appendChild(li);
    });

    const rows = $("headerRows");
    clear(rows);
    Object.entries(r.headers || {}).forEach(([name, h]) => {
      const tr = el("tr");
      const nameCell = el("td");
      nameCell.appendChild(el("strong", null, name));
      tr.appendChild(nameCell);
      const statusCell = el("td");
      statusCell.appendChild(badge(h.status));
      tr.appendChild(statusCell);
      tr.appendChild(el("td", null, h.risk || "—"));
      const valueCell = el("td");
      valueCell.appendChild(el("code", null, h.value || "(not present)"));
      tr.appendChild(valueCell);
      const explainCell = el("td");
      explainCell.appendChild(el("div", null,
        (h.issues || []).join("; ") || "Configured correctly."));
      if (h.recommendation) {
        explainCell.appendChild(el("div", "muted", h.recommendation));
      }
      tr.appendChild(explainCell);
      rows.appendChild(tr);
    });

    renderTls(r);

    const redirectList = $("redirectList");
    clear(redirectList);
    if (!(r.redirects || []).length) {
      redirectList.appendChild(el("li", null, "No redirects observed."));
    }
    (r.redirects || []).forEach((hop) => {
      redirectList.appendChild(el("li", null,
        hop.status + ": " + hop.from + " → " + hop.to +
        (hop.https_downgrade ? " (HTTPS downgrade)" : "")));
    });

    const findingList = $("findingList");
    clear(findingList);
    if (!(r.findings || []).length) {
      findingList.appendChild(el("p", "muted",
        "No findings — all checked headers look good."));
    }
    const order = ["critical", "high", "medium", "low", "info"];
    order.forEach((severity) => {
      (r.findings || [])
        .filter((f) => String(f.severity || "info").toLowerCase()
                        === severity)
        .forEach((f) => findingList.appendChild(
          findingBlock(f, f.details, f.recommendation)));
    });

    const warnings = r.warnings || [];
    $("warningsBlock").classList.toggle("hidden", !warnings.length);
    const warningList = $("warningList");
    clear(warningList);
    warnings.forEach((w) => warningList.appendChild(el("li", null, w)));

    results.classList.remove("hidden");
    results.scrollIntoView({ behavior: "smooth" });
  }

  async function download(fmt) {
    if (!lastResult) return;
    downloadError.classList.add("hidden");
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(),
                               REQUEST_TIMEOUT_MS);
      let res;
      try {
        res = await fetch("/report/" + fmt, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ result: lastResult }),
          signal: controller.signal,
        });
      } finally {
        clearTimeout(timer);
      }
      if (!res.ok) {
        let message = "Report generation failed.";
        try {
          const data = await res.json();
          if (data && data.error) message = data.error;
        } catch (e) { /* keep default message */ }
        throw new Error(message);
      }
      const blob = await res.blob();
      const disposition = res.headers.get("Content-Disposition") || "";
      const match = disposition.match(/filename="?([^";]+)"?/);
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = match ? match[1] : "headers-report." + fmt;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    } catch (err) {
      downloadError.textContent = "⚠ " + (err.name === "AbortError"
        ? "Report download timed out. Please try again."
        : err.message || "Report download failed.");
      downloadError.classList.remove("hidden");
    }
  }
  [["dlHtml", "html"], ["dlJson", "json"], ["dlTxt", "txt"],
   ["dlPdf", "pdf"]].forEach(([id, fmt]) => {
    $(id).addEventListener("click", () => download(fmt));
  });

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (scanning) return;  // prevent duplicate submissions
    const url = input.value.trim();
    if (!url) {
      showError("Please enter a website URL first.");
      input.focus();
      return;
    }
    hideError();
    scanning = true;
    btn.disabled = true;
    btn.textContent = "Scanning…";
    progress.classList.remove("hidden");
    progressMsg.textContent =
      "Scanning " + url + " — waiting for the server response.";
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(),
                             REQUEST_TIMEOUT_MS);
    try {
      const res = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url }),
        signal: controller.signal,
      });
      let data = null;
      try {
        data = await res.json();
      } catch (parseError) {
        throw new Error(
          "The server returned an unreadable response. " +
          "Please try again.");
      }
      if (!res.ok) {
        throw new Error((data && data.error) ||
                        "Scan failed. Please try again.");
      }
      progressMsg.textContent = "Scan complete — report ready below.";
      render(data);
    } catch (err) {
      showError(err.name === "AbortError"
        ? "The scan request timed out in your browser. The server " +
          "may still be working — please try again."
        : err.message || "Network error — could not reach the scanner.");
    } finally {
      clearTimeout(timer);
      scanning = false;
      btn.disabled = false;
      btn.textContent = "Scan Website";
      progress.classList.add("hidden");
    }
  });

  document.querySelectorAll("[data-example]").forEach((b) => {
    b.addEventListener("click", () => {
      input.value = b.dataset.example;
      input.focus();
    });
  });
})();

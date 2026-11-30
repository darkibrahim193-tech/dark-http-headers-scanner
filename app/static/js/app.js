/* DARK HTTP SECURITY HEADERS SCANNER v4.0.4 — DARK IBRAHIM */
(function () {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const form = $("scanForm"), input = $("urlInput"), btn = $("scanBtn");
  const progress = $("progress"), fill = $("progressFill"), msg = $("progressMsg");
  const errorBox = $("error"), results = $("results");
  let timer = null, lastUrl = "";

  const steps = [
    [15, "Validating URL & checking DNS (SSRF protection)..."],
    [35, "Connecting with TLS verification..."],
    [55, "Following redirects (max 5 hops)..."],
    [75, "Reading security headers..."],
    [90, "Analysing headers & calculating score..."],
  ];
  function startProgress() {
    progress.style.display = "block";
    let i = 0;
    fill.style.width = "8%";
    msg.textContent = "Starting scan...";
    timer = setInterval(() => {
      if (i < steps.length) { fill.style.width = steps[i][0] + "%"; msg.textContent = steps[i][1]; i++; }
    }, 450);
  }
  function stopProgress() { if (timer) clearInterval(timer); progress.style.display = "none"; }
  function showError(text) {
    errorBox.style.display = "block";
    errorBox.textContent = "⚠ " + text;
    results.classList.add("hidden");
  }
  function badge(status) {
    const map = { good: "GOOD", warning: "WEAK", missing: "MISSING", bad: "BAD" };
    return `<span class="badge ${status}">${map[status] || status.toUpperCase()}</span>`;
  }
  function esc(s) { return String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c])); }

  function render(r) {
    lastUrl = r.target_url;
    $("metaTarget").textContent = r.target_url;
    $("metaFinal").textContent = r.final_url;
    $("metaStatus").textContent = r.status_code;
    $("metaHttps").textContent = r.is_https ? "Yes (HTTPS)" : "No (HTTP)";
    $("metaTime").textContent = new Date(r.scan_time).toLocaleString();
    $("metaRedirects").textContent = r.redirect_count;
    $("metaServer").textContent = r.server || "Not disclosed";
    $("metaElapsed").textContent = r.elapsed_ms + " ms";
    const ring = $("scoreRing");
    ring.querySelector(".num").textContent = r.score + "/100";
    ring.querySelector(".grade").textContent = "Grade " + r.grade;
    ring.style.borderColor = r.score >= 90 ? "#00ff88" : r.score >= 70 ? "#ffcc00" : "#ff5555";
    $("scoreLabel").textContent = r.grade_label;
    $("scoreSummary").textContent =
      `${r.present_headers.length} of 9 headers present · ${r.missing_headers.length} missing · ${r.misconfigured_headers.length} weak/misconfigured`;
    $("dedList").innerHTML = r.deductions.length
      ? r.deductions.map(d => `<li><strong>-${d.points_lost} pts — ${esc(d.header)}</strong>: ${esc(d.reason)}</li>`).join("")
      : "<li>No deductions — excellent header configuration.</li>";

    $("headerRows").innerHTML = Object.entries(r.headers).map(([name, h]) => `
      <tr><td><strong>${esc(name)}</strong><br><span style="color:var(--muted);font-size:12px">${esc(h.issues.join("; ") || "Configured correctly.")}</span></td>
      <td>${badge(h.status)}</td>
      <td><code>${esc(h.value) || "(not present)"}</code></td>
      <td style="font-size:13px">${esc(h.recommendation)}</td></tr>`).join("");

    $("findingList").innerHTML = r.findings.length
      ? r.findings.map(f => `<div class="finding ${esc(f.severity)}">
          <span class="sev">${esc(f.severity)} severity</span><br>
          <strong>${esc(f.title)}</strong>
          <p>${esc(f.details)}</p>
          <p><strong>Fix:</strong> ${esc(f.recommendation)}</p></div>`).join("")
      : "<p>No findings — all checked headers look good.</p>";

    const enc = encodeURIComponent(r.target_url);
    $("dlHtml").href = `/report/html?url=${enc}`;
    $("dlJson").href = `/report/json?url=${enc}`;
    $("dlTxt").href = `/report/txt?url=${enc}`;
    $("dlPdf").href = `/report/pdf?url=${enc}`;
    results.classList.remove("hidden");
    results.scrollIntoView({ behavior: "smooth" });
  }

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const url = input.value.trim();
    if (!url) { showError("Please enter a website URL first."); return; }
    errorBox.style.display = "none";
    btn.disabled = true; btn.textContent = "Scanning...";
    startProgress();
    try {
      const res = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url }),
      });
      const data = await res.json();
      stopProgress();
      if (!res.ok) { showError(data.error || "Scan failed."); return; }
      render(data);
    } catch (err) {
      stopProgress();
      showError("Network error — could not reach the scanner. Please try again.");
    } finally {
      btn.disabled = false; btn.textContent = "Scan Website";
    }
  });

  document.querySelectorAll("[data-example]").forEach((b) => {
    b.addEventListener("click", () => { input.value = b.dataset.example; input.focus(); });
  });
})();

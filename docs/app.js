"use strict";

(() => {
  const CLI_STEPS = {
    snapshot: {
      code: [
        "python3 -B agentproof.py snapshot \\",
        "  --project . \\",
        "  --output /tmp/agentproof-baseline \\",
        "  --redact-paths",
      ].join("\n"),
      note: "Stages into a sibling temp dir and commits atomically via os.replace().",
    },
    verify: {
      code: [
        "python3 -B agentproof.py verify \\",
        "  --project . \\",
        "  --baseline /tmp/agentproof-baseline \\",
        "  --config examples/self-check.json \\",
        "  --output-dir /tmp/agentproof-report \\",
        "  --redact-paths",
      ].join("\n"),
      note: "Scrubs secret env vars, runs explicit checks, redacts tokens, and writes JSON + HTML.",
    },
    restore: {
      code: [
        "# Preview plan first (read-only)",
        "python3 -B agentproof.py restore \\",
        "  --project . \\",
        "  --baseline /tmp/agentproof-baseline \\",
        "  --path agentproof.py",
        "",
        "# Apply explicitly with --yes",
        "python3 -B agentproof.py restore \\",
        "  --project . \\",
        "  --baseline /tmp/agentproof-baseline \\",
        "  --path agentproof.py --yes",
      ].join("\n"),
      note: "Preflights SHA-256 on all backups, blocks symlinks, and never deletes new files.",
    },
  };

  function buildLargeDiffItems(total) {
    const items = [];
    for (let i = 1; i <= total; i += 1) {
      const idx = String(i).padStart(3, "0");
      const kind = i % 3 === 0 ? "Modified" : i % 3 === 1 ? "Added" : "Artifact";
      items.push({
        type: kind,
        name: `Module check #${idx}`,
        status: "PASS",
        target: `src/modules/unit_${idx}.py`,
        details: `SHA-256 verified · ${(1024 + i * 37)} bytes · non-sensitive`,
      });
    }
    return items;
  }

  const SCENARIOS = {
    populated: {
      verdict: "PASS",
      checksSummary: "6 / 6",
      sensitiveCount: 0,
      changesCount: 0,
      statusText: "Showing live self-check evidence (examples/self-check.json) with --redact-paths enabled.",
      items: [
        {
          type: "Command",
          name: "CLI version smoke check",
          status: "PASS",
          target: "python3 -B agentproof.py --version",
          details: "Exit code 0 · 0.03s",
          stdout: "AgentProof 0.2.0",
        },
        {
          type: "Command",
          name: "Python unit test suite",
          status: "PASS",
          target: "python3 -B -m unittest discover -s tests -v",
          details: "Exit code 0 · 1.54s",
          stdout: "Ran 53 tests in 1.62s\n\nOK",
        },
        {
          type: "Artifact",
          name: "AgentProof CLI module",
          status: "PASS",
          target: "agentproof.py",
          details: "OK · size verified · non-sensitive",
        },
        {
          type: "Artifact",
          name: "Python package metadata",
          status: "PASS",
          target: "pyproject.toml",
          details: "OK · size verified · non-sensitive",
        },
        {
          type: "Artifact",
          name: "Interactive docs landing page",
          status: "PASS",
          target: "docs/index.html",
          details: "OK · zero external CDNs",
        },
        {
          type: "Artifact",
          name: "Repository README",
          status: "PASS",
          target: "README.md",
          details: "OK · size verified",
        },
      ],
    },
    error: {
      verdict: "FAIL",
      checksSummary: "1 / 3",
      sensitiveCount: 2,
      changesCount: 3,
      errorDetail:
        "Command 'Integration tests' exited with code 7, and 2 sensitive files (.env, prod.env) changed after snapshot. Token output was automatically redacted.",
      statusText: "Showing failed verification gate with redacted stderr diagnostics and sensitive-path alerts.",
      items: [
        {
          type: "Command",
          name: "Integration tests",
          status: "FAIL",
          target: "python3 -B -m unittest tests/test_agentproof.py",
          details: "Exit code 7 · 0.42s",
          stderr: "AssertionError: API call rejected header [REDACTED]\nConnection URL [REDACTED]api.example.com failed",
        },
        {
          type: "Sensitive",
          name: "Sensitive path modified",
          status: "FAIL",
          target: ".env",
          details: "Metadata changed (mtime/size); content was never read or copied",
        },
        {
          type: "Sensitive",
          name: "Sensitive path added",
          status: "FAIL",
          target: "prod.env",
          details: "Matched built-in *.env rule; verification failed closed",
        },
      ],
    },
    partial: {
      verdict: "PENDING",
      checksSummary: "2 / 3",
      sensitiveCount: 0,
      changesCount: 1,
      statusText: "Showing partial verification state: 2 checks finished, 1 WebP artifact check pending.",
      items: [
        {
          type: "Command",
          name: "Fast syntax & unit tests",
          status: "PASS",
          target: "python3 -B -m unittest discover -s tests",
          details: "Exit code 0 · 0.88s",
          stdout: "OK",
        },
        {
          type: "Artifact",
          name: "Release archive manifest",
          status: "PASS",
          target: "pyproject.toml",
          details: "OK · size verified",
        },
        {
          type: "Artifact",
          name: "Hero banner WebP export",
          status: "PENDING",
          target: "out/hero.webp",
          details: "Pending build step — waiting for 1200x630 WebP header check",
        },
      ],
    },
    "permission-denied": {
      verdict: "FAIL",
      checksSummary: "0 / 2",
      sensitiveCount: 0,
      changesCount: 0,
      statusText: "Showing permission-denied / sensitive-artifact guard blocking reads on restricted credential files.",
      items: [
        {
          type: "Artifact",
          name: "GCP service account check",
          status: "FAIL",
          target: "gcp-credentials.json",
          details: "Blocked (403 guard): sensitive artifact content must not be read",
        },
        {
          type: "Artifact",
          name: "SSH private key check",
          status: "FAIL",
          target: "id_ed25519",
          details: "Blocked (403 guard): sensitive artifact content must not be read",
        },
      ],
    },
    "large-data": {
      verdict: "PASS",
      checksSummary: "120 / 120",
      sensitiveCount: 0,
      changesCount: 120,
      statusText: "Showing 120-file diff paginated at 10 items per page to keep DOM rendering responsive on mobile.",
      items: buildLargeDiffItems(120),
    },
    empty: {
      verdict: "PASS",
      checksSummary: "0 / 0",
      sensitiveCount: 0,
      changesCount: 0,
      statusText: "Empty baseline preview (only valid when --allow-empty-checks is explicitly supplied).",
      items: [],
    },
  };

  const PAGE_SIZE = 10;
  let activeScenario = "populated";
  let currentPage = 1;
  let filterQuery = "";
  let isComposing = false;
  let isSubmitting = false;
  let activeController = null;
  let forcedOfflinePreview = false;

  const cliSnippet = document.getElementById("cli-snippet");
  const cliStepNote = document.getElementById("cli-step-note");
  const copyBtn = document.getElementById("copy-cmd-btn");
  const copyFeedback = document.getElementById("copy-feedback");
  const stepButtons = Array.from(document.querySelectorAll("[data-step]"));

  const scenarioButtons = Array.from(document.querySelectorAll("[data-scenario]"));
  const filterInput = document.getElementById("check-filter");
  const clearFilterBtn = document.getElementById("clear-filter-btn");
  const simulateRunBtn = document.getElementById("simulate-run-btn");
  const cancelRunBtn = document.getElementById("cancel-run-btn");
  const retryRunBtn = document.getElementById("retry-run-btn");
  const resetEmptyBtn = document.getElementById("reset-empty-btn");
  const toggleOfflineBtn = document.getElementById("toggle-offline-btn");
  const dismissOfflineBtn = document.getElementById("dismiss-offline-btn");

  const inspectorRegion = document.getElementById("inspector-region");
  const statusLine = document.getElementById("inspector-status-line");
  const metricVerdict = document.getElementById("metric-verdict");
  const metricChecks = document.getElementById("metric-checks");
  const metricSensitive = document.getElementById("metric-sensitive");
  const metricChanges = document.getElementById("metric-changes");

  const loadingState = document.getElementById("loading-state");
  const interruptedState = document.getElementById("interrupted-state");
  const errorState = document.getElementById("error-state");
  const errorDetail = document.getElementById("error-detail");
  const permissionDeniedState = document.getElementById("permission-denied-state");
  const partialState = document.getElementById("partial-state");
  const emptyState = document.getElementById("empty-state");
  const emptyReason = document.getElementById("empty-reason");
  const inspectorResults = document.getElementById("inspector-results");
  const resultsTbody = document.getElementById("results-tbody");

  const paginationBar = document.getElementById("pagination-bar");
  const paginationInfo = document.getElementById("pagination-info");
  const pageIndicator = document.getElementById("page-indicator");
  const prevPageBtn = document.getElementById("prev-page-btn");
  const nextPageBtn = document.getElementById("next-page-btn");

  const confirmRestoreYes = document.getElementById("confirm-restore-yes");
  const applyRestoreBtn = document.getElementById("apply-restore-btn");
  const restoreFeedback = document.getElementById("restore-feedback");

  const offlineBanner = document.getElementById("offline-banner");
  const networkPill = document.getElementById("network-pill");

  function setHidden(el, shouldHide) {
    if (!el) return;
    el.hidden = Boolean(shouldHide);
  }

  function makeBadge(status) {
    const span = document.createElement("span");
    const upper = String(status || "PASS").toUpperCase();
    span.className =
      upper === "PASS"
        ? "badge badge-pass"
        : upper === "PENDING"
          ? "badge badge-pending"
          : "badge badge-fail";
    span.textContent = upper;
    return span;
  }

  function renderItem(item) {
    const tr = document.createElement("tr");

    const tdName = document.createElement("td");
    const strong = document.createElement("strong");
    strong.textContent = item.name;
    const typeTag = document.createElement("div");
    typeTag.className = "muted";
    typeTag.style.fontSize = "12px";
    typeTag.textContent = item.type;
    tdName.append(strong, typeTag);

    if (item.stdout || item.stderr) {
      const details = document.createElement("details");
      details.className = "cmd-diag";
      if (item.status === "FAIL") {
        details.open = true;
      }
      const summary = document.createElement("summary");
      summary.textContent = "Diagnostics (redacted)";
      const pre = document.createElement("pre");
      pre.textContent = item.stderr ? `stderr:\n${item.stderr}` : `stdout:\n${item.stdout}`;
      details.append(summary, pre);
      tdName.append(details);
    }

    const tdStatus = document.createElement("td");
    tdStatus.append(makeBadge(item.status));

    const tdTarget = document.createElement("td");
    const code = document.createElement("code");
    code.textContent = item.target;
    tdTarget.append(code);

    const tdDetails = document.createElement("td");
    tdDetails.textContent = item.details;

    tr.append(tdName, tdStatus, tdTarget, tdDetails);
    return tr;
  }

  function syncOfflineUI() {
    const isOffline = forcedOfflinePreview || (typeof navigator !== "undefined" && navigator.onLine === false);
    setHidden(offlineBanner, !isOffline);
    if (networkPill) {
      networkPill.textContent = isOffline ? "Offline · Local Ready" : "Local Ready";
      networkPill.classList.toggle("is-offline", isOffline);
    }
    if (toggleOfflineBtn) {
      toggleOfflineBtn.setAttribute("aria-pressed", String(forcedOfflinePreview));
      toggleOfflineBtn.textContent = forcedOfflinePreview ? "Exit Offline Preview" : "Preview Offline";
    }
  }

  function renderInspector() {
    const scenario = SCENARIOS[activeScenario] || SCENARIOS.populated;

    scenarioButtons.forEach((btn) => {
      const active = btn.dataset.scenario === activeScenario;
      btn.setAttribute("aria-pressed", String(active));
    });

    setHidden(loadingState, true);
    setHidden(interruptedState, true);
    inspectorRegion.setAttribute("aria-busy", "false");

    metricVerdict.replaceChildren(makeBadge(scenario.verdict));
    metricChecks.textContent = scenario.checksSummary;
    metricSensitive.textContent = String(scenario.sensitiveCount);
    metricChanges.textContent = String(scenario.changesCount);

    setHidden(errorState, activeScenario !== "error");
    if (activeScenario === "error") {
      errorDetail.textContent = scenario.errorDetail || "";
    }
    setHidden(permissionDeniedState, activeScenario !== "permission-denied");
    setHidden(partialState, activeScenario !== "partial");

    const needle = filterQuery.trim().toLowerCase();
    setHidden(clearFilterBtn, !needle);

    const filtered = scenario.items.filter((item) => {
      if (!needle) return true;
      const haystack = `${item.type} ${item.name} ${item.status} ${item.target} ${item.details}`.toLowerCase();
      return haystack.includes(needle);
    });

    if (filtered.length === 0) {
      setHidden(inspectorResults, true);
      setHidden(paginationBar, true);
      setHidden(emptyState, false);
      emptyReason.textContent = needle
        ? `No items matched "${filterQuery.trim()}". Clear the filter or choose another preset.`
        : "This baseline scenario has zero configured checks or file diffs.";
      statusLine.textContent = `${scenario.statusText} (0 matching items)`;
      return;
    }

    setHidden(emptyState, true);
    setHidden(inspectorResults, false);

    const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
    if (currentPage > totalPages) {
      currentPage = totalPages;
    }
    const startIdx = (currentPage - 1) * PAGE_SIZE;
    const slice = filtered.slice(startIdx, startIdx + PAGE_SIZE);

    const fragment = document.createDocumentFragment();
    slice.forEach((item) => {
      fragment.append(renderItem(item));
    });
    resultsTbody.replaceChildren(fragment);

    const showPagination = filtered.length > PAGE_SIZE;
    setHidden(paginationBar, !showPagination);
    if (showPagination) {
      const from = startIdx + 1;
      const to = startIdx + slice.length;
      paginationInfo.textContent = `Showing ${from}–${to} of ${filtered.length} items (page size ${PAGE_SIZE})`;
      pageIndicator.textContent = `Page ${currentPage} / ${totalPages}`;
      prevPageBtn.disabled = currentPage <= 1;
      prevPageBtn.setAttribute("aria-disabled", String(currentPage <= 1));
      nextPageBtn.disabled = currentPage >= totalPages;
      nextPageBtn.setAttribute("aria-disabled", String(currentPage >= totalPages));
    }

    statusLine.textContent = needle
      ? `Matched ${filtered.length} item(s) for "${filterQuery.trim()}".`
      : scenario.statusText;
  }

  function cancelActiveSimulation() {
    if (activeController) {
      activeController.abort();
      activeController = null;
    }
  }

  function startSimulatedRun() {
    if (isSubmitting) return;
    isSubmitting = true;
    activeController = new AbortController();
    const { signal } = activeController;

    inspectorRegion.setAttribute("aria-busy", "true");
    setHidden(loadingState, false);
    setHidden(interruptedState, true);
    setHidden(emptyState, true);
    setHidden(inspectorResults, true);
    setHidden(paginationBar, true);
    setHidden(cancelRunBtn, false);
    simulateRunBtn.disabled = true;
    simulateRunBtn.setAttribute("aria-disabled", "true");
    statusLine.textContent = "Executing simulated local verification run… Click Cancel Run to test AbortController.";

    const timerId = window.setTimeout(() => {
      if (signal.aborted) return;
      isSubmitting = false;
      activeController = null;
      setHidden(cancelRunBtn, true);
      simulateRunBtn.disabled = false;
      simulateRunBtn.setAttribute("aria-disabled", "false");
      renderInspector();
    }, 900);

    signal.addEventListener(
      "abort",
      () => {
        window.clearTimeout(timerId);
        isSubmitting = false;
        setHidden(loadingState, true);
        setHidden(cancelRunBtn, true);
        setHidden(interruptedState, false);
        inspectorRegion.setAttribute("aria-busy", "false");
        simulateRunBtn.disabled = false;
        simulateRunBtn.setAttribute("aria-disabled", "false");
        statusLine.textContent = "Verification run canceled cleanly via AbortController.";
      },
      { once: true }
    );
  }

  // CLI step tabs
  stepButtons.forEach((btn) => {
    btn.addEventListener("click", () => {
      const stepKey = btn.dataset.step;
      const spec = CLI_STEPS[stepKey];
      if (!spec) return;
      stepButtons.forEach((other) => {
        const selected = other === btn;
        other.setAttribute("aria-selected", String(selected));
        other.setAttribute("aria-pressed", String(selected));
      });
      cliSnippet.textContent = spec.code;
      cliStepNote.textContent = spec.note;
      copyFeedback.textContent = "";
    });
  });

  if (copyBtn) {
    copyBtn.addEventListener("click", async () => {
      const text = cliSnippet.textContent || "";
      try {
        if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
          await navigator.clipboard.writeText(text);
          copyFeedback.textContent = "Copied to clipboard";
        } else {
          copyFeedback.textContent = "Select snippet to copy";
        }
      } catch (_err) {
        copyFeedback.textContent = "Select snippet to copy";
      }
    });
  }

  // Scenario switching
  scenarioButtons.forEach((btn) => {
    btn.addEventListener("click", () => {
      cancelActiveSimulation();
      activeScenario = btn.dataset.scenario || "populated";
      currentPage = 1;
      renderInspector();
    });
  });

  // Search filter with CJK IME composition guard
  if (filterInput) {
    filterInput.addEventListener("compositionstart", () => {
      isComposing = true;
    });
    filterInput.addEventListener("compositionend", () => {
      isComposing = false;
      filterQuery = filterInput.value;
      currentPage = 1;
      renderInspector();
    });
    filterInput.addEventListener("input", () => {
      if (isComposing) return;
      filterQuery = filterInput.value;
      currentPage = 1;
      renderInspector();
    });
    filterInput.addEventListener("keydown", (event) => {
      if (event.isComposing || isComposing || event.keyCode === 229) {
        return;
      }
      if (event.key === "Enter") {
        event.preventDefault();
        filterQuery = filterInput.value;
        currentPage = 1;
        renderInspector();
      }
    });
  }

  if (clearFilterBtn) {
    clearFilterBtn.addEventListener("click", () => {
      filterQuery = "";
      filterInput.value = "";
      currentPage = 1;
      renderInspector();
      filterInput.focus();
    });
  }

  if (resetEmptyBtn) {
    resetEmptyBtn.addEventListener("click", () => {
      filterQuery = "";
      filterInput.value = "";
      activeScenario = "populated";
      currentPage = 1;
      renderInspector();
    });
  }

  if (prevPageBtn) {
    prevPageBtn.addEventListener("click", () => {
      if (currentPage > 1) {
        currentPage -= 1;
        renderInspector();
      }
    });
  }

  if (nextPageBtn) {
    nextPageBtn.addEventListener("click", () => {
      currentPage += 1;
      renderInspector();
    });
  }

  if (simulateRunBtn) {
    simulateRunBtn.addEventListener("click", startSimulatedRun);
  }

  if (cancelRunBtn) {
    cancelRunBtn.addEventListener("click", cancelActiveSimulation);
  }

  if (retryRunBtn) {
    retryRunBtn.addEventListener("click", startSimulatedRun);
  }

  if (toggleOfflineBtn) {
    toggleOfflineBtn.addEventListener("click", () => {
      forcedOfflinePreview = !forcedOfflinePreview;
      syncOfflineUI();
    });
  }

  if (dismissOfflineBtn) {
    dismissOfflineBtn.addEventListener("click", () => {
      forcedOfflinePreview = false;
      syncOfflineUI();
    });
  }

  if (confirmRestoreYes && applyRestoreBtn) {
    confirmRestoreYes.addEventListener("change", () => {
      const unlocked = confirmRestoreYes.checked;
      applyRestoreBtn.disabled = !unlocked;
      applyRestoreBtn.setAttribute("aria-disabled", String(!unlocked));
      restoreFeedback.textContent = unlocked
        ? "Explicit --yes confirmation checked. Ready to simulate atomic restore."
        : "Restore button locked until --yes confirmation is checked.";
    });

    applyRestoreBtn.addEventListener("click", () => {
      if (!confirmRestoreYes.checked) return;
      restoreFeedback.textContent =
        "Dry-run applied: validated SHA-256 for agentproof.py, skipped sensitive paths, preserved all added files.";
    });
  }

  window.addEventListener("online", syncOfflineUI);
  window.addEventListener("offline", syncOfflineUI);

  syncOfflineUI();
  renderInspector();
})();

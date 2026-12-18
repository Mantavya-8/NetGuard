(() => {
  const root = document.body;
  const view = root.dataset.console;
  const csrf = document.querySelector('meta[name="csrf-token"]')?.content || "";
  const errorBox = document.querySelector("[data-error]");
  const loading = document.querySelector("[data-loading]");
  const showError = (message) => {
    if (!errorBox) return;
    errorBox.textContent = message || "";
    errorBox.classList.toggle("hidden", !message);
  };
  const setLoading = (state) => loading?.classList.toggle("hidden", !state);
  const request = async (url, options = {}) => {
    const response = await fetch(url, {
      ...options,
      headers: { ...(options.headers || {}), "X-CSRF-Token": csrf },
    });
    const type = response.headers.get("content-type") || "";
    const data = type.includes("json")
      ? await response.json()
      : await response.text();
    if (!response.ok)
      throw new Error(data?.error || `Request failed (${response.status})`);
    return data;
  };
  const formBody = (form) => new URLSearchParams(new FormData(form));
  const cell = (row, value, className = "") => {
    const td = document.createElement("td");
    td.textContent = value == null || value === "" ? "—" : String(value);
    if (className) td.className = className;
    row.appendChild(td);
    return td;
  };
  const severityCell = (row, severity) => {
    const column = cell(row, "");
    if (!severity) return;
    const badge = document.createElement("span");
    badge.classList.add("badge", "severity");
    if (["critical", "high", "medium", "low", "info"].includes(severity)) {
      badge.classList.add(severity);
    }
    badge.textContent = severity;
    column.replaceChildren(badge);
  };
  const empty = (name, count, message = "No records found.") => {
    const body = document.querySelector(`[data-table="${name}"]`);
    if (!body) return null;
    body.replaceChildren();
    body.dataset.emptyMessage = message;
    body.dataset.emptyColumns = count;
    return body;
  };
  const button = (label, action, id, extra = {}) => {
    const control = document.createElement("button");
    control.type = "button";
    control.className = "button compact";
    control.textContent = label;
    control.dataset.action = action;
    control.dataset.id = id;
    Object.entries(extra).forEach(([key, value]) => {
      control.dataset[key] = value;
    });
    return control;
  };

  const loadAssets = async () => {
    const search =
      document.querySelector('[data-action="asset-search"] input')?.value || "";
    const assets = await request(
      `/api/assets?limit=200&search=${encodeURIComponent(search)}`,
    );
    const body = empty(
      "assets",
      7,
      "No discovered assets yet. Complete an authorized scan to populate inventory.",
    );
    if (!body) return;
    assets.forEach((asset) => {
      const row = document.createElement("tr");
      cell(row, asset.display_name || asset.hostname || asset.asset_uid);
      cell(row, asset.primary_ip || asset.hostname);
      severityCell(row, asset.risk_level);
      cell(row, asset.criticality);
      cell(row, asset.vulnerability_count);
      cell(row, asset.last_seen);
      const actions = document.createElement("td");
      let tags = "";
      try {
        tags = JSON.parse(asset.tags || "[]").join(", ");
      } catch (_) {
        tags = asset.tags || "";
      }
      if (root.dataset.role === "viewer") actions.textContent = "Read-only";
      else actions.appendChild(
        button("Edit", "edit-asset", asset.id, {
          name: asset.display_name || "",
          owner: asset.owner || "",
          department: asset.department || "",
          criticality: asset.criticality || 3,
          risk: asset.risk_level || "unknown",
          tags,
        }),
      );
      row.appendChild(actions);
      body.appendChild(row);
    });
  };
  const loadVulnerabilities = async () => {
    const status =
      document.querySelector('[data-action="vulnerability-filter"] select')
        ?.value || "";
    const params = new URLSearchParams({ limit: "200" });
    if (status) params.set("status", status);
    const records = await request(`/api/vulnerabilities?${params}`);
    const body = empty(
      "vulnerabilities",
      6,
      "No vulnerability records match this filter.",
    );
    if (!body) return;
    records.forEach((record) => {
      const row = document.createElement("tr");
      cell(row, record.title);
      cell(row, record.cve_id);
      cell(row, record.current_status);
      cell(row, record.updated_at);
      const lifecycle = document.createElement("td");
      if (root.dataset.role !== "viewer") {
        const select = document.createElement("select");
        [
          "open",
          "in_progress",
          "pending_verification",
          "fixed",
          "risk_accepted",
          "false_positive",
          "reopened",
        ].forEach((statusName) =>
          select.appendChild(
            new Option(
              statusName,
              statusName,
              false,
              statusName === record.current_status,
            ),
          ),
        );
        select.dataset.action = "finding-status";
        select.dataset.id = record.id;
        select.dataset.saved = record.current_status;
        select.setAttribute("aria-label", "Status of " + record.title);
        lifecycle.appendChild(select);
      } else lifecycle.textContent = "Read-only";
      row.appendChild(lifecycle);
      const remediation = document.createElement("td");
      if (root.dataset.role !== "viewer")
        remediation.appendChild(
          button("Assign", "prefill-remediation", record.id),
        );
      else remediation.textContent = "Read-only";
      row.appendChild(remediation);
      body.appendChild(row);
    });
  };
  const loadQueue = async () => {
    const jobs = await request("/api/scan-queue");
    const body = empty("queue", 6, "The scan queue is empty.");
    if (!body) return;
    jobs.forEach((job) => {
      const row = document.createElement("tr");
      cell(row, `#${job.scan_id}`);
      cell(row, job.target);
      cell(row, job.state);
      cell(row, `${job.attempts}/${job.max_attempts}`);
      cell(row, job.state === "running" ? "Running" : job.last_error || "—");
      const actions = document.createElement("td");
      if (root.dataset.role !== "viewer" && ["queued", "running"].includes(job.state))
        actions.appendChild(button("Cancel", "cancel-scan", job.scan_id));
      if (root.dataset.role !== "viewer" && ["failed", "cancelled"].includes(job.state))
        actions.appendChild(button("Retry", "retry-scan", job.scan_id));
      row.appendChild(actions);
      body.appendChild(row);
    });
  };
  const loadSchedules = async () => {
    const schedules = await request("/api/schedules");
    const body = empty("schedules", 5, "No schedules configured.");
    if (!body) return;
    schedules.forEach((item) => {
      const row = document.createElement("tr");
      cell(row, item.name);
      cell(row, item.target);
      cell(row, item.frequency);
      cell(row, item.next_run_at);
      cell(row, item.enabled ? "Yes" : "No");
      body.appendChild(row);
    });
  };
  const formatRiskBreakdown = (breakdown) => {
    const factors =
      typeof breakdown === "string" ? JSON.parse(breakdown) : breakdown;
    return Object.entries({
      cvss: "CVSS",
      epss: "EPSS",
      kev: "KEV",
      criticality: "Criticality",
      exposure: "Exposure",
    })
      .map(([key, label]) => {
        const points = factors?.[key]?.contribution;
        return `${label}: ${typeof points === "number" ? points.toFixed(2) : "Unavailable"}`;
      })
      .join(" · ");
  };
  const loadRisk = async () => {
    const records = await request("/api/risk?limit=200");
    const body = empty("risk", 6, "No risk assessments are available yet.");
    if (!body) return;
    records.forEach((item) => {
      const row = document.createElement("tr");
      cell(row, item.title);
      cell(row, item.cve_id);
      cell(row, item.score);
      severityCell(row, item.severity);
      cell(row, formatRiskBreakdown(item.breakdown));
      cell(row, item.created_at);
      body.appendChild(row);
    });
  };
  const loadNotifications = async () => {
    const records = await request("/api/notifications");
    const body = empty("notifications", 5, "No notifications.");
    if (!body) return;
    records.forEach((item) => {
      const row = document.createElement("tr");
      cell(row, item.kind);
      cell(row, item.title);
      cell(row, item.message);
      cell(row, item.created_at);
      cell(row, item.read_at ? "Read" : "Unread");
      body.appendChild(row);
    });
  };
  const loadAudit = async () => {
    const records = await request("/api/audit");
    const body = empty("audit", 5, "No audit events.");
    if (!body) return;
    records.forEach((item) => {
      const row = document.createElement("tr");
      cell(row, item.created_at);
      cell(row, item.action);
      cell(row, `${item.resource_type || "—"} ${item.resource_id || ""}`);
      cell(row, item.outcome);
      cell(row, item.details);
      body.appendChild(row);
    });
  };
  const loadRemediation = async () => {
    const [metrics, records] = await Promise.all([
      request("/api/remediation/metrics"),
      request("/api/remediation?limit=200"),
    ]);
    const metricBoxes = document.querySelector("[data-remediation-metrics]");
    if (metricBoxes)
      [
        ["total", "TOTAL TASKS"],
        ["completed", "COMPLETED"],
        ["overdue", "OVERDUE"],
      ].forEach(([key, label], index) => {
        metricBoxes.children[index].querySelector("small").textContent = label;
        metricBoxes.children[index].querySelector("b").textContent =
          metrics[key];
      });
    const body = empty("remediation", 6, "No remediation tasks.");
    if (!body) return;
    records.forEach((item) => {
      const row = document.createElement("tr");
      cell(row, item.title);
      cell(row, item.status);
      cell(row, item.due_at);
      cell(row, item.assignee_id);
      cell(row, item.notes);
      const actions = document.createElement("td");
      if (root.dataset.role !== "viewer") {
        const select = document.createElement("select");
        ["open", "in_progress", "completed", "cancelled"].forEach(
          (statusName) =>
            select.appendChild(
              new Option(
                statusName,
                statusName,
                false,
                statusName === item.status,
              ),
            ),
        );
        select.dataset.action = "remediation-status";
        select.dataset.id = item.id;
        select.dataset.saved = item.status;
        select.setAttribute("aria-label", "Remediation status for " + item.title);
        actions.appendChild(select);
      }
      row.appendChild(actions);
      body.appendChild(row);
    });
  };
  const loaders = {
    assets: loadAssets,
    vulnerabilities: loadVulnerabilities,
    queue: loadQueue,
    schedules: loadSchedules,
    risk: loadRisk,
    notifications: loadNotifications,
    audit: loadAudit,
    remediation: loadRemediation,
  };
  const load = async () => {
    if (!loaders[view]) return;
    setLoading(true);
    showError("");
    try {
      await loaders[view]();
      const body = document.querySelector("[data-table]");
      if (body && !body.children.length) {
        const row = document.createElement("tr");
        const td = cell(row, body.dataset.emptyMessage || "No records found.");
        td.colSpan = Number(body.dataset.emptyColumns || 1);
        td.className = "empty-state";
        body.appendChild(row);
      }
    } catch (error) {
      showError(error.message);
    } finally {
      setLoading(false);
    }
  };

  root.addEventListener("submit", async (event) => {
    const form = event.target.closest("form[data-action]");
    if (!form) return;
    event.preventDefault();
    try {
      const action = form.dataset.action;
      if (action === "asset-search" || action === "vulnerability-filter")
        return load();
      if (action === "comparison") {
        const result = await request(
          `/api/scans/${form.first_id.value}/comparison/${form.second_id.value}`,
        );
        const panel = document.querySelector("[data-comparison-result]");
        panel.textContent = `New: ${result.new.length} · Existing: ${result.existing.length} · No longer observed: ${result.not_observed.length}`;
        return;
      }
      if (action === "asset-update") {
        await request(`/api/assets/${form.asset_id.value}`, {
          method: "POST",
          body: formBody(form),
        });
        form.closest("[data-asset-editor]").classList.add("hidden");
        return load();
      }
      if (action === "schedule-create" || action === "remediation-create") {
        await request(
          action === "schedule-create" ? "/api/schedules" : "/api/remediation",
          { method: "POST", body: formBody(form) },
        );
        form.reset();
        return load();
      }
    } catch (error) {
      showError(error.message);
    }
  });
  root.addEventListener("change", async (event) => {
    const control = event.target.closest(
      '[data-action="finding-status"], [data-action="remediation-status"]',
    );
    if (!control) return;
    try {
      const endpoint =
        control.dataset.action === "finding-status"
          ? `/api/vulnerabilities/${control.dataset.id}/status`
          : `/api/remediation/${control.dataset.id}`;
      const body = new URLSearchParams({ status: control.value });
      if (control.dataset.action === "finding-status" &&
          ["risk_accepted", "false_positive"].includes(control.value)) {
        const note = window.prompt("Why is this status appropriate?")?.trim();
        if (!note) {
          control.value = control.dataset.saved;
          showError("A justification is required. No change was saved.");
          return;
        }
        body.set("note", note);
      }
      await request(endpoint, { method: "POST", body });
      control.dataset.saved = control.value;
      await load();
    } catch (error) {
      control.value = control.dataset.saved;
      showError(error.message);
    }
  });
  root.addEventListener("click", async (event) => {
    const control = event.target.closest("[data-action]");
    if (!control) return;
    const action = control.dataset.action;
    if (action === "refresh") return load();
    if (action === "close-asset-editor")
      return document
        .querySelector("[data-asset-editor]")
        ?.classList.add("hidden");
    if (action === "edit-asset") {
      const editor = document.querySelector("[data-asset-editor]");
      editor.classList.remove("hidden");
      Object.entries({
        asset_id: control.dataset.id,
        display_name: control.dataset.name,
        owner: control.dataset.owner,
        department: control.dataset.department,
        criticality: control.dataset.criticality,
        risk_level: control.dataset.risk,
        tags: control.dataset.tags,
      }).forEach(([name, value]) => {
        editor.querySelector(`[name="${name}"]`).value = value;
      });
      editor.scrollIntoView({ behavior: "smooth", block: "center" });
      return;
    }
    if (action === "prefill-remediation")
      return (window.location.href = "/workspace/remediation?finding_record_id=" + encodeURIComponent(control.dataset.id));
    try {
      if (action === "cancel-scan")
        await request(`/api/scans/${control.dataset.id}/cancel`, {
          method: "POST",
        });
      if (action === "retry-scan")
        await request(`/api/scans/${control.dataset.id}/retry`, {
          method: "POST",
        });
      await load();
    } catch (error) {
      showError(error.message);
    }
  });
  if (view) load();
  const results = document.querySelector("#scan-results");
  const scanId = document.querySelector("[data-scan-id]")?.dataset.scanId;
  if (results && scanId && document.querySelector(".loading")) {
    const poll = async () => {
      try {
        const scan = await request(`/api/scans/${scanId}`);
        if (scan.status === "queued" || scan.status === "running") {
          const bar = document.querySelector("#scan-progress");
          const value = document.querySelector("#scan-progress-value");
          const message = document.querySelector("#scan-progress-message");
          if (bar) bar.style.width = `${scan.progress || 0}%`;
          if (value) value.textContent = `${scan.progress || 0}%`;
          if (message) message.textContent = scan.progress_message || "Working";
          setTimeout(poll, 2000);
        } else window.location.reload();
      } catch (_) {
        setTimeout(poll, 4000);
      }
    };
    poll();
  }
})();

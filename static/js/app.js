const results = document.querySelector("#scan-results");
const scanId = document.querySelector("[data-scan-id]")?.dataset.scanId;
if (results && scanId) {
  const poll = async () => {
    const response = await fetch(`/api/scans/${scanId}`);
    const scan = await response.json();
    if (scan.status === "queued" || scan.status === "running") {
      const bar = document.querySelector("#scan-progress");
      const value = document.querySelector("#scan-progress-value");
      const message = document.querySelector("#scan-progress-message");
      if (bar) bar.style.width = `${scan.progress || 0}%`;
      if (value) value.textContent = `${scan.progress || 0}%`;
      if (message) message.textContent = scan.progress_message || "Working";
      setTimeout(poll, 2000);
    } else {
      window.location.reload();
    }
  };
  if (document.querySelector(".loading")) poll();
}

(() => {
  const dashboard = document.querySelector("[data-dashboard]");
  if (!dashboard || typeof Chart !== "function") return;
  const data = JSON.parse(dashboard.dataset.dashboard);
  const levels = ["critical", "high", "medium", "low", "info"];
  const uppercase = (value) => value.charAt(0).toUpperCase() + value.slice(1);
  const dates = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric", timeZone: "UTC" });
  let charts = [];

  function drawCharts() {
    for (const chart of charts) chart.destroy();
    charts = [];
    const theme = getComputedStyle(document.documentElement);
    const color = (token) => theme.getPropertyValue(`--${token}`).trim();
    const animation = matchMedia("(prefers-reduced-motion: reduce)").matches ? false : { duration: 300 };
    const common = {
      responsive: true,
      maintainAspectRatio: false,
      color: color("muted"),
      animation,
      plugins: { legend: { display: false } },
    };
    const grid = { color: color("line") };
    const ticks = { color: color("muted") };
    const add = (name, type, labels, dataset, options = {}) => {
      const canvas = dashboard.querySelector(`[data-chart="${name}"]`);
      if (canvas) {
        charts.push(new Chart(canvas, {
          type,
          data: { labels, datasets: [dataset] },
          options: { ...common, ...options },
        }));
      }
    };
    add(
      "trend",
      "line",
      data.trend.map(({ date }) => dates.format(new Date(date))),
      {
        label: "Finding observations",
        data: data.trend.map(({ total }) => total),
        borderColor: color("accent"),
        backgroundColor: color("accent-surface"),
        fill: true,
        tension: 0.3,
        pointRadius: 3,
      },
      { scales: { x: { ticks, grid: { display: false } }, y: { beginAtZero: true, ticks: { ...ticks, precision: 0 }, grid } } },
    );
    add(
      "severity",
      "doughnut",
      levels.map(uppercase),
      { data: levels.map((level) => data.severity[level] || 0), backgroundColor: levels.map(color), borderWidth: 0 },
      { cutout: "72%" },
    );
    add(
      "assets",
      "bar",
      data.assets.map(({ name }) => name),
      {
        label: "Risk score",
        data: data.assets.map(({ score }) => score),
        backgroundColor: data.assets.map(({ severity }) => color(levels.includes(severity) ? severity : "muted")),
        borderRadius: 4,
      },
      { indexAxis: "y", scales: { x: { beginAtZero: true, max: 100, ticks, grid }, y: { ticks, grid: { display: false } } } },
    );
  }
  drawCharts();
  new MutationObserver(drawCharts).observe(document.documentElement, {
    attributes: true,
    attributeFilter: ["data-theme"],
  });
})();

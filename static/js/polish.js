(() => {
  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const revealTargets = document.querySelectorAll(
    "[data-reveal], .dashboard-charts, .dashboard-operations, .table-wrap, .risk-grid",
  );

  if (!reducedMotion && "IntersectionObserver" in window) {
    const observer = new IntersectionObserver((entries, activeObserver) => {
      entries.forEach((entry) => {
        if (!entry.isIntersecting) return;
        entry.target.classList.add("is-visible");
        activeObserver.unobserve(entry.target);
      });
    }, { threshold: 0.08, rootMargin: "0px 0px -24px 0px" });

    revealTargets.forEach((element) => {
      element.classList.add("reveal");
      observer.observe(element);
    });
  } else {
    revealTargets.forEach((element) => element.classList.add("is-visible"));
  }

  if (reducedMotion) return;

  const numberFormat = new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 });
  document.querySelectorAll("[data-count]").forEach((element) => {
    const rawValue = element.dataset.count.trim();
    const target = Number(rawValue.replaceAll(",", ""));
    if (!Number.isFinite(target)) return;

    const precision = (rawValue.split(".")[1] || "").length;
    const duration = 620;
    const start = performance.now();
    const animate = (now) => {
      const progress = Math.min((now - start) / duration, 1);
      const eased = 1 - (1 - progress) ** 3;
      const value = target * eased;
      element.textContent = progress === 1
        ? rawValue
        : numberFormat.format(Number(value.toFixed(precision)));
      if (progress < 1) requestAnimationFrame(animate);
    };
    requestAnimationFrame(animate);
  });
})();

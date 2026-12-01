/* VULNIX Scan Results — Circular Gauge Animation & Vulnerability Table Controls */

document.addEventListener("DOMContentLoaded", () => {
    initScoreGauge();
    initVulnerabilityTable();
});

function initScoreGauge() {
    const progressCircle = document.querySelector(".gauge-progress[data-score]");
    if (!progressCircle) {
        return;
    }

    const rawScore = Number(progressCircle.dataset.score || "0");
    const score = Math.max(0, Math.min(100, Number.isFinite(rawScore) ? rawScore : 0));
    const radius = Number(progressCircle.getAttribute("r") || "72");
    const circumference = 2 * Math.PI * radius;

    progressCircle.style.strokeDasharray = String(circumference);
    progressCircle.style.strokeDashoffset = String(circumference);

    requestAnimationFrame(() => {
        const offset = circumference * (1 - score / 100);
        progressCircle.style.strokeDashoffset = String(offset);
    });
}

function initVulnerabilityTable() {
    const filterButtons = Array.from(document.querySelectorAll(".filter-pill[data-filter]"));
    const searchInput = document.getElementById("finding-search");
    const toggleAllBtn = document.getElementById("toggle-expand-all");
    const summaryRows = Array.from(document.querySelectorAll("tr.vuln-row[data-row-id]"));
    const emptyFilterNotice = document.getElementById("filter-empty-notice");

    if (!summaryRows.length) {
        return;
    }

    let currentMode = "all";
    let currentQuery = "";

    const getDetailRow = (rowId) =>
        document.querySelector(`tr.vuln-detail-row[data-detail-for="${rowId}"]`);

    const setRowExpanded = (summaryRow, expanded) => {
        const rowId = summaryRow.dataset.rowId;
        const detailRow = getDetailRow(rowId);
        const btn = summaryRow.querySelector(".expand-btn");

        summaryRow.classList.toggle("expanded", expanded);
        if (detailRow) {
            detailRow.hidden = !expanded;
        }
        if (btn) {
            btn.setAttribute("aria-expanded", String(expanded));
            const label = btn.querySelector(".expand-label");
            if (label) {
                label.textContent = expanded ? "Hide" : "Details";
            }
        }
    };

    const applyFilters = () => {
        let visibleCount = 0;

        summaryRows.forEach((row) => {
            const status = (row.dataset.status || "").toUpperCase();
            const searchBlob = (row.dataset.search || "").toLowerCase();

            let matchesMode = false;
            if (currentMode === "all") {
                matchesMode = true;
            } else if (currentMode === "issues") {
                matchesMode = status === "FAIL" || status === "WARNING" || status === "ERROR";
            } else if (currentMode === "pass") {
                matchesMode = status === "PASS";
            } else if (currentMode === "info") {
                matchesMode = status === "INFORMATIONAL";
            }

            const matchesSearch = !currentQuery || searchBlob.includes(currentQuery);
            const show = matchesMode && matchesSearch;

            row.hidden = !show;
            const detailRow = getDetailRow(row.dataset.rowId);
            if (detailRow) {
                if (!show) {
                    detailRow.hidden = true;
                } else {
                    detailRow.hidden = !row.classList.contains("expanded");
                }
            }

            if (show) {
                visibleCount += 1;
            }
        });

        if (emptyFilterNotice) {
            emptyFilterNotice.hidden = visibleCount > 0;
        }
    };

    filterButtons.forEach((btn) => {
        btn.addEventListener("click", () => {
            currentMode = btn.dataset.filter || "all";
            filterButtons.forEach((item) => {
                const active = item === btn;
                item.classList.toggle("active", active);
                item.setAttribute("aria-pressed", String(active));
            });
            applyFilters();
        });
    });

    if (searchInput) {
        searchInput.addEventListener("input", () => {
            currentQuery = searchInput.value.trim().toLowerCase();
            applyFilters();
        });
    }

    summaryRows.forEach((row) => {
        row.addEventListener("click", (event) => {
            // Avoid double-trigger if button inside row handled it, or unify cleanly
            if (event.target.closest("a")) {
                return;
            }
            const nextExpanded = !row.classList.contains("expanded");
            setRowExpanded(row, nextExpanded);
        });
    });

    if (toggleAllBtn) {
        toggleAllBtn.addEventListener("click", () => {
            const visibleRows = summaryRows.filter((r) => !r.hidden);
            const anyCollapsed = visibleRows.some((r) => !r.classList.contains("expanded"));
            visibleRows.forEach((r) => setRowExpanded(r, anyCollapsed));
            toggleAllBtn.textContent = anyCollapsed ? "Collapse All" : "Expand All";
        });
    }
}

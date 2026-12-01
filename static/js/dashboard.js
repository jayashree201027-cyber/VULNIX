/* VULNIX Security Dashboard Chart.js Initializer */

document.addEventListener("DOMContentLoaded", () => {
    const dataNode = document.getElementById("dashboard-data");
    if (!dataNode || typeof Chart === "undefined") {
        return;
    }

    let stats;
    try {
        stats = JSON.parse(dataNode.textContent || "{}");
    } catch {
        return;
    }

    Chart.defaults.color = "#9aa9ba";
    Chart.defaults.borderColor = "rgba(255, 255, 255, 0.06)";
    Chart.defaults.font.family = '"Inter", "Segoe UI", system-ui, sans-serif';
    Chart.defaults.font.size = 12;

    // 1. Security Score Trend Line Chart
    const trendCanvas = document.getElementById("scoreTrendChart");
    const trendPoints = Array.isArray(stats.score_trend) ? stats.score_trend : [];

    if (trendCanvas && trendPoints.length > 0) {
        const ctx = trendCanvas.getContext("2d");
        const areaGradient = ctx.createLinearGradient(0, 0, 0, 260);
        areaGradient.addColorStop(0, "rgba(0, 230, 118, 0.24)");
        areaGradient.addColorStop(1, "rgba(0, 230, 118, 0.0)");

        new Chart(ctx, {
            type: "line",
            data: {
                labels: trendPoints.map((item) => item.label),
                datasets: [
                    {
                        label: "Security Score",
                        data: trendPoints.map((item) => item.score),
                        borderColor: "#00e676",
                        backgroundColor: areaGradient,
                        borderWidth: 2.25,
                        pointBackgroundColor: "#06090d",
                        pointBorderColor: "#22d3ee",
                        pointBorderWidth: 2,
                        pointRadius: 4,
                        pointHoverRadius: 6,
                        pointHoverBackgroundColor: "#00e676",
                        fill: true,
                        tension: 0.32,
                    },
                ],
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                interaction: {
                    mode: "index",
                    intersect: false,
                },
                scales: {
                    y: {
                        min: 0,
                        max: 100,
                        border: { display: false },
                        grid: {
                            color: "rgba(255, 255, 255, 0.055)",
                            tickLength: 0,
                        },
                        ticks: {
                            stepSize: 25,
                            padding: 8,
                        },
                    },
                    x: {
                        border: { display: false },
                        grid: { display: false },
                        ticks: {
                            maxRotation: 0,
                            autoSkip: true,
                            padding: 6,
                        },
                    },
                },
                plugins: {
                    legend: { display: false },
                    tooltip: {
                        backgroundColor: "#090d12",
                        borderColor: "rgba(255, 255, 255, 0.14)",
                        borderWidth: 1,
                        padding: 10,
                        cornerRadius: 8,
                        titleColor: "#eef3f8",
                        bodyColor: "#00e676",
                        displayColors: false,
                        callbacks: {
                            label: (context) => `Score: ${context.parsed.y} / 100`,
                        },
                    },
                },
            },
        });
    }

    // 2. Vulnerability Distribution Doughnut Chart
    const distCanvas = document.getElementById("severityChart");
    const dist = stats.severity_distribution || {};
    const distValues = [
        Number(dist.Critical || 0),
        Number(dist.High || 0),
        Number(dist.Medium || 0),
        Number(dist.Low || 0),
        Number(dist.Passed || 0),
    ];

    if (distCanvas && distValues.some((v) => v > 0)) {
        new Chart(distCanvas, {
            type: "doughnut",
            data: {
                labels: ["Critical", "High", "Medium", "Low", "Passed"],
                datasets: [
                    {
                        data: distValues,
                        backgroundColor: [
                            "#ef4444",
                            "#f97316",
                            "#eab308",
                            "#3b82f6",
                            "#22c55e",
                        ],
                        borderColor: "#0e141c",
                        borderWidth: 2,
                        borderRadius: 4,
                        spacing: 2,
                        hoverOffset: 5,
                    },
                ],
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                cutout: "72%",
                plugins: {
                    legend: {
                        position: "bottom",
                        labels: {
                            padding: 16,
                            boxWidth: 10,
                            boxHeight: 10,
                            usePointStyle: true,
                            pointStyle: "circle",
                        },
                    },
                    tooltip: {
                        backgroundColor: "#090d12",
                        borderColor: "rgba(255, 255, 255, 0.14)",
                        borderWidth: 1,
                        padding: 10,
                        cornerRadius: 8,
                    },
                },
            },
        });
    }
});

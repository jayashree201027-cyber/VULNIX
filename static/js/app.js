/* VULNIX Core Frontend Controller — Safe DOM, Sidebar Drawer & Form Handling */

document.addEventListener("DOMContentLoaded", () => {
    const navToggle = document.getElementById("nav-toggle");
    const sidebar = document.getElementById("sidebar");
    const backdrop = document.getElementById("sidebar-backdrop");

    const closeSidebar = () => {
        if (!sidebar || !navToggle) return;
        sidebar.classList.remove("open");
        if (backdrop) backdrop.classList.remove("open");
        navToggle.setAttribute("aria-expanded", "false");
    };

    if (navToggle && sidebar) {
        navToggle.addEventListener("click", () => {
            const isOpen = sidebar.classList.toggle("open");
            if (backdrop) backdrop.classList.toggle("open", isOpen);
            navToggle.setAttribute("aria-expanded", String(isOpen));
        });

        if (backdrop) {
            backdrop.addEventListener("click", closeSidebar);
        }

        document.addEventListener("keydown", (event) => {
            if (event.key === "Escape" && sidebar.classList.contains("open")) {
                closeSidebar();
            }
        });
    }

    const printBtn = document.getElementById("print-report-btn");
    if (printBtn) {
        printBtn.addEventListener("click", () => {
            window.print();
        });
    }

    const scanForm = document.getElementById("scan-form");
    if (scanForm) {
        initScanForm(scanForm);
    }
});

function validateUrlClientSide(rawUrl) {
    const trimmed = rawUrl.trim();
    if (!trimmed) {
        return "Please enter a target URL (for example, https://example.com).";
    }
    if (trimmed.length > 2048) {
        return "URL exceeds the maximum allowed length of 2048 characters.";
    }
    let parsed;
    try {
        parsed = new URL(trimmed);
    } catch {
        return "Invalid URL format. Include http:// or https:// (e.g., https://example.com).";
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        return "Only http:// and https:// protocols are permitted.";
    }
    if (parsed.username || parsed.password) {
        return "Embedded credentials in URLs are not permitted.";
    }
    const host = parsed.hostname.toLowerCase();
    if (
        !host ||
        host === "localhost" ||
        host.endsWith(".localhost") ||
        host.endsWith(".local") ||
        host.endsWith(".internal")
    ) {
        return "Localhost and internal hostnames cannot be scanned.";
    }
    return null;
}

function initScanForm(form) {
    const urlInput = document.getElementById("target-url");
    const authCheckbox = document.getElementById("auth-confirm");
    const portsCheckbox = document.getElementById("port-check");
    const submitBtn = document.getElementById("scan-submit-btn");
    const btnText = document.getElementById("scan-btn-text");
    const btnSpinner = document.getElementById("scan-btn-spinner");
    const errorBox = document.getElementById("scan-error");
    const statusBox = document.getElementById("scan-status");
    const csrfMeta = document.querySelector('meta[name="csrf-token"]');

    const setFeedback = (type, message) => {
        if (type === "error") {
            errorBox.textContent = message;
            errorBox.hidden = !message;
            statusBox.hidden = true;
            statusBox.textContent = "";
        } else if (type === "info") {
            statusBox.textContent = message;
            statusBox.hidden = !message;
            errorBox.hidden = true;
            errorBox.textContent = "";
        } else {
            errorBox.hidden = true;
            errorBox.textContent = "";
            statusBox.hidden = true;
            statusBox.textContent = "";
        }
    };

    const setLoading = (loading) => {
        submitBtn.disabled = loading;
        urlInput.disabled = loading;
        authCheckbox.disabled = loading;
        if (portsCheckbox) {
            portsCheckbox.disabled = loading;
        }
        btnSpinner.hidden = !loading;
        btnText.textContent = loading ? "Running Passive Security Checks..." : "Run Assessment";
    };

    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        setFeedback("clear", "");

        const rawUrl = urlInput.value.trim();
        const clientError = validateUrlClientSide(rawUrl);
        if (clientError) {
            setFeedback("error", clientError);
            urlInput.focus();
            return;
        }

        if (!authCheckbox.checked) {
            setFeedback(
                "error",
                "Please confirm that you own or have explicit permission to scan this target."
            );
            authCheckbox.focus();
            return;
        }

        const csrfToken = csrfMeta ? csrfMeta.getAttribute("content") || "" : "";
        setLoading(true);
        setFeedback(
            "info",
            "Validating target DNS, inspecting TLS certificate, HTTP headers, cookies, and robots.txt..."
        );

        try {
            const response = await fetch("/api/scan", {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    "X-CSRF-Token": csrfToken,
                },
                body: JSON.stringify({
                    url: rawUrl,
                    authorized: true,
                    check_ports: Boolean(portsCheckbox && portsCheckbox.checked),
                }),
            });

            let data = null;
            try {
                data = await response.json();
            } catch {
                data = null;
            }

            if (!response.ok) {
                const msg =
                    data && typeof data.error === "string"
                        ? data.error
                        : "The scan could not be completed. Please verify the URL and try again.";
                setFeedback("error", msg);
                setLoading(false);
                return;
            }

            if (
                data &&
                typeof data.redirect_url === "string" &&
                data.redirect_url.startsWith("/scan/")
            ) {
                window.location.assign(data.redirect_url);
            } else {
                setFeedback("error", "Unexpected server response received.");
                setLoading(false);
            }
        } catch {
            setFeedback(
                "error",
                "Network error communicating with the VULNIX server. Please ensure the server is running."
            );
            setLoading(false);
        }
    });
}

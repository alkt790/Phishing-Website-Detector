// ===============================
// PHISHING WEBSITE DETECTOR
// SCRIPT.JS - PART 1
// ===============================

// HTML Elements
const urlInput = document.getElementById("urlInput");
const scanBtn = document.getElementById("scanBtn");
const loader = document.getElementById("loader");
const progressBar = document.getElementById("progressBar");

const result = document.getElementById("result");
const statusText = document.getElementById("status");
const riskScore = document.getElementById("riskScore");
const reasonsList = document.getElementById("reasons");

const historyDiv = document.getElementById("history");
const clearHistoryBtn = document.getElementById("clearHistory");

// Load history when page loads
window.addEventListener("load", loadHistory);

// Scan button
scanBtn.addEventListener("click", startScan);

// Enter key support
urlInput.addEventListener("keypress", function (e) {
    if (e.key === "Enter") {
        startScan();
    }
});

// ===============================
// START SCAN
// ===============================

function startScan() {

    const url = urlInput.value.trim();

    if (url === "") {
        alert("Please enter a website URL.");
        return;
    }

    loader.style.display = "block";
    progressBar.style.width = "0%";

    result.style.display = "none";

    let progress = 0;

    const interval = setInterval(() => {

        progress += 5;

        progressBar.style.width = progress + "%";

        if (progress >= 100) {

            clearInterval(interval);

            loader.style.display = "none";

            analyzeURL(url);

        }

    }, 50);

}

// ===============================
// ANALYZE URL
// ===============================

function analyzeURL(url) {

    let score = 0;

    let reasons = [];

    // Validation
    if (!url.startsWith("http://") && !url.startsWith("https://")) {

        reasons.push("URL does not start with http:// or https://");

        score += 15;

    }

    // HTTPS Check
    if (url.startsWith("http://")) {

        reasons.push("Website is not using HTTPS.");

        score += 20;

    }

        // ===============================
    // IP Address Detection
    // ===============================

    const ipRegex =
        /^(https?:\/\/)?(\d{1,3}\.){3}\d{1,3}(\/.*)?$/;

    if (ipRegex.test(url)) {

        reasons.push("URL contains an IP address instead of a domain.");

        score += 25;

    }

    // ===============================
    // '@' Symbol Check
    // ===============================

    if (url.includes("@")) {

        reasons.push("URL contains '@' symbol.");

        score += 20;

    }

    // ===============================
    // URL Length
    // ===============================

    if (url.length > 75) {

        reasons.push("URL is unusually long.");

        score += 10;

    }

    // ===============================
    // Too Many Dots
    // ===============================

    const dotCount = (url.match(/\./g) || []).length;

    if (dotCount > 3) {

        reasons.push("Too many subdomains detected.");

        score += 10;

    }

    // ===============================
    // Too Many Hyphens
    // ===============================

    const hyphenCount = (url.match(/-/g) || []).length;

    if (hyphenCount >= 3) {

        reasons.push("Too many hyphens in domain.");

        score += 10;

    }

    // ===============================
    // URL Shorteners
    // ===============================

    const shorteners = [

        "bit.ly",
        "tinyurl.com",
        "goo.gl",
        "ow.ly",
        "t.co",
        "is.gd",
        "buff.ly",
        "rebrand.ly",
        "cutt.ly"

    ];

    shorteners.forEach(site => {

        if (url.includes(site)) {

            reasons.push("URL uses a shortened link.");

            score += 20;

        }

    });

    // ===============================
    // Suspicious Keywords
    // ===============================

    const keywords = [

        "login",
        "signin",
        "verify",
        "secure",
        "update",
        "bank",
        "wallet",
        "account",
        "password",
        "confirm",
        "gift",
        "reward",
        "paypal",
        "amazon",
        "crypto"

    ];

    keywords.forEach(word => {

        if (url.toLowerCase().includes(word)) {

            reasons.push(`Contains suspicious keyword "${word}".`);

            score += 5;

        }

    });

    // Maximum score = 100

    if (score > 100) {

        score = 100;

    }

        // ===============================
    // DISPLAY RESULT
    // ===============================

    result.style.display = "block";

    riskScore.textContent = score + "%";

    reasonsList.innerHTML = "";

    if (reasons.length === 0) {

        reasons.push("No suspicious indicators were found.");

    }

    reasons.forEach(reason => {

        const li = document.createElement("li");

        li.textContent = reason;

        reasonsList.appendChild(li);

    });

    // ===============================
    // STATUS
    // ===============================

    statusText.classList.remove(
        "safe",
        "warning",
        "danger"
    );

    let status = "";

    if (score <= 25) {

        status = "✅ Safe";

        statusText.classList.add("safe");

    }

    else if (score <= 60) {

        status = "⚠ Suspicious";

        statusText.classList.add("warning");

    }

    else {

        status = "❌ Dangerous";

        statusText.classList.add("danger");

    }

    statusText.textContent = status;

    // Save History
    saveHistory(url, score, status);

}

// ===============================
// SAVE HISTORY
// ===============================

function saveHistory(url, score, status) {

    const history =
        JSON.parse(localStorage.getItem("scanHistory")) || [];

    history.unshift({

        url,
        score,
        status,
        time: new Date().toLocaleString()

    });

    if (history.length > 10) {

        history.pop();

    }

    localStorage.setItem(
        "scanHistory",
        JSON.stringify(history)
    );

    loadHistory();

}// ===============================
// LOAD HISTORY
// ===============================

function loadHistory() {

    const history =
        JSON.parse(localStorage.getItem("scanHistory")) || [];

    if (history.length === 0) {

        historyDiv.innerHTML = `
            <p class="empty">
                No scans yet.
            </p>
        `;

        return;

    }

    historyDiv.innerHTML = "";

    history.forEach(item => {

        const div = document.createElement("div");

        div.className = "history-item";

        div.innerHTML = `

            <strong>${item.status}</strong>

            <br><br>

            <b>URL:</b>

            ${item.url}

            <br>

            <b>Risk:</b>

            ${item.score}%

            <br>

            <small>

                ${item.time}

            </small>

        `;

        historyDiv.appendChild(div);

    });

}

// ===============================
// CLEAR HISTORY
// ===============================

clearHistoryBtn.addEventListener("click", () => {

    const confirmDelete = confirm(
        "Are you sure you want to clear all scan history?"
    );

    if (!confirmDelete) return;

    localStorage.removeItem("scanHistory");

    loadHistory();

});

// ===============================
// RESET SCAN
// ===============================

function resetScanner() {

    statusText.textContent = "Waiting for Scan...";

    statusText.classList.remove(
        "safe",
        "warning",
        "danger"
    );

    riskScore.textContent = "0%";

    reasonsList.innerHTML = "";

}

// ===============================
// OPTIONAL:
// Reset when user edits URL
// ===============================

urlInput.addEventListener("input", resetScanner);

// ===============================
// INITIALIZE
// ===============================

resetScanner();

loadHistory();
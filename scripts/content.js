
// MailSentinel - Gmail Content Script


// --------------------------------------------------
// 1. EXTRACT EMAIL INFORMATION
// --------------------------------------------------

function extractEmail() {

    const emailBody = document.querySelector(".a3s");
    const subject = document.querySelector("h2.hP");
    const sender = document.querySelector(".gD");

    if (!emailBody) {
        return null;
    }

    const links = Array.from(
        emailBody.querySelectorAll("a[href]")
    )
        .map(link => link.href)
        .filter(url =>
            url.startsWith("http://") ||
            url.startsWith("https://")
        );

    return {
        subject: subject?.innerText || "Unknown subject",

        sender:
            sender?.getAttribute("email") ||
            sender?.innerText ||
            "Unknown sender",

        body: emailBody.innerText,

        urls: [...new Set(links)]
    };
}


// --------------------------------------------------
// 2. DISPLAY SECURITY WARNING
// --------------------------------------------------

function displayWarning(emailBody, results) {

    // Remove an earlier warning, if present.
    const existingWarning = emailBody.querySelector(
        "#mailsentinel-warning"
    );

    if (existingWarning) {
        existingWarning.remove();
    }

    const maliciousResults = results.filter(
        result => result.is_malicious === true
    );

    if (maliciousResults.length === 0) {
        return;
    }

    const warning = document.createElement("div");

    warning.id = "mailsentinel-warning";

    warning.style.cssText = `
        background: #fff0f0;
        border: 2px solid #d93025;
        border-radius: 8px;
        padding: 14px;
        margin: 12px 0;
        color: #b3261e;
        font-family: Arial, sans-serif;
    `;

    const heading = document.createElement("strong");
    heading.textContent = "⚠ MailSentinel: Potential Phishing Threat";

    const description = document.createElement("p");
    description.textContent =
        "Google Safe Browsing identified potentially malicious URL(s) in this email. Avoid opening these links.";

    warning.appendChild(heading);
    warning.appendChild(description);

    maliciousResults.forEach(result => {

        const urlText = document.createElement("p");

        // Use textContent to prevent HTML injection.
        urlText.textContent =
            "Threat URL: " + result.url;

        warning.appendChild(urlText);
    });

    emailBody.prepend(warning);
}


// --------------------------------------------------
// 3. CHECK URLS THROUGH BACKGROUND SCRIPT
// --------------------------------------------------

async function analyzeEmail(email, emailBody) {

    if (!email.urls.length) {
        console.log("MailSentinel: No URLs found in this email.");
        return;
    }

    console.log(
        "MailSentinel: Checking URLs:",
        email.urls
    );

    const results = await Promise.all(

        email.urls.map(async url => {

            try {

                const result = await chrome.runtime.sendMessage({

                    action: "CHECK_URL",

                    url: url

                });

                return {
                    ...result,
                    url: url
                };

            } catch (error) {

                console.error(
                    "MailSentinel URL check failed:",
                    error
                );

                return {
                    status: "error",
                    is_malicious: null,
                    url: url,
                    message: "Unable to check this URL."
                };
            }
        })
    );

    console.log(
        "MailSentinel: URL analysis results:",
        results
    );

    // Show a warning if Google identifies a malicious URL.
    displayWarning(emailBody, results);

}


// --------------------------------------------------
// 4. SCAN OPENED GMAIL MESSAGE
// --------------------------------------------------

let lastScannedKey = "";

async function scanOpenedEmail() {

    const email = extractEmail();

    if (!email) {
        return;
    }

    // Avoid repeatedly scanning the same message.
    const scanKey = JSON.stringify({
        subject: email.subject,
        sender: email.sender,
        urls: email.urls
    });

    if (scanKey === lastScannedKey) {
        return;
    }

    lastScannedKey = scanKey;

    console.log(
        "MailSentinel: Analyzing email:",
        email.subject
    );

    const emailBody = document.querySelector(".a3s");

    await analyzeEmail(email, emailBody);
}


// --------------------------------------------------
// 5. OBSERVE GMAIL NAVIGATION
// --------------------------------------------------

// Gmail is a dynamic single-page application.
// Observe changes when messages are opened.

let scanTimer;

const observer = new MutationObserver(() => {

    clearTimeout(scanTimer);

    scanTimer = setTimeout(
        scanOpenedEmail,
        800
    );

});

observer.observe(document.body, {

    childList: true,

    subtree: true

});


// Run once when the script loads.
scanOpenedEmail();

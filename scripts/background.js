
importScripts("../services/threatIntel.js");

// Listen for messages from other extension components.
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {

    // Handle URL checking requests.
    if (message.action === "CHECK_URL") {

        MailSentinelThreatIntel.checkUrl(message.url)
            .then(result => {
                sendResponse(result);
            })
            .catch(error => {
                sendResponse({
                    status: "error",
                    is_malicious: null,
                    message: error.message
                });
            });

        // Keep the message channel open for the async response.
        return true;
    }
});

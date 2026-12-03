
// MailSentinel - Threat Intelligence Service

const MailSentinelThreatIntel = {

    // Flask backend URL
    API_URL: "http://127.0.0.1:5000/api/check-url",

    // Check a URL using Google Safe Browsing
    async checkUrl(url) {

        try {

            // Send URL to Flask backend
            const response = await fetch(this.API_URL, {
                method: "POST",

                headers: {
                    "Content-Type": "application/json"
                },

                body: JSON.stringify({
                    url: url
                })
            });

            // Read backend response
            const result = await response.json();

            // Handle unsuccessful HTTP responses
            if (!response.ok) {
                throw new Error(
                    result.message || "Threat intelligence request failed."
                );
            }

            return result;

        } catch (error) {

            console.error(
                "MailSentinel Threat Intelligence Error:",
                error.message
            );

            return {
                status: "error",
                is_malicious: null,
                threat_types: [],
                message: error.message
            };
        }
    }
};

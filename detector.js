
function analyzeEmail(email) {

    let score = 0;
    let reasons = [];

    const text = email.toLowerCase();

    // 1. Check suspicious keywords

    const suspiciousWords = [
        "urgent action required",
        "account suspended",
        "verify your account",
        "click here immediately",
        "limited time",
        "unusual activity",
        "account will be closed",
        "immediate action required"
    ];

    suspiciousWords.forEach(word => {

        if (text.includes(word)) {

            score += 15;

            reasons.push(
                "Urgent or threatening language detected: " + word
            );

        }

    });


    // 2. Check sensitive information requests

    const sensitiveWords = [
        "enter your password",
        "share your otp",
        "provide your otp",
        "credit card details",
        "bank account details",
        "login credentials",
        "confirm your password",
        "social security number"
    ];

    sensitiveWords.forEach(word => {

        if (text.includes(word)) {

            score += 15;

            reasons.push(
                "Sensitive information request detected: " + word
            );

        }

    });


    // 3. Extract URLs

    const urls = email.match(/https?:\/\/[^\s<>"']+/gi) || [];

    const shorteners = [
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "shorturl.at",
        "is.gd",
        "cutt.ly"
    ];

    urls.forEach(link => {

        try {

            const cleanedLink = link.replace(/[),.!?]+$/, "");

            const url = new URL(cleanedLink);

            const hostname = url.hostname.toLowerCase();

            // Check URL shorteners

            if (shorteners.includes(hostname)) {

                score += 20;

                reasons.push(
                    "URL shortener detected: " + hostname
                );

            }

            // Check IP address instead of domain

            const ipPattern =
                /^\d{1,3}(\.\d{1,3}){3}$/;

            if (ipPattern.test(hostname)) {

                score += 25;

                reasons.push(
                    "IP address used instead of domain name"
                );

            }

            // Check embedded credentials

            if (url.username || url.password) {

                score += 25;

                reasons.push(
                    "URL contains embedded login credentials"
                );

            }

        } catch (error) {

            score += 10;

            reasons.push(
                "Malformed or invalid URL detected"
            );

        }

    });


    // 4. Calculate final score

    score = Math.min(score, 100);


    // 5. Classify email risk

    let verdict;
    let riskLevel;

    if (score >= 50) {

        verdict = "HIGH RISK - Potential Phishing";
        riskLevel = "high";

    } else if (score >= 20) {

        verdict = "MEDIUM RISK - Suspicious Email";
        riskLevel = "medium";

    } else {

        verdict = "LOW RISK - No Major Warning Signs";
        riskLevel = "low";

    }


    // 6. Return results

    if (reasons.length === 0) {

        reasons.push(
            "No suspicious patterns detected by current rules."
        );

    }

    return {

        score: score,
        verdict: verdict,
        riskLevel: riskLevel,
        reasons: reasons

    };

}

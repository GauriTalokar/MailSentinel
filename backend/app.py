
import os
import re

import requests

from flask import Flask, request, jsonify
from flask_cors import CORS
from dotenv import load_dotenv
from urllib.parse import urlsplit


# --------------------------------------------------
# 1. INITIALIZE FLASK
# --------------------------------------------------

# Load environment variables from backend/.env
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"))

app = Flask(__name__)

# Allow local development and Chrome extension origins.
# We will narrow this to your exact extension ID later.
CORS(
    app,
    origins=re.compile(
        r"^(chrome-extension://[a-p]{32}|http://localhost:\d+|http://127\.0\.0\.1:\d+)$"
    )
)


# --------------------------------------------------
# 2. GOOGLE SAFE BROWSING CONFIGURATION
# --------------------------------------------------

GOOGLE_API_KEY = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY")

GOOGLE_API_URL = (
    "https://safebrowsing.googleapis.com/v4/threatMatches:find"
)


# --------------------------------------------------
# 3. URL VALIDATION
# --------------------------------------------------

def validate_url(url):

    if not isinstance(url, str):
        return False

    url = url.strip()

    if not url or len(url) > 2048:
        return False

    try:

        parsed = urlsplit(url)

        if parsed.scheme not in ("http", "https"):
            return False

        if not parsed.hostname:
            return False

        # Reject URLs containing embedded usernames or passwords.
        if parsed.username or parsed.password:
            return False

        # Validate the port if supplied.
        if parsed.port is not None:
            if not 1 <= parsed.port <= 65535:
                return False

        return True

    except ValueError:

        return False


# --------------------------------------------------
# 4. HEALTH CHECK ENDPOINT
# --------------------------------------------------

@app.route("/health", methods=["GET"])
def health():

    return jsonify({
        "status": "running",
        "project": "MailSentinel",
        "service": "Flask Backend"
    }), 200


# --------------------------------------------------
# 5. GOOGLE SAFE BROWSING URL CHECK
# --------------------------------------------------

@app.route("/api/check-url", methods=["POST"])
def check_url():

    # Check whether the API key is configured.

    if not GOOGLE_API_KEY:

        return jsonify({
            "status": "error",
            "message": "Google Safe Browsing API key is not configured."
        }), 500


    # Read incoming JSON.

    data = request.get_json(silent=True)

    if not isinstance(data, dict):

        return jsonify({
            "status": "error",
            "message": "A valid JSON request is required."
        }), 400


    url = data.get("url")


    # Validate the submitted URL.

    if not validate_url(url):

        return jsonify({
            "status": "error",
            "message": "Invalid URL. Only valid HTTP and HTTPS URLs are accepted."
        }), 400


    url = url.strip()


    # Prepare Google Safe Browsing v4 request.

    request_body = {

        "client": {
            "clientId": "MailSentinel",
            "clientVersion": "1.0"
        },

        "threatInfo": {

            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION"
            ],

            "platformTypes": [
                "ANY_PLATFORM"
            ],

            "threatEntryTypes": [
                "URL"
            ],

            "threatEntries": [
                {
                    "url": url
                }
            ]
        }
    }


    # Prepare API key separately from the request body.

    params = {
        "key": GOOGLE_API_KEY
    }


    # Send request to Google Safe Browsing.

    try:

        response = requests.post(
            GOOGLE_API_URL,
            params=params,
            json=request_body,
            timeout=15
        )

        response.raise_for_status()

        result = response.json()

        matches = result.get("matches", [])


        # Google identified a threat.

        if matches:

            matched_threats = list(set(
                match.get("threatType", "UNKNOWN")
                for match in matches
            ))

            return jsonify({

                "status": "malicious",
                "url": url,
                "is_malicious": True,
                "threat_types": matched_threats,

                "message": (
                    "Google Safe Browsing identified a potential threat."
                )

            }), 200


        # No known threats were returned.

        return jsonify({

            "status": "clean",
            "url": url,
            "is_malicious": False,
            "threat_types": [],

            "message": (
                "No known threats were found by Google Safe Browsing."
            )

        }), 200


    # Handle request timeout.

    except requests.exceptions.Timeout:

        return jsonify({

            "status": "error",
            "message": "Google Safe Browsing request timed out."

        }), 504


    # Handle Google API HTTP errors.

    except requests.exceptions.HTTPError as error:

        status_code = (
            error.response.status_code
            if error.response is not None
            else 502
        )

        if status_code in (400, 403, 429):

            message = (
                "Google API rejected the request. "
                "Check API configuration, access and quota."
            )

        else:

            message = (
                "Google Safe Browsing service returned an error."
            )

        # Print diagnostic information without exposing the API key.

        print(
            "Google API HTTP error:",
            status_code,
            error.response.text[:300] if error.response is not None else ""
        )

        return jsonify({

            "status": "error",
            "message": message

        }), 502


    # Handle connection errors.

    except requests.exceptions.RequestException as error:

        print(
            f"Google connection error ({type(error).__name__}): {error}"
        )

        return jsonify({

            "status": "error",
            "message": "Could not connect to Google Safe Browsing."

        }), 502


    # Handle invalid JSON response.

    except ValueError:

        return jsonify({

            "status": "error",
            "message": "Google returned an invalid response."

        }), 502


# --------------------------------------------------
# 6. RUN FLASK SERVER
# --------------------------------------------------

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )

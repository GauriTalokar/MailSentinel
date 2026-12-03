# MailSentinel – Phishing Email Detection Chrome Extension

MailSentinel is a Chrome extension designed to identify potentially malicious URLs in Gmail messages and alert users about possible phishing threats.

The project combines rule-based phishing detection with Google Safe Browsing threat intelligence through a Python Flask backend.

## Features

- Manual email analysis using rule-based detection.
- Automatic extraction of email content from Gmail.
- URL extraction from opened email messages.
- Malicious URL checking using Google Safe Browsing.
- Risk assessment based on suspicious email characteristics.
- Warning banners displayed inside Gmail when malicious URLs are detected.

## Technology Stack

| Component | Technologies |
|---|---|
| Frontend | HTML, CSS, JavaScript |
| Browser Extension | Chrome Extension Manifest V3 |
| Backend | Python, Flask |
| Threat Intelligence | Google Safe Browsing API |
| Communication | REST API |

## Project Architecture

1. Gmail messages are accessed by the Chrome extension.
2. The content script extracts email details and URLs.
3. Extracted URLs are sent to the background service worker.
4. The Flask backend receives URL-checking requests.
5. Google Safe Browsing checks URLs against known threats.
6. MailSentinel displays a warning inside Gmail when a malicious URL is identified.

## Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/YOUR_USERNAME/MailSentinel.git
cd MailSentinel
```

### 2. Set up the Python backend

```bash
cd backend
python -m venv venv
```

Activate the virtual environment on Windows:

```powershell
.\venv\Scripts\Activate.ps1
```

Install dependencies:

```bash
pip install -r requirements.txt
```

### 3. Configure the API key

Create a `.env` file inside the backend folder:

```env
GOOGLE_SAFE_BROWSING_API_KEY=YOUR_API_KEY
```

Obtain your own API key through Google Cloud. Never commit your `.env` file.

### 4. Start the Flask backend

```bash
python app.py
```

The backend runs locally at:

`http://127.0.0.1:5000`

### 5. Load the Chrome extension

1. Open `chrome://extensions` in Google Chrome.
2. Enable Developer mode.
3. Select Load unpacked.
4. Choose the MailSentinel project folder.
5. Open Gmail and test the extension using a safe test email.

## Testing

The prototype was tested using Google's Safe Browsing test URL:

`https://testsafebrowsing.appspot.com/s/malware.html`

The extension successfully detected the test URL and displayed a warning banner inside Gmail.

## Project Limitations

- Detection relies partly on known threat intelligence and rule-based analysis.
- A clean URL result does not guarantee that an email is safe.
- The Flask backend currently runs locally.
- VirusTotal and machine-learning-based email classification are not implemented.

## Disclaimer

MailSentinel is an educational cybersecurity project and is not a replacement for professional email security solutions.

## Author

Developed as a cybersecurity portfolio project.
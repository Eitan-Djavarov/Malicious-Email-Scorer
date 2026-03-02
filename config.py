import os
from dotenv import load_dotenv

# Load environment variables from the .env file
load_dotenv()

# --- Security Policy ---
# Thresholds for determining the final verdict
THRESHOLD_MALICIOUS = 75
THRESHOLD_SUSPICIOUS = 35

# --- Scoring Logic ---
# Weights assigned to each detected risk signal
BASE_SCORE = 20
CONTENT_PHISHING_POINTS = 35
SUSPICIOUS_TLD_POINTS = 35
DMARC_FAIL_POINTS = 55
MAX_LINK_SCORE = 25

# --- External Services ---
# API key for VirusTotal integration
VT_API_KEY = os.getenv("VT_API_KEY")

# --- Infrastructure ---
# Database file name for scan history
DB_NAME = 'email_security.db'
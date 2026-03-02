# Malicious Email Scorer - Gmail Add-on

## Project Overview
This project is a Gmail Add-on designed to enhance security awareness by analyzing incoming emails for malicious indicators. It evaluates email content, metadata, and external threat intelligence to produce a risk score and a clear, explainable verdict.

## Architecture & Design
The solution implements a **Modular and Asynchronous Architecture** to ensure clean design, high performance, and separation of concerns:



* **Core API (`main.py`)**: Acts as the orchestrator, receiving requests from the Gmail Add-on and coordinating the scan flow using asynchronous execution.
* **Risk Engine (`analyzer.py`)**: A class-based engine that runs multiple "Inspectors" in parallel to evaluate different risk vectors simultaneously.
* **External Services (`services.py`)**: Manages dynamic enrichment via third-party security APIs like VirusTotal.
* **Data Layer (`database.py`)**: Handles persistent storage for scan history using SQLite.
* **Central Configuration (`config.py`)**: Centralizes the security policy, detection thresholds, and scoring weights.

## Implemented Features
* **Dynamic Threat Intelligence**: Real-time URL reputation checks using the **VirusTotal API**.
* **Social Engineering Analysis**: Multi-pattern detection identifying urgency, account suspension notices, and phishing keywords.
* **Metadata & Auth Inspection**: Comprehensive analysis of sender TLDs and DMARC authentication results.
* **Asynchronous Risk Engine**: High-performance scoring engine using `asyncio` to process multiple signals without blocking.
* **Explainable Verdicts**: Detailed "Signals" that provide transparency on why an email received its specific score, meeting security awareness requirements.
* **Management Console & History**: A dedicated interface for users to view previous scan results and manage security preferences.

## Detailed Component Breakdown

### 1. `analyzer.py` - The Risk Engine
* **Inspectors**: Implements the `BaseInspector` pattern with specialized classes (`ContentInspector`, `MetadataInspector`, `LinkInspector`) for modular risk assessment.
* **Asynchronous Execution**: Uses `asyncio.gather` to run all inspectors in parallel, ensuring minimal latency.
* **HomographInspector**: Detects deceptive sender domains.
* **AttachmentInspector**: Analyzes attachment metadata for high-risk indicators.
### 2. `database.py` - Persistence
* `init_db`: Ensures the SQLite schema is initialized for tracking user actions and scan results.
* `save_scan`: Persists every analysis result, including the sender, subject, score, and verdict.

### 3. `services.py` - Enrichment
* `check_url_vt`: Consults global threat intelligence to verify URL safety dynamically.
* `check_content_vt`: Performs hash-based lookups for email body templates to identify widespread phishing attacks.

### 4. `config.py` - Security Policy
* Centralizes all scoring logic and thresholds, allowing administrators to adjust the system's sensitivity (Policy Management) without modifying code.

## Security Policy & Scoring
The system maps cumulative risk signals to a final verdict:
* **MALICIOUS (Score >= 75)**: High-risk indicators found (e.g., VirusTotal matches or failed identity authentication).
* **SUSPICIOUS (Score >= 35)**: Potential risks requiring caution (e.g., suspicious domain extensions or high link density).
* **SAFE**: Emails with verified identities and no detected malicious patterns.

## Technical Stack
* **Backend**: Python, FastAPI, Uvicorn (Asynchronous Server).
* **Database**: SQLite.
* **Frontend**: Google Apps Script (GAS) using Workspace APIs.
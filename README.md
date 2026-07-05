# Guardian AI - Multi-Agent Scam Detector

Guardian AI is a cybersecurity web application developed using Python and Flask. It provides a unified orchestration interface for analyzing potential scam threats across hyperlinks, email addresses, and phone numbers. The system integrates specialized analysis agents, a dual generative-heuristic classification engine, a community-driven feedback loop, and a secure review sentinel for comments.

---

## Features

- **Automated Agent Routing**: Automatically classifies inputs and directs them to the respective analysis agent:
  - **Cortex-Link (LinkScamAgent)**: Checks URLs for suspicious protocol configurations, domain extensions, raw IP hosting, and brand typosquatting.
  - **Shield-Mail (EmailScamAgent)**: Detects public email handles impersonating official organizations, domain spoofing, and sender mismatches.
  - **Signal-Guard (PhoneScamAgent)**: Evaluates international routing formatting, premium-rate phone prefixes, and spoofed ID sequence lengths.
- **Dual-Engine Analysis Core**:
  - **Generative AI Core**: Integrates with the Google GenAI SDK (`gemini-2.5-flash`) using structured Pydantic schemas.
  - **Local Heuristics Fallback**: Evaluates risk patterns locally using threat signature heuristics when no API key is provided.
- **Secure Community Feedback**:
  - Retains a history of community verdicts and comments.
  - Dynamically adjusts the agent's threat rating and confidence metrics based on historical reports.
  - Features the **CommentReviewAgent** which scrubs PII (redacting names, emails, and links), blocks prompt injection overrides, and discards automated AI-generated comments.
- **Glassmorphism Interface**: Featuring responsive styling, real-time agent routing indicators, and a terminal simulation log.

---

## Project Structure

```text
scam_detector_agent/
│
├── app.py                  # Flask backend and API router
├── agents.py               # Core agent classes, classifier, and review sentinel
├── gunicorn.conf.py        # Production server configuration
├── Dockerfile              # Container configuration (Python 3.12 Slim Trixie)
├── requirements.txt        # Package dependencies
├── reports.json            # Persistent database for community feedback
│
├── templates/
│   └── index.html          # Webapp main HTML structure
│
├── static/
│   ├── css/
│   │   └── style.css       # Visual styles and animations
│   └── js/
│       └── main.js         # Frontend router, validation, and logs player
│
└── tests/
    ├── test_agents.py      # Agent evaluation unit tests
    └── test_sanitation.py  # Comment review sentinel unit tests
```

---

## Local Installation

### Prerequisites
- Python 3.10 or higher (Python 3.12 recommended)
- Virtual Environment tool (`venv`)

### Setup Instructions
1. Navigate to the project directory:
   ```bash
   cd scam_detector_agent
   ```
2. Create and activate a virtual environment:
   - On Windows:
     ```powershell
     python -m venv venv
     .\venv\Scripts\activate
     ```
   - On Linux/macOS:
     ```bash
     python3 -m venv venv
     source venv/bin/activate
     ```
3. Install the dependencies:
   ```bash
   pip install -r requirements.txt
   ```
4. Start the Flask application:
   ```bash
   python app.py
   ```
5. Open your web browser and navigate to `http://localhost:5000`.

---

## Configuration

### Environment Variables
You can configure the application using environment variables or by creating a `.env` file in the project root:

```env
# Optional: Set your Gemini API key to enable live Generative AI analysis
GEMINI_API_KEY=your_gemini_api_key_here

# Optional: Set the production server port (default is 5000)
PORT=5000
```

---

## Production Deployment with Docker

This project includes a `Dockerfile` built on Docker Hub's official `python:3.12-slim-trixie` image, configured to run Gunicorn.

### 1. Build the Docker Image
```bash
docker build -t scam-detector-agent .
```

### 2. Run the Docker Container
```bash
docker run -d -p 5000:5000 --name scam-detector -e GEMINI_API_KEY="your-api-key" scam-detector-agent
```

### 3. Persistent Volumes
To persist community comments across container restarts, mount the `reports.json` database file from the host:
```bash
docker run -d -p 5000:5000 --name scam-detector -v $(pwd)/reports.json:/app/reports.json -e GEMINI_API_KEY="your-api-key" scam-detector-agent
```

---

## Running Unit Tests

Run the test suite to execute the validation assertions for the agents and comment reviewer:
```bash
python -m unittest discover -s tests
```

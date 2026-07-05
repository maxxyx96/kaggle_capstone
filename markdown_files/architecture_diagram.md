# Guardian AI Architecture Diagram

This document illustrates the structural layout and transactional flow of the Multi-Agent Scam Detection Portal. It details the client-side interaction, Flask backend routing, specialized threat analysis agents, comment review security sentinel, and local/external database layers.

## High-Level System Architecture

```mermaid
graph TD
    subgraph Client ["Client Tier (Browser UI)"]
        UI["HTML/CSS Interface"]
        JS["JavaScript Engine (main.js)"]
        UI -->|User Input| JS
    end

    subgraph App ["Application Tier (Flask Server)"]
        Router["app.py (Flask App)"]
        JS -->|POST /api/detect| Router
        JS -->|POST /api/report| Router
        JS -->|GET /api/reports| Router

        subgraph Core ["Security Core (agents.py)"]
            Classifier["detect_input_type()"]
            Coordinator["analyze_input()"]
            Reviewer["CommentReviewAgent"]
            
            subgraph Agents ["Specialized Analysis Agents"]
                LinkAgent["LinkScamAgent"]
                EmailAgent["EmailScamAgent"]
                PhoneAgent["PhoneScamAgent"]
            end
            
            Router -->|Validate Input| Classifier
            Classifier -->|Route Input| Coordinator
            Coordinator -->|Orchestrate| LinkAgent
            Coordinator -->|Orchestrate| EmailAgent
            Coordinator -->|Orchestrate| PhoneAgent

            Router -->|Validate Comment| Reviewer
        end
    end

    subgraph External ["Data & Integration Tier"]
        DB[(reports.json Database)]
        LLM[Google Gemini API]
        RuleEngine[Local Heuristics Fallback]

        LinkAgent -->|Check Heuristics| RuleEngine
        EmailAgent -->|Check Heuristics| RuleEngine
        PhoneAgent -->|Check Heuristics| RuleEngine

        LinkAgent -.->|Analyze Content| LLM
        EmailAgent -.->|Analyze Content| LLM
        PhoneAgent -.->|Analyze Content| LLM
        Reviewer -.->|Review Comments| LLM

        Reviewer -->|Scrubbed & Approved| DB
        Coordinator -->|Read Reports| DB
        Router -->|Fetch Activity Feed| DB
    end

    style UI fill:#1e293b,stroke:#6366f1,stroke-width:2px,color:#fff
    style JS fill:#1e293b,stroke:#6366f1,stroke-width:2px,color:#fff
    style Router fill:#0f172a,stroke:#3b82f6,stroke-width:2px,color:#fff
    style Coordinator fill:#0f172a,stroke:#10b981,stroke-width:2px,color:#fff
    style Classifier fill:#0f172a,stroke:#10b981,stroke-width:2px,color:#fff
    style Reviewer fill:#0f172a,stroke:#ef4444,stroke-width:2px,color:#fff
    style DB fill:#1e293b,stroke:#f59e0b,stroke-width:2px,color:#fff
    style LLM fill:#1e293b,stroke:#8b5cf6,stroke-width:2px,color:#fff
    style RuleEngine fill:#1e293b,stroke:#6b7280,stroke-width:2px,color:#fff
```

## Architectural Breakdown

### 1. Client Tier (Browser UI)
- **User Interface**: Handles input capture and renders threat results scorecard and community feeds.
- **JavaScript Engine**: Evaluates input structures in real-time, manages asynchronous API queries, executes visual console simulation logs, and performs initial client-side regex validations.

### 2. Application Tier (Flask Server)
- **Router (`app.py`)**: Exposes endpoint interfaces:
  - `/api/detect`: Receives target scans and invokes coordinator logic.
  - `/api/report`: Orchestrates security reviews and inserts new comments.
  - `/api/reports`: Retreives target-specific comments or global category feeds.
- **Classifier**: Parses inputs to dynamically assign targets to their respective agents based on structure checks.
- **Specialized Agents**: Subclasses executing independent domain rules (protocol, TLD, typosquatting), email reputation parameters (provider fraud, handle spoofing), or telephony routing rules (premium bands, invalid sequences).
- **Reviewer Sentinel**: Validates comments prior to submission to block prompt injections, filter automated AI content, and redact PII names, emails, and links.

### 3. Data & Integration Tier
- **Local Persistence (`reports.json`)**: Lightweight storage layer retaining historical community reports.
- **Google Gemini API**: External LLM (Gemini 2.5 Flash) model integration providing live generative threat reasoning.
- **Local Heuristics**: Custom rule fallback engine running localized threat signature checks if no API credentials are provided.

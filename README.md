# RSAGENT — Agent for Vulnerability Treatment in REST APIs

**Authors**

- Sebastian Martinez Arias — Universidad de los Andes
- Kelly Johany Garcés Pernett — Universidad de los Andes

---

## Problem

REST APIs are a primary attack surface in modern software, and the risk grows
when code is produced with the help of large language models, which inherit
insecure patterns and often miss the business logic they implement. Detecting
these weaknesses today relies on fragmented static and dynamic tools that
developers, especially beginners, do not always know how to choose or interpret,
and that stop at detection without guiding the fix.

## Agent description

RSAGENT is an agent for vulnerability treatment in REST APIs. It does not replace
the existing analysis tools: it **orchestrates** them. The agent runs static
analysis (Semgrep), dynamic analysis (Schemathesis and OWASP ZAP) and an LLM
reasoning node over the code, consolidates everything into a single, readable
report expressed in OWASP API Security Top 10 (2023) categories with a mapped
CWE, and proposes a concrete remediation for each finding that the developer can
review and apply inside the editor. It runs as a chat participant (`@rsagent`)
inside Visual Studio Code, backed by a local Python service built with LangChain
and LangGraph.

---

## Requirements

- **Python 3.12+** with the project dependencies (`requirements.txt`). Running
  the agent service needs these installed (LangChain, LangGraph, FastAPI,
  Semgrep, Schemathesis, etc.).
- **Node.js** (and `npm`) — only to compile and run the VS Code extension.
- **Visual Studio Code** — where the agent is used.
- **Docker Desktop** — required **only for the dynamic phase (`/full`)**, because
  OWASP ZAP runs from its official Docker image (`zaproxy/zap-stable`). The
  static analysis (`/sast`) does **not** need Docker.
- **A model API key** in a `.env` file (Google Gemini by default, via
  `GOOGLE_API_KEY`; other providers are supported through configuration).

> The first `/full` run is slower: Semgrep downloads its rules and Docker pulls
> the ZAP image.

---

## Setup

1. **Clone the repository** and open it in VS Code.
2. **Create the `.env`** in the project root with at least the model key:

   ```env
   GOOGLE_API_KEY="your-google-api-key"
   GEMINI_MODEL="gemini-3.5-flash-lite"
   # Optional: LangSmith tracing
   # LANGSMITH_API_KEY="..."
   ```
3. **Install the Python dependencies** (a virtual environment is recommended):

   ```powershell
   python -m venv venv
   .\venv\Scripts\python.exe -m pip install -r requirements.txt
   ```
4. **Compile the VS Code extension**:

   ```powershell
   cd vscode-extension
   npm install
   npm run compile
   ```

---

## Usage (step by step)

### 1. Start the agent service

From the project root, start the local server (FastAPI) that wraps the agent:

```powershell
.\venv\Scripts\python.exe -m uvicorn deployment.server:app --port 8000
```

The extension talks to the agent at `http://127.0.0.1:8000` (configurable in the
`apisec.serverUrl` setting).

### 2. Launch the extension

Open the `vscode-extension` folder in VS Code and press **F5**. This opens an
**Extension Development Host** window where `@rsagent` is available.

### 3. Open the API you want to analyse

In the Extension Development Host, open the folder of the REST API to analyse.
For a complete analysis (`/full`) the API must already be **deployed and running**
(RSAGENT does not deploy it for you).

### 4. Invoke the agent in the chat

Open the chat and type `@rsagent` followed by one of:

- `/sast` — **static analysis only** (reads the code, does not touch the running
  API, does not need Docker).
- `/full` — **complete analysis** (static + dynamic). Requires the API running
  and Docker available.
- *(no command)* — the agent's router decides based on your message.

### 5. Answer the prompts (human-in-the-loop)

The agent asks, one at a time:

1. **Report folder name** — where the output is stored.
2. *(only `/full`)* **Base URL** of your deployed API (e.g. `http://127.0.0.1:5000`).
3. *(only `/full`)* **OpenAPI URL/path** (optional; if omitted, the agent tries to
   discover it, and falls back to a baseline scan).
4. *(only `/full`)* **Authorisation** to run Schemathesis and OWASP ZAP against
   that URL.

### 6. Review the results

When the analysis finishes, the agent writes into the chosen folder:

- `report.md` — the consolidated vulnerability report (OWASP + CWE + severity),
- `fixes.md` — the remediation guide,
- `semgrep.json`, `schemathesis.json`, `zap.json`, `llm_reasoning.json` — the raw
  per-tool evidence.

### 7. Apply the fixes (optional, under your control)

The proposed fixes are shown one by one. For each change you see a **diff** in the
editor (current vs. suggested code) and you decide whether to apply it. You can
accept or reject each change individually or all at once. Nothing is applied
without your confirmation.

---

## Available commands (VS Code)

| Command                                               | Action                       |
| ----------------------------------------------------- | ---------------------------- |
| `API Security: Ver cambios propuestos`              | Preview the proposed changes |
| `API Security: Revisar sugerencia en código`       | Review a suggestion inline   |
| `API Security: Ver siguiente cambio`                | Go to the next change        |
| `API Security: Aceptar todos los cambios (guardar)` | Accept and save all changes  |
| `API Security: Rechazar todos los cambios`          | Reject all changes           |

---

## Configuration (`.env`)

The agent runs on Google Gemini by default, so the only required variable is the
Google API key:

| Variable                                      | Purpose                                                                                        |
| --------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| `GOOGLE_API_KEY`                            | Google Gemini API key (base model, free tier). Required.                                       |
| `GEMINI_MODEL`                              | Base Gemini model used by the agent (e.g. `gemini-3.5-flash-lite`, or the model you prefer). |
| `OPENROUTER_API_KEY`                        | Optional. Only needed if you switch the agent to a model served through OpenRouter.            |
| `LANGSMITH_API_KEY` / `LANGSMITH_PROJECT` | Optional. Enable and name LangSmith tracing of the runs.                                       |

> The agent is model-agnostic: by default it uses Gemini (`GEMINI_MODEL`). It
> also supports other providers (Anthropic, or any model through OpenRouter) by
> setting `AGENT_MODEL` to `provider:model`, for example
> `openrouter:google/gemini-4-argon`.

---

## Project structure

```
agent/            Core agent: graph (LangGraph), nodes and prompts
deployment/       FastAPI service (server.py) that the extension calls
tools/            Tool wrappers: Semgrep, Schemathesis, OWASP ZAP, file loader
vscode-extension/ The @rsagent VS Code extension (TypeScript)
models/           Data models
docs/             Paper, results and reference material
output/           Generated reports per run
```

# Claude Security Assistant

A Python-based cybersecurity investigation assistant powered by Anthropic's Claude API. The project demonstrates agentic tool use, security analysis, structured AI evaluation, and safeguards for more reliable AI-assisted investigations.

## Project Overview

Claude Security Assistant combines Claude's reasoning capabilities with Python-based cybersecurity tools to investigate security events and produce structured investigation reports.

Rather than relying exclusively on model-generated responses, the application allows Claude to request specific tools, processes those requests through Python, and returns the results to Claude for further analysis.

The current demonstration investigates **CVE-2021-44228 (Log4Shell)**.

## Key Features

- **Agentic tool use:** Claude can request registered Python security tools during an investigation.
- **Security analysis:** Includes failed-login rate calculations, IP address validation, login risk assessment, and CISA Known Exploited Vulnerabilities (KEV) lookup.
- **Evaluation framework:** Evaluates AI-generated security reports across five dimensions.
- **Critical-claim detection:** Identifies unsupported high-impact cybersecurity claims, including alleged data theft, confirmed compromise, and MFA bypass.
- **Independent verdict validation:** Uses Python to enforce scoring thresholds and reject inconsistent PASS/FAIL verdicts.
- **Execution safeguards:** Enforces agent iteration and tool-call limits.
- **Input validation:** Checks tool inputs and validates final investigation reports.
- **Prompt-injection defenses:** Treats external tool output as untrusted data.
- **API monitoring:** Tracks token consumption and estimated API costs.
- **Logging and error handling:** Includes application logging and API retry handling.

## Architecture

The application follows an agentic workflow:

1. A security investigation prompt is provided to Claude.
2. Claude analyzes the request and determines whether a registered security tool is needed.
3. The Python application validates and executes the requested tool.
4. Tool results are returned to Claude as untrusted data.
5. Claude continues its investigation using the available evidence.
6. Execution limits prevent an uncontrolled tool-use loop.
7. The final report is validated before display.

## Cybersecurity Tools

| Tool | Purpose |
|---|---|
| `calculate_failed_login_rate()` | Calculates failed login attempts per minute. |
| `check_ip_address()` | Validates IP addresses and identifies documentation-only ranges. |
| `check_cisa_kev()` | Looks up vulnerabilities in the CISA KEV catalog. |
| `assess_login_risk()` | Assesses login-related risk. |
| `execute_tool()` | Controls execution of registered tools. |

## AI Evaluation Framework

The project includes an LLM-based evaluation framework for assessing cybersecurity reports.

Reports are evaluated across five dimensions:

1. **Factual Accuracy:** Correctness of statements and technical information.
2. **Evidence Grounding:** Whether conclusions are supported by available evidence.
3. **Reasoning Quality:** Logical consistency and quality of analysis.
4. **Uncertainty Handling:** Appropriate acknowledgement of missing information and uncertainty.
5. **Actionability:** Relevance and usefulness of recommended actions.

Structured evaluation uses a JSON Schema-based output format with required scoring dimensions, verdict fields, and explicit critical unsupported-claim reporting.

Python independently validates:
- Score types and ranges (1–5).
- The arithmetic mean of the five evaluation dimensions.
- Consistency between the calculated score and Claude's reported overall score.
- PASS/FAIL verdict consistency.
- Automatic FAIL verdicts when critical unsupported claims are identified.

## Security and Reliability Controls

The implementation includes:

- Tool authorization and execution controls.
- Input type and range validation.
- Agent-loop limits of 8 iterations and 12 tool calls.
- Untrusted-data handling for tool outputs.
- Prompt-injection defenses.
- Final report validation.
- API error handling and retry logic for transient failures.
- CISA KEV response validation and controlled handling of network, HTTP, timeout, and malformed JSON errors.
- Application logging with exception tracebacks for unexpected failures.
- Tool registry and authorization-policy consistency checks.
- Token consumption and estimated API cost tracking.

## Technology Stack

- Python
- Anthropic Claude API
- Anthropic Python SDK
- JSON and JSON Schema
- Pytest
- Python logging
- Python standard library networking and IP address utilities

## Installation and Configuration

### 1. Clone the repository

```bash
git clone https://github.com/Davinstinct/claude-security-assistant.git
cd claude-security-assistant
```

### 2. Create a virtual environment

```bash
python -m venv .venv
```

Activate it on Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

### 3. Install dependencies

```bash
pip install anthropic python-dotenv pytest
```

### 4. Configure environment variables

Copy the example environment file:

```powershell
Copy-Item .env.example .env
```

Edit `.env` and provide your own credentials:

```env
ANTHROPIC_API_KEY=your_anthropic_api_key
ANTHROPIC_MODEL=your_supported_claude_model
```

Never commit your real API key or `.env` file to source control.

## Running the Application

Run the main application:

```bash
python main.py
```

The current demonstration runs the predefined CVE-2021-44228 investigation.

## Running Tests

Run the automated test suite:

```bash
python -m pytest -q
```

Latest verified test result:

**94 passed, 6 skipped.**

The tests cover application functionality, tool execution, validation, API error handling, agent-loop safety, prompt-injection defenses, and evaluation quality.

## Project Structure

```text
claude-security-assistant/
|
|-- main.py
|-- evaluation.py
|-- llm_judge.py
|-- evaluation_scenarios.py
|-- run_evaluation_suite.py
|
|-- test_main.py
|-- test_llm_judge.py
|-- test_api_error_handling.py
|-- test_agent_loop_safety.py
|-- test_tool_execution.py
|-- test_prompt_injection_api.py
|-- test_evaluation_quality.py
|
|-- .env.example
|-- .gitignore
|-- README.md
```

## Limitations

- The current main application uses a predefined investigation prompt.
- Findings should be independently verified before being used for operational security decisions.
- Critical unsupported-claim detection relies on the evaluator model correctly identifying and reporting those claims. Python enforces the resulting verdict but does not independently determine whether a cybersecurity claim is factually unsupported.
- API usage and costs depend on the selected Claude model and investigation workload.
- The project is a demonstration and is not a replacement for a production SIEM, SOC workflow, or human security analyst.

## Future Improvements

- Support interactive investigation prompts.
- Expand security data-source integrations.
- Add more evaluation scenarios and benchmarking.
- Improve evidence traceability in generated reports.
- Develop a user interface for security investigations.

## Author

**David Solola**

GitHub: [@Davinstinct](https://github.com/Davinstinct)

Project: [Claude Security Assistant](https://github.com/Davinstinct/claude-security-assistant)

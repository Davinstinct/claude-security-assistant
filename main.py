import urllib.request
import urllib.error
import re

from functools import lru_cache
import os
import json
import ipaddress
import anthropic

from dotenv import load_dotenv


# ==================================================
# 1. CONFIGURATION
# ==================================================

load_dotenv()

api_key = os.getenv("ANTHROPIC_API_KEY")
model = os.getenv("ANTHROPIC_MODEL")

if not api_key or not model:
    raise ValueError("Missing API configuration.")

client = anthropic.Anthropic(api_key=api_key)


# ==================================================
# 2. TOOL 1: CALCULATE LOGIN RATE
# ==================================================

def calculate_failed_login_rate(
    attempts: int,
    minutes: int
) -> dict:

    if attempts < 0:
        raise ValueError("Attempts cannot be negative.")

    if minutes <= 0:
        raise ValueError("Minutes must be positive.")

    rate = attempts / minutes

    return {
        "failed_attempts": attempts,
        "time_period_minutes": minutes,
        "attempts_per_minute": round(rate, 2)
    }


# ==================================================
# 3. TOOL 2: CHECK IP ADDRESS
# ==================================================

def check_ip_address(source_ip: str) -> dict:

    ip = ipaddress.ip_address(source_ip)

    documentation_ranges = [
        ipaddress.ip_network("192.0.2.0/24"),
        ipaddress.ip_network("198.51.100.0/24"),
        ipaddress.ip_network("203.0.113.0/24")
    ]

    is_documentation_ip = any(
        ip in network for network in documentation_ranges
    )

    return {
        "source_ip": str(ip),
        "ip_version": ip.version,
        "is_documentation_ip": is_documentation_ip,
        "is_global": ip.is_global,
        "is_private": ip.is_private,
        "is_loopback": ip.is_loopback
    }


# ==================================================
# TOOL 4: CISA KEV LOOKUP
# ==================================================

CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)


@lru_cache(maxsize=1)
def fetch_kev_catalog():

    request = urllib.request.Request(
        CISA_KEV_URL,
        headers={
            "User-Agent": "Claude-Security-Assistant/1.0"
        }
    )

    with urllib.request.urlopen(
        request,
        timeout=20
    ) as response:

        catalog = json.loads(response.read().decode("utf-8"))

    if not isinstance(catalog.get("vulnerabilities"), list):
        raise ValueError("Unexpected CISA catalog format.")

    return catalog


def check_cisa_kev(cve_id: str) -> dict:

    cve_id = cve_id.upper().strip()

    if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id):
        raise ValueError("Invalid CVE identifier format.")

    catalog = fetch_kev_catalog()

    for vulnerability in catalog["vulnerabilities"]:

        if vulnerability.get("cveID") == cve_id:

            return {
                "cve_id": cve_id,
                "found_in_kev": True,
                "vendor": vulnerability.get("vendorProject"),
                "product": vulnerability.get("product"),
                "vulnerability_name": vulnerability.get(
                    "vulnerabilityName"
                ),
                "date_added": vulnerability.get("dateAdded"),
                "due_date": vulnerability.get("dueDate"),
                "known_ransomware_use": vulnerability.get(
                    "knownRansomwareCampaignUse"
                ),
                "required_action": vulnerability.get(
                    "requiredAction"
                ),
                "description": vulnerability.get(
                    "shortDescription"
                ),
                "data_source": "CISA KEV Catalog"
            }

    return {
        "cve_id": cve_id,
        "found_in_kev": False,
        "message": (
            "This CVE was not found in the current CISA KEV "
            "catalog. This does not mean the vulnerability "
            "is not exploitable or has never been exploited."
        ),
        "data_source": "CISA KEV Catalog"
    }


# ==================================================
# 5. TOOL 3: ASSESS LOGIN RISK
# ==================================================

def assess_login_risk(
    failed_attempts: int,
    successful_login: bool,
    mfa_status: str
) -> dict:

    if failed_attempts < 0:
        raise ValueError("Failed attempts cannot be negative.")

    if mfa_status not in ["Enabled", "Disabled", "Unknown"]:
        raise ValueError("Invalid MFA status.")

    # Apply predefined demonstration rules

    if successful_login and failed_attempts >= 10:
        risk = "High"

    elif successful_login and mfa_status == "Disabled":
        risk = "High"

    elif failed_attempts >= 20:
        risk = "Medium"

    elif failed_attempts >= 5:
        risk = "Medium"

    else:
        risk = "Low"

    return {
        "risk_level": risk,
        "failed_attempts": failed_attempts,
        "successful_login": successful_login,
        "mfa_status": mfa_status,
        "assessment_type": "Predefined demonstration rules",
        "warning": (
            "This is a preliminary heuristic, not proof "
            "of account compromise."
        )
    }


# ==================================================
# 6. DEFINE TOOLS FOR CLAUDE
# ==================================================

tools = [

    {
        "name": "calculate_failed_login_rate",
        "description": (
            "Calculate the average number of failed login "
            "attempts per minute."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "attempts": {"type": "integer"},
                "minutes": {"type": "integer"}
            },
            "required": ["attempts", "minutes"],
            "additionalProperties": False
        }
    },

    {
        "name": "check_ip_address",
        "description": (
            "Validate an IP address and determine whether "
            "it belongs to a reserved documentation range. "
            "Also report its address classification."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "source_ip": {"type": "string"}
            },
            "required": ["source_ip"],
            "additionalProperties": False
        }
    },

    {
        "name": "assess_login_risk",
        "description": (
            "Apply predefined Python rules to assess "
            "authentication risk using failed attempts, "
            "successful login status and MFA status."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "failed_attempts": {"type": "integer"},
                "successful_login": {"type": "boolean"},
                "mfa_status": {
                    "type": "string",
                    "enum": ["Enabled", "Disabled", "Unknown"]
                }
            },
            "required": [
                "failed_attempts",
                "successful_login",
                "mfa_status"
            ],
            "additionalProperties": False
        }
    },

    {
        "name": "check_cisa_kev",
        "description": (
            "Look up a CVE identifier in the live CISA Known "
            "Exploited Vulnerabilities catalog. Retrieve its "
            "vendor, product, description, date added, due date, "
            "ransomware information and required action. "
            "Use this tool when investigating a CVE."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "cve_id": {
                    "type": "string",
                    "description": "CVE identifier, e.g. CVE-2021-44228"
                }
            },
            "required": ["cve_id"],
            "additionalProperties": False
        }
    }

]


# ==================================================
# 7. REGISTER PYTHON FUNCTIONS
# ==================================================

tool_functions = {
    "calculate_failed_login_rate": calculate_failed_login_rate,
    "check_ip_address": check_ip_address,
    "assess_login_risk": assess_login_risk,
    "check_cisa_kev": check_cisa_kev
}

def main():
    # ==================================================
    # 8. SECURITY EVENT
    # ==================================================

    user_prompt = """
    Investigate this vulnerability:

    CVE: CVE-2021-44228

    Please:

    1. Look up the CVE in the CISA KEV catalog.
    2. Identify the affected vendor and product.
    3. Explain the vulnerability.
    4. Identify the required remediation action.
    5. Explain whether ransomware campaign use is listed.
    6. Explain the security implications.
    7. Recommend appropriate remediation and verification steps.

    Use the actual information returned by the CISA tool.

    Clearly distinguish verified catalog information from
    your own analysis.

    Do not invent missing information.
    """


    # ==================================================
    # 9. INITIAL CLAUDE REQUEST
    # ==================================================

    messages = [
        {
            "role": "user",
            "content": user_prompt
        }
    ]

    print("\n===== STARTING SECURITY AGENT =====\n")
    system_prompt = (
        "You are a cybersecurity investigation agent. "
        "Use available tools when appropriate. "
        "Do not invent evidence or claim that an attack "
        "is confirmed without sufficient evidence. "
        "Explain the results of your investigation. "
        "Use returned tool results accurately."
    )
    response = client.messages.create(
        model=model,
        max_tokens=1800,
        system=system_prompt,
        tools=tools,
        messages=messages
    )


    # ==================================================
    # 10. AGENTIC LOOP
    # ==================================================

    max_iterations = 8
    iteration = 0

    while response.stop_reason == "tool_use":

        iteration += 1

        if iteration > max_iterations:
            raise RuntimeError("Maximum tool iterations reached.")

        print(f"\n===== AGENT ITERATION {iteration} =====")

        # Save Claude's response in conversation history
        messages.append({
            "role": "assistant",
            "content": response.content
        })

        tool_results = []

        # Process every tool request in Claude's response
        for block in response.content:

            if block.type != "tool_use":
                continue

            print("\nClaude requested:", block.name)
            print("Arguments:", block.input)

            function = tool_functions.get(block.name)

            if function is None:

                result = {
                    "error": "Unknown tool requested."
                }

                is_error = True

            else:

                try:
                    result = function(**block.input)
                    is_error = False

                except (ValueError, TypeError) as error:

                    result = {
                        "error": str(error)
                    }

                    is_error = True

            print("Python result:", result)

            # Prepare tool result for Claude
            tool_results.append({
                "type": "tool_result",
                "tool_use_id": block.id,
                "content": json.dumps(result),
                "is_error": is_error
            })

        # Return all tool results to Claude
        messages.append({
            "role": "user",
            "content": tool_results
        })

        # Ask Claude to continue its investigation
        response = client.messages.create(
        model=model,
        max_tokens=1800,
        system=system_prompt,
        tools=tools,
        messages=messages
    )


    # ==================================================
    # 11. FINAL INVESTIGATION REPORT
    # ==================================================

    print("\n===== FINAL SECURITY INVESTIGATION =====\n")

    for block in response.content:

        if block.type == "text":
            print(block.text)


    # ==================================================
    # 11. API USAGE
    # ==================================================

    print("\n===== API USAGE =====")

    print("Input tokens:", response.usage.input_tokens)
    print("Output tokens:", response.usage.output_tokens)
    print("Tool iterations:", iteration)

if __name__ == "__main__":
    main()
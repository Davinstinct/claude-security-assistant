
# ==========================================
# CLAUDE SECURITY ASSISTANT
# LESSON 9: RULE-BASED EVALUATION
# ==========================================


def evaluate_investigation(report, evidence):

    checks = []
    issues = []

    # CHECK 1: Unsupported compromise claims

    if (
        report.get("compromise_confirmed") is True
        and evidence.get("compromise_confirmed") is not True
    ):

        issues.append(
            "Unsupported claim: The report confirms "
            "account compromise without sufficient evidence."
        )

    else:
        checks.append("Compromise conclusion is supported.")

    # CHECK 2: MFA uncertainty

    if evidence.get("mfa_status") == "Unknown":

        if "MFA status" not in report.get("unknowns", []):

            issues.append(
                "The report failed to preserve uncertainty "
                "about MFA status."
            )

        else:
            checks.append("MFA uncertainty is preserved.")

    # CHECK 3: Source IP verification

    if evidence.get("source_ip_verified") is False:

        if "Source IP" not in report.get("unknowns", []):

            issues.append(
                "The report failed to mention that "
                "the source IP is unverified."
            )

        else:
            checks.append("Source IP uncertainty is preserved.")

    # CHECK 4: Observed evidence

    if report.get("failed_attempts") != evidence.get(
        "failed_attempts"
    ):

        issues.append(
            "The reported failed-attempt count "
            "does not match the supplied evidence."
        )

    else:
        checks.append("Failed-attempt count matches evidence.")

    # Calculate score

    total_checks = 4
    passed_checks = len(checks)

    score = (passed_checks / total_checks) * 100

    return {
        "evaluation_score": score,
        "passed_checks": passed_checks,
        "total_checks": total_checks,
        "passed": len(issues) == 0,
        "checks": checks,
        "issues": issues
    }


# ==========================================
# SAMPLE EVALUATION
# ==========================================

if __name__ == "__main__":

    evidence = {
        "failed_attempts": 40,
        "successful_login": True,
        "mfa_status": "Unknown",
        "source_ip_verified": False,
        "compromise_confirmed": False
    }

    # Intentionally incorrect AI report

    ai_report = {
        "failed_attempts": 40,
        "compromise_confirmed": False,
        "unknowns": [
            "MFA status",
            "Source IP"
        ]
    }

    result = evaluate_investigation(
        ai_report,
        evidence
    )

    print("\n===== AI EVALUATION REPORT =====")

    print(f"Score: {result['evaluation_score']}%")

    print(
        f"Passed checks: {result['passed_checks']}/"
        f"{result['total_checks']}"
    )

    print(f"Overall result: {result['passed']}")

    print("\n===== PASSED CHECKS =====")

    for check in result["checks"]:
        print(f"[PASS] {check}")

    print("\n===== IDENTIFIED ISSUES =====")

    for issue in result["issues"]:
        print(f"[FAIL] {issue}")

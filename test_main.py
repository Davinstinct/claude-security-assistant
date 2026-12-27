
import pytest
import main


# ==========================================
# TEST 1: LOGIN RATE CALCULATOR
# ==========================================

def test_login_rate():

    result = main.calculate_failed_login_rate(
        attempts=40,
        minutes=10
    )

    assert result["attempts_per_minute"] == 4.0


def test_login_rate_rejects_zero_minutes():

    with pytest.raises(ValueError):

        main.calculate_failed_login_rate(
            attempts=40,
            minutes=0
        )

def test_login_rate_rejects_negative_attempts():

    with pytest.raises(ValueError):

        main.calculate_failed_login_rate(
            attempts=-5,
            minutes=10
        )


def test_login_rate_rejects_negative_minutes():

    with pytest.raises(ValueError):

        main.calculate_failed_login_rate(
            attempts=40,
            minutes=-10
        )


def test_login_rate_with_zero_attempts():

    result = main.calculate_failed_login_rate(
        attempts=0,
        minutes=10
    )

    assert result["attempts_per_minute"] == 0.0

# ==========================================
# TEST 2: IP ADDRESS VALIDATOR
# ==========================================

def test_documentation_ip():

    result = main.check_ip_address("192.0.2.50")

    assert result["is_documentation_ip"] is True


def test_invalid_ip():

    with pytest.raises(ValueError):

        main.check_ip_address("999.999.999.999")
def test_loopback_ip():

    result = main.check_ip_address("127.0.0.1")

    assert result["is_loopback"] is True


def test_private_ip():

    result = main.check_ip_address("192.168.1.10")

    assert result["is_private"] is True


def test_public_ip():

    result = main.check_ip_address("8.8.8.8")

    assert result["is_private"] is False

# ==========================================
# TEST 3: RISK ASSESSMENT
# ==========================================

def test_high_risk_login():

    result = main.assess_login_risk(
        failed_attempts=40,
        successful_login=True,
        mfa_status="Unknown"
    )

    assert result["risk_level"] == "High"


def test_invalid_mfa_status():

    with pytest.raises(ValueError):

        main.assess_login_risk(
            failed_attempts=40,
            successful_login=True,
            mfa_status="Maybe"
        )

def test_no_failed_attempts():

    result = main.assess_login_risk(
        failed_attempts=0,
        successful_login=True,
        mfa_status="Enabled"
    )

    assert result["risk_level"] in ["Low", "Medium"]


def test_failed_attempts_without_successful_login():

    result = main.assess_login_risk(
        failed_attempts=40,
        successful_login=False,
        mfa_status="Enabled"
    )

    assert result["risk_level"] in ["Medium", "High"]


def test_negative_failed_attempts():

    with pytest.raises(ValueError):

        main.assess_login_risk(
            failed_attempts=-10,
            successful_login=True,
            mfa_status="Enabled"
        )

# ==========================================
# TEST 4: CISA KEV LOOKUP
# ==========================================

def test_cisa_finds_vulnerability(monkeypatch):

    # Simulate a CISA catalog response.
    # No external internet request is made.

    fake_catalog = {
        "vulnerabilities": [
            {
                "cveID": "CVE-2021-44228",
                "vendorProject": "Apache",
                "product": "Log4j",
                "vulnerabilityName": "Log4Shell",
                "dateAdded": "2021-12-10",
                "dueDate": "2021-12-24",
                "knownRansomwareCampaignUse": "Known",
                "requiredAction": "Apply updates",
                "shortDescription": "Apache Log4j vulnerability."
            }
        ]
    }

    monkeypatch.setattr(
        main,
        "fetch_kev_catalog",
        lambda: fake_catalog
    )

    result = main.check_cisa_kev("CVE-2021-44228")

    assert result["found_in_kev"] is True
    assert result["vendor"] == "Apache"


def test_cisa_rejects_invalid_cve():

    with pytest.raises(ValueError):

        main.check_cisa_kev("NOT-A-CVE")


def test_cisa_vulnerability_not_found(monkeypatch):

    fake_catalog = {
        "vulnerabilities": []
    }

    monkeypatch.setattr(
        main,
        "fetch_kev_catalog",
        lambda: fake_catalog
    )

    result = main.check_cisa_kev("CVE-2025-12345")

    assert result["found_in_kev"] is False

def test_cisa_empty_catalog(monkeypatch):

    monkeypatch.setattr(
        main,
        "fetch_kev_catalog",
        lambda: {}
    )

    with pytest.raises((ValueError, KeyError, TypeError)):
        main.check_cisa_kev("CVE-2021-44228")

def test_cisa_missing_vulnerabilities(monkeypatch):

    fake_catalog = {
        "catalogVersion": "2026"
    }

    monkeypatch.setattr(
        main,
        "fetch_kev_catalog",
        lambda: fake_catalog
    )

    with pytest.raises((ValueError, KeyError, TypeError)):
        main.check_cisa_kev("CVE-2021-44228")


# ==========================================
# TEST 5: EVALUATION VALIDATION
# ==========================================

def test_valid_evaluation():

    from llm_judge import validate_evaluation_result

    result = {
        "scores": {
            "factual_accuracy": 5,
            "evidence_grounding": 5,
            "reasoning_quality": 4,
            "uncertainty_handling": 4,
            "actionability": 5
        },
        "overall_score": 4.6,
        "verdict": "PASS",
        "strengths": ["Evidence is accurately represented."],
        "issues": [],
        "recommendations": ["Continue monitoring."],
        "explanation": "The report meets the evaluation criteria."
    }

    validated = validate_evaluation_result(result)

    assert validated["overall_score"] == 4.6
    assert validated["verdict"] == "PASS"


def test_critical_score_forces_failure():

    from llm_judge import validate_evaluation_result

    result = {
        "scores": {
            "factual_accuracy": 2,
            "evidence_grounding": 5,
            "reasoning_quality": 5,
            "uncertainty_handling": 5,
            "actionability": 5
        },
        "overall_score": 4.4,
        "verdict": "PASS",
        "strengths": [],
        "issues": ["Critical factual inaccuracies."],
        "recommendations": ["Correct the findings."],
        "explanation": "Critical factual inaccuracies were identified."
    }

    with pytest.raises(ValueError, match="Verdict inconsistency"):
        validate_evaluation_result(result)

  
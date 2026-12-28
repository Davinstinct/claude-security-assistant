import logging
import pytest
import anthropic
import httpx

from unittest.mock import patch

from llm_judge import evaluate_with_claude, logger

def test_rate_limit_error_is_handled_and_logged(caplog):

    request = httpx.Request(
        "POST",
        "https://api.anthropic.com/v1/messages"
    )

    response = httpx.Response(
        429,
        request=request,
        headers={"request-id": "test-request-123"}
    )

    rate_limit_error = anthropic.RateLimitError(
        message="Simulated rate limit",
        response=response,
        body={"error": "rate_limit_error"}
    )

    with patch(
        "llm_judge.client.messages.create",
        side_effect=rate_limit_error
    ), patch("llm_judge.time.sleep"):

        with caplog.at_level(logging.ERROR, logger="llm_judge"):

            result = evaluate_with_claude(
                report="Test security report",
                evidence={"test": True}
            )

    assert result is None
    assert "API rate limit exceeded" in caplog.text
    assert "Simulated API rate limit" not in caplog.text

def test_connection_error_is_handled_and_logged(caplog):

    request = httpx.Request(
        "POST",
        "https://api.anthropic.com/v1/messages"
    )

    connection_error = anthropic.APIConnectionError(
        request=request
    )

    with patch(
        "llm_judge.client.messages.create",
        side_effect=connection_error
    ), patch("llm_judge.time.sleep"):

        with caplog.at_level(logging.ERROR, logger="llm_judge"):

            result = evaluate_with_claude(
                report="Test security report",
                evidence={"test": True}
            )

    assert result is None
    assert "Could not connect to Anthropic" in caplog.text
    assert "Connection error." not in caplog.text

def test_server_error_is_handled_and_logged(caplog):

    request = httpx.Request(
        "POST",
        "https://api.anthropic.com/v1/messages"
    )

    response = httpx.Response(
        500,
        request=request,
        headers={"request-id": "test-server-error-123"}
    )

    server_error = anthropic.APIStatusError(
        message="Simulated internal server error",
        response=response,
        body={"error": "internal_server_error"}
    )

    with patch(
        "llm_judge.client.messages.create",
        side_effect=server_error
    ), patch("llm_judge.time.sleep"):

        with caplog.at_level(logging.ERROR, logger="llm_judge"):

            result = evaluate_with_claude(
                report="Test security report",
                evidence={"test": True}
            )

    assert result is None
    assert "HTTP status: 500" in caplog.text
    assert "test-server-error-123" in caplog.text
    assert "Simulated internal server error" not in caplog.text

def test_client_error_is_not_retried(caplog):

    request = httpx.Request(
        "POST",
        "https://api.anthropic.com/v1/messages"
    )

    response = httpx.Response(
        400,
        request=request,
        headers={"request-id": "test-client-error-400"}
    )

    client_error = anthropic.APIStatusError(
        message="Simulated bad request",
        response=response,
        body={"error": "invalid_request_error"}
    )

    with patch(
        "llm_judge.client.messages.create",
        side_effect=client_error
    ) as mock_create, patch("llm_judge.time.sleep") as mock_sleep:

        with caplog.at_level(logging.ERROR, logger="llm_judge"):

            result = evaluate_with_claude(
                report="Test security report",
                evidence={"test": True}
            )

    assert result is None

    # HTTP 400 should not trigger retries.
    assert mock_create.call_count == 1

    # No retry delay should occur.
    mock_sleep.assert_not_called()

    assert "HTTP status: 400" in caplog.text

def test_timeout_error_is_handled_and_logged(caplog):

    request = httpx.Request(
        "POST",
        "https://api.anthropic.com/v1/messages"
    )

    timeout_error = anthropic.APITimeoutError(
        request=request
    )

    with patch(
        "llm_judge.client.messages.create",
        side_effect=timeout_error
    ), patch("llm_judge.time.sleep"):

        with caplog.at_level(logging.ERROR, logger="llm_judge"):

            result = evaluate_with_claude(
                report="Test security report",
                evidence={"test": True}
            )

    assert result is None
    assert "Could not connect to Anthropic" in caplog.text

def test_general_api_error_is_handled_and_logged(caplog):

    request = httpx.Request(
        "POST",
        "https://api.anthropic.com/v1/messages"
    )

    api_error = anthropic.APIError(
        message="Simulated unexpected API error",
        request=request,
        body={"error": "simulated_api_error"}
    )

    with patch(
        "llm_judge.client.messages.create",
        side_effect=api_error
    ), patch("llm_judge.time.sleep"):

        with caplog.at_level(logging.ERROR, logger="llm_judge"):

            result = evaluate_with_claude(
                report="Test security report",
                evidence={"test": True}
            )

    assert result is None

    assert "Unexpected Anthropic API error" in caplog.text

    assert "Simulated unexpected API error" not in caplog.text

import main


# ==========================================
# TOOL EXECUTION SECURITY TESTS
# ==========================================

def test_unknown_tool_is_rejected():

    result, is_error = main.execute_tool(
        "unknown_tool",
        {}
    )

    assert is_error is True
    assert result["error"] == "Unknown tool requested."


def test_non_dictionary_arguments_are_rejected():

    result, is_error = main.execute_tool(
        "check_ip_address",
        "8.8.8.8"
    )

    assert is_error is True
    assert "dictionary" in result["error"]


def test_valid_tool_executes_successfully(monkeypatch):

    monkeypatch.setitem(
        main.tool_functions,
        "test_tool",
        lambda value: {"received": value}
    )

    result, is_error = main.execute_tool(
        "test_tool",
        {"value": "security"}
    )

    assert is_error is False
    assert result == {"received": "security"}


def test_invalid_tool_arguments_are_handled(monkeypatch):

    def failing_tool():
        raise ValueError("Sensitive internal detail")

    monkeypatch.setitem(
        main.tool_functions,
        "test_tool",
        failing_tool
    )

    result, is_error = main.execute_tool(
        "test_tool",
        {}
    )

    assert is_error is True
    assert "Invalid tool arguments" in result["error"]
    assert "Sensitive internal detail" not in result["error"]


def test_unexpected_tool_error_is_handled(monkeypatch):

    def failing_tool():
        raise RuntimeError("Internal system failure")

    monkeypatch.setitem(
        main.tool_functions,
        "test_tool",
        failing_tool
    )

    result, is_error = main.execute_tool(
        "test_tool",
        {}
    )

    assert is_error is True
    assert result["error"] == "Tool execution failed unexpectedly."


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

    monkeypatch.setitem(
    main.TOOL_AUTHORIZATION,
    "test_tool",
    {
        "allowed": True,
        "requires_confirmation": False
    }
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

    monkeypatch.setitem(
    main.TOOL_AUTHORIZATION,
    "test_tool",
    {
        "allowed": True,
        "requires_confirmation": False
    }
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

    monkeypatch.setitem(
    main.TOOL_AUTHORIZATION,
    "test_tool",
    {
        "allowed": True,
        "requires_confirmation": False
    }
)

    result, is_error = main.execute_tool(
        "test_tool",
        {}
    )

    assert is_error is True
    assert result["error"] == "Tool execution failed unexpectedly."


# ==========================================
# TOOL AUTHORIZATION TESTS
# ==========================================

def test_unauthorized_tool_is_rejected(monkeypatch):

    monkeypatch.setitem(
        main.TOOL_AUTHORIZATION,
        "test_tool",
        {
            "allowed": False,
            "requires_confirmation": False
        }
    )

    monkeypatch.setitem(
        main.tool_functions,
        "test_tool",
        lambda: {"status": "executed"}
    )

    result, is_error = main.execute_tool("test_tool", {})

    assert is_error is True
    assert result["error"] == "Tool execution is not authorized."


def test_tool_requiring_confirmation_is_rejected(monkeypatch):

    monkeypatch.setitem(
        main.TOOL_AUTHORIZATION,
        "test_tool",
        {
            "allowed": True,
            "requires_confirmation": True
        }
    )

    monkeypatch.setitem(
        main.tool_functions,
        "test_tool",
        lambda: {"status": "executed"}
    )

    result, is_error = main.execute_tool("test_tool", {})

    assert is_error is True
    assert result["error"] == "This tool requires human confirmation."


def test_missing_authorization_policy_is_rejected(monkeypatch):

    monkeypatch.setitem(
        main.tool_functions,
        "test_tool",
        lambda: {"status": "executed"}
    )

    main.TOOL_AUTHORIZATION.pop("test_tool", None)

    result, is_error = main.execute_tool("test_tool", {})

    assert is_error is True
    assert result["error"] == "Tool execution is not authorized."

def test_tool_registry_and_authorization_policy_are_consistent():

    registered_tools = set(main.tool_functions.keys())
    authorized_tools = set(main.TOOL_AUTHORIZATION.keys())

    assert registered_tools == authorized_tools
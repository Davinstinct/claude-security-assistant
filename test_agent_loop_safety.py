import main
from types import SimpleNamespace

def test_agent_stops_after_maximum_tool_calls(monkeypatch):

    # Track how many tools actually execute.
    executed_tools = []

    def fake_execute_tool(tool_name, tool_input):
        executed_tools.append(tool_name)
        return {"status": "success"}, False

    # Simulate Claude requesting 13 tools.
    fake_tool_requests = [
        SimpleNamespace(
            type="tool_use",
            id=f"tool_{i}",
            name="check_ip_address",
            input={"source_ip": "8.8.8.8"}
        )
        for i in range(13)
    ]

    fake_response = SimpleNamespace(
        stop_reason="tool_use",
        content=fake_tool_requests,
        usage=SimpleNamespace(
            input_tokens=100,
            output_tokens=50
        )
    )

    # Prevent actual Anthropic API calls.
    api_calls = []

    def fake_messages_create(**kwargs):
        api_calls.append(kwargs)
        return fake_response

    monkeypatch.setattr(
        main,
        "execute_tool",
        fake_execute_tool
    )

    monkeypatch.setattr(
        main.client.messages,
        "create",
        fake_messages_create
    )

    # Run the actual agent.
    main.main()

    # Verify the safety controls.
    assert len(executed_tools) == 12
    assert len(api_calls) == 1

def test_agent_stops_after_maximum_iterations(monkeypatch):

    # Count how many times Claude is called.
    api_calls = []

    # Simulate Claude repeatedly requesting a tool.
    fake_response = SimpleNamespace(
        stop_reason="tool_use",
        content=[
            SimpleNamespace(
                type="tool_use",
                id="tool_1",
                name="check_ip_address",
                input={"source_ip": "8.8.8.8"}
            )
        ],
        usage=SimpleNamespace(
            input_tokens=100,
            output_tokens=50
        )
    )

    def fake_messages_create(**kwargs):
        api_calls.append(kwargs)
        return fake_response

    # Replace the real API call.
    monkeypatch.setattr(
        main.client.messages,
        "create",
        fake_messages_create
    )

    # Replace tool execution with a safe mock.
    monkeypatch.setattr(
        main,
        "execute_tool",
        lambda tool_name, tool_input: ({"status": "success"}, False)
    )

    # The agent should stop after exceeding 8 iterations.
    import pytest

    with pytest.raises(
        RuntimeError,
        match="Maximum tool iterations reached."
    ):
        main.main()

    # Initial API call + 8 follow-up calls.
    assert len(api_calls) == 9

def test_agent_preserves_tool_results_when_limit_is_reached(monkeypatch):

    api_calls = []
    executed_tools = []

    fake_tool_requests = [
        SimpleNamespace(
            type="tool_use",
            id=f"tool_{i}",
            name="check_ip_address",
            input={"source_ip": "8.8.8.8"}
        )
        for i in range(13)
    ]

    fake_response = SimpleNamespace(
        stop_reason="tool_use",
        content=fake_tool_requests,
        usage=SimpleNamespace(
            input_tokens=100,
            output_tokens=50
        )
    )

    def fake_messages_create(**kwargs):
        api_calls.append(kwargs)
        return fake_response

    def fake_execute_tool(tool_name, tool_input):
        executed_tools.append(tool_name)
        return {"status": "success"}, False

    monkeypatch.setattr(
        main.client.messages,
        "create",
        fake_messages_create
    )

    monkeypatch.setattr(
        main,
        "execute_tool",
        fake_execute_tool
    )

    main.main()

    assert len(api_calls) == 1
    assert len(executed_tools) == 12

    messages = api_calls[0]["messages"]

    assistant_message = next(
        message for message in messages
        if message["role"] == "assistant"
    )

    tool_result_message = messages[-1]

    assert len(assistant_message["content"]) == 13
    assert tool_result_message["role"] == "user"
    assert len(tool_result_message["content"]) == 13

    assert all(
        result["is_error"] is False
        for result in tool_result_message["content"][:12]
    )

    assert tool_result_message["content"][12]["is_error"] is True
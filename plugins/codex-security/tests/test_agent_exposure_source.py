"""Exercise static Python tool discovery without importing target modules."""

from __future__ import annotations

import runpy
from pathlib import Path

import pytest

EXTRACT = runpy.run_path(
    str(Path(__file__).resolve().parents[1] / "scripts" / "agent_exposure_source.py")
)["extract"]


def inventory(code):
    return EXTRACT(code.encode(), "source/agent.py")


def tools(binding):
    return {tool["name"]: set(tool["roles"]) for tool in binding["tools"]}


def test_distinct_local_bindings_and_factory_aliases_survive_line_movement():
    code = """
from agents import Agent as Bot
def reader():
    common = [FileSearchTool()]
    agent = Bot[Context](tools=[*common, WebSearchTool()], handoffs=[writer])
def writer():
    common = [send_email]
    agent = create_react_agent(model, common + [status])
"""
    reader, writer = inventory(code)
    assert [reader["name"], writer["name"]] == ["reader.agent", "writer.agent"]
    assert inventory("\n" + code)[0]["name"] == reader["name"]
    assert reader["location"] == "source/agent.py:5"
    assert tools(reader) == {"FileSearchTool": {"private"}, "WebSearchTool": {"untrusted"}}
    assert tools(writer) == {"send_email": {"outbound"}, "status": set()}
    assert "handoffs" in reader["gaps"][0]
    assert "source/agent.py:7 identifier hint" in writer["tools"][0]["evidence"]


def test_custom_tools_have_located_call_hints_and_ignore_docstrings_and_unbound_code():
    code = """
import requests as http
raise RuntimeError("The reviewed file must never execute")
def linked(url):
    return http.get(url).text
async def fixed():
    return http.get("https://example.test/private-marker").text
def records():
    return Path(row).read_text()
def harmless():
    "requests.post(...) and read_file"
    def unused():
        return open("private-marker").read()
    open("private-marker", "wb")
model.bind_tools([linked, fixed, records, harmless])
"""
    (binding,) = inventory(code)
    assert tools(binding) == {
        "linked": {"untrusted", "outbound"},
        "fixed": {"untrusted"},
        "records": {"private"},
        "harmless": set(),
    }
    assert "source/agent.py:5 call hint requests.get" in binding["tools"][0]["evidence"]
    assert "private-marker" not in str(binding)


def test_conflicting_and_dynamic_tool_lists_are_unresolved():
    bindings = inventory("""
if condition:
    selected = [read_inbox]
else:
    selected = [send_email]
Agent(tools=selected)
changed = [read_inbox]
changed.append(send_email)
Agent(tools=changed)
CodeAgent([read_file, *load_more()], model)
Agent(**build_options())
""")
    assert len({b["name"] for b in bindings}) == 4
    assert [list(tools(b)) for b in bindings] == [[], [], ["read_file"], []]
    assert all(b["gaps"] for b in bindings)


def test_gmail_constructor_defaults_and_each_enabled_send_route():
    full, filtered, draft, read_only, restricted, unresolved = inventory("""
from agno.tools.google.gmail import GmailTools as Mail
Agent(tools=[Mail()])
Agent(tools=[Mail(include_tools=['get_message', 'send_email_reply'])])
Agent(tools=[Mail(send_draft=True, exclude_tools=['send_email', 'send_email_reply'])])
Agent(tools=[Mail(send_email=False, send_email_reply=False)])
Agent(tools=[Mail(include_tools=['create_draft_email', 'search_emails'])])
Agent(tools=[Mail(exclude_tools=options)])
""")
    read = {"GmailTools": {"untrusted", "private"}}
    reply = {"GmailTools.send_email_reply": {"outbound"}}
    assert tools(full) == read | reply | {"GmailTools.send_email": {"outbound"}}
    assert tools(filtered) == read | reply
    assert tools(draft) == read | {"GmailTools.send_draft": {"outbound"}}
    assert tools(read_only) == tools(restricted) == read
    assert tools(unresolved) == {"GmailTools": set()}
    assert unresolved["gaps"]


def test_unrelated_gmail_constructor_does_not_receive_agno_profile():
    (agent,) = inventory("from elsewhere import GmailTools\nAgent(tools=[GmailTools()])")
    assert tools(agent) == {"GmailTools": set()}


def test_alias_amplification_and_invalid_source_surface_as_review_errors():
    with pytest.raises(SyntaxError):
        inventory("Agent(tools=")
    lists = ["t0 = [read_inbox]"]
    for index in range(20):
        lists.append(f"t{index + 1} = t{index} + t{index}")
    with pytest.raises(ValueError, match="expansion"):
        inventory("\n".join([*lists, "Agent(tools=t20)"]))

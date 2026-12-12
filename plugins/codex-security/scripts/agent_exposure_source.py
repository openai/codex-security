"""Inventory explicit Python agent tool bindings without importing the reviewed code."""

from __future__ import annotations

import ast
from collections import Counter
from collections.abc import Iterator

# Position of the tools argument when the API accepts it positionally.
_BINDINGS = {
    "Agent": None,
    "AssistantAgent": None,
    "CodeAgent": 0,
    "ToolCallingAgent": 0,
    "bind_tools": 0,
    "create_agent": 1,
    "create_react_agent": 1,
    "create_tool_calling_agent": 1,
    "create_openai_functions_agent": 1,
}
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_NESTED = (*_FUNCTIONS, ast.ClassDef, ast.Lambda)
# Reused lists can produce a quadratic number of tool occurrences from a small file.
_MAX_REFERENCES = 32_768

# Identifier hints only. Do not infer authority from prompt text, docstrings, or
# words buried inside other identifiers (e.g. send_email_draft_to_local_file).
_HINTS = {
    ("untrusted",): "websearch searchweb googlesearch duckduckgosearch tavilysearch "
    "tavilysearchresults readissue getissue listissues readticket",
    ("private",): "readfile fileread filesearch textinspector readprivatefile "
    "getsecret readsecret querydatabase lookupcustomer readcustomerrecord",
    ("outbound",): "sendemail sendmail sendmessage postmessage postcomment postwebhook",
    ("untrusted", "private"): "readinbox reademail getemail getlatestemails searchemails",
    ("untrusted", "outbound"): "webfetch fetchurl visit browseurl",
}
_NAME_ROLES = {word: roles for roles, names in _HINTS.items() for word in names.split()}


def _bounded_name(name: str) -> str:
    # A long module prefix or enclosing function name is copied into every
    # reference below it. Bound this amplification before populating the index.
    if len(name) > 1024:
        raise ValueError("Qualified identifier exceeds the source review limit")
    return name


class _Scope:
    """Resolve only unambiguous definitions. Never join alternate tool lists."""

    def __init__(self, parent: _Scope | None, name: str):
        self.parent = parent
        self.name = _bounded_name(name)
        self.values: dict[str, str | ast.AST | None] = {}

    def define(self, name: str, value: str | ast.AST | None) -> None:
        self.values[name] = None if name in self.values else value

    def lookup(self, name: str) -> tuple[_Scope, str | ast.AST | None]:
        scope = self
        while scope.parent is not None and name not in scope.values:
            scope = scope.parent
        return scope, scope.values.get(name, name)

    def symbol(self, node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            _, value = self.lookup(node.id)
            return _bounded_name(value if isinstance(value, str) else node.id)
        if isinstance(node, ast.Attribute):
            base = self.symbol(node.value)
            return _bounded_name(f"{base}.{node.attr}" if base else node.attr)
        return ""


def _nodes(root: ast.AST) -> Iterator[ast.AST]:
    pending = list(reversed(list(ast.iter_child_nodes(root))))
    while pending:
        node = pending.pop()
        yield node
        if not isinstance(node, _NESTED):
            pending.extend(reversed(list(ast.iter_child_nodes(node))))


def _index(root: ast.AST, scope: _Scope, scopes: dict, calls: list) -> None:
    scopes[root] = scope
    assignments = {}
    for node in _nodes(root):
        if isinstance(node, _NESTED):
            name = getattr(node, "name", "<lambda>")
            scope.define(name, node)
            parent = scope.parent if isinstance(root, ast.ClassDef) else scope
            _index(node, _Scope(parent, f"{scope.name}{name}."), scopes, calls)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for item in node.names:
                name = item.asname or item.name.split(".")[0]
                if isinstance(node, ast.ImportFrom):
                    module = "." * node.level + (node.module or "")
                    value = f"{module}.{item.name}"
                else:
                    value = item.name if item.asname else name
                scope.define(name, _bounded_name(value))
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, ast.Name):
                    assignments[target] = node.value
                if isinstance(node.value, ast.Call):
                    assignments[node.value] = scope.symbol(target)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            scope.define(node.id, assignments.get(node))
        elif isinstance(node, ast.arg):
            scope.define(node.arg, None)
        elif isinstance(node, ast.Subscript) and isinstance(node.ctx, (ast.Store, ast.Del)):
            if isinstance(node.value, ast.Name):
                scope.define(node.value.id, None)
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                if node.func.attr in {"append", "extend", "insert", "remove", "pop", "clear"}:
                    scope.define(node.func.value.id, None)
            calls.append((node, scope, assignments.get(node)))


def _function_hints(function: ast.AST, scope: _Scope, path: str) -> dict[str, str]:
    hints = {}
    for statement in function.body:
        # Ignore nested definitions, including their defaults and decorators.
        if isinstance(statement, _NESTED):
            continue
        for node in _nodes(statement):
            if not isinstance(node, ast.Call):
                continue
            name = scope.symbol(node.func)
            leaf = name.rsplit(".", 1)[-1]
            roles = []
            if name in {"requests.get", "httpx.get", "urllib.request.urlopen"}:
                roles.append("untrusted")
                url = (
                    node.args[0]
                    if node.args
                    else next((kw.value for kw in node.keywords if kw.arg == "url"), None)
                )
                if (url is not None and not isinstance(url, ast.Constant)) or any(
                    kw.arg in {"params", "data"} for kw in node.keywords
                ):
                    hints.setdefault(
                        "outbound",
                        f"{path}:{node.lineno} call hint {name} (URL or request data may carry values)",
                    )
            elif name in {"requests.post", "httpx.post", "requests.put", "httpx.put"}:
                roles.append("outbound")
            elif leaf in {"sendmail", "send_message"}:
                roles.append("outbound")
            elif leaf in {"read_text", "read_bytes"} or name in {"os.getenv", "os.environ.get"}:
                roles.append("private")
            elif name in {"open", "io.open", "builtins.open"}:
                mode = (
                    node.args[1]
                    if len(node.args) > 1
                    else next((kw.value for kw in node.keywords if kw.arg == "mode"), None)
                )
                if mode is None or (
                    isinstance(mode, ast.Constant)
                    and isinstance(mode.value, str)
                    and ("r" in mode.value or "+" in mode.value)
                ):
                    roles.append("private")
            for role in roles:
                hints.setdefault(role, f"{path}:{node.lineno} call hint {name} ({role})")
    return hints


# Agno GmailTools constructor defaults, checked against agno-agi/agno
# e699dd4, libs/agno/agno/tools/google/gmail.py. These are tool registrations,
# not OAuth grants. A draft-only writer is not a send.
_GMAIL_READ = {
    "get_latest_emails",
    "get_emails_from_user",
    "get_unread_emails",
    "get_starred_emails",
    "get_emails_by_context",
    "get_emails_by_date",
    "get_emails_by_thread",
    "search_emails",
    "get_message",
    "get_thread",
    "search_threads",
}
_GMAIL_SEND = {"send_email", "send_email_reply", "send_draft"}


def _gmail(call: ast.Call, location: str, gaps: list[str]) -> list[dict]:
    kwargs = {kw.arg: kw.value for kw in call.keywords}
    enabled = _GMAIL_READ | (_GMAIL_SEND - {"send_draft"})
    unknown = f"{location} GmailTools registration options are unresolved"
    if call.args or None in kwargs:
        gaps.append(unknown)
        return []
    for name in (_GMAIL_READ | _GMAIL_SEND) & kwargs.keys():
        value = kwargs[name]
        if isinstance(value, ast.Constant) and value.value is True:
            enabled.add(name)
        else:
            enabled.discard(name)
            if not isinstance(value, ast.Constant) or value.value is not False:
                gaps.append(unknown)
    for key in ("include_tools", "exclude_tools"):
        value = kwargs.get(key)
        if value is None or (isinstance(value, ast.Constant) and value.value is None):
            continue
        if not isinstance(value, (ast.List, ast.Tuple)) or not all(
            isinstance(v, ast.Constant) and isinstance(v.value, str) for v in value.elts
        ):
            gaps.append(unknown)
            return []
        names = {v.value for v in value.elts}
        enabled = enabled & names if key == "include_tools" else enabled - names
    tools = []
    hint = f"{location} Agno GmailTools profile hint"
    if reads := enabled & _GMAIL_READ:
        tools.append(
            {
                "name": "GmailTools",
                "roles": ["untrusted", "private"],
                "evidence": f"{hint} {min(reads)} (mailbox content, including external senders)",
            }
        )
    for send in sorted(enabled & _GMAIL_SEND):
        tools.append(
            {
                "name": f"GmailTools.{send}",
                "roles": ["outbound"],
                "evidence": f"{hint} {send} (outbound mail)",
            }
        )
    return tools


class _Inventory:
    def __init__(self, path: str):
        self.path = path
        self.scopes: dict[ast.AST, _Scope] = {}
        self.hints: dict[ast.AST, dict[str, str]] = {}
        self.gmail: dict[ast.Call, tuple[list[dict], list[str]]] = {}
        self.references = 0

    def expand(
        self, expr: ast.expr, scope: _Scope, gaps: list[str], *, sequence: bool = True
    ) -> Iterator[dict]:
        self.references += 1
        if self.references > _MAX_REFERENCES:
            raise ValueError("Tool list expansion exceeded the source review limit")
        location = f"{self.path}:{expr.lineno}"
        function = None
        if isinstance(expr, ast.Name):
            owner, value = scope.lookup(expr.id)
            if isinstance(value, ast.expr) and (value.end_lineno, value.end_col_offset) < (
                expr.lineno,
                expr.col_offset,
            ):
                yield from self.expand(value, owner, gaps, sequence=sequence)
                return
            if isinstance(value, _FUNCTIONS):
                function = value
        if sequence:
            if isinstance(expr, (ast.List, ast.Tuple)):
                for item in expr.elts:
                    if isinstance(item, ast.Starred):
                        yield from self.expand(item.value, scope, gaps)
                    else:
                        yield from self.expand(item, scope, gaps, sequence=False)
            elif isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
                yield from self.expand(expr.left, scope, gaps)
                yield from self.expand(expr.right, scope, gaps)
            else:
                gaps.append(f"{location} tool list could not be resolved statically")
            return

        symbol = scope.symbol(expr.func if isinstance(expr, ast.Call) else expr)
        name = symbol.rsplit(".", 1)[-1]
        hints = {}
        if isinstance(expr, ast.Call) and symbol in {
            "agno.tools.google.GmailTools",
            "agno.tools.google.gmail.GmailTools",
        }:
            if expr not in self.gmail:
                profile_gaps = []
                self.gmail[expr] = (_gmail(expr, location, profile_gaps), profile_gaps)
            tools, profile_gaps = self.gmail[expr]
            gaps.extend(profile_gaps)
            if tools:
                yield from tools
                return
        else:
            if function is not None:
                if function not in self.hints:
                    self.hints[function] = _function_hints(
                        function, self.scopes[function], self.path
                    )
                hints.update(self.hints[function])
            key = name.lower().replace("_", "").removesuffix("tool")
            for role in _NAME_ROLES.get(key, ()):
                hints.setdefault(role, f"{location} identifier hint {name} ({role})")
        yield {
            "name": name or "<dynamic>",
            "roles": list(hints),
            "evidence": ". ".join(hints.values()) if hints else f"{location} unclassified tool",
        }


def extract(source: bytes, path: str) -> list[dict]:
    """Return potential capabilities per explicit binding. Never infer handoff authority."""
    inventory = _Inventory(path)
    calls = []
    _index(ast.parse(source), _Scope(None, ""), inventory.scopes, calls)
    contexts = []
    names: Counter[str] = Counter()
    for call, scope, target in calls:
        func = call.func.value if isinstance(call.func, ast.Subscript) else call.func
        factory = scope.symbol(func).rsplit(".", 1)[-1]
        if factory not in _BINDINGS:
            continue
        kwargs = {kw.arg: kw.value for kw in call.keywords}
        tools = kwargs.get("tools")
        position = _BINDINGS[factory]
        if tools is None and position is not None and len(call.args) > position:
            tools = call.args[position]
        gaps = []
        if None in kwargs or any(isinstance(arg, ast.Starred) for arg in call.args):
            gaps.append("Expanded arguments may change the tool inventory")
        for key in ("mcp_servers", "handoffs", "managed_agents"):
            if key in kwargs:
                gaps.append(f"{key} capabilities were not attributed to this binding")
        if tools is None and not gaps:
            continue
        label = scope.name + (target or factory)
        names[label] += 1
        contexts.append(
            {
                "name": label if names[label] == 1 else f"{label}#{names[label]}",
                "location": f"{path}:{call.lineno}",
                "tools": [] if tools is None else list(inventory.expand(tools, scope, gaps)),
                "gaps": list(dict.fromkeys(gaps)),
            }
        )
    return contexts

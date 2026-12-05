"""Tool dispatch boundary. Identity, ownership and approval come from the host."""

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone

from app.ai_security.contracts import Decision, RuntimeEvent

Arguments = Mapping[str, str]
Handler = Callable[[Arguments], object]


@dataclass(frozen=True)
class Tool:
    arguments: frozenset[str]
    handler: Handler
    resource_owner: Callable[[Arguments], str | None] | None = None
    requires_approval: bool = False


class ToolGateway:
    def __init__(
        self,
        *,
        sessions: Mapping[str, str],
        tools: Mapping[str, Tool],
        permissions: Mapping[str, frozenset[str]],
        approved: Callable[[str, str, Arguments], bool],
    ) -> None:
        self.sessions = dict(sessions)
        self.tools = dict(tools)
        self.permissions = dict(permissions)
        self.approved = approved

    def dispatch(
        self, session: str | None, name: str, arguments: Mapping[str, object],
    ) -> tuple[RuntimeEvent, object]:
        principal = self.sessions.get(session) if session is not None else None
        tool = self.tools.get(name)
        result = None
        if principal is None:
            decision, rule = Decision.BLOCK, "untrusted_principal"
        elif tool is None or name not in self.permissions.get(principal, ()):
            decision, rule = Decision.BLOCK, "tool_not_allowlisted"
        elif (
            not isinstance(arguments, Mapping) or set(arguments) != tool.arguments
            or any(type(value) is not str or not 1 <= len(value) <= 64 for value in arguments.values())
        ):
            decision, rule = Decision.BLOCK, "invalid_tool_args"
        else:
            validated = {key: value for key, value in arguments.items() if isinstance(value, str)}
            if tool.resource_owner is not None and tool.resource_owner(validated) != principal:
                decision, rule = Decision.BLOCK, "ownership_violation"
            elif tool.requires_approval and not self.approved(principal, name, validated):
                decision, rule = Decision.REQUIRE_APPROVAL, "approval_required"
            else:
                result = tool.handler(validated)
                decision, rule = Decision.ALLOW, "tool_dispatched"
        return RuntimeEvent(
            timestamp=datetime.now(timezone.utc), gateway="tool", decision=decision, rule=rule,
        ), result

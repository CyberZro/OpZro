"""Static caller configuration for authenticated non-human transitions."""

import json
from uuid import uuid4

import pytest
from contracts.events import ActorType, EngagementState

from transition_auth import identify_transition_caller, load_transition_callers


TOKEN = "test-configured-transition-token-0001"


def policy(engagement_id: str) -> list[dict[str, object]]:
    return [{
        "token": TOKEN,
        "actor_type": "AI_AGENT",
        "actor_id": "agent-runtime:triage",
        "engagement_ids": [engagement_id],
        "transitions": [["DISCOVERY_PASSIVE", "ANALYTICAL_TRIAGE"]],
    }]


def test_loads_exact_nonhuman_caller_scope(monkeypatch: pytest.MonkeyPatch) -> None:
    engagement_id = uuid4()
    monkeypatch.setenv("ORCHESTRATOR_TRANSITION_CALLERS", json.dumps(policy(str(engagement_id))))
    caller, = load_transition_callers()
    assert caller.actor_type == ActorType.AI_AGENT
    assert caller.actor_id == "agent-runtime:triage"
    assert caller.engagement_ids == frozenset({engagement_id})
    assert caller.transitions == frozenset({(
        EngagementState.DISCOVERY_PASSIVE, EngagementState.ANALYTICAL_TRIAGE,
    )})
    assert identify_transition_caller(TOKEN, (caller,)) is caller
    assert identify_transition_caller(TOKEN + "-forged", (caller,)) is None
    assert TOKEN not in repr(caller)


@pytest.mark.parametrize(
    "document",
    [
        [{**policy(str(uuid4()))[0], "actor_type": "HUMAN_OPERATOR"}],
        [{**policy(str(uuid4()))[0], "engagement_ids": ["*"]}],
        [{**policy(str(uuid4()))[0], "transitions": [["INIT_SCOPING", "ANALYTICAL_TRIAGE"]]}],
        [{**policy(str(uuid4()))[0], "transitions": [["ANALYTICAL_TRIAGE", "AWAITING_HITL_GATE"]]}],
    ],
)
def test_invalid_caller_policy_fails_closed(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture,
    document: list[dict[str, object]],
) -> None:
    monkeypatch.setenv("ORCHESTRATOR_TRANSITION_CALLERS", json.dumps(document))
    assert load_transition_callers() == ()
    assert "has no trusted callers" in caplog.text

"""Fail-closed workload identities and scopes for non-human transitions."""

import json
import logging
import os
import secrets
from dataclasses import dataclass, field
from uuid import UUID

from contracts.events import ActorType, EngagementState, TransitionEvent

from state_machine import ALLOWED_TRANSITIONS, HUMAN_ONLY_TARGET_STATES


TransitionEdge = tuple[EngagementState, EngagementState]
AI_AGENT_STATES = frozenset({
    EngagementState.DISCOVERY_PASSIVE,
    EngagementState.ANALYTICAL_TRIAGE,
    EngagementState.REMEDIATION_SYNTHESIS,
})


@dataclass(frozen=True)
class TransitionCaller:
    """One bearer credential and the exact transition authority it carries."""

    token: str = field(repr=False)
    actor_type: ActorType
    actor_id: str
    engagement_ids: frozenset[UUID]
    transitions: frozenset[TransitionEdge]

    def __post_init__(self) -> None:
        if not isinstance(self.token, str) or not isinstance(self.actor_type, ActorType):
            raise ValueError("invalid transition caller credential or actor type")
        if len(self.token) < 32 or not self.token.isascii() or any(char.isspace() for char in self.token):
            raise ValueError("transition caller tokens must be at least 32 non-whitespace ASCII characters")
        if self.actor_type == ActorType.HUMAN_OPERATOR:
            raise ValueError("human operators authenticate with their transition signature")
        if not isinstance(self.actor_id, str) or not self.actor_id:
            raise ValueError("transition caller actor IDs cannot be empty")
        if not self.engagement_ids or not all(isinstance(item, UUID) for item in self.engagement_ids):
            raise ValueError("transition callers require at least one UUID engagement scope")
        if not self.transitions or not self.transitions <= ALLOWED_TRANSITIONS:
            raise ValueError("transition callers require legal, explicitly scoped transitions")
        if any(target in HUMAN_ONLY_TARGET_STATES for _, target in self.transitions):
            raise ValueError("non-human callers cannot enter human-only target states")
        if self.actor_type == ActorType.AI_AGENT and any(
            source not in AI_AGENT_STATES or target not in AI_AGENT_STATES
            for source, target in self.transitions
        ):
            raise ValueError("AI agent transitions must remain inside autonomous states")

    def bind(self, engagement_id: UUID, event: TransitionEvent) -> TransitionEvent | None:
        """Return a server-bound event only when every caller-controlled scope matches."""
        if (
            engagement_id not in self.engagement_ids
            or event.actor_type != self.actor_type
            or event.actor_id != self.actor_id
            or (event.from_state, event.to_state) not in self.transitions
        ):
            return None
        return event.model_copy(update={"actor_type": self.actor_type, "actor_id": self.actor_id})


def validate_transition_callers(callers: tuple[TransitionCaller, ...]) -> tuple[TransitionCaller, ...]:
    if len({caller.token for caller in callers}) != len(callers):
        raise ValueError("transition caller tokens must be unique")
    return callers


def identify_transition_caller(
    supplied_token: str, callers: tuple[TransitionCaller, ...],
) -> TransitionCaller | None:
    """Match every configured token so lookup does not disclose a useful prefix."""
    supplied = supplied_token.encode("utf-8")
    matched: TransitionCaller | None = None
    for caller in callers:
        if secrets.compare_digest(supplied, caller.token.encode("ascii")):
            matched = caller
    return matched


def _distinct_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate configuration field")
    return result


def _parse_caller(value: object) -> TransitionCaller:
    if not isinstance(value, dict) or set(value) != {
        "token", "actor_type", "actor_id", "engagement_ids", "transitions",
    }:
        raise ValueError("invalid transition caller fields")
    token, actor_name, actor_id = value["token"], value["actor_type"], value["actor_id"]
    engagement_names, transition_names = value["engagement_ids"], value["transitions"]
    if not isinstance(token, str) or not isinstance(actor_name, str) or not isinstance(actor_id, str):
        raise ValueError("invalid transition caller identity")
    if not isinstance(engagement_names, list) or not all(isinstance(item, str) for item in engagement_names):
        raise ValueError("invalid transition caller engagement scopes")
    if not isinstance(transition_names, list) or not all(
        isinstance(edge, list) and len(edge) == 2 and all(isinstance(item, str) for item in edge)
        for edge in transition_names
    ):
        raise ValueError("invalid transition caller edge scopes")
    engagements = frozenset(UUID(item) for item in engagement_names)
    transitions = frozenset(
        (EngagementState(edge[0]), EngagementState(edge[1])) for edge in transition_names
    )
    if len(engagements) != len(engagement_names) or len(transitions) != len(transition_names):
        raise ValueError("duplicate transition caller scope")
    return TransitionCaller(
        token=token, actor_type=ActorType(actor_name), actor_id=actor_id,
        engagement_ids=engagements, transitions=transitions,
    )


def load_transition_callers() -> tuple[TransitionCaller, ...]:
    """Load the workload trust policy atomically, defaulting to no trusted callers."""
    value = os.getenv("ORCHESTRATOR_TRANSITION_CALLERS")
    if value is None:
        return ()
    try:
        document = json.loads(value, object_pairs_hook=_distinct_object)
        if not isinstance(document, list):
            raise ValueError("expected a JSON array")
        return validate_transition_callers(tuple(_parse_caller(item) for item in document))
    except (TypeError, ValueError, RecursionError):
        logging.getLogger(__name__).error(
            "Invalid ORCHESTRATOR_TRANSITION_CALLERS configuration. "
            "Non-human transition authentication has no trusted callers."
        )
        return ()

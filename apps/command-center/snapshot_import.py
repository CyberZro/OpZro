"""Import the reviewable findings and manual work items from an upstream cockpit snapshot."""
import math
import re

from domain import DomainError


UUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\Z")
LIMITS = {"nodes": 150, "edges": 512, "findings": 256, "tasks": 256, "proposals": 128}
FINDING_STATES = {"HYPOTHESIS", "PENDING_VALIDATION", "CONFIRMED", "FALSE_POSITIVE", "REMEDIATED"}
TASK_STATES = {"QUEUED", "RUNNING", "PAUSED_HITL", "DONE", "REJECTED"}
MODES = {"MANUAL_ONLY", "AI_AUTONOMOUS_PASSIVE", "AI_PROPOSED_HITL_GATED"}


def invalid(reason):
    raise DomainError(400, "Invalid cockpit snapshot. " + reason)


def label(value, name):
    if not isinstance(value, str) or not value.strip() or len(value) > 256 or any(ord(c) < 32 or ord(c) == 127 for c in value):
        invalid(f"Check {name}.")
    return value.strip()


def number(value, maximum, name):
    if type(value) not in (float, int) or not 0 <= value <= maximum or not math.isfinite(value):
        invalid(f"Check {name}.")
    return value


def parse_cockpit(payload):
    """Translate data only. Imported status and confidence are attributed observations."""
    if not isinstance(payload, dict) or payload.keys() != {"engagementId", *LIMITS}:
        invalid("Expected engagementId, nodes, edges, findings, tasks and proposals.")
    engagement = payload["engagementId"]
    if not isinstance(engagement, str) or not UUID.fullmatch(engagement):
        invalid("Check the source engagement UUID.")
    engagement = engagement.lower()
    indexed = {}
    for group, maximum in LIMITS.items():
        items = payload[group]
        if not isinstance(items, list) or len(items) > maximum:
            invalid(f"Check the {group} array and its item limit ({maximum}).")
        group_ids = set()
        for item in items:
            if not isinstance(item, dict):
                invalid(f"Check an item in {group}.")
            nested_key = {"tasks": "task", "proposals": "plan"}.get(group)
            record = item.get(nested_key) if nested_key else item
            if not isinstance(record, dict):
                invalid(f"Missing {nested_key}.")
            source_id = label(record.get("id"), "record ID")
            record_engagement = record.get("engagement_id")
            if not isinstance(record_engagement, str) or record_engagement.lower() != engagement:
                invalid("An item belongs to a different source engagement.")
            if source_id in group_ids:
                invalid(f"Duplicate ID in {group}.")
            group_ids.add(source_id)
        indexed[group] = group_ids
    for edge in payload["edges"]:
        for field in ("src_node", "dst_node"):
            if not isinstance(edge.get(field), str) or edge[field] not in indexed["nodes"]:
                invalid("An edge references an unknown node.")
    for group, field, target in (("tasks", "proposal_id", "proposals"), ("proposals", "finding_id", "findings")):
        for item in payload[group]:
            value = item.get(field)
            if value is not None and (not isinstance(value, str) or value not in indexed[target]):
                invalid(f"Unknown {field}.")

    rows = []
    for item in payload["findings"]:
        title = label(item.get("title"), "finding title")
        state = item.get("status", "HYPOTHESIS")
        confidence = number(item.get("confidence_score"), 1, "confidence score")
        if not isinstance(state, str) or state not in FINDING_STATES:
            invalid("Check the source finding status.")
        score = item.get("cvss_score")
        severity = "info"
        metrics = f"Source confidence: {confidence:g}."
        if score is not None:
            number(score, 10, "CVSS score")
            severity = "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low" if score > 0 else "info"
            metrics += f" Source CVSS: {score:g}."
        source = f"Cockpit {engagement} / finding {item['id']}"
        rows.append({"key": source, "kind": "finding", "title": title[:200], "source": source,
                     "severity": severity, "team": "RedZro", "details": f"{title}\n{source}\nSource disposition: {state}. {metrics}"})
    for item in payload["tasks"]:
        task = item["task"]
        state = task.get("status", "QUEUED")
        mode = task.get("mode")
        if not isinstance(state, str) or state not in TASK_STATES or not isinstance(mode, str) or mode not in MODES:
            invalid("Check the source task mode and status.")
        source = f"Cockpit {engagement} / task {task['id']}"
        title = label(item["title"], "task title") if "title" in item else f"Review source task {task['id']}"
        rows.append({"key": source, "kind": "task", "title": title[:200], "source": source,
                     "severity": "info", "team": "BlueZro", "details": f"{title}\n{source}\nSource task status: {state}. Recorded mode: {mode}."})
    return rows

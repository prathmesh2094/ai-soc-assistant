"""Request-local evidence identifiers and IP recommendation policy."""
import json
import re
from ipaddress import ip_address


REFERENCE_RULES = """
total_events counts event records, never login attempts. Use event_counts when
present. A sum of failed_logins is a reported count, not proven unique attempts.
Never assume non-overlapping windows, consecutive attempts or zero successes.
ML class 1 alone indicates suspicion, not a specific attack.
Use only the short evidence_registry keys (E1, E2, ...) in evidence_ids.
Do not write IDs in prose. The application restores permanent IDs.
When external_ip_lookup_applicable is false, do not recommend external IP
reputation checks or intelligence feed lookups. Prefer internal logs.
Flag any such recommendation when reviewing the report.
"""


def external_lookup_allowed(state):
    try:
        ip = ip_address((state.get("incident_context") or {}).get("source_ip"))
    except (ValueError, TypeError):
        return False
    return ip.is_global and not ip.is_multicast and not ip.is_reserved


def external_ip_action(text, state):
    """Catch common explicit requests. Semantic review covers other phrasings."""
    if external_lookup_allowed(state):
        return False
    text = text.casefold()
    if re.search(r"\b(do not|avoid|skip|never)\b", text) and not re.search(r"[.;]|\b(but|instead)\b", text.rstrip(".")):
        return False
    source = str((state.get("incident_context") or {}).get("source_ip") or "")
    mentions_ip = re.search(r"\b(ip|ipv4|ipv6|source address)\b", text) or (source and source in text)
    external = re.search(
        r"\b(external|public|third.party)\b.{0,45}\b(intel(?:ligence)?|feed[s]?|reputation|lookup|database[s]?)\b"
        r"|\b(threat intel(?:ligence)? feeds?|abuseipdb|virustotal)\b", text)
    if "internal" in text and not re.search(r"\b(external|public|third.party)\b", text):
        return False
    return bool(mentions_ip and (external or ("reputation" in text and "internal" not in text)))


def _references(obj, translate):
    if isinstance(obj, list):
        return [_references(x, translate) for x in obj]
    if not isinstance(obj, dict):
        return obj
    output = {}
    for key, value in obj.items():
        if key in ("evidence_ids", "evidence_sources") and isinstance(value, list):
            output[key] = [translate(eid) for eid in value]
        elif key == "evidence_id" and isinstance(value, str):
            output[key] = translate(value)
        elif key == "data":
            output[key] = value  # Never rewrite source data.
        else:
            output[key] = _references(value, translate)
    return output


def event_counts(state):
    """Only sum a complete, unambiguous set of incident event records."""
    context = state.get("incident_context") or {}
    total = context.get("total_events")
    if type(total) is not int or total < 1 or context.get("status") != "success":
        return {}
    result = {"event_records": total}
    events = context.get("events")
    if context.get("is_truncated") or not isinstance(events, list) or len(events) != total:
        return result
    ids = set()
    counts = []
    for event in events:
        if not isinstance(event, dict):
            return result
        eid, count = event.get("event_id"), event.get("failed_logins")
        if not isinstance(eid, str) or not eid or eid in ids or type(count) is not int or count < 0:
            return result
        ids.add(eid)
        counts.append(count)
    result["sum_reported_failures"] = sum(counts)
    if len(set(counts)) == 1:
        result["reported_failures_per_record"] = counts[0]
    return result


class PromptReferences:
    def __init__(self, context, state):
        if isinstance(context, str):
            context = json.loads(context)
        registry = context["evidence_registry"]
        self.ids = {f"E{i}": eid for i, eid in enumerate(registry, 1)}
        short = {eid: alias for alias, eid in self.ids.items()}
        if short.keys() & self.ids.keys():
            raise ValueError("Evidence ID collides with alias")
        view = dict(context, external_ip_lookup_applicable=external_lookup_allowed(state),
                    evidence_registry={short[k]: v for k, v in registry.items()})
        counts = event_counts(state)
        if counts:
            view["event_counts"] = counts
        view = _references(view, lambda eid: short.get(eid, eid))
        self.content = json.dumps(view, separators=(",", ":"), ensure_ascii=False, default=str)

    def restore(self, response):
        if hasattr(response, "model_dump"):
            response = response.model_dump(mode="json")
        visible = set(self.ids.values())

        def resolve(eid):
            if eid in visible:
                return eid
            if eid not in self.ids:
                raise ValueError("Citation outside visible evidence registry")
            return self.ids[eid]

        return _references(response, resolve)


def applicable_actions(result, state):
    kept = [item for item in result.recommended_actions
            if not external_ip_action(item.action, state)]
    if len(kept) != len(result.recommended_actions):
        result.recommended_actions = kept
        note = "External IP lookup recommendation omitted because the source is not a verified global IP."
        if note not in result.limitations:
            result.limitations.append(note)

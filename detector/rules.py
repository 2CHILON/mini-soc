"""Load Sigma rules and turn them into OpenSearch searches."""

from dataclasses import dataclass
from pathlib import Path

from sigma.backends.opensearch import OpensearchLuceneBackend
from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationConditionOperator as Operator
from sigma.correlations import SigmaCorrelationRule, SigmaCorrelationType
from sigma.exceptions import SigmaError
from sigma.rule import SigmaDetectionItem
from yaml import YAMLError

# A rule that looks at single events would make thousands of alerts during a scan.
# Matches that share these fields, without an hour of quiet, become one alert.
GROUP_BY = ("host", "src_ip", "target_user")
QUIET_SECONDS = 3600


class RuleError(Exception):
    """A rule file has a mistake, or uses something that is not supported."""


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    description: str
    level: str
    tactics: tuple[str, ...]
    techniques: tuple[str, ...]
    query: str  # In the OpenSearch query_string language
    fields: frozenset[str]  # The event fields that the rule uses
    group_by: tuple[str, ...] = GROUP_BY
    # This many matching events within this many seconds make an alert.
    threshold: int = 1
    window: int = QUIET_SECONDS

    @property
    def counts(self):
        return self.threshold > 1


def load_rules(folder):
    """Return every rule in the folder that can make an alert."""
    try:
        # References are followed below. pySigma would mark the referenced rules as
        # "no output" and then return no search for them.
        found = SigmaCollection.load_ruleset([Path(folder)], resolve_references=False)
        correlations = [r for r in found if isinstance(r, SigmaCorrelationRule)]
        parts = {
            id(found[reference.reference])
            for correlation in correlations
            for reference in correlation.rules
        }
        rules = [
            _correlation(rule, found) if rule in correlations else _single(rule)
            for rule in found
            if id(rule) not in parts
        ]
    except (SigmaError, YAMLError) as error:
        raise RuleError(str(error)) from error
    if not rules:
        raise RuleError(f"no rules found in {folder}")
    ids = [rule.id for rule in rules]
    for rule in rules:
        if ids.count(rule.id) > 1:
            raise RuleError(f"{rule.title}: another rule has the same id")
    return rules


def _single(rule):
    return Rule(**_details(rule), query=_query(rule), fields=_fields(rule))


def _correlation(rule, found):
    condition = rule.condition
    if (
        rule.type != SigmaCorrelationType.EVENT_COUNT
        or getattr(condition, "op", None) not in (Operator.GT, Operator.GTE)
        or not rule.group_by
        or rule.aliases.aliases
    ):
        raise RuleError(
            f"{rule.title}: only event_count with group-by and gt or gte is supported"
        )
    parts = [found[reference.reference] for reference in rule.rules]
    if any(isinstance(part, SigmaCorrelationRule) for part in parts):
        raise RuleError(f"{rule.title}: cannot count another correlation")
    threshold = condition.count + (condition.op == Operator.GT)
    if threshold < 2:
        raise RuleError(f"{rule.title}: must count at least 2 events")
    return Rule(
        **_details(rule),
        query=" OR ".join(f"({_query(part)})" for part in parts),
        fields=frozenset(rule.group_by).union(*map(_fields, parts)),
        group_by=tuple(rule.group_by),
        threshold=threshold,
        window=rule.timespan.seconds,
    )


def _details(rule):
    names = [tag.name for tag in rule.tags if tag.namespace == "attack"]
    techniques = [name.upper() for name in names if name[:1] == "t" and name[1:2].isdigit()]
    tactics = [
        name.replace("-", " ").title() for name in names if name.upper() not in techniques
    ]
    if not (rule.id and rule.level and rule.description and techniques and tactics):
        raise RuleError(
            f"{rule.title}: needs an id, level, description, and tags for its "
            "MITRE ATT&CK tactic and technique"
        )
    return {
        "id": str(rule.id),
        "title": rule.title,
        "description": rule.description,
        "level": rule.level.name.lower(),
        "tactics": tuple(tactics),
        "techniques": tuple(techniques),
    }


def _query(rule):
    return " OR ".join(f"({query})" for query in OpensearchLuceneBackend().convert_rule(rule))


def _fields(rule):
    def walk(item):
        if isinstance(item, SigmaDetectionItem):
            yield item.field
        else:
            for part in item.detection_items:
                yield from walk(part)

    fields = {f for item in rule.detection.detections.values() for f in walk(item)}
    if None in fields:
        raise RuleError(f"{rule.title}: every value needs a field name")
    return frozenset(fields)

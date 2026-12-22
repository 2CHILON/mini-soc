"""What the API accepts and returns. FastAPI checks it and describes it in /docs."""

from datetime import datetime
from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, IPvAnyNetwork

Level = Literal["low", "medium", "high", "critical"]
Status = Literal["open", "investigating", "closed"]

# OpenSearch does not page further than this. Use the filters to go deeper.
MAX_RESULTS = 10_000
MAX_PAGE = 100


# Requests


class Login(BaseModel):
    username: str = Field(max_length=100)
    password: str = Field(max_length=200)


class StatusChange(BaseModel):
    status: Status


class Period(BaseModel):
    # A misspelled filter is an error. Ignoring it would show the wrong results.
    model_config = ConfigDict(extra="forbid")

    since: AwareDatetime | None = Field(None, description="Such as 2026-12-22T10:00:00Z")
    until: AwareDatetime | None = None


class Page(Period):
    limit: int = Field(50, ge=1, le=MAX_PAGE)
    offset: int = Field(0, ge=0, le=MAX_RESULTS - MAX_PAGE)


class AlertFilters(Page):
    level: Level | None = None
    status: Status | None = None
    ip: IPvAnyNetwork | None = Field(None, description="An address, or a range like 10.0.0.0/8")


class EventFilters(Page):
    event_type: str | None = Field(None, max_length=100)
    host: str | None = Field(None, max_length=1024)
    user: str | None = Field(None, max_length=1024)
    ip: IPvAnyNetwork | None = Field(None, description="An address, or a range like 10.0.0.0/8")
    text: str | None = Field(None, max_length=200, description="Words in the original log")


# Responses


class User(BaseModel):
    username: str
    can_edit: bool


class Location(BaseModel):
    lat: float
    lon: float


class Source(BaseModel):
    """What the enricher found out about an address. Unknown parts are null."""

    ip: str
    country_code: str | None = None
    country: str | None = None
    city: str | None = None
    location: Location | None = None
    demo: bool = False  # An invented place, for the sample logs
    abuse_score: int | None = None
    abuse_reports: int | None = None
    vt_malicious: int | None = None
    vt_engines: int | None = None


class Alert(BaseModel):
    id: str
    rule_id: str
    title: str
    description: str
    level: Level
    status: Status = "open"
    status_at: datetime | None = None
    mitre_tactics: list[str]
    mitre_techniques: list[str]
    first_seen: datetime
    last_seen: datetime
    created_at: datetime
    event_count: int
    host: list[str]
    src_ip: list[str]
    user: list[str]
    target_user: list[str]
    sources: list[Source] = []


class Event(BaseModel):
    id: str
    timestamp: datetime
    host: str | None = None
    source_type: str
    event_type: str
    user: str | None = None
    target_user: str | None = None
    group: str | None = None
    group_sid: str | None = None
    src_ip: str | None = None
    program: str | None = None
    auth_method: str | None = None
    command: str | None = None
    http_method: str | None = None
    http_status: int | None = None
    response_bytes: int | None = None
    url: str | None = None
    url_decoded: str | None = None
    referrer: str | None = None
    user_agent: str | None = None
    windows_event_id: int | None = None
    logon_type: int | None = None
    parse_error: str | None = None
    path: str | None = None
    collected_at: datetime | None = None
    raw: str


class AlertDetails(Alert):
    events: list[Event]  # The first few, as examples


class AlertPage(BaseModel):
    total: int
    items: list[Alert]


class EventPage(BaseModel):
    total: int
    items: list[Event]


class TimelineBar(BaseModel):
    start: datetime
    levels: dict[Level, int]


class TopSource(Source):
    alerts: int


class Stats(BaseModel):
    events: int
    alerts: int
    event_types: dict[str, int]
    levels: dict[Level, int]
    statuses: dict[Status, int]
    rules: dict[str, int]
    techniques: dict[str, int]
    timeline: list[TimelineBar]
    sources: list[TopSource]  # Most alerts first, also used for the map

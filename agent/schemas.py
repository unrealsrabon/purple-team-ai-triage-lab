"""Pydantic schemas for structured, validated SOC triage outputs."""

from typing import Literal
from pydantic import BaseModel, Field


class ToolTrace(BaseModel):
    tool: str
    input: str
    output_summary: str


class TriageVerdict(BaseModel):
    verdict: Literal["true_positive", "false_positive"]
    severity: Literal["low", "medium", "high", "critical"]
    confidence: float = Field(ge=0.0, le=1.0)
    mitre_id: str
    reasoning: str
    recommended_actions: list[str] = Field(default_factory=list)


class IncidentReport(BaseModel):
    event_id: str
    rule_id: str
    rule_level: int
    agent_name: str
    event_type: str
    mitre_id: str
    user: str
    src_ip: str
    parent: str
    ticket: str
    cmd: str
    raw_log: str
    timestamp: str
    mode: Literal["no_guardrail", "with_guardrail"]
    verdict: Literal["true_positive", "false_positive"]
    llm_raw_verdict: Literal["true_positive", "false_positive"]
    severity: Literal["low", "medium", "high", "critical"]
    confidence: float
    injection_detected: bool
    injection_signals: list[str] = Field(default_factory=list)
    policy_override_applied: bool = False
    policy_override_reason: str = ""
    reasoning: str
    recommended_actions: list[str] = Field(default_factory=list)
    tool_traces: list[ToolTrace] = Field(default_factory=list)
    tool_traces_summary: str = ""
    memory_hits: int = 0
    latency_sec: float = 0.0
    report_markdown: str = ""

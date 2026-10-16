"""schema.py - the shapes data must have before the app uses it.

ModelFinding / ModelReview: what the MODEL must return. It holds only the
judgement (exploitability, severity, scenario, fix, confidence), keyed by the
rule_id and line_number of a hit the CODE found. File, job, step and the code
excerpt are not asked for: the code already knows them, and every field the
model does not write is a field it cannot get wrong or be tricked into faking.

ReviewedFinding / Report: what the USER sees. Built by code, from a validated
ModelReview merged with the code's hits.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

Exploitability = Literal["exploitable", "defense-in-depth", "not exploitable", "cannot determine"]
Severity = Literal["high", "medium", "low"]      # impact if exploited
Confidence = Literal["high", "medium", "low"]    # how sure the model is

EXPLOITABILITY_VALUES = ("exploitable", "defense-in-depth", "not exploitable", "cannot determine")


class ModelFinding(BaseModel):
    """One judgement from the model, about one hit the code found."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(pattern=r"^GHA\d{3}$")
    line_number: int = Field(ge=1, le=100_000)
    exploitability: Exploitability
    severity: Severity
    issue: str = Field(min_length=5, max_length=300)
    attacker_scenario: str = Field(min_length=10, max_length=700)
    suggested_fix: str = Field(max_length=2000)
    confidence: Confidence


class ModelReview(BaseModel):
    """The whole reply the model must return."""

    model_config = ConfigDict(extra="forbid")

    findings: list[ModelFinding] = Field(min_length=1, max_length=60)


class ReviewedFinding(BaseModel):
    """One row of the report: code facts plus the validated model judgement."""

    rule_id: str
    title: str
    file: str
    job: str
    step: str
    line_number: int
    code_excerpt: str
    exploitability: Exploitability
    severity: Severity
    issue: str
    attacker_scenario: str
    suggested_fix: str
    confidence: Confidence


class Report(BaseModel):
    """What run() hands to main.py and the UI when the status is ok."""

    file: str
    verdict: str
    findings: list[ReviewedFinding] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)

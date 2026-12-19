from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

WEIGHTS = {"critical": 30, "high": 15, "medium": 7, "low": 3, "info": 0}


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


@dataclass
class Finding:
    id: str
    title: str
    severity: str
    component: str
    evidence: str
    risk: str
    action: str
    verify: str
    description: str
    confidence: str = "high"
    admin: bool = True
    timestamp: str = field(default_factory=now)


@dataclass
class Result:
    name: str
    facts: dict[str, Any] = field(default_factory=dict)
    unknown: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    checked: int = 0

    def check(
        self,
        unsafe: bool,
        key: str,
        title: str,
        level: str,
        evidence: str,
        risk: str,
        action: str,
        verify: str,
        confidence: str = "high",
    ) -> None:
        if level not in WEIGHTS:
            raise ValueError("Unknown severity")
        self.checked += 1
        uid = f"{self.name}.{key}"
        if unsafe and not any(f.id == uid for f in self.findings):
            self.findings.append(
                Finding(
                    uid,
                    title,
                    level,
                    self.name,
                    evidence,
                    risk,
                    action,
                    verify,
                    f"{title}: {evidence}",
                    confidence,
                )
            )


def score(results: list[Result]) -> int | None:
    if not any(r.checked for r in results):
        return None
    return max(0, 100 - sum(WEIGHTS[f.severity] for r in results for f in r.findings))

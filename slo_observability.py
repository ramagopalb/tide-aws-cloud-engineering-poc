"""
slo_observability.py
SLO tracking and observability for Tide cloud platform.
Multi-window burn-rate alerts, error budget management, and cost optimisation.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Optional


class SLOType(str, Enum):
    AVAILABILITY = "availability"
    LATENCY = "latency"
    ERROR_RATE = "error_rate"
    THROUGHPUT = "throughput"


class BurnRateSeverity(str, Enum):
    PAGE = "page"         # fast burn (1h window)
    TICKET = "ticket"     # slow burn (6h window)
    WARNING = "warning"   # very slow burn (1d window)


class AlertState(str, Enum):
    FIRING = "firing"
    RESOLVED = "resolved"
    PENDING = "pending"


@dataclass
class SLO:
    name: str
    service: str
    slo_type: SLOType
    target: float  # e.g. 0.999 for 99.9%
    window_days: int = 30
    description: str = ""

    def allowed_downtime_minutes(self) -> float:
        total_minutes = self.window_days * 24 * 60
        return total_minutes * (1.0 - self.target)

    def error_budget_seconds(self) -> float:
        return self.window_days * 24 * 3600 * (1.0 - self.target)

    def validate(self) -> list[str]:
        errors = []
        if not 0 < self.target < 1:
            errors.append(f"target must be between 0 and 1, got {self.target}")
        if self.window_days < 1:
            errors.append("window_days must be >= 1")
        return errors


@dataclass
class ErrorBudgetStatus:
    slo: SLO
    consumed_seconds: float
    window_start: datetime
    window_end: datetime

    @property
    def total_budget_seconds(self) -> float:
        return self.slo.error_budget_seconds()

    @property
    def remaining_seconds(self) -> float:
        return max(0.0, self.total_budget_seconds - self.consumed_seconds)

    @property
    def remaining_fraction(self) -> float:
        if self.total_budget_seconds == 0:
            return 0.0
        return self.remaining_seconds / self.total_budget_seconds

    @property
    def is_exhausted(self) -> bool:
        return self.consumed_seconds >= self.total_budget_seconds

    @property
    def burn_rate(self) -> float:
        window_seconds = (self.window_end - self.window_start).total_seconds()
        if window_seconds == 0 or self.total_budget_seconds == 0:
            return 0.0
        return (self.consumed_seconds / window_seconds) / (1.0 - self.slo.target)

    def to_dict(self) -> dict:
        return {
            "slo_name": self.slo.name,
            "service": self.slo.service,
            "slo_type": self.slo.slo_type.value,
            "target": self.slo.target,
            "total_budget_seconds": round(self.total_budget_seconds, 1),
            "consumed_seconds": round(self.consumed_seconds, 1),
            "remaining_seconds": round(self.remaining_seconds, 1),
            "remaining_fraction": round(self.remaining_fraction, 4),
            "burn_rate": round(self.burn_rate, 2),
            "is_exhausted": self.is_exhausted,
        }


@dataclass
class BurnRateAlert:
    slo: SLO
    severity: BurnRateSeverity
    short_window_hours: float
    long_window_hours: float
    burn_rate_threshold: float
    current_short_burn: float
    current_long_burn: float
    state: AlertState
    fired_at: Optional[datetime] = None

    @property
    def is_firing(self) -> bool:
        return (
            self.current_short_burn >= self.burn_rate_threshold
            and self.current_long_burn >= self.burn_rate_threshold
        )

    def to_prometheus_rule(self) -> dict:
        short_w = f"{int(self.short_window_hours * 60)}m"
        long_w = f"{int(self.long_window_hours * 60)}m"
        return {
            "alert": f"SLO{self.severity.value.capitalize()}BurnRate_{self.slo.name.replace('-', '_')}",
            "expr": (
                f"slo_burn_rate{{service='{self.slo.service}', window='{short_w}'}} > {self.burn_rate_threshold} "
                f"and slo_burn_rate{{service='{self.slo.service}', window='{long_w}'}} > {self.burn_rate_threshold}"
            ),
            "for": "2m",
            "labels": {
                "severity": self.severity.value,
                "service": self.slo.service,
                "slo": self.slo.name,
            },
            "annotations": {
                "summary": f"{self.slo.service} SLO burn rate {self.severity.value}",
                "description": (
                    f"Error budget burning at {self.burn_rate_threshold}x rate over "
                    f"{short_w}/{long_w} windows."
                ),
            },
        }


class SLOManager:
    """Tracks SLOs, error budgets, and multi-window burn-rate alerts."""

    # Google SRE workbook multi-window burn-rate thresholds
    BURN_RATE_WINDOWS = [
        (BurnRateSeverity.PAGE,    1.0,   5.0,  14.4),  # 1h/5h, burns budget in 1h → page
        (BurnRateSeverity.TICKET,  6.0,  30.0,   6.0),  # 6h/30h
        (BurnRateSeverity.WARNING, 24.0, 120.0,  3.0),  # 24h/120h
    ]

    def __init__(self):
        self._slos: dict[str, SLO] = {}
        self._alerts: list[BurnRateAlert] = []

    def register_slo(self, slo: SLO) -> None:
        errors = slo.validate()
        if errors:
            raise ValueError(f"SLO validation failed: {errors}")
        self._slos[slo.name] = slo

    def compute_error_budget(
        self, slo_name: str, consumed_seconds: float
    ) -> ErrorBudgetStatus:
        slo = self._slos.get(slo_name)
        if slo is None:
            raise KeyError(f"SLO {slo_name} not registered")
        now = datetime.now(timezone.utc)
        return ErrorBudgetStatus(
            slo=slo,
            consumed_seconds=consumed_seconds,
            window_start=now - timedelta(days=slo.window_days),
            window_end=now,
        )

    def generate_burn_rate_alerts(
        self, slo_name: str, short_burn: float, long_burn: float
    ) -> list[BurnRateAlert]:
        slo = self._slos.get(slo_name)
        if slo is None:
            raise KeyError(f"SLO {slo_name} not registered")

        new_alerts = []
        for severity, short_w, long_w, threshold in self.BURN_RATE_WINDOWS:
            state = AlertState.FIRING if (short_burn >= threshold and long_burn >= threshold) else AlertState.RESOLVED
            alert = BurnRateAlert(
                slo=slo,
                severity=severity,
                short_window_hours=short_w,
                long_window_hours=long_w,
                burn_rate_threshold=threshold,
                current_short_burn=short_burn,
                current_long_burn=long_burn,
                state=state,
                fired_at=datetime.now(timezone.utc) if state == AlertState.FIRING else None,
            )
            new_alerts.append(alert)
            self._alerts.append(alert)
        return new_alerts

    def get_firing_alerts(self) -> list[BurnRateAlert]:
        return [a for a in self._alerts if a.state == AlertState.FIRING]

    def dashboard_summary(self) -> dict:
        firing = self.get_firing_alerts()
        page_alerts = [a for a in firing if a.severity == BurnRateSeverity.PAGE]
        return {
            "total_slos": len(self._slos),
            "total_alerts": len(self._alerts),
            "firing_alerts": len(firing),
            "page_alerts": len(page_alerts),
            "slo_names": list(self._slos.keys()),
        }


# ─── Cost Optimisation ────────────────────────────────────────────────────────

class InstanceAction(str, Enum):
    DOWNSIZE = "downsize"
    UPSIZE = "upsize"
    TERMINATE = "terminate"
    CONVERT_TO_SPOT = "convert_to_spot"
    NO_CHANGE = "no_change"


@dataclass
class EC2InstanceMetrics:
    instance_id: str
    instance_type: str
    avg_cpu_7d: float
    max_cpu_7d: float
    avg_memory_7d: float
    monthly_cost_usd: float
    is_spot: bool = False
    interruption_frequency: str = "low"  # low/medium/high

    def rightsizing_action(self) -> InstanceAction:
        if self.avg_cpu_7d < 5 and self.max_cpu_7d < 20:
            return InstanceAction.TERMINATE
        if self.avg_cpu_7d < 15 and not self.is_spot:
            return InstanceAction.CONVERT_TO_SPOT if self.interruption_frequency == "low" else InstanceAction.DOWNSIZE
        if self.avg_cpu_7d < 30:
            return InstanceAction.DOWNSIZE
        if self.avg_cpu_7d > 80:
            return InstanceAction.UPSIZE
        return InstanceAction.NO_CHANGE

    def estimated_savings_usd(self) -> float:
        action = self.rightsizing_action()
        if action == InstanceAction.TERMINATE:
            return self.monthly_cost_usd
        if action == InstanceAction.CONVERT_TO_SPOT:
            return self.monthly_cost_usd * 0.70
        if action == InstanceAction.DOWNSIZE:
            return self.monthly_cost_usd * 0.35
        return 0.0


@dataclass
class CostOptimisationReport:
    generated_at: datetime
    fleet_size: int
    total_monthly_cost: float
    recommendations: list[dict]

    @property
    def total_estimated_savings(self) -> float:
        return sum(r.get("estimated_savings_usd", 0) for r in self.recommendations)

    @property
    def savings_percent(self) -> float:
        if self.total_monthly_cost == 0:
            return 0.0
        return self.total_estimated_savings / self.total_monthly_cost * 100

    def to_dict(self) -> dict:
        return {
            "generated_at": self.generated_at.isoformat(),
            "fleet_size": self.fleet_size,
            "total_monthly_cost_usd": round(self.total_monthly_cost, 2),
            "total_estimated_savings_usd": round(self.total_estimated_savings, 2),
            "savings_percent": round(self.savings_percent, 1),
            "recommendation_count": len(self.recommendations),
            "recommendations": self.recommendations,
        }


class CostOptimisationEngine:
    """Analyses EC2 fleet for rightsizing, Spot conversion, and cost savings."""

    def __init__(self):
        self._instances: list[EC2InstanceMetrics] = []

    def add_instance(self, instance: EC2InstanceMetrics) -> None:
        self._instances.append(instance)

    def analyse_fleet(self) -> CostOptimisationReport:
        recommendations = []
        for inst in self._instances:
            action = inst.rightsizing_action()
            savings = inst.estimated_savings_usd()
            recommendations.append({
                "instance_id": inst.instance_id,
                "instance_type": inst.instance_type,
                "action": action.value,
                "avg_cpu_7d": inst.avg_cpu_7d,
                "max_cpu_7d": inst.max_cpu_7d,
                "monthly_cost_usd": inst.monthly_cost_usd,
                "estimated_savings_usd": round(savings, 2),
            })

        recommendations.sort(key=lambda r: r["estimated_savings_usd"], reverse=True)
        return CostOptimisationReport(
            generated_at=datetime.now(timezone.utc),
            fleet_size=len(self._instances),
            total_monthly_cost=sum(i.monthly_cost_usd for i in self._instances),
            recommendations=recommendations,
        )

    def spot_eligible_instances(self) -> list[EC2InstanceMetrics]:
        return [
            i for i in self._instances
            if i.rightsizing_action() == InstanceAction.CONVERT_TO_SPOT
        ]


def create_tide_slos() -> SLOManager:
    """Create Tide's production SLOs for key SME banking services."""
    mgr = SLOManager()
    slos = [
        SLO("payments-availability", "payment-processor", SLOType.AVAILABILITY, 0.9999, 30),
        SLO("accounts-availability", "account-service", SLOType.AVAILABILITY, 0.999, 30),
        SLO("payments-latency-p99", "payment-processor", SLOType.LATENCY, 0.995, 30,
            description="p99 < 500ms"),
        SLO("api-gateway-error-rate", "api-gateway", SLOType.ERROR_RATE, 0.999, 30),
        SLO("kyc-availability", "kyc-service", SLOType.AVAILABILITY, 0.99, 30),
    ]
    for slo in slos:
        mgr.register_slo(slo)
    return mgr

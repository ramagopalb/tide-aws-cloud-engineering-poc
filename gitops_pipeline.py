"""
gitops_pipeline.py
ArgoCD GitOps pipeline automation for Tide cloud platform.
Manages App-of-Apps patterns, sync policies, rollback gates, and multi-environment promotion.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Optional


class SyncPolicy(str, Enum):
    MANUAL = "manual"
    AUTO = "auto"
    AUTO_PRUNE = "auto_prune"


class AppHealth(str, Enum):
    HEALTHY = "Healthy"
    PROGRESSING = "Progressing"
    DEGRADED = "Degraded"
    SUSPENDED = "Suspended"
    MISSING = "Missing"
    UNKNOWN = "Unknown"


class SyncStatus(str, Enum):
    SYNCED = "Synced"
    OUT_OF_SYNC = "OutOfSync"
    UNKNOWN = "Unknown"


class Environment(str, Enum):
    DEV = "dev"
    STAGING = "staging"
    PRODUCTION = "production"


@dataclass
class ArgoCDRepository:
    url: str
    name: str
    credentials_secret: str
    insecure: bool = False

    def to_manifest(self) -> dict:
        return {
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {
                "name": self.name,
                "namespace": "argocd",
                "labels": {"argocd.argoproj.io/secret-type": "repository"},
            },
            "stringData": {
                "url": self.url,
                "sshPrivateKey": f"$(kubectl get secret {self.credentials_secret} -o jsonpath='{{.data.sshPrivateKey}}')",
                "insecure": str(self.insecure).lower(),
            },
        }


@dataclass
class ArgoCDApplication:
    name: str
    namespace: str
    destination_namespace: str
    destination_server: str
    repo_url: str
    chart_path: str
    target_revision: str
    sync_policy: SyncPolicy
    environment: Environment
    values_files: list[str] = field(default_factory=list)
    sync_options: list[str] = field(default_factory=list)
    ignore_differences: list[dict] = field(default_factory=list)
    health_status: AppHealth = AppHealth.UNKNOWN
    sync_status: SyncStatus = SyncStatus.UNKNOWN
    last_synced: Optional[datetime] = None
    error_rate_threshold: float = 1.0  # percent — rollback trigger

    @property
    def is_healthy(self) -> bool:
        return self.health_status == AppHealth.HEALTHY

    @property
    def needs_attention(self) -> bool:
        return self.health_status in {AppHealth.DEGRADED, AppHealth.MISSING}

    def to_manifest(self) -> dict:
        sync_policy_spec: dict = {}
        if self.sync_policy in {SyncPolicy.AUTO, SyncPolicy.AUTO_PRUNE}:
            sync_policy_spec["automated"] = {
                "selfHeal": True,
                "prune": self.sync_policy == SyncPolicy.AUTO_PRUNE,
            }
        sync_policy_spec["syncOptions"] = self.sync_options or [
            "CreateNamespace=true",
            "PrunePropagationPolicy=foreground",
        ]

        source: dict = {
            "repoURL": self.repo_url,
            "targetRevision": self.target_revision,
            "path": self.chart_path,
        }
        if self.values_files:
            source["helm"] = {"valueFiles": self.values_files}

        manifest: dict = {
            "apiVersion": "argoproj.io/v1alpha1",
            "kind": "Application",
            "metadata": {
                "name": self.name,
                "namespace": self.namespace,
                "finalizers": ["resources-finalizer.argocd.argoproj.io"],
            },
            "spec": {
                "project": "default",
                "source": source,
                "destination": {
                    "server": self.destination_server,
                    "namespace": self.destination_namespace,
                },
                "syncPolicy": sync_policy_spec,
            },
        }
        if self.ignore_differences:
            manifest["spec"]["ignoreDifferences"] = self.ignore_differences
        return manifest

    def check_rollback_needed(self, current_error_rate: float) -> bool:
        return current_error_rate > self.error_rate_threshold


@dataclass
class AppOfApps:
    name: str
    repo_url: str
    apps_path: str
    target_revision: str
    destination_server: str
    child_apps: list[ArgoCDApplication] = field(default_factory=list)

    def add_app(self, app: ArgoCDApplication) -> None:
        self.child_apps.append(app)

    def to_manifest(self) -> dict:
        return {
            "apiVersion": "argoproj.io/v1alpha1",
            "kind": "Application",
            "metadata": {
                "name": self.name,
                "namespace": "argocd",
                "annotations": {
                    "argocd.argoproj.io/sync-wave": "-1",
                },
            },
            "spec": {
                "project": "default",
                "source": {
                    "repoURL": self.repo_url,
                    "targetRevision": self.target_revision,
                    "path": self.apps_path,
                },
                "destination": {
                    "server": self.destination_server,
                    "namespace": "argocd",
                },
                "syncPolicy": {
                    "automated": {"selfHeal": True, "prune": True},
                    "syncOptions": ["CreateNamespace=true"],
                },
            },
        }

    def healthy_count(self) -> int:
        return sum(1 for app in self.child_apps if app.is_healthy)

    def degraded_apps(self) -> list[ArgoCDApplication]:
        return [app for app in self.child_apps if app.needs_attention]

    def out_of_sync_apps(self) -> list[ArgoCDApplication]:
        return [app for app in self.child_apps if app.sync_status == SyncStatus.OUT_OF_SYNC]


@dataclass
class PromotionRecord:
    app_name: str
    from_env: Environment
    to_env: Environment
    image_tag: str
    promoted_by: str
    promoted_at: datetime
    approved_by: Optional[str] = None
    rollback_triggered: bool = False
    error_rate_at_promotion: float = 0.0

    def to_dict(self) -> dict:
        return {
            "app_name": self.app_name,
            "from_env": self.from_env.value,
            "to_env": self.to_env.value,
            "image_tag": self.image_tag,
            "promoted_by": self.promoted_by,
            "promoted_at": self.promoted_at.isoformat(),
            "approved_by": self.approved_by,
            "rollback_triggered": self.rollback_triggered,
            "error_rate_at_promotion": self.error_rate_at_promotion,
        }


class GitOpsPipelineManager:
    """Manages ArgoCD GitOps pipelines, promotions, and rollback automation."""

    def __init__(self, cluster_url: str = "https://kubernetes.default.svc"):
        self.cluster_url = cluster_url
        self._app_of_apps: dict[str, AppOfApps] = {}
        self._promotion_history: list[PromotionRecord] = []
        self._rollback_history: list[dict] = []

    def register_app_of_apps(self, aoa: AppOfApps) -> None:
        self._app_of_apps[aoa.name] = aoa

    def get_app_of_apps(self, name: str) -> Optional[AppOfApps]:
        return self._app_of_apps.get(name)

    def find_app(self, app_name: str) -> Optional[ArgoCDApplication]:
        for aoa in self._app_of_apps.values():
            for app in aoa.child_apps:
                if app.name == app_name:
                    return app
        return None

    def promote(
        self,
        app_name: str,
        from_env: Environment,
        to_env: Environment,
        image_tag: str,
        promoted_by: str,
        approved_by: Optional[str] = None,
        current_error_rate: float = 0.0,
    ) -> PromotionRecord:
        app = self.find_app(app_name)
        if app is None:
            raise KeyError(f"App {app_name} not found")

        if to_env == Environment.PRODUCTION and approved_by is None:
            raise PermissionError("Production promotion requires approval")

        record = PromotionRecord(
            app_name=app_name,
            from_env=from_env,
            to_env=to_env,
            image_tag=image_tag,
            promoted_by=promoted_by,
            promoted_at=datetime.now(timezone.utc),
            approved_by=approved_by,
            error_rate_at_promotion=current_error_rate,
        )
        self._promotion_history.append(record)
        return record

    def trigger_rollback(self, app_name: str, reason: str, triggered_by: str = "auto") -> dict:
        rollback_event = {
            "app_name": app_name,
            "reason": reason,
            "triggered_by": triggered_by,
            "triggered_at": datetime.now(timezone.utc).isoformat(),
        }
        self._rollback_history.append(rollback_event)
        app = self.find_app(app_name)
        if app:
            app.health_status = AppHealth.DEGRADED
        return rollback_event

    def check_all_rollback_gates(self, error_rates: dict[str, float]) -> list[str]:
        """Returns list of app names that need rollback based on error rates."""
        apps_needing_rollback = []
        for app_name, error_rate in error_rates.items():
            app = self.find_app(app_name)
            if app and app.check_rollback_needed(error_rate):
                apps_needing_rollback.append(app_name)
                self.trigger_rollback(app_name, f"Error rate {error_rate:.2f}% > threshold {app.error_rate_threshold:.2f}%")
        return apps_needing_rollback

    def fleet_status(self) -> dict:
        all_apps: list[ArgoCDApplication] = []
        for aoa in self._app_of_apps.values():
            all_apps.extend(aoa.child_apps)

        by_health = {h.value: 0 for h in AppHealth}
        by_sync = {s.value: 0 for s in SyncStatus}
        for app in all_apps:
            by_health[app.health_status.value] += 1
            by_sync[app.sync_status.value] += 1

        return {
            "total_apps": len(all_apps),
            "by_health": by_health,
            "by_sync": by_sync,
            "rollbacks_triggered": len(self._rollback_history),
            "promotions_total": len(self._promotion_history),
        }

    def get_promotion_history(self) -> list[dict]:
        return [r.to_dict() for r in self._promotion_history]


def create_tide_gitops_pipeline() -> GitOpsPipelineManager:
    """Create Tide's production GitOps pipeline with App-of-Apps pattern."""
    manager = GitOpsPipelineManager()

    aoa = AppOfApps(
        name="tide-platform",
        repo_url="https://github.com/tide/platform-gitops",
        apps_path="apps/",
        target_revision="HEAD",
        destination_server="https://kubernetes.default.svc",
    )

    for svc, ns in [
        ("payment-processor", "payments"),
        ("account-service", "accounts"),
        ("notification-service", "notifications"),
        ("api-gateway", "api"),
        ("kyc-service", "compliance"),
    ]:
        env = Environment.PRODUCTION
        app = ArgoCDApplication(
            name=f"{svc}-{env.value}",
            namespace="argocd",
            destination_namespace=ns,
            destination_server="https://kubernetes.default.svc",
            repo_url="https://github.com/tide/platform-gitops",
            chart_path=f"charts/{svc}",
            target_revision="HEAD",
            sync_policy=SyncPolicy.AUTO_PRUNE,
            environment=env,
            values_files=[f"values/{env.value}.yaml"],
            error_rate_threshold=1.0,
        )
        aoa.add_app(app)

    manager.register_app_of_apps(aoa)
    return manager

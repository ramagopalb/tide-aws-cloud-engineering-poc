"""
test_platform.py
Pytest test suite for Tide AWS Cloud Engineering POC.
Tests: EKSPlatform, GitOpsPipeline, VaultSecrets, SLOObservability
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from eks_platform import (
    ClusterVersion,
    EKSClusterConfig,
    EKSNodeGroup,
    EKSPlatformManager,
    KEDAScaledObject,
    LinkerdServiceMeshConfig,
    NodeGroupRole,
    TraefikIngressRoute,
    create_tide_platform,
)
from gitops_pipeline import (
    AppHealth,
    AppOfApps,
    ArgoCDApplication,
    Environment,
    GitOpsPipelineManager,
    PromotionRecord,
    SyncPolicy,
    SyncStatus,
    create_tide_gitops_pipeline,
)
from vault_secrets import (
    AuthMethod,
    DynamicAWSCredential,
    HCPVaultManager,
    KubernetesAuthRole,
    RotationStatus,
    SecretEngineType,
    VaultPolicy,
    create_tide_vault,
)
from slo_observability import (
    AlertState,
    BurnRateSeverity,
    CostOptimisationEngine,
    EC2InstanceMetrics,
    ErrorBudgetStatus,
    InstanceAction,
    SLO,
    SLOManager,
    SLOType,
    create_tide_slos,
)


# ─── EKS Platform Tests ───────────────────────────────────────────────────────


class TestEKSNodeGroup:
    def _make_ng(self, min_size=1, desired_size=3, max_size=10, disk=100):
        return EKSNodeGroup(
            name="general",
            role=NodeGroupRole.GENERAL,
            instance_types=["m6i.xlarge"],
            min_size=min_size,
            desired_size=desired_size,
            max_size=max_size,
            disk_size_gb=disk,
        )

    def test_valid_node_group_passes(self):
        ng = self._make_ng()
        assert ng.validate() == []

    def test_min_greater_than_desired_fails(self):
        ng = self._make_ng(min_size=5, desired_size=2)
        errors = ng.validate()
        assert any("min_size" in e for e in errors)

    def test_desired_greater_than_max_fails(self):
        ng = self._make_ng(desired_size=15, max_size=10)
        errors = ng.validate()
        assert any("max_size" in e for e in errors)

    def test_small_disk_fails(self):
        ng = self._make_ng(disk=5)
        errors = ng.validate()
        assert any("disk_size_gb" in e for e in errors)

    def test_empty_instance_types_fails(self):
        ng = EKSNodeGroup(
            name="bad", role=NodeGroupRole.GENERAL,
            instance_types=[], min_size=1, desired_size=2, max_size=5
        )
        errors = ng.validate()
        assert any("instance_types" in e for e in errors)

    def test_terraform_output_contains_cluster_name(self):
        ng = self._make_ng()
        tf = ng.to_terraform()
        assert "aws_eks_node_group" in tf
        assert "general" in tf

    def test_spot_node_group_has_capacity_type(self):
        ng = EKSNodeGroup(
            name="spot", role=NodeGroupRole.SPOT,
            instance_types=["m5.xlarge"], min_size=0, desired_size=2, max_size=10,
            spot_enabled=True
        )
        tf = ng.to_terraform()
        assert "SPOT" in tf


class TestEKSClusterConfig:
    def _make_cluster(self):
        return EKSClusterConfig(
            cluster_name="tide-prod",
            kubernetes_version=ClusterVersion.V129,
            region="eu-west-1",
            vpc_id="vpc-123",
            private_subnet_ids=["subnet-a", "subnet-b"],
            enable_irsa=True,
            enable_secrets_encryption=True,
            kms_key_arn="arn:aws:kms:eu-west-1:123:key/abc",
        )

    def test_valid_cluster_passes(self):
        cluster = self._make_cluster()
        assert cluster.validate() == []

    def test_encryption_without_kms_fails(self):
        cluster = self._make_cluster()
        cluster.kms_key_arn = None
        errors = cluster.validate()
        assert any("kms_key_arn" in e for e in errors)

    def test_empty_subnets_fails(self):
        cluster = self._make_cluster()
        cluster.private_subnet_ids = []
        errors = cluster.validate()
        assert any("private_subnet_ids" in e for e in errors)

    def test_invalid_cluster_name_fails(self):
        cluster = self._make_cluster()
        cluster.cluster_name = "123-invalid-start"
        errors = cluster.validate()
        assert len(errors) > 0

    def test_terraform_contains_cluster_resource(self):
        cluster = self._make_cluster()
        tf = cluster.to_terraform()
        assert 'resource "aws_eks_cluster" "main"' in tf
        assert "tide-prod" in tf


class TestKEDAScaledObject:
    def _make_keda(self, min_r=1, max_r=10):
        return KEDAScaledObject(
            name="test-scaler",
            namespace="default",
            deployment_name="my-app",
            min_replicas=min_r,
            max_replicas=max_r,
            trigger_type="aws-sqs-queue",
            trigger_metadata={"queueURL": "https://sqs.example.com/queue", "queueLength": "5", "awsRegion": "eu-west-1"},
        )

    def test_valid_keda_passes(self):
        k = self._make_keda()
        assert k.validate() == []

    def test_min_greater_than_max_fails(self):
        k = self._make_keda(min_r=10, max_r=2)
        errors = k.validate()
        assert any("min_replicas" in e for e in errors)

    def test_manifest_structure(self):
        k = self._make_keda()
        manifest = k.to_manifest()
        assert manifest["kind"] == "ScaledObject"
        assert manifest["spec"]["minReplicaCount"] == 1
        assert manifest["spec"]["maxReplicaCount"] == 10
        assert manifest["spec"]["triggers"][0]["type"] == "aws-sqs-queue"


class TestTraefikIngressRoute:
    def test_manifest_without_tls(self):
        route = TraefikIngressRoute(
            name="my-route", namespace="default", entrypoints=["web"],
            host="app.tide.co", service_name="my-svc", service_port=8080
        )
        manifest = route.to_manifest()
        assert manifest["kind"] == "IngressRoute"
        assert "tls" not in manifest["spec"]

    def test_manifest_with_tls(self):
        route = TraefikIngressRoute(
            name="secure-route", namespace="default", entrypoints=["websecure"],
            host="secure.tide.co", service_name="my-svc", service_port=443,
            tls_secret="my-tls"
        )
        manifest = route.to_manifest()
        assert "tls" in manifest["spec"]
        assert manifest["spec"]["tls"]["secretName"] == "my-tls"


class TestLinkerdServiceMeshConfig:
    def test_namespace_annotations_with_injection(self):
        cfg = LinkerdServiceMeshConfig(namespace="payments", inject_by_default=True)
        annotations = cfg.namespace_annotation()
        assert annotations.get("linkerd.io/inject") == "enabled"

    def test_namespace_annotations_without_injection(self):
        cfg = LinkerdServiceMeshConfig(namespace="payments", inject_by_default=False)
        annotations = cfg.namespace_annotation()
        assert "linkerd.io/inject" not in annotations

    def test_server_authorization_manifest(self):
        cfg = LinkerdServiceMeshConfig(namespace="payments")
        manifest = cfg.generate_server_authorization("payment-server", "payments", ["payment-processor"])
        assert manifest["kind"] == "ServerAuthorization"
        assert "meshTLS" in manifest["spec"]["client"]


class TestEKSPlatformManager:
    def test_create_tide_platform(self):
        mgr = create_tide_platform("staging")
        summary = mgr.platform_summary()
        assert summary["cluster_name"] == "tide-staging"
        assert summary["node_groups"] == 2
        assert summary["keda_scaled_objects"] == 1
        assert summary["irsa_enabled"] is True

    def test_add_keda_object(self):
        mgr = create_tide_platform()
        initial = mgr.platform_summary()["keda_scaled_objects"]
        mgr.add_keda_scaled_object(KEDAScaledObject(
            name="new-scaler", namespace="api",
            deployment_name="api-srv", min_replicas=1, max_replicas=20,
            trigger_type="prometheus",
            trigger_metadata={"serverAddress": "http://prometheus:9090", "query": "up", "threshold": "5"},
        ))
        assert mgr.platform_summary()["keda_scaled_objects"] == initial + 1

    def test_invalid_keda_object_raises(self):
        mgr = create_tide_platform()
        with pytest.raises(ValueError):
            mgr.add_keda_scaled_object(KEDAScaledObject(
                name="bad", namespace="x", deployment_name="d",
                min_replicas=10, max_replicas=2,
                trigger_type="cpu", trigger_metadata={},
            ))

    def test_generate_cluster_terraform(self):
        mgr = create_tide_platform()
        tf = mgr.generate_cluster_terraform()
        assert "aws_eks_cluster" in tf
        assert "aws_eks_node_group" in tf


# ─── GitOps Pipeline Tests ────────────────────────────────────────────────────


class TestArgoCDApplication:
    def _make_app(self, env=Environment.PRODUCTION, sync=SyncPolicy.AUTO):
        return ArgoCDApplication(
            name=f"my-app-{env.value}",
            namespace="argocd",
            destination_namespace="payments",
            destination_server="https://kubernetes.default.svc",
            repo_url="https://github.com/tide/gitops",
            chart_path="charts/my-app",
            target_revision="HEAD",
            sync_policy=sync,
            environment=env,
        )

    def test_healthy_app(self):
        app = self._make_app()
        app.health_status = AppHealth.HEALTHY
        assert app.is_healthy is True

    def test_degraded_app_needs_attention(self):
        app = self._make_app()
        app.health_status = AppHealth.DEGRADED
        assert app.needs_attention is True

    def test_rollback_triggered_above_threshold(self):
        app = self._make_app()
        app.error_rate_threshold = 1.0
        assert app.check_rollback_needed(2.5) is True

    def test_no_rollback_below_threshold(self):
        app = self._make_app()
        app.error_rate_threshold = 1.0
        assert app.check_rollback_needed(0.5) is False

    def test_manifest_with_auto_sync(self):
        app = self._make_app(sync=SyncPolicy.AUTO)
        manifest = app.to_manifest()
        assert "automated" in manifest["spec"]["syncPolicy"]

    def test_manifest_with_manual_sync(self):
        app = self._make_app(sync=SyncPolicy.MANUAL)
        manifest = app.to_manifest()
        assert "automated" not in manifest["spec"]["syncPolicy"]


class TestAppOfApps:
    def _make_aoa(self):
        aoa = AppOfApps(
            name="tide-platform",
            repo_url="https://github.com/tide/gitops",
            apps_path="apps/",
            target_revision="HEAD",
            destination_server="https://kubernetes.default.svc",
        )
        for i in range(3):
            app = ArgoCDApplication(
                name=f"app-{i}", namespace="argocd",
                destination_namespace="default",
                destination_server="https://kubernetes.default.svc",
                repo_url="https://github.com/tide/gitops",
                chart_path=f"charts/app-{i}",
                target_revision="HEAD",
                sync_policy=SyncPolicy.AUTO,
                environment=Environment.PRODUCTION,
            )
            app.health_status = AppHealth.HEALTHY if i < 2 else AppHealth.DEGRADED
            aoa.add_app(app)
        return aoa

    def test_healthy_count(self):
        aoa = self._make_aoa()
        assert aoa.healthy_count() == 2

    def test_degraded_apps(self):
        aoa = self._make_aoa()
        assert len(aoa.degraded_apps()) == 1

    def test_out_of_sync_apps(self):
        aoa = self._make_aoa()
        aoa.child_apps[0].sync_status = SyncStatus.OUT_OF_SYNC
        assert len(aoa.out_of_sync_apps()) == 1

    def test_to_manifest(self):
        aoa = self._make_aoa()
        manifest = aoa.to_manifest()
        assert manifest["kind"] == "Application"
        assert manifest["metadata"]["name"] == "tide-platform"


class TestGitOpsPipelineManager:
    def setup_method(self):
        self.mgr = create_tide_gitops_pipeline()

    def test_create_tide_pipeline(self):
        aoa = self.mgr.get_app_of_apps("tide-platform")
        assert aoa is not None
        assert len(aoa.child_apps) == 5

    def test_find_app(self):
        app = self.mgr.find_app("payment-processor-production")
        assert app is not None

    def test_find_nonexistent_app(self):
        assert self.mgr.find_app("nonexistent") is None

    def test_promote_requires_prod_approval(self):
        with pytest.raises(PermissionError):
            self.mgr.promote(
                "payment-processor-production",
                Environment.STAGING, Environment.PRODUCTION,
                "v1.2.3", "ci-bot", approved_by=None,
            )

    def test_promote_to_staging_no_approval_needed(self):
        # Need a staging app first
        aoa = self.mgr.get_app_of_apps("tide-platform")
        staging_app = ArgoCDApplication(
            name="payment-processor-staging",
            namespace="argocd",
            destination_namespace="payments",
            destination_server="https://kubernetes.default.svc",
            repo_url="https://github.com/tide/gitops",
            chart_path="charts/payment-processor",
            target_revision="HEAD",
            sync_policy=SyncPolicy.AUTO,
            environment=Environment.STAGING,
        )
        aoa.add_app(staging_app)
        record = self.mgr.promote(
            "payment-processor-staging",
            Environment.DEV, Environment.STAGING,
            "v1.2.3", "ci-bot",
        )
        assert record.to_env == Environment.STAGING

    def test_trigger_rollback(self):
        event = self.mgr.trigger_rollback("payment-processor-production", "error rate spike")
        assert "payment-processor-production" in event["app_name"]

    def test_check_rollback_gates(self):
        aoa = self.mgr.get_app_of_apps("tide-platform")
        for app in aoa.child_apps:
            app.error_rate_threshold = 1.0
        apps_needing_rollback = self.mgr.check_all_rollback_gates({
            "payment-processor-production": 5.0,
        })
        assert "payment-processor-production" in apps_needing_rollback

    def test_fleet_status(self):
        status = self.mgr.fleet_status()
        assert status["total_apps"] == 5
        assert "by_health" in status


# ─── Vault Secrets Tests ──────────────────────────────────────────────────────


class TestVaultPolicy:
    def test_valid_policy(self):
        p = VaultPolicy(
            name="test-policy",
            rules=['path "secret/data/test/*" {\n  capabilities = ["read"]\n}'],
        )
        assert p.validate() == []

    def test_empty_name_fails(self):
        p = VaultPolicy(name="", rules=['path "x" {}'])
        errors = p.validate()
        assert len(errors) > 0

    def test_empty_rules_fails(self):
        p = VaultPolicy(name="valid", rules=[])
        errors = p.validate()
        assert len(errors) > 0

    def test_rule_without_path_fails(self):
        p = VaultPolicy(name="valid", rules=["capabilities = [\"read\"]"])
        errors = p.validate()
        assert any("path" in e for e in errors)

    def test_to_hcl(self):
        rule = 'path "secret/data/x/*" {\n  capabilities = ["read"]\n}'
        p = VaultPolicy(name="x", rules=[rule])
        assert rule in p.to_hcl()


class TestKubernetesAuthRole:
    def test_valid_role(self):
        role = KubernetesAuthRole(
            role_name="my-role",
            service_accounts=["my-sa"],
            namespaces=["my-ns"],
            vault_policies=["my-policy"],
        )
        assert role.validate() == []

    def test_empty_service_accounts_fails(self):
        role = KubernetesAuthRole(
            role_name="r", service_accounts=[], namespaces=["ns"], vault_policies=["p"]
        )
        errors = role.validate()
        assert any("service_accounts" in e for e in errors)

    def test_to_config(self):
        role = KubernetesAuthRole(
            role_name="r", service_accounts=["sa"],
            namespaces=["ns"], vault_policies=["p"], ttl="2h"
        )
        cfg = role.to_config()
        assert cfg["ttl"] == "2h"
        assert "sa" in cfg["bound_service_account_names"]


class TestDynamicAWSCredential:
    def test_valid_credential(self):
        cred = DynamicAWSCredential(
            role_name="my-role",
            credential_type="assumed_role",
            iam_policy_arns=["arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess"],
        )
        assert cred.validate() == []

    def test_invalid_credential_type_fails(self):
        cred = DynamicAWSCredential(
            role_name="r", credential_type="invalid",
            iam_policy_arns=["arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess"],
        )
        errors = cred.validate()
        assert any("credential_type" in e for e in errors)

    def test_no_policy_fails(self):
        cred = DynamicAWSCredential(role_name="r", credential_type="iam_user")
        errors = cred.validate()
        assert any("policy" in e for e in errors)


class TestSecretLease:
    def _make_lease(self, ttl=3600, renewable=True):
        from vault_secrets import SecretLease
        return SecretLease(
            lease_id="abc123",
            secret_path="secret/data/test",
            engine_type=SecretEngineType.KV2,
            issued_at=datetime.now(timezone.utc),
            ttl_seconds=ttl,
            renewable=renewable,
            status=RotationStatus.ACTIVE,
        )

    def test_not_expired_new_lease(self):
        lease = self._make_lease()
        assert lease.is_expired is False

    def test_expired_lease(self):
        lease = self._make_lease(ttl=1)
        lease.issued_at = datetime.now(timezone.utc) - timedelta(seconds=10)
        assert lease.is_expired is True

    def test_should_renew_when_near_expiry(self):
        lease = self._make_lease(ttl=3600)
        lease.issued_at = datetime.now(timezone.utc) - timedelta(seconds=3000)
        assert lease.should_renew is True

    def test_no_renewal_when_not_renewable(self):
        lease = self._make_lease(ttl=3600, renewable=False)
        lease.issued_at = datetime.now(timezone.utc) - timedelta(seconds=3000)
        assert lease.should_renew is False

    def test_to_dict(self):
        lease = self._make_lease()
        d = lease.to_dict()
        assert "lease_id" in d
        assert "expires_at" in d


class TestHCPVaultManager:
    def setup_method(self):
        self.vault = create_tide_vault()

    def test_create_tide_vault(self):
        report = self.vault.lease_health_report()
        assert report["registered_policies"] == 2
        assert report["registered_k8s_roles"] == 1
        assert report["registered_aws_roles"] == 1

    def test_issue_lease(self):
        lease = self.vault.issue_lease("secret/data/test", SecretEngineType.KV2)
        assert lease.status == RotationStatus.ACTIVE
        assert not lease.is_expired

    def test_revoke_lease(self):
        lease = self.vault.issue_lease("secret/data/test", SecretEngineType.KV2)
        result = self.vault.revoke_lease(lease.lease_id)
        assert result is True
        assert lease.status == RotationStatus.REVOKED

    def test_revoke_nonexistent_returns_false(self):
        assert self.vault.revoke_lease("nonexistent") is False

    def test_get_active_leases(self):
        self.vault.issue_lease("secret/data/a", SecretEngineType.KV2)
        self.vault.issue_lease("aws/creds/b", SecretEngineType.AWS)
        active = self.vault.get_active_leases()
        assert len(active) >= 2

    def test_lookup_k8s_role(self):
        role = self.vault.lookup_k8s_role("payment-processor", "payments")
        assert role is not None
        assert role.role_name == "payment-processor"

    def test_lookup_nonexistent_role(self):
        role = self.vault.lookup_k8s_role("unknown-sa", "unknown-ns")
        assert role is None

    def test_register_invalid_policy_raises(self):
        bad_policy = VaultPolicy(name="", rules=[])
        with pytest.raises(ValueError):
            self.vault.register_policy(bad_policy)

    def test_generate_vault_agent_config(self):
        config = self.vault.generate_vault_agent_config(
            "payment-processor", ["secret/data/db-creds"]
        )
        assert "kubernetes" in config
        assert "payment-processor" in config

    def test_lease_health_report(self):
        self.vault.issue_lease("x", SecretEngineType.KV2)
        report = self.vault.lease_health_report()
        assert report["total_leases"] >= 1
        assert report["active"] >= 1


# ─── SLO & Observability Tests ────────────────────────────────────────────────


class TestSLO:
    def test_valid_slo(self):
        slo = SLO("test", "svc", SLOType.AVAILABILITY, 0.999, 30)
        assert slo.validate() == []

    def test_target_out_of_range_fails(self):
        slo = SLO("test", "svc", SLOType.AVAILABILITY, 1.5, 30)
        errors = slo.validate()
        assert len(errors) > 0

    def test_zero_target_fails(self):
        slo = SLO("test", "svc", SLOType.AVAILABILITY, 0.0, 30)
        errors = slo.validate()
        assert len(errors) > 0

    def test_window_days_less_than_one_fails(self):
        slo = SLO("test", "svc", SLOType.AVAILABILITY, 0.999, 0)
        errors = slo.validate()
        assert len(errors) > 0

    def test_error_budget_seconds_correct(self):
        slo = SLO("test", "svc", SLOType.AVAILABILITY, 0.999, 30)
        expected = 30 * 24 * 3600 * 0.001
        assert abs(slo.error_budget_seconds() - expected) < 1

    def test_allowed_downtime_minutes(self):
        slo = SLO("test", "svc", SLOType.AVAILABILITY, 0.999, 30)
        assert slo.allowed_downtime_minutes() > 0


class TestErrorBudgetStatus:
    def _make_status(self, consumed=0):
        slo = SLO("test", "svc", SLOType.AVAILABILITY, 0.999, 30)
        now = datetime.now(timezone.utc)
        return ErrorBudgetStatus(
            slo=slo,
            consumed_seconds=consumed,
            window_start=now - timedelta(days=30),
            window_end=now,
        )

    def test_no_consumption(self):
        status = self._make_status(0)
        assert status.remaining_fraction == 1.0
        assert status.is_exhausted is False

    def test_fully_exhausted(self):
        slo = SLO("test", "svc", SLOType.AVAILABILITY, 0.999, 30)
        status = self._make_status(slo.error_budget_seconds())
        assert status.is_exhausted is True
        assert status.remaining_fraction == 0.0

    def test_burn_rate_at_1x(self):
        slo = SLO("test", "svc", SLOType.AVAILABILITY, 0.999, 30)
        # Consume exactly 1x the budget for the window
        status = self._make_status(slo.error_budget_seconds())
        # burn_rate = (consumed/window) / (1-target)
        assert status.burn_rate > 0

    def test_to_dict_keys(self):
        status = self._make_status(100)
        d = status.to_dict()
        assert "remaining_fraction" in d
        assert "burn_rate" in d
        assert "is_exhausted" in d


class TestSLOManager:
    def test_register_and_compute(self):
        mgr = create_tide_slos()
        status = mgr.compute_error_budget("payments-availability", 100)
        assert status.remaining_seconds > 0

    def test_compute_unknown_slo_raises(self):
        mgr = SLOManager()
        with pytest.raises(KeyError):
            mgr.compute_error_budget("nonexistent", 100)

    def test_generate_burn_rate_alerts_all_windows(self):
        mgr = create_tide_slos()
        alerts = mgr.generate_burn_rate_alerts("payments-availability", short_burn=15.0, long_burn=15.0)
        assert len(alerts) == 3

    def test_page_alert_fires_at_high_burn(self):
        mgr = create_tide_slos()
        alerts = mgr.generate_burn_rate_alerts("payments-availability", short_burn=15.0, long_burn=15.0)
        page = next((a for a in alerts if a.severity == BurnRateSeverity.PAGE), None)
        assert page is not None
        assert page.state == AlertState.FIRING

    def test_no_alerts_at_low_burn(self):
        mgr = create_tide_slos()
        alerts = mgr.generate_burn_rate_alerts("payments-availability", short_burn=0.5, long_burn=0.3)
        firing = [a for a in alerts if a.state == AlertState.FIRING]
        assert len(firing) == 0

    def test_prometheus_rule_structure(self):
        mgr = create_tide_slos()
        alerts = mgr.generate_burn_rate_alerts("payments-availability", short_burn=15.0, long_burn=15.0)
        rule = alerts[0].to_prometheus_rule()
        assert "alert" in rule
        assert "expr" in rule
        assert "labels" in rule

    def test_dashboard_summary(self):
        mgr = create_tide_slos()
        summary = mgr.dashboard_summary()
        assert summary["total_slos"] == 5

    def test_invalid_slo_raises(self):
        mgr = SLOManager()
        bad_slo = SLO("bad", "svc", SLOType.AVAILABILITY, 2.0, 30)
        with pytest.raises(ValueError):
            mgr.register_slo(bad_slo)


class TestEC2InstanceMetrics:
    def _make_inst(self, cpu=20, max_cpu=35, monthly=500.0, spot=False):
        return EC2InstanceMetrics(
            instance_id="i-abc123",
            instance_type="m5.xlarge",
            avg_cpu_7d=cpu,
            max_cpu_7d=max_cpu,
            avg_memory_7d=40.0,
            monthly_cost_usd=monthly,
            is_spot=spot,
        )

    def test_low_usage_terminates(self):
        inst = self._make_inst(cpu=2, max_cpu=10)
        assert inst.rightsizing_action() == InstanceAction.TERMINATE

    def test_moderate_usage_converts_to_spot(self):
        inst = self._make_inst(cpu=12, max_cpu=25, spot=False)
        assert inst.rightsizing_action() == InstanceAction.CONVERT_TO_SPOT

    def test_high_usage_upsize(self):
        inst = self._make_inst(cpu=85, max_cpu=95)
        assert inst.rightsizing_action() == InstanceAction.UPSIZE

    def test_normal_usage_no_change(self):
        inst = self._make_inst(cpu=55, max_cpu=75)
        assert inst.rightsizing_action() == InstanceAction.NO_CHANGE

    def test_savings_for_terminate(self):
        inst = self._make_inst(cpu=2, max_cpu=10, monthly=500.0)
        assert inst.estimated_savings_usd() == 500.0

    def test_no_savings_no_change(self):
        inst = self._make_inst(cpu=55, max_cpu=75)
        assert inst.estimated_savings_usd() == 0.0


class TestCostOptimisationEngine:
    def setup_method(self):
        self.engine = CostOptimisationEngine()
        self.engine.add_instance(EC2InstanceMetrics("i-1", "m5.xlarge", 2, 10, 20, 500))
        self.engine.add_instance(EC2InstanceMetrics("i-2", "m5.xlarge", 12, 25, 35, 300))
        self.engine.add_instance(EC2InstanceMetrics("i-3", "m5.xlarge", 55, 75, 60, 400))

    def test_analyse_fleet_returns_report(self):
        report = self.engine.analyse_fleet()
        assert report.fleet_size == 3
        assert report.total_monthly_cost == 1200.0

    def test_recommendations_sorted_by_savings(self):
        report = self.engine.analyse_fleet()
        savings = [r["estimated_savings_usd"] for r in report.recommendations]
        assert savings == sorted(savings, reverse=True)

    def test_total_savings_positive(self):
        report = self.engine.analyse_fleet()
        assert report.total_estimated_savings > 0

    def test_savings_percent(self):
        report = self.engine.analyse_fleet()
        assert 0 <= report.savings_percent <= 100

    def test_to_dict_keys(self):
        report = self.engine.analyse_fleet()
        d = report.to_dict()
        assert "total_estimated_savings_usd" in d
        assert "savings_percent" in d

    def test_spot_eligible_instances(self):
        eligible = self.engine.spot_eligible_instances()
        assert all(
            inst.rightsizing_action() == InstanceAction.CONVERT_TO_SPOT
            for inst in eligible
        )

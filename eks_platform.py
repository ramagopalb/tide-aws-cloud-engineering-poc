"""
eks_platform.py
AWS EKS platform management for Tide cloud infrastructure.
Covers cluster configuration, KEDA autoscaling, Traefik ingress, and Linkerd service mesh.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class NodeGroupRole(str, Enum):
    GENERAL = "general"
    MEMORY_OPTIMIZED = "memory_optimized"
    COMPUTE_OPTIMIZED = "compute_optimized"
    SPOT = "spot"


class ClusterVersion(str, Enum):
    V129 = "1.29"
    V130 = "1.30"
    V131 = "1.31"


class NetworkMode(str, Enum):
    VPC_CNI = "vpc-cni"
    CALICO = "calico"


@dataclass
class EKSNodeGroup:
    name: str
    role: NodeGroupRole
    instance_types: list[str]
    min_size: int
    desired_size: int
    max_size: int
    disk_size_gb: int = 100
    spot_enabled: bool = False
    labels: dict[str, str] = field(default_factory=dict)
    taints: list[dict] = field(default_factory=list)

    def validate(self) -> list[str]:
        errors = []
        if self.min_size > self.desired_size:
            errors.append(f"min_size ({self.min_size}) > desired_size ({self.desired_size})")
        if self.desired_size > self.max_size:
            errors.append(f"desired_size ({self.desired_size}) > max_size ({self.max_size})")
        if not self.instance_types:
            errors.append("instance_types must not be empty")
        if self.disk_size_gb < 20:
            errors.append("disk_size_gb must be >= 20")
        return errors

    def to_terraform(self) -> str:
        instance_list = ", ".join(f'"{i}"' for i in self.instance_types)
        spot_override = ""
        if self.spot_enabled:
            spot_override = '\n  capacity_type = "SPOT"'
        return f"""resource "aws_eks_node_group" "{self.name}" {{
  cluster_name    = aws_eks_cluster.main.name
  node_group_name = "{self.name}"
  node_role_arn   = aws_iam_role.node_group.arn
  subnet_ids      = var.private_subnet_ids

  instance_types = [{instance_list}]
  disk_size      = {self.disk_size_gb}{spot_override}

  scaling_config {{
    desired_size = {self.desired_size}
    min_size     = {self.min_size}
    max_size     = {self.max_size}
  }}

  update_config {{
    max_unavailable = 1
  }}
}}"""


@dataclass
class EKSClusterConfig:
    cluster_name: str
    kubernetes_version: ClusterVersion
    region: str
    vpc_id: str
    private_subnet_ids: list[str]
    enable_irsa: bool = True
    enable_secrets_encryption: bool = True
    kms_key_arn: Optional[str] = None
    endpoint_private_access: bool = True
    endpoint_public_access: bool = False
    node_groups: list[EKSNodeGroup] = field(default_factory=list)
    enabled_cluster_addons: list[str] = field(default_factory=list)
    tags: dict[str, str] = field(default_factory=dict)

    def validate(self) -> list[str]:
        errors = []
        if not re.match(r"^[a-zA-Z][a-zA-Z0-9-]{0,99}$", self.cluster_name):
            errors.append(f"Invalid cluster_name: {self.cluster_name}")
        if self.enable_secrets_encryption and not self.kms_key_arn:
            errors.append("kms_key_arn required when enable_secrets_encryption=True")
        if not self.private_subnet_ids:
            errors.append("private_subnet_ids must not be empty")
        if self.endpoint_public_access and self.endpoint_private_access is False:
            errors.append("Cannot disable both public and private access")
        for ng in self.node_groups:
            ng_errors = ng.validate()
            errors.extend([f"NodeGroup {ng.name}: {e}" for e in ng_errors])
        return errors

    def to_terraform(self) -> str:
        addons = "\n".join(
            f"""resource "aws_eks_addon" "{a}" {{
  cluster_name = aws_eks_cluster.main.name
  addon_name   = "{a}"
}}"""
            for a in self.enabled_cluster_addons
        )
        encryption_block = ""
        if self.enable_secrets_encryption and self.kms_key_arn:
            encryption_block = f"""
  encryption_config {{
    provider {{
      key_arn = "{self.kms_key_arn}"
    }}
    resources = ["secrets"]
  }}"""
        return f"""resource "aws_eks_cluster" "main" {{
  name     = "{self.cluster_name}"
  role_arn = aws_iam_role.cluster.arn
  version  = "{self.kubernetes_version.value}"

  vpc_config {{
    subnet_ids              = {self.private_subnet_ids}
    endpoint_private_access = {str(self.endpoint_private_access).lower()}
    endpoint_public_access  = {str(self.endpoint_public_access).lower()}
    security_group_ids      = [aws_security_group.cluster.id]
  }}{encryption_block}

  tags = {{
    {', '.join(f'"{k}" = "{v}"' for k, v in self.tags.items())}
  }}
}}

{addons}"""


@dataclass
class KEDAScaledObject:
    name: str
    namespace: str
    deployment_name: str
    min_replicas: int
    max_replicas: int
    trigger_type: str  # "aws-sqs-queue", "prometheus", "cpu", "memory", "kafka"
    trigger_metadata: dict[str, str]
    cooldown_period: int = 300
    polling_interval: int = 30

    def to_manifest(self) -> dict:
        return {
            "apiVersion": "keda.sh/v1alpha1",
            "kind": "ScaledObject",
            "metadata": {"name": self.name, "namespace": self.namespace},
            "spec": {
                "scaleTargetRef": {"name": self.deployment_name},
                "minReplicaCount": self.min_replicas,
                "maxReplicaCount": self.max_replicas,
                "cooldownPeriod": self.cooldown_period,
                "pollingInterval": self.polling_interval,
                "triggers": [
                    {
                        "type": self.trigger_type,
                        "metadata": self.trigger_metadata,
                    }
                ],
            },
        }

    def validate(self) -> list[str]:
        errors = []
        if self.min_replicas > self.max_replicas:
            errors.append(f"min_replicas ({self.min_replicas}) > max_replicas ({self.max_replicas})")
        if self.cooldown_period < 0:
            errors.append("cooldown_period must be >= 0")
        if self.polling_interval < 1:
            errors.append("polling_interval must be >= 1")
        return errors


@dataclass
class TraefikIngressRoute:
    name: str
    namespace: str
    entrypoints: list[str]
    host: str
    service_name: str
    service_port: int
    tls_secret: Optional[str] = None
    middlewares: list[str] = field(default_factory=list)
    priority: int = 10

    def to_manifest(self) -> dict:
        routes = [
            {
                "match": f"Host(`{self.host}`)",
                "kind": "Rule",
                "priority": self.priority,
                "services": [{"name": self.service_name, "port": self.service_port}],
                "middlewares": [{"name": m} for m in self.middlewares],
            }
        ]
        spec: dict = {
            "entryPoints": self.entrypoints,
            "routes": routes,
        }
        if self.tls_secret:
            spec["tls"] = {"secretName": self.tls_secret}
        return {
            "apiVersion": "traefik.containo.us/v1alpha1",
            "kind": "IngressRoute",
            "metadata": {"name": self.name, "namespace": self.namespace},
            "spec": spec,
        }


@dataclass
class LinkerdServiceMeshConfig:
    namespace: str
    inject_by_default: bool = True
    proxy_log_level: str = "warn,linkerd=info"
    enable_mtls: bool = True
    enable_tap: bool = False
    proxy_cpu_request: str = "100m"
    proxy_memory_request: str = "20Mi"
    proxy_cpu_limit: str = "1"
    proxy_memory_limit: str = "250Mi"

    def namespace_annotation(self) -> dict:
        annotations: dict = {}
        if self.inject_by_default:
            annotations["linkerd.io/inject"] = "enabled"
        annotations["config.linkerd.io/proxy-log-level"] = self.proxy_log_level
        annotations["config.linkerd.io/proxy-cpu-request"] = self.proxy_cpu_request
        annotations["config.linkerd.io/proxy-memory-request"] = self.proxy_memory_request
        return annotations

    def generate_server_authorization(self, name: str, namespace: str, allowed_sa: list[str]) -> dict:
        return {
            "apiVersion": "policy.linkerd.io/v1beta1",
            "kind": "ServerAuthorization",
            "metadata": {"name": name, "namespace": namespace},
            "spec": {
                "server": {"selector": {"matchLabels": {"app": name}}},
                "client": {
                    "meshTLS": {
                        "serviceAccounts": [
                            {"name": sa, "namespace": namespace} for sa in allowed_sa
                        ]
                    }
                },
            },
        }


class EKSPlatformManager:
    """Manages EKS cluster configuration and Kubernetes platform tooling."""

    def __init__(self, cluster_config: EKSClusterConfig):
        self.cluster_config = cluster_config
        self._keda_objects: list[KEDAScaledObject] = []
        self._ingress_routes: list[TraefikIngressRoute] = []

    def add_keda_scaled_object(self, obj: KEDAScaledObject) -> None:
        errors = obj.validate()
        if errors:
            raise ValueError(f"KEDAScaledObject validation failed: {errors}")
        self._keda_objects.append(obj)

    def add_ingress_route(self, route: TraefikIngressRoute) -> None:
        self._ingress_routes.append(route)

    def get_keda_objects(self) -> list[KEDAScaledObject]:
        return self._keda_objects.copy()

    def get_ingress_routes(self) -> list[TraefikIngressRoute]:
        return self._ingress_routes.copy()

    def validate_cluster(self) -> list[str]:
        return self.cluster_config.validate()

    def generate_cluster_terraform(self) -> str:
        tf = self.cluster_config.to_terraform()
        for ng in self.cluster_config.node_groups:
            tf += "\n\n" + ng.to_terraform()
        return tf

    def platform_summary(self) -> dict:
        return {
            "cluster_name": self.cluster_config.cluster_name,
            "kubernetes_version": self.cluster_config.kubernetes_version.value,
            "node_groups": len(self.cluster_config.node_groups),
            "keda_scaled_objects": len(self._keda_objects),
            "ingress_routes": len(self._ingress_routes),
            "irsa_enabled": self.cluster_config.enable_irsa,
            "secrets_encryption": self.cluster_config.enable_secrets_encryption,
            "private_endpoint_only": (
                self.cluster_config.endpoint_private_access
                and not self.cluster_config.endpoint_public_access
            ),
        }


def create_tide_platform(env: str = "prod") -> EKSPlatformManager:
    """Create Tide's production EKS platform configuration."""
    cluster = EKSClusterConfig(
        cluster_name=f"tide-{env}",
        kubernetes_version=ClusterVersion.V129,
        region="eu-west-1",
        vpc_id="vpc-tide-prod",
        private_subnet_ids=["subnet-a1b2c3d4", "subnet-e5f6g7h8", "subnet-i9j0k1l2"],
        enable_irsa=True,
        enable_secrets_encryption=True,
        kms_key_arn="arn:aws:kms:eu-west-1:123456789:key/tide-eks-secrets",
        endpoint_private_access=True,
        endpoint_public_access=False,
        enabled_cluster_addons=["vpc-cni", "coredns", "kube-proxy", "aws-ebs-csi-driver"],
        tags={"env": env, "team": "platform", "owner": "tide"},
    )
    cluster.node_groups = [
        EKSNodeGroup(
            name="general",
            role=NodeGroupRole.GENERAL,
            instance_types=["m6i.xlarge"],
            min_size=3,
            desired_size=5,
            max_size=20,
            disk_size_gb=100,
        ),
        EKSNodeGroup(
            name="spot",
            role=NodeGroupRole.SPOT,
            instance_types=["m6i.xlarge", "m5.xlarge", "m5a.xlarge"],
            min_size=0,
            desired_size=2,
            max_size=30,
            disk_size_gb=100,
            spot_enabled=True,
        ),
    ]
    manager = EKSPlatformManager(cluster)

    manager.add_keda_scaled_object(KEDAScaledObject(
        name="payment-processor-scaler",
        namespace="payments",
        deployment_name="payment-processor",
        min_replicas=2,
        max_replicas=50,
        trigger_type="aws-sqs-queue",
        trigger_metadata={
            "queueURL": "https://sqs.eu-west-1.amazonaws.com/123456789/payment-queue",
            "queueLength": "10",
            "awsRegion": "eu-west-1",
        },
    ))

    manager.add_ingress_route(TraefikIngressRoute(
        name="api-gateway",
        namespace="api",
        entrypoints=["websecure"],
        host="api.tide.co",
        service_name="api-gateway",
        service_port=8080,
        tls_secret="api-tls",
        middlewares=["rate-limiter", "auth-middleware"],
    ))
    return manager

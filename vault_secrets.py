"""
vault_secrets.py
HCP Vault dynamic secret management for Tide cloud platform.
Covers secret rotation, Kubernetes auth, dynamic AWS credentials, and policy management.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Optional


class SecretEngineType(str, Enum):
    KV2 = "kv-v2"
    AWS = "aws"
    DATABASE = "database"
    PKI = "pki"
    TRANSIT = "transit"


class RotationStatus(str, Enum):
    ACTIVE = "active"
    ROTATING = "rotating"
    EXPIRED = "expired"
    REVOKED = "revoked"


class AuthMethod(str, Enum):
    KUBERNETES = "kubernetes"
    AWS_IAM = "aws"
    TOKEN = "token"
    APPROLE = "approle"


@dataclass
class VaultPolicy:
    name: str
    rules: list[str]
    description: str = ""

    def to_hcl(self) -> str:
        return "\n\n".join(self.rules)

    def validate(self) -> list[str]:
        errors = []
        if not self.name:
            errors.append("Policy name must not be empty")
        if not self.rules:
            errors.append("Policy must have at least one rule")
        for rule in self.rules:
            if "path" not in rule:
                errors.append(f"Rule must contain 'path': {rule[:50]}")
        return errors


@dataclass
class KubernetesAuthRole:
    role_name: str
    service_accounts: list[str]
    namespaces: list[str]
    vault_policies: list[str]
    ttl: str = "1h"
    max_ttl: str = "24h"

    def to_config(self) -> dict:
        return {
            "bound_service_account_names": self.service_accounts,
            "bound_service_account_namespaces": self.namespaces,
            "policies": self.vault_policies,
            "ttl": self.ttl,
            "max_ttl": self.max_ttl,
        }

    def validate(self) -> list[str]:
        errors = []
        if not self.service_accounts:
            errors.append("service_accounts must not be empty")
        if not self.namespaces:
            errors.append("namespaces must not be empty")
        if not self.vault_policies:
            errors.append("vault_policies must not be empty")
        return errors


@dataclass
class DynamicAWSCredential:
    role_name: str
    credential_type: str  # "iam_user" or "assumed_role"
    iam_policy_arns: list[str] = field(default_factory=list)
    inline_policy: Optional[str] = None
    default_ttl: str = "1h"
    max_ttl: str = "12h"
    aws_account_id: str = ""

    def to_config(self) -> dict:
        config: dict = {
            "credential_type": self.credential_type,
            "default_ttl": self.default_ttl,
            "max_ttl": self.max_ttl,
        }
        if self.iam_policy_arns:
            config["policy_arns"] = self.iam_policy_arns
        if self.inline_policy:
            config["policy_document"] = self.inline_policy
        return config

    def validate(self) -> list[str]:
        errors = []
        valid_types = {"iam_user", "assumed_role", "federation_token"}
        if self.credential_type not in valid_types:
            errors.append(f"credential_type must be one of {valid_types}")
        if not self.iam_policy_arns and not self.inline_policy:
            errors.append("Must specify either iam_policy_arns or inline_policy")
        return errors


@dataclass
class SecretLease:
    lease_id: str
    secret_path: str
    engine_type: SecretEngineType
    issued_at: datetime
    ttl_seconds: int
    renewable: bool
    status: RotationStatus
    accessor: Optional[str] = None

    @property
    def expires_at(self) -> datetime:
        return self.issued_at + timedelta(seconds=self.ttl_seconds)

    @property
    def is_expired(self) -> bool:
        return datetime.now(timezone.utc) >= self.expires_at

    @property
    def time_until_expiry_seconds(self) -> float:
        remaining = (self.expires_at - datetime.now(timezone.utc)).total_seconds()
        return max(0.0, remaining)

    @property
    def should_renew(self) -> bool:
        return self.renewable and self.time_until_expiry_seconds < self.ttl_seconds * 0.2

    def to_dict(self) -> dict:
        return {
            "lease_id": self.lease_id,
            "secret_path": self.secret_path,
            "engine_type": self.engine_type.value,
            "issued_at": self.issued_at.isoformat(),
            "expires_at": self.expires_at.isoformat(),
            "ttl_seconds": self.ttl_seconds,
            "renewable": self.renewable,
            "status": self.status.value,
            "is_expired": self.is_expired,
            "should_renew": self.should_renew,
        }


class HCPVaultManager:
    """Manages HCP Vault configuration, secret engines, and lease lifecycle."""

    def __init__(self, vault_addr: str, namespace: str = "admin"):
        self.vault_addr = vault_addr
        self.namespace = namespace
        self._policies: dict[str, VaultPolicy] = {}
        self._k8s_auth_roles: dict[str, KubernetesAuthRole] = {}
        self._aws_roles: dict[str, DynamicAWSCredential] = {}
        self._active_leases: list[SecretLease] = []
        self._lease_counter = 0

    def register_policy(self, policy: VaultPolicy) -> None:
        errors = policy.validate()
        if errors:
            raise ValueError(f"Policy validation failed: {errors}")
        self._policies[policy.name] = policy

    def register_k8s_auth_role(self, role: KubernetesAuthRole) -> None:
        errors = role.validate()
        if errors:
            raise ValueError(f"K8s auth role validation failed: {errors}")
        self._k8s_auth_roles[role.role_name] = role

    def register_aws_role(self, role: DynamicAWSCredential) -> None:
        errors = role.validate()
        if errors:
            raise ValueError(f"AWS role validation failed: {errors}")
        self._aws_roles[role.role_name] = role

    def _generate_lease_id(self, path: str) -> str:
        self._lease_counter += 1
        content = f"{path}{self._lease_counter}{datetime.now(timezone.utc).isoformat()}"
        return hashlib.sha256(content.encode()).hexdigest()[:24]

    def issue_lease(
        self,
        secret_path: str,
        engine_type: SecretEngineType,
        ttl_seconds: int = 3600,
        renewable: bool = True,
    ) -> SecretLease:
        lease = SecretLease(
            lease_id=self._generate_lease_id(secret_path),
            secret_path=secret_path,
            engine_type=engine_type,
            issued_at=datetime.now(timezone.utc),
            ttl_seconds=ttl_seconds,
            renewable=renewable,
            status=RotationStatus.ACTIVE,
        )
        self._active_leases.append(lease)
        return lease

    def revoke_lease(self, lease_id: str) -> bool:
        for lease in self._active_leases:
            if lease.lease_id == lease_id and lease.status == RotationStatus.ACTIVE:
                lease.status = RotationStatus.REVOKED
                return True
        return False

    def get_leases_needing_renewal(self) -> list[SecretLease]:
        return [l for l in self._active_leases if l.should_renew and l.status == RotationStatus.ACTIVE]

    def get_expired_leases(self) -> list[SecretLease]:
        expired = []
        for lease in self._active_leases:
            if lease.is_expired and lease.status == RotationStatus.ACTIVE:
                lease.status = RotationStatus.EXPIRED
                expired.append(lease)
        return expired

    def get_active_leases(self) -> list[SecretLease]:
        return [l for l in self._active_leases if l.status == RotationStatus.ACTIVE]

    def lookup_k8s_role(self, sa_name: str, namespace: str) -> Optional[KubernetesAuthRole]:
        for role in self._k8s_auth_roles.values():
            if (sa_name in role.service_accounts or "*" in role.service_accounts) and (
                namespace in role.namespaces or "*" in role.namespaces
            ):
                return role
        return None

    def generate_vault_agent_config(self, role_name: str, secret_paths: list[str]) -> str:
        secret_templates = "\n".join(
            f"""template {{
  destination = "/vault/secrets/{p.split('/')[-1]}"
  contents = "{{{{ with secret \\"{p}\\" }}}}{{{{ range $k, $v := .Data.data }}}}{{{{ $k }}}}={{{{ $v }}}}\\n{{{{ end }}}}{{{{ end }}}}"
}}"""
            for p in secret_paths
        )
        return f"""vault {{
  address = "{self.vault_addr}"
  namespace = "{self.namespace}"
}}

auto_auth {{
  method "kubernetes" {{
    mount_path = "auth/kubernetes"
    config = {{
      role = "{role_name}"
    }}
  }}
}}

{secret_templates}"""

    def lease_health_report(self) -> dict:
        all_leases = self._active_leases
        active = [l for l in all_leases if l.status == RotationStatus.ACTIVE]
        expired = [l for l in all_leases if l.status == RotationStatus.EXPIRED]
        revoked = [l for l in all_leases if l.status == RotationStatus.REVOKED]
        needing_renewal = self.get_leases_needing_renewal()

        by_engine: dict[str, int] = {}
        for l in active:
            by_engine[l.engine_type.value] = by_engine.get(l.engine_type.value, 0) + 1

        return {
            "total_leases": len(all_leases),
            "active": len(active),
            "expired": len(expired),
            "revoked": len(revoked),
            "needing_renewal": len(needing_renewal),
            "by_engine": by_engine,
            "registered_policies": len(self._policies),
            "registered_k8s_roles": len(self._k8s_auth_roles),
            "registered_aws_roles": len(self._aws_roles),
        }


def create_tide_vault() -> HCPVaultManager:
    """Create Tide's HCP Vault configuration."""
    vault = HCPVaultManager("https://vault.tide.co:8200", namespace="tide")

    vault.register_policy(VaultPolicy(
        name="payment-service",
        description="Policy for payment microservice secrets",
        rules=[
            'path "secret/data/payments/*" {\n  capabilities = ["read"]\n}',
            'path "aws/creds/payment-processor" {\n  capabilities = ["read"]\n}',
        ],
    ))

    vault.register_policy(VaultPolicy(
        name="platform-admin",
        description="Platform engineering admin policy",
        rules=[
            'path "secret/data/platform/*" {\n  capabilities = ["read", "write", "delete"]\n}',
            'path "sys/leases/renew" {\n  capabilities = ["update"]\n}',
        ],
    ))

    vault.register_k8s_auth_role(KubernetesAuthRole(
        role_name="payment-processor",
        service_accounts=["payment-processor"],
        namespaces=["payments"],
        vault_policies=["payment-service"],
        ttl="1h",
        max_ttl="12h",
    ))

    vault.register_aws_role(DynamicAWSCredential(
        role_name="payment-processor",
        credential_type="assumed_role",
        iam_policy_arns=["arn:aws:iam::aws:policy/AmazonSQSFullAccess"],
        default_ttl="1h",
        max_ttl="12h",
        aws_account_id="123456789012",
    ))

    return vault

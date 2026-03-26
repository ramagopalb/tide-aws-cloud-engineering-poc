# Tide AWS Cloud Engineering POC

Proof-of-concept for the **Senior Cloud Engineer** role at Tide (UK SME fintech).
Demonstrates AWS EKS platform management, ArgoCD GitOps pipeline automation, HCP Vault dynamic secret management, SLO observability with multi-window burn-rate alerts, and EC2 cost optimisation.

## Architecture

```
tide-aws-cloud-engineering-poc/
├── eks_platform.py        # AWS EKS cluster config, KEDA autoscaling, Traefik ingress, Linkerd
├── gitops_pipeline.py     # ArgoCD App-of-Apps, sync policies, rollback gates, promotion
├── vault_secrets.py       # HCP Vault K8s auth, dynamic AWS credentials, lease lifecycle
├── slo_observability.py   # SLO tracking, multi-window burn-rate alerts, cost optimisation
└── test_platform.py       # Full pytest test suite (98 tests)
```

## Modules

| Module | Purpose | Key Tools |
|--------|---------|-----------|
| `eks_platform.py` | EKS cluster configuration, KEDA, Traefik, Linkerd | AWS EKS, KEDA, Traefik, Linkerd |
| `gitops_pipeline.py` | ArgoCD App-of-Apps, progressive delivery, rollback | ArgoCD, GitOps |
| `vault_secrets.py` | HCP Vault policies, K8s auth, dynamic AWS creds | HCP Vault, Kubernetes |
| `slo_observability.py` | SLOs, burn-rate alerts, EC2 rightsizing | Prometheus, CloudWatch |

## Key Capabilities Demonstrated

- **AWS EKS**: Cluster configuration with IRSA, KMS secrets encryption, private endpoint, node groups (on-demand + spot), KEDA event-driven autoscaling (SQS/Prometheus triggers), Traefik IngressRoute with TLS, Linkerd service mesh mTLS with ServerAuthorization policies
- **ArgoCD GitOps**: App-of-Apps pattern for platform-wide deployment management; sync policies (manual/auto/auto-prune); automated rollback on error rate threshold breach; production promotion requires approval gate; fleet health reporting
- **HCP Vault**: Policy-as-code with HCL rules; Kubernetes auth method with service account binding; dynamic AWS credential generation (assumed_role/iam_user); lease lifecycle management (issue/renew/revoke); Vault Agent sidecar config generation
- **SLO Observability**: Multi-window burn-rate alerts (Google SRE workbook: 1h/5h page, 6h/30h ticket, 24h/120h warning); error budget tracking with remaining fraction and exhaustion detection; Prometheus alert rule generation
- **Cost Optimisation**: EC2 rightsizing (terminate/downsize/convert-to-spot/upsize) based on 7-day CPU metrics; Spot eligibility analysis; monthly savings estimation with payback modelling

## Running Tests

```bash
pip install pytest
python -m pytest test_platform.py -v
```

**Result: 98 passed**

## SLO Targets (Tide Production)

| Service | SLO Type | Target |
|---------|----------|--------|
| payment-processor | Availability | 99.99% |
| account-service | Availability | 99.9% |
| payment-processor | Latency p99 | 99.5% |
| api-gateway | Error rate | 99.9% |
| kyc-service | Availability | 99.0% |

## Security Controls

- All EKS clusters use IRSA (no EC2 instance role credentials)
- Secrets encrypted at rest with dedicated KMS key
- Private endpoint only — no public API server access
- HCP Vault K8s auth limits token issuance to specific service accounts and namespaces
- Linkerd mTLS enforced with ServerAuthorization policies
- Dynamic short-lived AWS credentials (1h TTL) via HCP Vault AWS secrets engine

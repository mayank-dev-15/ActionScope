"""
Multi-cloud credential detection for GitHub Actions.
Detects AWS, GCP, Azure, SSH keys, Docker Hub, npm, PyPI, and other credential patterns.
"""
from __future__ import annotations

import re
import logging
from dataclasses import dataclass, field
from typing import Optional, List
from enum import Enum

logger = logging.getLogger(__name__)


class CloudProvider(str, Enum):
    AWS = "aws"
    GCP = "gcp"
    AZURE = "azure"
    SSH = "ssh"
    DOCKER = "docker"
    NPM = "npm"
    PYPI = "pypi"
    GENERIC = "generic"


class AuthMethod(str, Enum):
    OIDC = "oidc"
    ACCESS_KEY = "access_key"
    SERVICE_ACCOUNT = "service_account"
    SERVICE_PRINCIPAL = "service_principal"
    MANAGED_IDENTITY = "managed_identity"
    STATIC_TOKEN = "static_token"
    SSH_KEY = "ssh_key"
    PASSWORD = "password"
    UNKNOWN = "unknown"


@dataclass
class CredentialFinding:
    """A cloud credential finding in a workflow."""
    workflow_file: str
    job_name: str
    step_name: str
    provider: CloudProvider
    auth_method: AuthMethod
    risk_level: str  # critical, high, medium, low, info
    evidence: str
    remediation: str
    line_number: int = 0
    role_arn: Optional[str] = None
    project_id: Optional[str] = None
    subscription_id: Optional[str] = None
    tenant_id: Optional[str] = None
    region: Optional[str] = None
    uses_static_keys: bool = False
    uses_oidc: bool = False
    compliance_impact: List[str] = field(default_factory=list)


# ── Detection Patterns ────────────────────────────────────────────────────────

AWS_PATTERNS = [
    (r"aws-actions/configure-aws-credentials", CloudProvider.AWS, AuthMethod.OIDC, "high"),
    (r"aws\s+configure\s+set\s+aws_access_key_id", CloudProvider.AWS, AuthMethod.ACCESS_KEY, "critical"),
    (r"AWS_ACCESS_KEY_ID\s*[:=]\s*['\"]?AKIA", CloudProvider.AWS, AuthMethod.ACCESS_KEY, "critical"),
    (r"AWS_SECRET_ACCESS_KEY\s*[:=]", CloudProvider.AWS, AuthMethod.ACCESS_KEY, "critical"),
    (r"aws\s+sts\s+assume-role", CloudProvider.AWS, AuthMethod.OIDC, "high"),
    (r"aws\s+s3\s+(cp|sync|mv|rm|ls)", CloudProvider.AWS, AuthMethod.UNKNOWN, "medium"),
    (r"aws\s+lambda\s+(invoke|update-function)", CloudProvider.AWS, AuthMethod.UNKNOWN, "medium"),
    (r"aws\s+ec2\s+(describe|run|terminate)", CloudProvider.AWS, AuthMethod.UNKNOWN, "medium"),
    (r"aws\s+iam\s+(create|attach|put)", CloudProvider.AWS, AuthMethod.UNKNOWN, "high"),
    (r"aws\s+cloudformation\s+(create|update|delete)", CloudProvider.AWS, AuthMethod.UNKNOWN, "medium"),
    (r"aws\s+eks\s+update-kubeconfig", CloudProvider.AWS, AuthMethod.UNKNOWN, "medium"),
]

GCP_PATTERNS = [
    (r"google-github-actions/auth", CloudProvider.GCP, AuthMethod.OIDC, "high"),
    (r"google-github-actions/setup-gcloud", CloudProvider.GCP, AuthMethod.UNKNOWN, "medium"),
    (r"google-github-actions/get-gke-credentials", CloudProvider.GCP, AuthMethod.UNKNOWN, "medium"),
    (r"google-github-actions/deploy-cloudrun", CloudProvider.GCP, AuthMethod.UNKNOWN, "medium"),
    (r"gcloud\s+auth\s+activate-service-account", CloudProvider.GCP, AuthMethod.SERVICE_ACCOUNT, "critical"),
    (r"gcloud\s+auth\s+configure-docker", CloudProvider.GCP, AuthMethod.UNKNOWN, "medium"),
    (r"gcloud\s+container\s+clusters\s+get-credentials", CloudProvider.GCP, AuthMethod.UNKNOWN, "medium"),
    (r"GOOGLE_APPLICATION_CREDENTIALS", CloudProvider.GCP, AuthMethod.SERVICE_ACCOUNT, "critical"),
    (r"GCP_SERVICE_ACCOUNT_KEY", CloudProvider.GCP, AuthMethod.SERVICE_ACCOUNT, "critical"),
    (r"google_service_account", CloudProvider.GCP, AuthMethod.SERVICE_ACCOUNT, "high"),
    (r"google_project_iam", CloudProvider.GCP, AuthMethod.SERVICE_ACCOUNT, "high"),
    (r"google_storage_bucket_iam", CloudProvider.GCP, AuthMethod.SERVICE_ACCOUNT, "high"),
    (r"google_container_cluster", CloudProvider.GCP, AuthMethod.UNKNOWN, "medium"),
]

AZURE_PATTERNS = [
    (r"azure/login", CloudProvider.AZURE, AuthMethod.OIDC, "high"),
    (r"azure/webapps-deploy", CloudProvider.AZURE, AuthMethod.UNKNOWN, "medium"),
    (r"azure/container-apps-deploy-action", CloudProvider.AZURE, AuthMethod.UNKNOWN, "medium"),
    (r"azure/aks-set-context", CloudProvider.AZURE, AuthMethod.UNKNOWN, "medium"),
    (r"azure/functions-action", CloudProvider.AZURE, AuthMethod.UNKNOWN, "medium"),
    (r"az\s+login", CloudProvider.AZURE, AuthMethod.UNKNOWN, "medium"),
    (r"AZURE_CLIENT_ID", CloudProvider.AZURE, AuthMethod.SERVICE_PRINCIPAL, "critical"),
    (r"AZURE_CLIENT_SECRET", CloudProvider.AZURE, AuthMethod.SERVICE_PRINCIPAL, "critical"),
    (r"AZURE_TENANT_ID", CloudProvider.AZURE, AuthMethod.SERVICE_PRINCIPAL, "high"),
    (r"AZURE_SUBSCRIPTION_ID", CloudProvider.AZURE, AuthMethod.SERVICE_PRINCIPAL, "high"),
    (r"ARM_CLIENT_ID", CloudProvider.AZURE, AuthMethod.SERVICE_PRINCIPAL, "critical"),
    (r"ARM_CLIENT_SECRET", CloudProvider.AZURE, AuthMethod.SERVICE_PRINCIPAL, "critical"),
    (r"azurerm_role_assignment", CloudProvider.AZURE, AuthMethod.SERVICE_PRINCIPAL, "high"),
    (r"azurerm_resource_group", CloudProvider.AZURE, AuthMethod.UNKNOWN, "medium"),
    (r"azurerm_kubernetes_cluster", CloudProvider.AZURE, AuthMethod.UNKNOWN, "medium"),
    (r"azurerm_key_vault", CloudProvider.AZURE, AuthMethod.UNKNOWN, "high"),
]

SSH_PATTERNS = [
    (r"ssh-add\s+", CloudProvider.SSH, AuthMethod.SSH_KEY, "critical"),
    (r"ssh\s+.*-i\s+['\"]?(\S+\.pem|\S+\.key)", CloudProvider.SSH, AuthMethod.SSH_KEY, "critical"),
    (r"SSH_PRIVATE_KEY", CloudProvider.SSH, AuthMethod.SSH_KEY, "critical"),
    (r"DEPLOY_KEY", CloudProvider.SSH, AuthMethod.SSH_KEY, "high"),
    (r"sshpass\s+-p", CloudProvider.SSH, AuthMethod.PASSWORD, "critical"),
]

DOCKER_PATTERNS = [
    (r"docker\s+login", CloudProvider.DOCKER, AuthMethod.PASSWORD, "high"),
    (r"DOCKER_PASSWORD", CloudProvider.DOCKER, AuthMethod.PASSWORD, "critical"),
    (r"DOCKER_TOKEN", CloudProvider.DOCKER, AuthMethod.STATIC_TOKEN, "critical"),
    (r"docker\.config\.json", CloudProvider.DOCKER, AuthMethod.STATIC_TOKEN, "high"),
]

TOKEN_PATTERNS = [
    (r"NPM_TOKEN", CloudProvider.NPM, AuthMethod.STATIC_TOKEN, "critical"),
    (r"NPM_AUTH_TOKEN", CloudProvider.NPM, AuthMethod.STATIC_TOKEN, "critical"),
    (r"PYPI_API_TOKEN", CloudProvider.PYPI, AuthMethod.STATIC_TOKEN, "critical"),
    (r"TWINE_PASSWORD", CloudProvider.PYPI, AuthMethod.PASSWORD, "critical"),
    (r"GITHUB_TOKEN", CloudProvider.GENERIC, AuthMethod.STATIC_TOKEN, "high"),
    (r"GITLAB_TOKEN", CloudProvider.GENERIC, AuthMethod.STATIC_TOKEN, "critical"),
]

ALL_PATTERNS = AWS_PATTERNS + GCP_PATTERNS + AZURE_PATTERNS + SSH_PATTERNS + DOCKER_PATTERNS + TOKEN_PATTERNS


def detect_all_credentials(workflow_content: str, workflow_file: str) -> List[CredentialFinding]:
    """Detect all cloud credential configurations in workflow content."""
    findings = []
    lines = workflow_content.splitlines()

    for i, line in enumerate(lines, 1):
        for pattern, provider, auth_method, risk in ALL_PATTERNS:
            if re.search(pattern, line, re.IGNORECASE):
                role_arn = _extract_aws_role_arn(line) if provider == CloudProvider.AWS else None
                project_id = _extract_gcp_project(line) if provider == CloudProvider.GCP else None
                sub_id = _extract_azure_subscription(line) if provider == CloudProvider.AZURE else None
                tenant_id = _extract_azure_tenant(line) if provider == CloudProvider.AZURE else None
                uses_static = auth_method in (AuthMethod.ACCESS_KEY, AuthMethod.SERVICE_ACCOUNT,
                                              AuthMethod.SERVICE_PRINCIPAL, AuthMethod.SSH_KEY,
                                              AuthMethod.PASSWORD, AuthMethod.STATIC_TOKEN)
                uses_oidc = auth_method == AuthMethod.OIDC

                remediation = _get_remediation(provider, auth_method)
                compliance = _get_compliance_impact(provider, auth_method)

                findings.append(CredentialFinding(
                    workflow_file=workflow_file,
                    job_name=_find_job_name(lines, i),
                    step_name="line " + str(i),
                    provider=provider,
                    auth_method=auth_method,
                    risk_level=risk,
                    evidence=line.strip()[:200],
                    remediation=remediation,
                    line_number=i,
                    role_arn=role_arn,
                    project_id=project_id,
                    subscription_id=sub_id,
                    tenant_id=tenant_id,
                    uses_static_keys=uses_static,
                    uses_oidc=uses_oidc,
                    compliance_impact=compliance,
                ))

    return findings


def _get_remediation(provider: CloudProvider, auth_method: AuthMethod) -> str:
    remediations = {
        (CloudProvider.AWS, AuthMethod.ACCESS_KEY): "Replace static AWS keys with OIDC: use aws-actions/configure-aws-credentials with role-to-assume.",
        (CloudProvider.AWS, AuthMethod.OIDC): "Ensure OIDC role has least-privilege permissions. Add branch/environment conditions to trust policy.",
        (CloudProvider.GCP, AuthMethod.SERVICE_ACCOUNT): "Replace service account key with Workload Identity Federation: use google-github-actions/auth with workload_identity_provider.",
        (CloudProvider.GCP, AuthMethod.OIDC): "Ensure Workload Identity pool has proper attribute conditions limiting to specific repos/branches.",
        (CloudProvider.AZURE, AuthMethod.SERVICE_PRINCIPAL): "Replace service principal with OIDC: use azure/login with client-id and tenant-id from Federated Identity Credential.",
        (CloudProvider.AZURE, AuthMethod.OIDC): "Ensure Federated Identity Credential has subject claim matching your repo/branch.",
        (CloudProvider.SSH, AuthMethod.SSH_KEY): "Use GitHub Deploy Keys or OIDC-based SSH. Never store private keys in secrets for CI/CD.",
        (CloudProvider.DOCKER, AuthMethod.PASSWORD): "Use Docker Hub access tokens instead of passwords. Consider OIDC-based auth with cloud registries.",
        (CloudProvider.NPM, AuthMethod.STATIC_TOKEN): "Use npm's granular access tokens with minimal scope. Rotate tokens regularly.",
        (CloudProvider.PYPI, AuthMethod.STATIC_TOKEN): "Use PyPI API tokens with upload-only scope. Consider OIDC publishing (trusted publishers).",
    }
    return remediations.get((provider, auth_method),
        f"Review {provider.value} {auth_method.value} usage. Prefer OIDC/federated identity over static credentials.")


def _get_compliance_impact(provider: CloudProvider, auth_method: AuthMethod) -> List[str]:
    impacts = []
    if auth_method in (AuthMethod.ACCESS_KEY, AuthMethod.SERVICE_ACCOUNT, AuthMethod.SERVICE_PRINCIPAL):
        impacts.extend(["CIS-AWS-1.4", "CIS-GCP-1.4", "CIS-Azure-1.3", "SOC2-CC6.1", "NIST-800-53-IA-2", "PCI-DSS-8.2"])
    if auth_method == AuthMethod.SSH_KEY:
        impacts.extend(["CIS-AWS-2.6", "SOC2-CC6.1", "NIST-800-53-IA-2", "PCI-DSS-8.2"])
    if auth_method == AuthMethod.PASSWORD:
        impacts.extend(["SOC2-CC6.1", "NIST-800-53-IA-5", "PCI-DSS-8.2.1"])
    if auth_method == AuthMethod.STATIC_TOKEN:
        impacts.extend(["SOC2-CC6.1", "NIST-800-53-IA-2", "PCI-DSS-8.2"])
    return impacts


def _extract_aws_role_arn(line: str) -> Optional[str]:
    match = re.search(r'arn:aws:iam::\d+:role/[\w\-/]+', line)
    return match.group(0) if match else None


def _extract_gcp_project(line: str) -> Optional[str]:
    match = re.search(r'project[_\s-]?id\s*[:=]\s*[\'"]?([a-z][a-z0-9-]{4,28}[a-z0-9])', line, re.IGNORECASE)
    return match.group(1) if match else None


def _extract_azure_subscription(line: str) -> Optional[str]:
    match = re.search(r'subscription[_\s-]?id\s*[:=]\s*[\'"]?([0-9a-f-]{36})', line, re.IGNORECASE)
    return match.group(1) if match else None


def _extract_azure_tenant(line: str) -> Optional[str]:
    match = re.search(r'tenant[_\s-]?id\s*[:=]\s*[\'"]?([0-9a-f-]{36})', line, re.IGNORECASE)
    return match.group(1) if match else None


def _find_job_name(lines: list, current_line: int) -> str:
    for i in range(current_line - 1, max(0, current_line - 50), -1):
        match = re.match(r'^  (\w[\w\-]*):\s*$', lines[i])
        if match:
            return match.group(1)
    return "unknown"

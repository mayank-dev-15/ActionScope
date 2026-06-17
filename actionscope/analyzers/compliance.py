"""
Compliance framework mapping for ActionScope findings.
Maps findings to CIS Benchmarks, SOC2, NIST 800-53, and PCI-DSS controls.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional, List, Dict


@dataclass
class ComplianceMapping:
    """Maps a finding to compliance framework controls."""
    framework: str
    control_id: str
    control_name: str
    severity: str
    description: str
    remediation: str


# ── Compliance Framework Definitions ──────────────────────────────────────────

CIS_AWS = {
    "1.1": ("Avoid use of root account", "critical"),
    "1.3": ("Ensure security questions are registered", "low"),
    "1.4": ("Ensure access keys are rotated every 90 days", "high"),
    "1.5": ("Ensure IAM password policy requires minimum length of 14", "medium"),
    "1.6": ("Ensure IAM password policy prevents password reuse", "medium"),
    "1.7": ("Ensure MFA is enabled for all IAM users", "high"),
    "1.8": ("Ensure IAM users with console access have MFA", "high"),
    "1.9": ("Ensure access keys exist for all IAM users", "low"),
    "1.10": ("Ensure IAM users do not have both console and programmatic access", "medium"),
    "1.11": ("Ensure no root account access key exists", "critical"),
    "1.12": ("Ensure MFA is enabled for root account", "critical"),
    "1.13": ("Ensure hardware MFA is enabled for root account", "high"),
    "1.14": ("Ensure security credentials are rotated every 90 days", "high"),
    "1.15": ("Ensure IAM users receive permissions only through groups", "medium"),
    "1.16": ("Ensure IAM policies that allow full administrative privileges are not attached", "critical"),
    "1.17": ("Ensure a support role has been created to manage incidents with AWS Support", "low"),
    "1.18": ("Ensure IAM instance roles are used for AWS resource access from instances", "high"),
    "1.19": ("Ensure that all the expired SSL/TLS certificates stored in AWS IAM are removed", "low"),
    "1.20": ("Ensure that IAM Access analyzer is enabled", "medium"),
    "1.21": ("Ensure IAM users are managed centrally via identity federation or AWS Organizations", "medium"),
    "2.1": ("Ensure CloudTrail is enabled in all regions", "high"),
    "2.2": ("Ensure CloudTrail log file validation is enabled", "medium"),
    "2.3": ("Ensure the S3 bucket used to store CloudTrail logs is not publicly accessible", "critical"),
    "2.4": ("Ensure CloudTrail trails are integrated with CloudWatch Logs", "medium"),
    "2.5": ("Ensure AWS Config is enabled in all regions", "medium"),
    "2.6": ("Ensure S3 bucket access logging is enabled on the CloudTrail S3 bucket", "medium"),
    "2.7": ("Ensure CloudTrail logs are encrypted at rest using KMS CMKs", "medium"),
    "2.8": ("Ensure rotation for customer created symmetric CMKs is enabled", "medium"),
    "2.9": ("Ensure VPC flow logging is enabled in all VPCs", "medium"),
    "3.1": ("Ensure a log metric filter and alarm for unauthorized API calls", "medium"),
    "3.2": ("Ensure a log metric filter and alarm for Management Console sign-in without MFA", "medium"),
    "3.3": ("Ensure a log metric filter and alarm for usage of root account", "high"),
    "3.4": ("Ensure a log metric filter and alarm for IAM policy changes", "medium"),
    "3.5": ("Ensure a log metric filter and alarm for CloudTrail configuration changes", "medium"),
    "3.6": ("Ensure a log metric filter and alarm for AWS Management Console authentication failures", "medium"),
    "3.7": ("Ensure a log metric filter and alarm for disabling or scheduled deletion of customer created CMKs", "medium"),
    "3.8": ("Ensure a log metric filter and alarm for S3 bucket policy changes", "medium"),
    "3.9": ("Ensure a log metric filter and alarm for AWS Config configuration changes", "medium"),
    "3.10": ("Ensure a log metric filter and alarm for security group changes", "medium"),
    "3.11": ("Ensure a log metric filter and alarm for changes to Network Access Control Lists", "medium"),
    "3.12": ("Ensure a log metric filter and alarm for changes to network gateways", "medium"),
    "3.13": ("Ensure a log metric filter and alarm for route table changes", "medium"),
    "3.14": ("Ensure a log metric filter and alarm for VPC changes", "medium"),
    "4.1": ("Ensure no security groups allow ingress from 0.0.0.0/0 to port 22", "high"),
    "4.2": ("Ensure no security groups allow ingress from 0.0.0.0/0 to port 3389", "high"),
    "4.3": ("Ensure the default security group of every VPC restricts all traffic", "medium"),
    "4.4": ("Ensure routing tables for VPC peering are least access", "medium"),
}

CIS_GCP = {
    "1.1": ("Ensure that corporate login credentials are used", "critical"),
    "1.2": ("Ensure that multi-factor authentication is enabled for all users", "high"),
    "1.3": ("Ensure that Security Key Enforcement is enabled", "medium"),
    "1.4": ("Ensure that Service Account keys are rotated every 90 days", "high"),
    "1.5": ("Ensure that Service Account keys do not exist", "high"),
    "1.6": ("Ensure that IAM users are not assigned the Service Account User or Service Account Token Creator roles at project level", "high"),
    "1.7": ("Ensure that Service Accounts are not assigned the Service Account User role at project level", "medium"),
    "1.8": ("Ensure that Service Account has no Admin privileges", "critical"),
    "1.9": ("Ensure that Service Account keys are managed by Google", "high"),
    "1.10": ("Ensure that Separation of duties is enforced while assigning service account related roles to users", "medium"),
    "1.11": ("Ensure that Service Account keys are not created for users", "high"),
    "1.12": ("Ensure that Service Account keys are not exported", "high"),
    "2.1": ("Ensure that Cloud Audit Logging is configured properly", "high"),
    "2.2": ("Ensure that sinks are configured for all log entries", "medium"),
    "2.3": ("Ensure that log metric filter and alarm are enabled for audit log", "medium"),
    "2.4": ("Ensure that log metric filter and alarm are enabled for Project Ownership assignments/changes", "high"),
    "2.5": ("Ensure that log metric filter and alarm are enabled for Audit Configuration Changes", "medium"),
    "2.6": ("Ensure that log metric filter and alarm are enabled for Custom Role changes", "medium"),
    "2.7": ("Ensure that log metric filter and alarm are enabled for VPC Network Firewall rule changes", "medium"),
    "2.8": ("Ensure that log metric filter and alarm are enabled for VPC Network route changes", "medium"),
    "2.9": ("Ensure that log metric filter and alarm are enabled for VPC Network changes", "medium"),
    "2.10": ("Ensure that log metric filter and alarm are enabled for Cloud Storage IAM permission changes", "medium"),
    "2.11": ("Ensure that log metric filter and alarm are enabled for SQL instance configuration changes", "medium"),
    "3.1": ("Ensure that the default network does not exist in a project", "medium"),
    "3.2": ("Ensure that DNS logging is enabled for all VPC networks", "medium"),
    "3.3": ("Ensure that legacy networks do not exist for a project", "low"),
    "3.4": ("Ensure that RDP access is restricted from the internet", "high"),
    "3.5": ("Ensure that SSH access is restricted from the internet", "high"),
    "3.6": ("Ensure that VPC Flow Logs is enabled for every subnet in VPC Network", "medium"),
    "3.7": ("Ensure that Google Cloud Armor WAF policy is enabled for all load balancers", "medium"),
    "3.8": ("Ensure that SSH access is restricted from internet on all instances", "high"),
    "3.9": ("Ensure that RDP access is restricted from internet on all instances", "high"),
    "4.1": ("Ensure that instances are not configured to use the default service account", "high"),
    "4.2": ("Ensure that instances are not configured to use the default service account with full access to all Cloud APIs", "critical"),
    "4.3": ("Ensure that Compute instances have Customer Supplied Encryption Keys", "low"),
    "4.4": ("Ensure that Compute instances have Shielded VM enabled", "medium"),
    "4.5": ("Ensure that Compute instances have Confidential Computing enabled", "low"),
    "4.6": ("Ensure that VM instances have block project-wide SSH keys disabled", "medium"),
    "4.7": ("Ensure that instances are not configured to use the default compute service account", "high"),
    "4.8": ("Ensure that instances are not configured to use the default compute service account with full access to all Cloud APIs", "critical"),
    "4.9": ("Ensure that IP forwarding is not enabled on instances", "medium"),
    "4.10": ("Ensure that instances have metadata concealment enabled", "medium"),
    "5.1": ("Ensure that Cloud Storage bucket is not anonymously or publicly accessible", "critical"),
    "5.2": ("Ensure that Cloud Storage buckets have uniform bucket-level access enabled", "medium"),
    "6.1": ("Ensure that Cloud SQL database instance requires all incoming connections to use SSL", "high"),
    "6.2": ("Ensure that Cloud SQL database instance does not permit public IP access", "high"),
    "6.3": ("Ensure that Cloud SQL database instances are configured with automated backups", "medium"),
    "6.4": ("Ensure that Cloud SQL database instances are not configured with public IP", "high"),
    "6.5": ("Ensure that Cloud SQL database instances have query logging enabled", "medium"),
    "6.6": ("Ensure that Cloud SQL database instances have cross-region replication enabled", "low"),
    "6.7": ("Ensure that Cloud SQL database instances have point-in-time recovery enabled", "medium"),
    "7.1": ("Ensure that BigQuery datasets are not anonymously or publicly accessible", "critical"),
    "7.2": ("Ensure that all BigQuery tables are encrypted with Customer-managed encryption keys", "medium"),
    "7.3": ("Ensure that BigQuery datasets have access controls configured", "high"),
}

CIS_AZURE = {
    "1.1": ("Ensure that multi-factor authentication is enabled for all privileged users", "high"),
    "1.2": ("Ensure that multi-factor authentication is enabled for all non-privileged users", "high"),
    "1.3": ("Ensure that there are no guest users", "medium"),
    "2.1": ("Ensure that Azure Defender is set to On for App Service", "medium"),
    "2.2": ("Ensure that Azure Defender is set to On for Azure SQL database servers", "medium"),
    "2.3": ("Ensure that Azure Defender is set to On for SQL servers on machines", "medium"),
    "2.4": ("Ensure that Azure Defender is set to On for Storage", "medium"),
    "2.5": ("Ensure that Azure Defender is set to On for Kubernetes", "medium"),
    "2.6": ("Ensure that Azure Defender is set to On for Container Registries", "medium"),
    "2.7": ("Ensure that Azure Defender is set to On for Key Vault", "medium"),
    "2.8": ("Ensure that Azure Defender is set to On for Resource Manager", "medium"),
    "2.9": ("Ensure that Azure Defender is set to On for DNS", "medium"),
    "3.1": ("Ensure that 'Secure transfer required' is set to 'Enabled'", "high"),
    "3.2": ("Ensure that 'Allow Blob public access' is set to 'Disabled'", "critical"),
    "3.3": ("Ensure that storage account uses customer-managed key for encryption", "medium"),
    "3.4": ("Ensure that shared access signature tokens expire within an hour", "medium"),
    "3.5": ("Ensure that 'Allow shared key access' is set to 'Disabled'", "medium"),
    "3.6": ("Ensure that 'Infrastructure encryption' is set to 'Enabled'", "medium"),
    "3.7": ("Ensure that 'Storage service encryption' is set to 'Enabled'", "high"),
    "3.8": ("Ensure that storage account access keys are periodically regenerated", "high"),
    "3.9": ("Ensure that 'Allow Blob public access' is set to 'Disabled'", "critical"),
    "4.1": ("Ensure that 'Auditing' is set to 'On'", "high"),
    "4.2": ("Ensure that 'Threat Detection' is set to 'On'", "high"),
    "4.3": ("Ensure that 'Threat Detection types' is set to 'All'", "medium"),
    "4.4": ("Ensure that 'Send alerts to' is configured", "medium"),
    "4.5": ("Ensure that 'Email service and co-administrators' is 'Enabled'", "medium"),
    "4.6": ("Ensure that 'Advanced Data Security' is set to 'On'", "medium"),
    "4.7": ("Ensure that 'Auditing' is set to 'On' for Azure SQL Database", "high"),
    "4.8": ("Ensure that 'Threat Detection' is set to 'On' for Azure SQL Database", "high"),
    "4.9": ("Ensure that 'Advanced Threat Protection' is set to 'On' for Azure SQL Database", "medium"),
    "5.1": ("Ensure that 'Flow log' status is 'On' for every Network Interface", "medium"),
    "5.2": ("Ensure that 'Network Watcher' is 'Enabled' for Azure Regions that have VNets", "medium"),
    "6.1": ("Ensure that RDP access is restricted from the internet", "high"),
    "6.2": ("Ensure that SSH access is restricted from the internet", "high"),
    "6.3": ("Ensure that Network Security Group Flow Log retention is greater than 90 days", "medium"),
    "6.4": ("Ensure that Network Watcher is 'Enabled'", "medium"),
    "6.5": ("Ensure that 'Allow multiple IP addresses' is set to 'Disabled'", "medium"),
    "7.1": ("Ensure that 'OS disk' is encrypted", "high"),
    "7.2": ("Ensure that 'Data disk' is encrypted", "high"),
    "7.3": ("Ensure that 'Unattached disks' are encrypted", "medium"),
    "7.4": ("Ensure that only approved extensions are installed", "medium"),
    "7.5": ("Ensure that the latest OS patches for all virtual machines are applied", "medium"),
    "7.6": ("Ensure that the Endpoint Protection for all virtual machines is installed", "medium"),
    "8.1": ("Ensure that 'Users can create Microsoft Accounts' is set to 'No'", "medium"),
    "8.2": ("Ensure that 'Users can register applications' is set to 'No'", "medium"),
    "8.3": ("Ensure that 'Guest user permissions are limited' is set to 'Yes'", "medium"),
    "8.4": ("Ensure that 'Members can invite' is set to 'No'", "medium"),
    "8.5": ("Ensure that 'Guests can invite' is set to 'No'", "medium"),
}

SOC2 = {
    "CC6.1": ("Logical and physical access controls", "high"),
    "CC6.2": ("System access authentication", "high"),
    "CC6.3": ("Role-based access control", "medium"),
    "CC6.4": ("Encryption of data in transit", "high"),
    "CC6.5": ("Encryption of data at rest", "high"),
    "CC6.6": ("Monitoring system components", "medium"),
    "CC6.7": ("Detection and monitoring of security events", "medium"),
    "CC6.8": ("Incident response and recovery", "medium"),
    "CC7.1": ("Vulnerability detection and monitoring", "high"),
    "CC7.2": ("Security patch management", "medium"),
    "CC7.3": ("Security configuration management", "medium"),
    "CC7.4": ("Security awareness training", "low"),
    "CC8.1": ("Change management process", "medium"),
    "CC9.1": ("Risk assessment process", "medium"),
    "CC9.2": ("Risk mitigation process", "medium"),
}

NIST_800_53 = {
    "AC-2": ("Account Management", "high"),
    "AC-3": ("Access Enforcement", "high"),
    "AC-5": ("Separation of Duties", "medium"),
    "AC-6": ("Least Privilege", "high"),
    "AC-7": ("Unsuccessful Logon Attempts", "medium"),
    "AC-17": ("Remote Access", "high"),
    "AU-2": ("Event Logging", "medium"),
    "AU-3": ("Content of Audit Records", "medium"),
    "AU-6": ("Audit Review, Analysis, and Reporting", "medium"),
    "AU-9": ("Protection of Audit Information", "medium"),
    "CM-2": ("Baseline Configuration", "medium"),
    "CM-3": ("Configuration Change Control", "medium"),
    "CM-6": ("Configuration Settings", "medium"),
    "CM-7": ("Least Functionality", "medium"),
    "IA-2": ("Identification and Authentication", "high"),
    "IA-4": ("Identifier Management", "medium"),
    "IA-5": ("Authenticator Management", "high"),
    "SC-7": ("Boundary Protection", "high"),
    "SC-8": ("Transmission Confidentiality and Integrity", "high"),
    "SC-12": ("Cryptographic Key Establishment and Management", "high"),
    "SC-28": ("Protection of Information at Rest", "high"),
    "SI-2": ("Flaw Remediation", "medium"),
    "SI-3": ("Malicious Code Protection", "medium"),
    "SI-4": ("System Monitoring", "medium"),
}

PCI_DSS = {
    "1.1.1": ("Formal security policies", "medium"),
    "1.2.1": ("Network security controls", "high"),
    "2.1": ("Change vendor-supplied defaults", "high"),
    "2.2": ("Develop configuration standards", "medium"),
    "2.3": ("Encrypt non-console administrative access", "high"),
    "3.1": ("Keep cardholder data storage to a minimum", "critical"),
    "3.4": ("Render PAN unreadable anywhere it is stored", "critical"),
    "3.5": ("Protect cryptographic keys", "critical"),
    "3.6": ("Fully document and implement key-management processes", "high"),
    "4.1": ("Use strong cryptography for transmission", "high"),
    "4.2": ("Never send unprotected PANs", "critical"),
    "5.1": ("Deploy anti-virus software", "medium"),
    "6.1": ("Establish a process to identify security vulnerabilities", "high"),
    "6.2": ("Protect all system components from known vulnerabilities", "high"),
    "6.3": ("Develop software systems securely", "medium"),
    "6.4": ("Follow change control processes", "medium"),
    "6.5": ("Address common coding vulnerabilities", "medium"),
    "6.6": ("Review public-facing web applications", "medium"),
    "6.7": ("Ensure all system components are protected", "high"),
    "7.1": ("Limit access to system components", "high"),
    "7.2": ("Establish an access control system", "high"),
    "8.1": ("Define and implement policies for user identification", "high"),
    "8.2": ("Employ at least one method to authenticate users", "high"),
    "8.3": ("Secure all individual non-console administrative access", "high"),
    "8.4": ("Document and communicate authentication policies", "medium"),
    "8.5": ("Do not use group, shared, or generic IDs", "high"),
    "8.6": ("Use of other authentication mechanisms", "medium"),
    "8.7": ("All access to cardholder data must be encrypted", "critical"),
    "9.1": ("Use appropriate facility entry controls", "high"),
    "10.1": ("Implement audit trails to link all access", "high"),
    "10.2": ("Implement automated audit trails", "high"),
    "10.3": ("Record audit trail entries", "medium"),
    "10.4": ("Synchronize all critical system clocks", "medium"),
    "10.5": ("Secure audit trails from alteration", "high"),
    "10.6": ("Review logs and security events", "medium"),
    "10.7": ("Retain audit trail history", "medium"),
    "11.1": ("Test security of wireless networks", "medium"),
    "11.2": ("Run internal and external network vulnerability scans", "high"),
    "11.3": ("Implement penetration testing", "medium"),
    "11.4": ("Use intrusion-detection or intrusion-prevention techniques", "high"),
    "11.5": ("Deploy change-detection mechanisms", "medium"),
    "12.1": ("Establish, publish, and maintain a security policy", "medium"),
    "12.2": ("Implement a risk-assessment process", "medium"),
    "12.3": ("Develop usage policies for critical technologies", "medium"),
    "12.4": ("Ensure security policies clearly define responsibilities", "medium"),
    "12.5": ("Assign responsibility for information security", "medium"),
    "12.6": ("Implement a formal security awareness program", "low"),
    "12.7": ("Screen potential personnel prior to hire", "low"),
    "12.8": ("Maintain and implement policies for service providers", "high"),
    "12.9": ("Maintain information security policies for service providers", "medium"),
}


def get_compliance_mappings(finding_type: str, severity: str, provider: str = "aws") -> List[ComplianceMapping]:
    """Get compliance mappings for a finding type."""
    mappings = []

    # Map finding types to compliance controls
    if finding_type == "static_credentials":
        mappings.append(ComplianceMapping("CIS-AWS", "1.4", "Ensure access keys are rotated", severity,
            "Static AWS access keys detected in workflow", "Use OIDC federation instead of static keys."))
        mappings.append(ComplianceMapping("SOC2", "CC6.1", "Logical and physical access controls", severity,
            "Static credentials violate access control requirements", "Replace with OIDC or short-lived credentials."))
        mappings.append(ComplianceMapping("NIST-800-53", "IA-5", "Authenticator Management", severity,
            "Static credentials do not meet authenticator requirements", "Implement federated identity with OIDC."))
        mappings.append(ComplianceMapping("PCI-DSS", "8.2", "Employ at least one method to authenticate", severity,
            "Static keys do not meet authentication requirements", "Use multi-factor or federated authentication."))

    elif finding_type == "oidc_wildcard":
        mappings.append(ComplianceMapping("CIS-AWS", "1.16", "No full-admin policies", severity,
            "OIDC trust policy allows wildcard access", "Scope OIDC subject to specific repo/branch."))
        mappings.append(ComplianceMapping("SOC2", "CC6.1", "Access controls", severity,
            "Wildcard OIDC trust policy is overly permissive", "Add attribute conditions to trust policy."))
        mappings.append(ComplianceMapping("NIST-800-53", "AC-6", "Least Privilege", severity,
            "Wildcard trust policy violates least privilege", "Restrict to specific subjects."))

    elif finding_type == "unpinned_action":
        mappings.append(ComplianceMapping("SOC2", "CC8.1", "Change management", severity,
            "Unpinned actions can change without review", "Pin all actions to full commit SHAs."))
        mappings.append(ComplianceMapping("NIST-800-53", "CM-3", "Configuration Change Control", severity,
            "Unpinned actions bypass change control", "Pin to specific SHAs and review updates."))
        mappings.append(ComplianceMapping("PCI-DSS", "6.4", "Follow change control processes", severity,
            "Unpinned actions violate change control", "Pin all third-party actions to verified SHAs."))

    elif finding_type == "compromised_action":
        mappings.append(ComplianceMapping("SOC2", "CC7.1", "Vulnerability detection", severity,
            "Known-compromised action in workflow", "Remove immediately and rotate all exposed secrets."))
        mappings.append(ComplianceMapping("NIST-800-53", "SI-2", "Flaw Remediation", severity,
            "Compromised action is a known vulnerability", "Remove and replace with safe alternative."))
        mappings.append(ComplianceMapping("PCI-DSS", "6.2", "Protect from known vulnerabilities", severity,
            "Compromised action must be removed immediately", "Remove and audit for data exposure."))

    elif finding_type == "script_injection":
        mappings.append(ComplianceMapping("SOC2", "CC6.1", "Access controls", severity,
            "Script injection vulnerability detected", "Sanitize all untrusted input in run blocks."))
        mappings.append(ComplianceMapping("NIST-800-53", "SI-3", "Malicious Code Protection", severity,
            "Script injection can execute arbitrary code", "Use environment variables instead of interpolation."))
        mappings.append(ComplianceMapping("PCI-DSS", "6.5", "Address common coding vulnerabilities", severity,
            "Injection vulnerability in workflow", "Refactor to avoid shell interpolation of untrusted data."))

    elif finding_type == "artifact_poisoning":
        mappings.append(ComplianceMapping("SOC2", "CC6.1", "Access controls", severity,
            "Artifact poisoning risk detected", "Validate artifact sources and use code signing."))
        mappings.append(ComplianceMapping("NIST-800-53", "SI-3", "Malicious Code Protection", severity,
            "Untrusted artifacts could contain malware", "Implement artifact verification and signing."))

    elif finding_type == "overprivileged_token":
        mappings.append(ComplianceMapping("CIS-AWS", "1.16", "No full-admin policies", severity,
            "GITHUB_TOKEN has excessive permissions", "Apply least-privilege token permissions."))
        mappings.append(ComplianceMapping("SOC2", "CC6.1", "Access controls", severity,
            "Overprivileged token violates least privilege", "Reduce token permissions to minimum required."))
        mappings.append(ComplianceMapping("NIST-800-53", "AC-6", "Least Privilege", severity,
            "Token permissions exceed requirements", "Scope permissions to only what is needed."))

    elif finding_type == "missing_environment":
        mappings.append(ComplianceMapping("SOC2", "CC6.1", "Access controls", severity,
            "Production deploy without environment protection", "Add environment with required reviewers."))
        mappings.append(ComplianceMapping("NIST-800-53", "AC-3", "Access Enforcement", severity,
            "Missing environment protection for production", "Configure deployment environment with approval gates."))

    return mappings


def generate_compliance_report(findings: List[dict]) -> dict:
    """Generate a compliance summary report."""
    report = {
        "frameworks": {
            "CIS-AWS": {"total": 0, "passed": 0, "failed": 0, "findings": []},
            "CIS-GCP": {"total": 0, "passed": 0, "failed": 0, "findings": []},
            "CIS-Azure": {"total": 0, "passed": 0, "failed": 0, "findings": []},
            "SOC2": {"total": 0, "passed": 0, "failed": 0, "findings": []},
            "NIST-800-53": {"total": 0, "passed": 0, "failed": 0, "findings": []},
            "PCI-DSS": {"total": 0, "passed": 0, "failed": 0, "findings": []},
        },
        "overall_compliance_score": 0,
        "critical_findings": [],
        "recommendations": [],
    }

    for finding in findings:
        for mapping in finding.get("compliance_mappings", []):
            framework = mapping.framework
            if framework in report["frameworks"]:
                report["frameworks"][framework]["total"] += 1
                if mapping.severity in ("critical", "high"):
                    report["frameworks"][framework]["failed"] += 1
                    report["critical_findings"].append({
                        "framework": framework,
                        "control": mapping.control_id,
                        "title": mapping.control_name,
                        "severity": mapping.severity,
                        "remediation": mapping.remediation,
                    })
                else:
                    report["frameworks"][framework]["passed"] += 1

    # Calculate overall score
    total = sum(f["total"] for f in report["frameworks"].values())
    passed = sum(f["passed"] for f in report["frameworks"].values())
    report["overall_compliance_score"] = round((passed / total * 100) if total > 0 else 100, 1)

    return report

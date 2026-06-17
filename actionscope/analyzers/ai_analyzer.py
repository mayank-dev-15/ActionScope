"""
AI-powered analysis for ActionScope.
Uses LLM to provide intelligent analysis, risk assessment, and remediation guidance.
"""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from typing import Optional, List, Dict, Any

logger = logging.getLogger(__name__)


@dataclass
class AIAnalysis:
    """AI-powered analysis result."""
    risk_summary: str
    attack_scenarios: List[str]
    remediation_steps: List[str]
    blast_radius: str
    compliance_impact: str
    confidence: float = 0.0
    raw_response: str = ""


class AIAnalyzer:
    """AI-powered security analysis using LLM."""

    SYSTEM_PROMPT = """You are an expert cloud security analyst specializing in GitHub Actions security. Analyze security findings and provide: risk_summary (2-3 sentences), attack_scenarios (array of strings), remediation_steps (array of strings ordered by priority), blast_radius (string), compliance_impact (string), confidence (number 0-1). Be specific and actionable."""

    def __init__(self, llm_config: dict | None = None):
        self.config = llm_config or {}
        self._client = None

    def _get_client(self):
        if self._client is None:
            try:
                import openai
                kwargs = {"api_key": self.config.get("api_key", "no-key")}
                if self.config.get("base_url"):
                    kwargs["base_url"] = self.config["base_url"]
                self.config.get("default_headers") and kwargs.update({"default_headers": self.config["default_headers"]})
                self._client = openai.AsyncOpenAI(**kwargs)
            except ImportError:
                logger.warning("openai package not installed, AI analysis disabled")
        return self._client

    @property
    def is_available(self) -> bool:
        return bool(self.config.get("api_key")) and self.config.get("enabled", False)

    async def analyze_findings(self, findings: list, repo_path: str) -> AIAnalysis:
        """Analyze findings and return AI-powered insights."""
        if not self.is_available:
            return self._fallback_analysis(findings)
        client = self._get_client()
        if not client:
            return self._fallback_analysis(findings)

        context = self._build_context(findings, repo_path)
        try:
            response = await client.chat.completions.create(
                model=self.config.get("model", "gpt-4o"),
                messages=[
                    {"role": "system", "content": self.SYSTEM_PROMPT},
                    {"role": "user", "content": context},
                ],
                max_tokens=2048,
                temperature=0.1,
            )
            content = response.choices[0].message.content or ""
            return self._parse_response(content, findings)
        except Exception as e:
            logger.error(f"AI analysis failed: {e}")
            return self._fallback_analysis(findings)

    def _build_context(self, findings: list, repo_path: str) -> str:
        findings_json = json.dumps(findings, indent=2, default=str)[:4000]
        return "Analyze these GitHub Actions security findings from " + repo_path + ":\n\n" + findings_json + "\n\nProvide JSON with: risk_summary, attack_scenarios, remediation_steps, blast_radius, compliance_impact, confidence."

    def _parse_response(self, content: str, findings: list) -> AIAnalysis:
        try:
            data = json.loads(content.strip())
            return AIAnalysis(
                risk_summary=data.get("risk_summary", "Analysis unavailable"),
                attack_scenarios=data.get("attack_scenarios", []),
                remediation_steps=data.get("remediation_steps", []),
                blast_radius=data.get("blast_radius", "Unknown"),
                compliance_impact=data.get("compliance_impact", "Unknown"),
                confidence=float(data.get("confidence", 0.5)),
                raw_response=content,
            )
        except (json.JSONDecodeError, ValueError):
            return self._fallback_analysis(findings)

    def _fallback_analysis(self, findings: list) -> AIAnalysis:
        critical = [f for f in findings if f.get("risk_level") == "critical"]
        high = [f for f in findings if f.get("risk_level") == "high"]
        risk_summary = "Found " + str(len(findings)) + " security issues"
        if critical:
            risk_summary += " including " + str(len(critical)) + " critical findings"
        remediation_steps = []
        for f in critical + high:
            if f.get("remediation"):
                remediation_steps.append(f["remediation"])
        return AIAnalysis(
            risk_summary=risk_summary,
            attack_scenarios=["Supply chain attack via compromised action", "Credential exfiltration"] if critical else ["Review findings"],
            remediation_steps=remediation_steps or ["Review all findings and apply security best practices"],
            blast_radius="Could allow unauthorized cloud resource access" if critical else "Limited impact",
            compliance_impact="May affect CIS, SOC2, and NIST compliance" if findings else "No impact",
            confidence=0.5,
        )

    def generate_remediation_pr(self, finding: dict, workflow_content: str) -> str:
        return "## Security Remediation: " + finding.get("title", "Security Issue") + "\n\n### Issue\n" + finding.get("description", "A security issue was detected.") + "\n\n### Risk Level\n**" + finding.get("risk_level", "unknown").upper() + "**\n\n### Remediation\n" + finding.get("remediation", "Review and update the workflow.") + "\n\n---\n*Auto-generated by ActionScope v2.0*"

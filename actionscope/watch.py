"""
Watch mode for ActionScope — real-time CI/CD monitoring.
Watches a repository for changes and re-scans on each commit/PR.
"""
from __future__ import annotations

import os
import sys
import time
import hashlib
import logging
import json
from pathlib import Path
from typing import Optional, Callable
from datetime import datetime

logger = logging.getLogger(__name__)


class WatchMode:
    """Real-time repository monitoring."""

    def __init__(self, repo_path: str, interval: int = 30,
                 on_change: Optional[Callable] = None,
                 on_finding: Optional[Callable] = None):
        self.repo_path = Path(repo_path)
        self.interval = interval
        self.on_change = on_change
        self.on_finding = on_finding
        self._file_hashes: dict[str, str] = {}
        self._running = False
        self._scan_count = 0

    def start(self):
        """Start watching for changes."""
        self._running = True
        self._initial_scan()
        logger.info("Watch mode started for " + self.repo_path)
        try:
            while self._running:
                time.sleep(self.interval)
                if self._check_for_changes():
                    self._on_change()
        except KeyboardInterrupt:
            self.stop()

    def stop(self):
        """Stop watching."""
        self._running = False
        logger.info("Watch mode stopped. " + str(self._scan_count) + " scans performed.")

    def _initial_scan(self):
        """Perform initial scan of all workflow files."""
        for f in self._get_workflow_files():
            self._file_hashes[str(f)] = self._hash_file(f)

    def _get_workflow_files(self) -> list[Path]:
        """Get all workflow files."""
        wf_dir = self.repo_path / ".github" / "workflows"
        if not wf_dir.is_dir():
            return []
        return list(wf_dir.rglob("*.yml")) + list(wf_dir.rglob("*.yaml"))

    def _hash_file(self, filepath: Path) -> str:
        """Get MD5 hash of a file."""
        try:
            return hashlib.md5(filepath.read_bytes()).hexdigest()
        except (OSError, IOError):
            return ""

    def _check_for_changes(self) -> bool:
        """Check if any workflow files have changed."""
        changed = False
        current_files = self._get_workflow_files()

        for f in current_files:
            f_str = str(f)
            new_hash = self._hash_file(f)
            if f_str not in self._file_hashes:
                self._file_hashes[f_str] = new_hash
                logger.info("New workflow file: " + f.name)
                changed = True
            elif self._file_hashes[f_str] != new_hash:
                self._file_hashes[f_str] = new_hash
                logger.info("Modified workflow file: " + f.name)
                changed = True

        # Check for deleted files
        for f_str in list(self._file_hashes.keys()):
            if not Path(f_str).exists():
                del self._file_hashes[f_str]
                logger.info("Deleted workflow file: " + Path(f_str).name)
                changed = True

        return changed

    def _on_change(self):
        """Handle file changes."""
        self._scan_count += 1
        if self.on_change:
            self.on_change(self._scan_count)


class DeltaAnalyzer:
    """Compare scan results between runs to find new/resolved issues."""

    def __init__(self, state_dir: str = ".actionscope"):
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(exist_ok=True)
        self.state_file = self.state_dir / "last_scan.json"

    def save_state(self, result: dict):
        """Save scan results for delta comparison."""
        self.state_file.write_text(json.dumps(result, indent=2, default=str))

    def load_state(self) -> Optional[dict]:
        """Load previous scan results."""
        if self.state_file.exists():
            return json.loads(self.state_file.read_text())
        return None

    def compute_delta(self, current: dict) -> dict:
        """Compute delta between current and previous scan."""
        previous = self.load_state()
        if not previous:
            return {"new_findings": current.get("findings", []), "resolved": [], "unchanged": []}

        prev_findings = {self._finding_key(f): f for f in previous.get("findings", [])}
        curr_findings = {self._finding_key(f): f for f in current.get("findings", [])}

        new = [curr_findings[k] for k in curr_findings if k not in prev_findings]
        resolved = [prev_findings[k] for k in prev_findings if k not in curr_findings]
        unchanged = [curr_findings[k] for k in curr_findings if k in prev_findings]

        return {
            "new_findings": new,
            "resolved": resolved,
            "unchanged": unchanged,
            "risk_changed": self._check_risk_change(previous, current),
        }

    def _finding_key(self, finding: dict) -> str:
        return finding.get("workflow_file", "") + ":" + finding.get("title", "") + ":" + str(finding.get("line", 0))

    def _check_risk_change(self, previous: dict, current: dict) -> bool:
        return previous.get("overall_risk") != current.get("overall_risk")

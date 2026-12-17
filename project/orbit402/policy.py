"""Policy Guard Firewall for autonomous AI agents paying via x402 / MPP."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field

from .config import NATIVE_XLM_TESTNET_SAC, TESTNET_CAIP2, stroops_to_xlm
from .protocols import PaymentChallenge


class PolicyViolationError(RuntimeError):
    """Raised when a 402 payment challenge violates the agent's local spending policy."""

    def __init__(self, rule: str, reason: str, challenge_id: str) -> None:
        super().__init__(f"[{rule}] {reason} (challenge={challenge_id})")
        self.rule = rule
        self.reason = reason
        self.challenge_id = challenge_id


@dataclass(frozen=True)
class AgentPolicy:
    """Deterministic spending guardrails enforced BEFORE the agent signs anything."""

    max_per_request_stroops: int = 20_000_000  # 2.0 XLM max per single API call
    max_hourly_budget_stroops: int = 100_000_000  # 10.0 XLM rolling 1h cap
    max_session_cap_stroops: int = 50_000_000  # 5.0 XLM max session allowance
    max_expiry_window_ledgers: int = 120  # reject overly long auth validity windows
    allowed_networks: frozenset[str] = field(default_factory=lambda: frozenset({TESTNET_CAIP2}))
    allowed_sac_contracts: frozenset[str] = field(
        default_factory=lambda: frozenset({NATIVE_XLM_TESTNET_SAC})
    )
    allowed_recipients: frozenset[str] | None = None  # None = allow any recipient


@dataclass
class PolicyAuditEntry:
    """Immutable audit record of every Policy Guard ALLOW or BLOCK decision."""

    timestamp: float
    decision: str  # "ALLOW" or "BLOCK"
    rule: str
    reason: str
    challenge_id: str
    protocol: str
    resource: str
    recipient: str
    amount_stroops: int


class PolicyGuard:
    """Stateful spending firewall tracking rolling budgets and recording audit logs."""

    def __init__(self, policy: AgentPolicy) -> None:
        self.policy = policy
        self._lock = threading.RLock()
        self._spend_events: list[tuple[float, int]] = []
        self._audit_log: list[PolicyAuditEntry] = []

    def _prune_window(self, now: float) -> None:
        cutoff = now - 3600.0
        self._spend_events = [(ts, amt) for ts, amt in self._spend_events if ts >= cutoff]

    def hourly_spent_stroops(self, now: float | None = None) -> int:
        with self._lock:
            self._prune_window(now or time.time())
            return sum(amt for _, amt in self._spend_events)

    def evaluate_challenge(
        self,
        challenge: PaymentChallenge,
        *,
        current_ledger: int | None = None,
    ) -> None:
        """Validate a payment challenge against all policy rules before signing."""
        now = time.time()
        with self._lock:
            self._prune_window(now)
            spent = sum(amt for _, amt in self._spend_events)

            checks: list[tuple[bool, str, str]] = [
                (
                    challenge.amount_stroops > 0,
                    "POSITIVE_AMOUNT",
                    f"Invalid non-positive amount: {challenge.amount_stroops}",
                ),
                (
                    challenge.network in self.policy.allowed_networks,
                    "ALLOWED_NETWORK",
                    f"Network '{challenge.network}' is not in allowlist",
                ),
                (
                    challenge.sac_contract in self.policy.allowed_sac_contracts,
                    "ALLOWED_ASSET",
                    f"SAC contract '{challenge.sac_contract}' is not in allowlist",
                ),
                (
                    self.policy.allowed_recipients is None
                    or challenge.recipient in self.policy.allowed_recipients,
                    "ALLOWED_RECIPIENT",
                    f"Recipient '{challenge.recipient}' is not in allowlist",
                ),
                (
                    challenge.amount_stroops <= self.policy.max_per_request_stroops,
                    "MAX_PER_REQUEST",
                    (
                        f"Requested {stroops_to_xlm(challenge.amount_stroops)} XLM exceeds "
                        f"per-request cap {stroops_to_xlm(self.policy.max_per_request_stroops)} XLM"
                    ),
                ),
                (
                    spent + challenge.amount_stroops <= self.policy.max_hourly_budget_stroops,
                    "MAX_HOURLY_BUDGET",
                    (
                        f"Hourly spend {stroops_to_xlm(spent + challenge.amount_stroops)} XLM "
                        f"exceeds cap {stroops_to_xlm(self.policy.max_hourly_budget_stroops)} XLM"
                    ),
                ),
            ]

            if current_ledger is not None:
                checks.append(
                    (
                        challenge.max_ledger >= current_ledger,
                        "UNEXPIRED_CHALLENGE",
                        f"Challenge max_ledger={challenge.max_ledger} < current={current_ledger}",
                    )
                )
                checks.append(
                    (
                        (challenge.max_ledger - current_ledger)
                        <= self.policy.max_expiry_window_ledgers,
                        "MAX_EXPIRY_WINDOW",
                        (
                            f"Expiry window {challenge.max_ledger - current_ledger} ledgers "
                            f"exceeds cap {self.policy.max_expiry_window_ledgers}"
                        ),
                    )
                )

            for ok, rule, reason in checks:
                if not ok:
                    self._audit_log.append(
                        PolicyAuditEntry(
                            timestamp=now,
                            decision="BLOCK",
                            rule=rule,
                            reason=reason,
                            challenge_id=challenge.challenge_id,
                            protocol=challenge.protocol,
                            resource=challenge.resource,
                            recipient=challenge.recipient,
                            amount_stroops=challenge.amount_stroops,
                        )
                    )
                    raise PolicyViolationError(rule, reason, challenge.challenge_id)

            self._audit_log.append(
                PolicyAuditEntry(
                    timestamp=now,
                    decision="ALLOW",
                    rule="ALL_PASSED",
                    reason="Challenge passed all local spending policy checks",
                    challenge_id=challenge.challenge_id,
                    protocol=challenge.protocol,
                    resource=challenge.resource,
                    recipient=challenge.recipient,
                    amount_stroops=challenge.amount_stroops,
                )
            )

    def evaluate_session_cap(self, cap_stroops: int, sac_contract: str, recipient: str) -> None:
        """Verify an MPP Session cap before signing an on-chain SAC approve()."""
        now = time.time()
        with self._lock:
            if cap_stroops <= 0 or cap_stroops > self.policy.max_session_cap_stroops:
                reason = (
                    f"Session cap {stroops_to_xlm(cap_stroops)} XLM exceeds "
                    f"max_session_cap {stroops_to_xlm(self.policy.max_session_cap_stroops)} XLM"
                )
                self._audit_log.append(
                    PolicyAuditEntry(
                        timestamp=now,
                        decision="BLOCK",
                        rule="MAX_SESSION_CAP",
                        reason=reason,
                        challenge_id="session-open",
                        protocol="mpp",
                        resource="/v1/mpp/sessions/open",
                        recipient=recipient,
                        amount_stroops=cap_stroops,
                    )
                )
                raise PolicyViolationError("MAX_SESSION_CAP", reason, "session-open")
            if sac_contract not in self.policy.allowed_sac_contracts:
                raise PolicyViolationError(
                    "ALLOWED_ASSET",
                    f"SAC contract '{sac_contract}' not allowed",
                    "session-open",
                )
            if (
                self.policy.allowed_recipients is not None
                and recipient not in self.policy.allowed_recipients
            ):
                raise PolicyViolationError(
                    "ALLOWED_RECIPIENT",
                    f"Recipient '{recipient}' not allowed",
                    "session-open",
                )

    def record_spend(self, amount_stroops: int) -> None:
        """Record confirmed spend against the rolling 1-hour budget."""
        with self._lock:
            now = time.time()
            self._prune_window(now)
            self._spend_events.append((now, amount_stroops))

    @property
    def audit_log(self) -> list[PolicyAuditEntry]:
        with self._lock:
            return list(self._audit_log)

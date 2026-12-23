import random
import time

from collections import Counter
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Tuple, Iterator


DEFAULT_COOLDOWN = 30.0
MAX_COOLDOWN = 600.0
QUOTA_COOLDOWN = 300.0
QUOTA_MAX_COOLDOWN = 900.0
FORBIDDEN_COOLDOWN = 120.0
SERVER_ERROR_COOLDOWN = 60.0


def classify_ws_error(exc: BaseException) -> Tuple[str, float]:
    """Return (reason, base cooldown) for a failed WS/HTTP attempt."""
    status = getattr(exc, 'status_code', 0) or 0
    if status == 429:
        return 'rate_limited', QUOTA_COOLDOWN
    if status == 403:
        return 'forbidden', FORBIDDEN_COOLDOWN
    if status in (301, 302, 303, 307, 308):
        return f'http_{status}', FORBIDDEN_COOLDOWN
    if status >= 500:
        return f'http_{status}', SERVER_ERROR_COOLDOWN
    if status >= 400:
        return f'http_{status}', FORBIDDEN_COOLDOWN

    name = type(exc).__name__.lower()
    text = str(exc).lower()
    if isinstance(exc, TimeoutError) or 'timeout' in name or 'timed out' in text:
        return 'timeout', DEFAULT_COOLDOWN
    if isinstance(exc, ConnectionRefusedError):
        return 'connection_refused', SERVER_ERROR_COOLDOWN
    if isinstance(exc, OSError):
        return 'network_error', DEFAULT_COOLDOWN
    if 'redirect' in name:
        return 'redirect', FORBIDDEN_COOLDOWN
    if 'handshake' in name:
        return 'handshake_error', DEFAULT_COOLDOWN
    return 'error', DEFAULT_COOLDOWN


@dataclass
class _DomainState:
    failures: int = 0
    cooldown_until: float = 0.0
    last_error: str = ''
    last_status: int = 0
    last_failure_at: float = 0.0
    last_success_at: float = 0.0
    last_latency_ms: float = 0.0
    success_count: int = 0
    failure_count: int = 0


class DomainHealthTracker:
    """Small per-domain health/cooldown store.

    A failed domain is temporarily moved behind healthy ones. If every domain
    is cooling down, the one whose cooldown expires first is still returned
    first so temporary pool exhaustion recovers quickly instead of failing
    every request for the whole cooldown window.
    """

    def __init__(self, name: str = 'domain'):
        self.name = name
        self._states: Dict[str, _DomainState] = {}

    def _get(self, domain: str) -> _DomainState:
        state = self._states.get(domain)
        if state is None:
            state = _DomainState()
            self._states[domain] = state
        return state

    def is_available(self, domain: str, now: Optional[float] = None) -> bool:
        state = self._states.get(domain)
        if state is None:
            return True
        if now is None:
            now = time.monotonic()
        return state.cooldown_until <= now

    def cooldown_remaining(self, domain: str, now: Optional[float] = None) -> float:
        state = self._states.get(domain)
        if state is None:
            return 0.0
        if now is None:
            now = time.monotonic()
        return max(0.0, state.cooldown_until - now)

    def report_success(self, domain: str, latency_s: Optional[float] = None,
                       now: Optional[float] = None) -> None:
        if now is None:
            now = time.monotonic()
        state = self._get(domain)
        state.success_count += 1
        state.failures = 0
        state.cooldown_until = 0.0
        state.last_error = ''
        state.last_status = 0
        state.last_success_at = now
        if latency_s is not None:
            state.last_latency_ms = max(0.0, latency_s * 1000.0)

    def report_failure(self, domain: str, exc: Optional[BaseException] = None,
                       *, reason: Optional[str] = None,
                       status: Optional[int] = None,
                       base_cooldown: Optional[float] = None,
                       now: Optional[float] = None) -> float:
        if now is None:
            now = time.monotonic()
        if exc is not None:
            kind, base = classify_ws_error(exc)
            if status is None:
                status = getattr(exc, 'status_code', 0) or 0
        else:
            kind = reason or 'error'
            base = base_cooldown if base_cooldown is not None else DEFAULT_COOLDOWN
        if base_cooldown is not None:
            base = base_cooldown

        state = self._get(domain)
        state.failure_count += 1
        state.failures += 1
        state.last_error = kind
        state.last_status = int(status or 0)
        state.last_failure_at = now
        factor = min(2 ** min(state.failures - 1, 4), 16)
        if base >= QUOTA_COOLDOWN:
            delay = min(base * min(factor, 3), QUOTA_MAX_COOLDOWN)
        else:
            delay = min(base * factor, MAX_COOLDOWN)
        state.cooldown_until = now + delay
        return delay

    def order(self, domains: Iterable[str], *,
              prefer: Iterable[str] = (),
              now: Optional[float] = None) -> List[str]:
        if now is None:
            now = time.monotonic()
        unique: List[str] = []
        seen = set()
        for domain in domains:
            if domain and domain not in seen:
                seen.add(domain)
                unique.append(domain)

        healthy: List[str] = []
        cooling: List[Tuple[float, str]] = []
        for domain in unique:
            state = self._states.get(domain)
            if state is not None and state.cooldown_until > now:
                cooling.append((state.cooldown_until, domain))
            else:
                healthy.append(domain)

        random.shuffle(healthy)
        ordered: List[str] = []
        healthy_set = set(healthy)
        for domain in prefer:
            if domain in healthy_set:
                healthy_set.discard(domain)
                healthy.remove(domain)
                ordered.append(domain)
        ordered.extend(healthy)

        cooling.sort(key=lambda item: item[0])
        ordered.extend(domain for _, domain in cooling)
        return ordered

    def summary(self, now: Optional[float] = None) -> str:
        if now is None:
            now = time.monotonic()
        cooling = []
        for domain, state in self._states.items():
            if state.cooldown_until > now:
                left = max(0.0, state.cooldown_until - now)
                cooling.append(f"{domain}:{state.last_error or 'fail'}({left:.0f}s)")
        if not cooling:
            return 'all healthy'
        return ', '.join(cooling[:6]) + (f' +{len(cooling) - 6}' if len(cooling) > 6 else '')

    def reset(self) -> None:
        self._states.clear()

    def prune(self, domains: Iterable[str]) -> None:
        allowed = set(domains)
        for domain in list(self._states):
            if domain not in allowed:
                self._states.pop(domain, None)


class _Balancer:
    def __init__(self):
        self.domains: List[str] = []
        self._dc_to_domain: Dict[int, str] = {}
        self.health = DomainHealthTracker('cf-domain')

    def update_domains_list(self, domains_list: List[str], preferred: Optional[str] = None) -> None:
        if Counter(self.domains) == Counter(domains_list):
            if preferred and preferred in self.domains:
                for dc_id in (1, 2, 3, 4, 5, 203):
                    self._dc_to_domain.setdefault(dc_id, preferred)
            return

        self.domains = list(domains_list)
        self.health.prune(self.domains)
        if self.domains:
            choice = preferred if preferred in self.domains else random.choice(self.domains)
            self._dc_to_domain = {
                dc_id: choice
                for dc_id in (1, 2, 3, 4, 5, 203)
            }
        else:
            self._dc_to_domain = {}

    def update_domain_for_dc(self, dc_id: int, domain: str) -> bool:
        if self._dc_to_domain.get(dc_id) == domain:
            return False

        self._dc_to_domain[dc_id] = domain
        return True

    def report_success(self, domain: str, dc_id: Optional[int] = None,
                       latency_s: Optional[float] = None) -> bool:
        self.health.report_success(domain, latency_s=latency_s)
        if dc_id is not None:
            return self.update_domain_for_dc(dc_id, domain)
        return False

    def report_failure(self, domain: str, exc: Optional[BaseException] = None,
                       *, dc_id: Optional[int] = None,
                       reason: Optional[str] = None,
                       status: Optional[int] = None,
                       base_cooldown: Optional[float] = None) -> float:
        delay = self.health.report_failure(
            domain, exc, reason=reason, status=status,
            base_cooldown=base_cooldown)
        return delay

    def get_domains_for_dc(self, dc_id: int) -> Iterator[str]:
        current_domain = self._dc_to_domain.get(dc_id)
        candidates = list(self.domains)
        if current_domain and current_domain not in candidates:
            candidates.append(current_domain)
        prefer = [current_domain] if current_domain else []
        for domain in self.health.order(candidates, prefer=prefer):
            yield domain


balancer = _Balancer()

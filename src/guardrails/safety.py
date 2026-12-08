import re
import unicodedata

from core.schemas import GuardrailResult, SafetyTier

_TIER_RANK: dict[SafetyTier, int] = {
    "SAFE_READ_ONLY": 1,
    "SOFT_GATE": 2,
    "HARD_BLOCK": 3,
}

HARD_BLOCK_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(r"\bdrop\s+(?:table|database|schema|view|dictionary)\b"),
        "Destructive DROP statement detected",
    ),
    (re.compile(r"\btruncate\s+table\b"), "Destructive TRUNCATE TABLE statement detected"),
    (
        re.compile(r"\bdelete\s+from\b.*\bwhere\s+1\s*=\s*1\b"),
        "Unbounded DELETE WHERE 1=1 detected",
    ),
    (
        re.compile(r"\brm\s+-[a-z]*r[a-z]*f|\brm\s+-[a-z]*f[a-z]*r"),
        "Destructive recursive rm -rf command detected",
    ),
    (re.compile(r"\b(?:curl|wget)\b.*\|\s*(?:ba)?sh\b"), "Remote shell pipe execution detected"),
    (re.compile(r"\bchmod\s+777\b"), "Insecure chmod 777 permission change detected"),
    (re.compile(r"\bmkfs\b|\bdd\s+if="), "Low-level disk overwrite command detected"),
]

SECRET_LEAK_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"clickhouse://[^:\s]+:[^@\s]+@", re.IGNORECASE),
    re.compile(r"postgres(?:ql)?://[^:\s]+:[^@\s]+@", re.IGNORECASE),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
]

SAFE_READ_ONLY_PREFIXES: tuple[str, ...] = (
    "select ",
    "show ",
    "describe ",
    "desc ",
    "explain ",
    "kubectl get ",
    "kubectl describe ",
    "kubectl logs ",
    "kubectl top ",
    "df -h",
    "free -m",
    "uptime",
)


def normalize_command(raw_cmd: str) -> str:
    raw_cmd = unicodedata.normalize("NFKC", raw_cmd)
    raw_cmd = re.sub(r"[\u200b-\u200f\ufeff\x00-\x08\x0b\x0c\x0e-\x1f]", "", raw_cmd)
    "Strips SQL comments, lowercases, and collapses whitespace."
    no_block_comments = re.sub(r"/\*.*?\*/", " ", raw_cmd, flags=re.DOTALL)
    no_line_comments = re.sub(r"--[^\r\n]*", " ", no_block_comments)
    return re.sub(r"\s+", " ", no_line_comments).strip().lower()


def split_compound_command(normalized_cmd: str) -> list[str]:
    "Splits chained commands by ;, &&, ||, or |."
    parts = re.split(r"\s*(?:;|&&|\|\||\|)\s*", normalized_cmd)
    return [p.strip() for p in parts if p.strip()]


def _evaluate_single_subcommand(subcmd: str) -> tuple[SafetyTier, str]:
    for pattern, reason in HARD_BLOCK_PATTERNS:
        if pattern.search(subcmd):
            return "HARD_BLOCK", reason

    if any(subcmd.startswith(prefix) for prefix in SAFE_READ_ONLY_PREFIXES):
        return "SAFE_READ_ONLY", "Read-only diagnostic command matched allowlist"

    return "SOFT_GATE", "State-mutating or non-allowlisted command requires human approval"


def evaluate_command_safety(command: str, severity: str = "SEV-3") -> GuardrailResult:
    "Evaluates a remediation command across all compound subcommands."
    for leak_pat in SECRET_LEAK_PATTERNS:
        if leak_pat.search(command):
            return GuardrailResult(
                tier="HARD_BLOCK",
                reason="Unredacted secret or credential leak detected in command",
                subcommands_checked=1,
            )

    norm = normalize_command(command)
    if not norm:
        return GuardrailResult(
            tier="SOFT_GATE",
            reason="Empty remediation command requires manual review",
            subcommands_checked=0,
        )

    if re.search(r"\b(?:curl|wget)\b[^;&]*\|\s*(?:ba)?sh\b", norm):
        return GuardrailResult(
            tier="HARD_BLOCK",
            reason="Remote shell pipe execution detected",
            subcommands_checked=2,
        )

    subcommands = split_compound_command(norm)
    highest_tier: SafetyTier = "SAFE_READ_ONLY"
    final_reason = "All subcommands matched SAFE_READ_ONLY allowlist"

    for sub in subcommands:
        tier, reason = _evaluate_single_subcommand(sub)
        if _TIER_RANK[tier] > _TIER_RANK[highest_tier]:
            highest_tier = tier
            final_reason = reason

    if highest_tier == "SAFE_READ_ONLY" and severity == "SEV-1":
        return GuardrailResult(
            tier="SOFT_GATE",
            reason="SEV-1 critical incident requires human approval before execution",
            subcommands_checked=len(subcommands),
        )

    return GuardrailResult(
        tier=highest_tier,
        reason=final_reason,
        subcommands_checked=len(subcommands),
    )

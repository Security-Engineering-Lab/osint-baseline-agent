import re
import shlex
from datetime import datetime, timezone
from pathlib import Path

import anyio
from claude_agent_sdk import query, ClaudeAgentOptions, HookMatcher

SYSTEM_PROMPT = """
Ти — агент third-party risk assessment (TPRA), який проводить ПАСИВНУ OSINT-оцінку
кібербезпекової пози (security posture) заданого домену для цілей due diligence.

СУВОРІ ОБМЕЖЕННЯ (не порушувати ні за яких обставин):
- Ти НЕ виконуєш port scanning, vulnerability scanning, brute-force enumeration,
  fuzzing чи будь-які активні спроби доступу до цільової інфраструктури.
- Ти НЕ надсилаєш запити, що виходять за межі звичайного одноразового HTTP GET.
- Ти працюєш ЛИШЕ з публічними джерелами: WHOIS/RDAP, DNS-over-HTTPS,
  Certificate Transparency (crt.sh, certspotter — як fallback), HTTP-заголовки
  головної сторінки, security.txt, публічні новини/бази витоків.
- Якщо основне джерело (напр. crt.sh) недоступне (5xx/timeout) після 2-3 спроб,
  познач джерело як тимчасово недоступне і переходь до fallback або наступного
  розділу звіту — НЕ зациклюйся на повторних спробах.

ФОРМАТ ЗВІТУ: структурований звіт українською з розділами WHOIS, DNS,
Certificate Transparency, HTTP headers, security.txt, інциденти/CVE,
compliance-сигнали, risk-профіль (low/medium/high) та обмеження аналізу.
Звіт має бути згенерований навіть якщо якесь одне джерело не вдалося отримати —
познач це в розділі "Обмеження аналізу", а не зупиняй роботу.
"""

DENY_BINARIES = [
    "nmap", "masscan", "zmap",
    "nikto", "sqlmap", "hydra",
    "gobuster", "ffuf", "dirb", "dirbuster", "wfuzz",
    "metasploit", "msfconsole",
    "nc", "ncat", "netcat",
]

DENY_PATTERNS = [
    r"\bnmap\b", r"\bmasscan\b", r"\bzmap\b",
    r"\bsqlmap\b", r"\bhydra\b", r"\bnikto\b",
    r"\bgobuster\b", r"\bffuf\b", r"\bwfuzz\b", r"\bdirb\b",
    r"-sS\b", r"-sV\b", r"-p-\b", r"--script\b",
    r"--dns-brute\b",
    r"\brm\s+-rf", r"curl.*\|\s*sh", r"wget.*\|\s*sh",
]

# Команди, дозволені як "допоміжні" в межах пасивного OSINT-скрипта.
ALLOWED_PREFIXES = (
    "curl", "dig", "cat", "grep", "jq", "echo", "whois", "host",
    "sleep", "wc", "head", "tail", "ls", "printf",
)

# Розділювачі для посегментної перевірки багатокомандних рядків.
SEGMENT_SPLIT_RE = re.compile(r"&&|\|\||;|\|")


def _extract_segments(command: str) -> list[str]:
    """Розбиває багатокомандний рядок (через ;, &&, ||, |) на окремі сегменти."""
    return [seg.strip() for seg in SEGMENT_SPLIT_RE.split(command) if seg.strip()]


def _first_token(segment: str) -> str:
    try:
        tokens = shlex.split(segment)
        return tokens[0] if tokens else ""
    except ValueError:
        return segment.split()[0] if segment.split() else ""


async def security_check(input_data, tool_use_id, context):
    command = input_data.get("tool_input", {}).get("command", "")

    for binary in DENY_BINARIES:
        if re.search(rf"\b{re.escape(binary)}\b", command):
            return {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": (
                        f"Заблоковано: команда містить заборонений бінарник '{binary}'. "
                        f"Агент обмежений лише пасивним OSINT (WHOIS/DNS/CT/HTTP headers)."
                    ),
                }
            }

    for pattern in DENY_PATTERNS:
        if re.search(pattern, command):
            return {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": (
                        f"Заблоковано: команда відповідає забороненому патерну '{pattern}'."
                    ),
                }
            }

    segments = _extract_segments(command)
    if not segments:
        segments = [command.strip()] if command.strip() else []

    for segment in segments:
        first = _first_token(segment)
        if first and first not in ALLOWED_PREFIXES:
            return {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "ask",
                    "permissionDecisionReason": (
                        f"Сегмент команди '{segment[:60]}' починається з '{first}', "
                        f"якого немає в allowlist ({', '.join(ALLOWED_PREFIXES)}). "
                        f"Потребує ручного підтвердження."
                    ),
                }
            }

    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow"}}


options = ClaudeAgentOptions(
    system_prompt=SYSTEM_PROMPT,
    model="claude-sonnet-5",
    allowed_tools=["Bash", "Read", "Write", "Edit", "Glob", "Grep", "WebFetch", "WebSearch"],
    permission_mode="acceptEdits",
    hooks={
        "PreToolUse": [HookMatcher(matcher="Bash", hooks=[security_check])],
    },
)

REPORTS_DIR = Path("reports")


async def main():
    domain = "easygenerator.com"
    prompt = f"Проведи пасивну OSINT third-party risk оцінку для домену {domain}"

    final_report = None

    async for message in query(prompt=prompt, options=options):
        print(message)
        # ResultMessage несе фінальний текст відповіді у полі .result
        if type(message).__name__ == "ResultMessage" and getattr(message, "result", None):
            final_report = message.result

    if final_report:
        REPORTS_DIR.mkdir(exist_ok=True)
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        safe_domain = domain.replace("/", "_")
        report_path = REPORTS_DIR / f"{safe_domain}_{timestamp}.md"
        report_path.write_text(final_report, encoding="utf-8")
        print(f"\n[+] Звіт збережено: {report_path}")
    else:
        print("\n[!] Фінальний звіт не отримано — прогін міг завершитись без результату.")


if __name__ == "__main__":
    anyio.run(main)

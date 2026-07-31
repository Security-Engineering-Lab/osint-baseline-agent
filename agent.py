import re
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
  Certificate Transparency (crt.sh), HTTP-заголовки головної сторінки,
  security.txt, публічні новини/бази витоків.

ФОРМАТ ЗВІТУ: структурований звіт українською з розділами WHOIS, DNS,
Certificate Transparency, HTTP headers, security.txt, інциденти/CVE,
compliance-сигнали, risk-профіль (low/medium/high) та обмеження аналізу.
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
    r";\s*rm\s+-rf", r"curl.*\|\s*sh", r"wget.*\|\s*sh",
]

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

    allowed_prefixes = ("curl", "dig", "cat", "grep", "jq", "echo", "whois", "host")
    stripped = command.strip()
    if stripped and not stripped.startswith(allowed_prefixes):
        return {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "ask",
                "permissionDecisionReason": (
                    "Команда не входить у явний allowlist (curl/dig/cat/grep/jq/whois/host). "
                    "Потребує ручного підтвердження."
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

async def main():
    domain = "easygenerator.com"
    prompt = f"Проведи пасивну OSINT third-party risk оцінку для домену {domain}"

    async for message in query(prompt=prompt, options=options):
        print(message)

if __name__ == "__main__":
    anyio.run(main)

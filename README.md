# OSINT Baseline Agent

Автономний агент на базі Claude Agent SDK для пасивної third-party risk
assessment (TPRA) оцінки зовнішньої security posture домену: WHOIS/RDAP,
DNS/SPF/DMARC/DKIM, Certificate Transparency, HTTP security headers,
security.txt, публічні дані про інциденти/CVE.

## Обмеження
Агент виконує лише пасивний OSINT — жодного активного сканування портів,
вразливостей чи спроб доступу до цільової інфраструктури.

## Встановлення
\`\`\`bash
pip install -r requirements.txt
export ANTHROPIC_API_KEY="sk-ant-..."
\`\`\`

## Запуск
\`\`\`bash
python agent.py
\`\`\`

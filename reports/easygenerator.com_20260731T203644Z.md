# OSINT Third-Party Risk Assessment: easygenerator.com

**Дата оцінки:** 2026-07-31
**Тип оцінки:** Пасивна (passive-only), без активного сканування чи спроб доступу до інфраструктури
**Джерела:** RDAP, DNS-over-HTTPS (Google), crt.sh, публічний веб-пошук

---

## 1. WHOIS / RDAP

| Параметр | Значення |
|---|---|
| Реєстратор | GoDaddy.com, LLC (IANA ID: 146) |
| Дата створення домену | 3 вересня 1999 |
| Дата закінчення реєстрації | 3 вересня 2027 |
| Останнє оновлення | 29 серпня 2025 |
| EPP-статуси | `clientDeleteProhibited`, `clientRenewProhibited`, `clientTransferProhibited`, `clientUpdateProhibited` |
| DNSSEC | **Увімкнено** (delegationSigned: true, DS-запис, алгоритм 13, key tag 2371) |
| Nameservers | leah.ns.cloudflare.com, trey.ns.cloudflare.com |

**Оцінка:** Домен зареєстрований давно (26+ років), не в зоні ризику "щойно зареєстрованого" домену. Registrar-lock статуси знижують ризик hijacking/несанкціонованого трансферу. DNSSEC увімкнено — позитивний сигнал зрілості security-практик.

---

## 2. DNS

| Тип запису | Значення |
|---|---|
| A | 104.18.13.112, 104.18.12.112 (Cloudflare anycast, TTL 300) |
| NS | leah.ns.cloudflare.com, trey.ns.cloudflare.com |
| MX | easygenerator-com.mail.protection.outlook.com (пріоритет 0) — пошта на Microsoft 365 |
| SPF (TXT) | `v=spf1 ip4:3.127.227.14 ip4:34.231.157.160 include:amazonses.com include:sendgrid.net include:_spf.salesforce.com include:spf.protection.outlook.com -all` |
| DMARC | `v=DMARC1; p=quarantine; sp=quarantine; pct=100; rua=mailto:security@easygenerator.com; ruf=mailto:security@easygenerator.com` |
| CAA | **Відсутній** — обмежень на видачу TLS-сертифікатів центрами сертифікації немає |
| Інші TXT | google-site-verification, atlassian-domain-verification, ahrefs-site-verification, MS=ms... (Microsoft), 1password-site-verification |

**Оцінка:**
- Інфраструктура захищена Cloudflare (proxy/CDN + DNS).
- SPF налаштований жорстко (`-all` = hard fail) — добра практика проти спуфінгу.
- DMARC присутній з `p=quarantine` та адресою для звітів (`security@easygenerator.com` — наявність окремої security-адреси є позитивним сигналом). Втім, політика "quarantine", а не "reject" — не максимально жорсткий захист від email-спуфінгу домену.
- Відсутність CAA-запису — незначна прогалина best practice (будь-який публічний CA технічно може видати сертифікат для домену).
- Email-інфраструктура інтегрована з багатьма SaaS (Salesforce, SendGrid, Amazon SES, Outlook) — типово для B2B SaaS-компанії, підвищує кількість третіх сторін у email-ланцюжку.

---

## 3. Certificate Transparency (crt.sh)

Знайдено 300+ записів сертифікатів. Основні емітенти: **Let's Encrypt**, **Google Trust Services**, **Amazon (ACM)**.

Виявлені піддомени (вказують на розширену поверхню атаки):
- `trust.easygenerator.com`, `sso-form.easygenerator.com` — автентифікація/SSO
- `analytics.easygenerator.com`, `track.easygenerator.com`, `apollo-track.easygenerator.com`, `api.segment.easygenerator.com`, `evs.segment.easygenerator.com`, `load.stape.easygenerator.com`, `stape.easygenerator.com` — трекінг/аналітика (Segment, GTM Server-side/Stape)
- `payt.easygenerator.com` — ймовірно платежі
- `viewdocs.easygenerator.com`, `easycompass.easygenerator.com`, `easyvideo-v2.easygenerator.com`, `eglabs.easygenerator.com` — продуктові фічі
- Внутрішні/тестові середовища: `uat`, `dev`, `staging`, `production`, `services` (згадуються у CN/SAN історичних сертифікатів)

**Оцінка:** Компанія активно ротує сертифікати (Let's Encrypt = коротка ротація, добра практика). Водночас наявність публічно випущених сертифікатів для non-production середовищ (uat/dev/staging) — типовий, але помітний сигнал розширеної поверхні атаки third-party risk оцінки: варто перевірити (поза межами OSINT), чи ці середовища доступні публічно і чи містять тестові дані.

---

## 4. HTTP-заголовки головної сторінки

**Не вдалося отримати.** Спроби пасивного одноразового GET-запиту до `https://easygenerator.com` та `https://www.easygenerator.com` (двічі, у межах ліміту повторів) завершились без відповіді з боку інструменту — ймовірно, спрацював бот-захист/WAF на рівні Cloudflare (очікувано для сайту за Cloudflare proxy). Спроба через сервіс аналізу заголовків (securityheaders.com) також не повернула результат.

**Позначено як тимчасово недоступне джерело.** Непрямо це радше нейтральний/позитивний сигнал (наявність активного anti-bot/WAF шару), ніж негативний, але формальної верифікації заголовків (HSTS, CSP, X-Frame-Options тощо) в рамках цієї оцінки провести не вдалося.

---

## 5. security.txt

**Не вдалося отримати** (`https://easygenerator.com/.well-known/security.txt` та варіант з `www.` — обидві спроби без відповіді, той самий ймовірний бот-захист). Наявність/відсутність файлу не підтверджена. Водночас непрямо підтверджено існування виділеної адреси `security@easygenerator.com` (через DMARC rua/ruf) — свідчить про наявність security-контакту в організації навіть якщо security.txt не публічний або недоступний для автоматизованого fetch.

---

## 6. Інциденти / CVE

Публічний пошук не виявив жодних:
- Публічно розкритих витоків даних (data breaches) щодо easygenerator.com;
- Присвоєних CVE, пов'язаних з продуктом Easygenerator;
- Новинних повідомлень про security-інциденти.

Знайдено офіційну сторінку "Security at Easygenerator", яка згадує регулярне проведення penetration-тестів зовнішніми security-фірмами та PCI-compliant обробку платіжних даних через SSL.

*Застереження:* відсутність знайдених інцидентів в публічному пошуку не є доказом їх повної відсутності — лише відсутністю публічного розкриття на момент оцінки.

---

## 7. Compliance-сигнали

| Стандарт | Статус | Джерело |
|---|---|---|
| ISO 27001 | Сертифіковано (з листопада 2022) | help.easygenerator.com |
| SOC 2 Type II | Сертифіковано (з липня 2024) | офіційний блог/help center |
| GDPR | Задекларована відповідність з 2018 | help.easygenerator.com |
| PCI (платежі) | Заявлено шифрування карткових даних через PCI-compliant мережу | help center |

Клієнтська база (заявлена): AstraZeneca, Kellogg's, Danone, Electrolux — великі enterprise-клієнти, що опосередковано підтверджує проходження ними власного vendor due diligence.

---

## 8. Risk-профіль: **LOW-MEDIUM**

**Позитивні фактори:**
- DNSSEC увімкнено, registrar-lock активний, домен довгостроково стабільний.
- Жорсткий SPF (`-all`), DMARC з моніторингом (rua/ruf на виділену security-адресу).
- Cloudflare WAF/CDN перед оригінальною інфраструктурою.
- ISO 27001 + SOC 2 Type II сертифікації, задекларований GDPR/PCI compliance.
- Немає публічно відомих витоків даних чи CVE.
- Регулярний pentest за заявою компанії.

**Фактори, що підвищують увагу (не критичні):**
- DMARC-політика `quarantine`, а не `reject`.
- Відсутній CAA-запис DNS.
- Широка та різноманітна карта піддоменів, включно зі слідами non-production середовищ (uat/dev/staging) у CT-логах — потенційно розширена поверхня атаки, потребує уточнення поза межами пасивного OSINT.
- Не вдалося незалежно верифікувати HTTP security-заголовки та наявність security.txt через технічні обмеження (бот-захист блокує автоматизований fetch).

Загалом профіль відповідає зрілій SaaS-компанії з формалізованою security-практикою; виявлені зауваження є типовими незначними прогалинами, а не ознаками системного нехтування безпекою.

---

## 9. Обмеження аналізу

1. **HTTP-заголовки головної сторінки** — не отримано (2 спроби, ймовірний anti-bot захист Cloudflare заблокував автоматизований запит інструменту).
2. **security.txt** — наявність/вміст не підтверджено (2 спроби на двох варіантах URL, без відповіді).
3. **Сервіс аналізу заголовків (securityheaders.com)** — недоступний під час оцінки.
4. Дані про піддомени базуються на історичних записах Certificate Transparency — деякі з них можуть бути вже неактивними/деактивованими, і зворотну перевірку доступності (resolve/HTTP-статус) в рамках пасивної оцінки навмисно не проведено, щоб не виходити за межі одноразового GET.
5. Відсутність публічних новин про інциденти не є гарантією їх повної відсутності — це відображає лише стан публічної інформації на 2026-07-31.
6. Оцінка не включає жодного активного сканування портів, вразливостей чи brute-force — відповідно до встановлених обмежень методології.
import aiohttp
import logging
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

logger = logging.getLogger("bountyhound.notifier")


class Notifier:
    def __init__(self, config):
        self.config = config.get("notifications", {})

    async def notify_new_program(self, program):
        scope_list = "\n".join(
            f"  [{s.get('type', '?').upper()}] {s.get('target', '?')}"
            for s in program.get("scope", [])[:10]
            if s.get("eligible", True)
        )

        subject = f"NEW BB: {program['name']} (${program.get('max_bounty', 0):,}) — {program['platform']}"
        text = f"""NEW BUG BOUNTY PROGRAM
{'='*50}

Program:    {program['name']}
Platform:   {program['platform']}
URL:        {program['url']}
Max Bounty: ${program.get('max_bounty', 0):,}

SCOPE:
{scope_list or '  (pending)'}

AUTO-SCAN TRIGGERED
"""

        telegram_msg = (
            f"<b>NEW BB: {program['name']}</b>\n"
            f"<b>Platform:</b> {program['platform']}\n"
            f"<b>Max Bounty:</b> ${program.get('max_bounty', 0):,}\n"
            f"<a href=\"{program['url']}\">View Program</a>"
        )

        await self._send_all(subject, text, telegram_msg)

    async def notify_findings(self, program, findings, report_path=None):
        counts = {}
        for f in findings:
            s = f.get("severity", "info")
            counts[s] = counts.get(s, 0) + 1

        severity_line = " | ".join(f"{s.upper()}: {c}" for s, c in sorted(counts.items()))
        subject = f"FINDINGS: {len(findings)} — {program['name']} [{severity_line}]"

        findings_text = "\n".join(
            f"  [{f.get('severity', '?').upper()}] {f.get('name', '?')}\n    URL: {f.get('url', '?')}"
            for f in findings[:15]
        )

        text = f"""VULNERABILITY FINDINGS
{'='*50}

Program:  {program['name']}
Findings: {len(findings)}
{severity_line}

{'='*50}
{findings_text}

Review -> Verify -> Submit ASAP
"""

        telegram_msg = (
            f"<b>FINDINGS: {len(findings)} — {program['name']}</b>\n"
            f"{severity_line}\n\n"
            + "\n".join(f"  [{f.get('severity', '?').upper()}] {f.get('name', '?')}" for f in findings[:5])
        )

        await self._send_all(subject, text, telegram_msg)

    async def _send_all(self, subject, text, telegram_msg):
        if self.config.get("email", {}).get("enabled"):
            self._send_email(subject, text)
        if self.config.get("telegram", {}).get("enabled"):
            await self._send_telegram(telegram_msg)
        if self.config.get("discord", {}).get("enabled"):
            await self._send_discord(subject, text)

    def _send_email(self, subject, body):
        ec = self.config["email"]
        try:
            msg = MIMEMultipart()
            msg["From"] = ec["smtp_user"]
            msg["To"] = ec["to"]
            msg["Subject"] = subject
            msg.attach(MIMEText(body, "plain"))

            with smtplib.SMTP(ec["smtp_host"], int(ec["smtp_port"])) as server:
                server.starttls()
                server.login(ec["smtp_user"], ec["smtp_pass"])
                server.send_message(msg)
            logger.info(f"[Email] Sent: {subject}")
        except Exception as e:
            logger.error(f"[Email] Error: {e}")

    async def _send_telegram(self, message):
        tc = self.config["telegram"]
        try:
            async with aiohttp.ClientSession() as session:
                await session.post(
                    f"https://api.telegram.org/bot{tc['bot_token']}/sendMessage",
                    json={
                        "chat_id": tc["chat_id"],
                        "text": message[:4096],
                        "parse_mode": "HTML",
                        "disable_web_page_preview": True,
                    },
                    timeout=aiohttp.ClientTimeout(total=10),
                )
            logger.info("[Telegram] Sent")
        except Exception as e:
            logger.error(f"[Telegram] Error: {e}")

    async def _send_discord(self, title, body):
        dc = self.config["discord"]
        try:
            async with aiohttp.ClientSession() as session:
                await session.post(
                    dc["webhook_url"],
                    json={
                        "username": "BountyHound",
                        "embeds": [{
                            "title": title,
                            "description": f"```\n{body[:2000]}\n```",
                            "color": 0x7FFF00,
                        }],
                    },
                    timeout=aiohttp.ClientTimeout(total=10),
                )
            logger.info("[Discord] Sent")
        except Exception as e:
            logger.error(f"[Discord] Error: {e}")

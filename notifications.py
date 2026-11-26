from __future__ import annotations

import os
import smtplib
from email.message import EmailMessage


def send_email_notification(subject: str, body: str) -> bool:
    if os.environ.get("NETGUARD_ENABLE_EMAIL") != "1":
        return False
    host = os.environ.get("NETGUARD_SMTP_HOST", "").strip()
    recipient = os.environ.get("NETGUARD_NOTIFICATION_EMAIL", "").strip()
    sender = os.environ.get("NETGUARD_SMTP_FROM", "").strip()
    if not host or not recipient or not sender:
        return False
    message = EmailMessage()
    message["Subject"], message["From"], message["To"] = subject[:200], sender, recipient
    message.set_content(body[:10000])
    try:
        with smtplib.SMTP(host, int(os.environ.get("NETGUARD_SMTP_PORT", "587")), timeout=10) as smtp:
            smtp.starttls()
            username = os.environ.get("NETGUARD_SMTP_USERNAME", "")
            password = os.environ.get("NETGUARD_SMTP_PASSWORD", "")
            if username:
                smtp.login(username, password)
            smtp.send_message(message)
        return True
    except (OSError, smtplib.SMTPException, ValueError):
        return False

import os
import re
import smtplib
import ssl
from datetime import date
from email.message import EmailMessage


class EmailSender:
    def __init__(self, config):
        self.config = config

    def send(self, recipient, summary, images):
        if not re.fullmatch(r"[^\s@,;<>]+@[^\s@,;<>]+\.[^\s@,;<>]+", recipient):
            raise ValueError("Enter a valid recipient email address.")
        user, password = os.getenv("SMTP_USERNAME"), os.getenv("SMTP_PASSWORD")
        if not user or not password:
            raise ValueError("Set SMTP_USERNAME and SMTP_PASSWORD.")
        msg = EmailMessage()
        msg["From"], msg["To"] = user, recipient
        msg["Subject"] = f"Linux audit report — {date.today()}"
        msg.set_content(summary)
        for image in images:
            msg.add_attachment(image.read_bytes(), maintype="image", subtype="png", filename=image.name)
        try:
            with smtplib.SMTP(self.config.host, self.config.port, timeout=self.config.timeout) as smtp:
                smtp.starttls(context=ssl.create_default_context())
                smtp.login(user, password)
                smtp.send_message(msg)
        except smtplib.SMTPAuthenticationError:
            raise ValueError("SMTP authentication failed. Check the app password.") from None
        except smtplib.SMTPRecipientsRefused:
            raise ValueError("SMTP server rejected the recipient.") from None
        except (OSError, smtplib.SMTPException):
            raise ValueError("SMTP connection, TLS or delivery failed.") from None

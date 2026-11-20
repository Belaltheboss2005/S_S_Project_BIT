"""Outgoing email through Gmail (or any SMTP server). Owner: Member 1.

Production / real use: put these in `.env` (see .env.example and the README "Email setup"):
    SMTP_HOST=smtp.gmail.com   SMTP_PORT=587   SMTP_SECURITY=starttls
    SMTP_USER=<the gmail address>   SMTP_PASSWORD=<16-character Google App Password>

Rules this module enforces:
  * the connection is encrypted (STARTTLS or SSL) BEFORE the password is sent, and the server
    certificate is verified;
  * the password is never logged or put in an error message;
  * a failure raises MailError instead of crashing the request, so callers can tell the user;
  * with no SMTP_HOST, mail is printed to the server console (development only);
  * under tests, messages are collected in app.extensions["outbox"].

Check your setup in 30 seconds with:   flask --app app send-test-mail you@example.com
"""
import smtplib
import ssl
import sys
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid

import click
from flask import current_app
from flask.cli import with_appcontext

LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")
SECURITY_MODES = ("starttls", "ssl", "none")


LOGIN_HINT = ("For Gmail: use a 16-character App Password (not your normal password) and make sure "
              "2-Step Verification is turned on for that Google account.")


class MailError(Exception):
    """The email could not be delivered. The message never contains secrets."""


def send_mail(to, subject, body):
    cfg = current_app.config

    if cfg.get("TESTING"):
        if cfg.get("MAIL_FAIL"):
            raise MailError("simulated mail failure")
        current_app.extensions.setdefault("outbox", []).append(
            {"to": to, "subject": subject, "body": body})
        return

    host = cfg["SMTP_HOST"]
    if not host:
        current_app.logger.warning(
            "\n[DEV MAIL - SMTP_HOST not set, so nothing is really sent]\nTo: %s\nSubject: %s\n\n%s\n",
            to, subject, body)
        return

    user = cfg["SMTP_USER"]
    password = cfg["SMTP_PASSWORD"].replace(" ", "")  # Google shows App Passwords in 4 groups
    security, port = cfg["SMTP_SECURITY"], cfg["SMTP_PORT"]
    if security not in SECURITY_MODES:
        raise MailError("SMTP_SECURITY must be one of: starttls, ssl, none")
    if user and not password:
        raise MailError("SMTP_USER is set but SMTP_PASSWORD is empty")
    if security == "none" and user and host not in LOCAL_HOSTS:
        raise MailError("refusing to send a password over an unencrypted connection")

    sender = user or "no-reply@localhost"
    msg = EmailMessage()
    msg["From"] = formataddr((cfg["MAIL_FROM_NAME"], sender))  # Gmail only allows its own address here
    msg["To"] = to
    msg["Subject"] = subject
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=sender.rsplit("@", 1)[-1])
    msg.set_content(body)

    context = ssl.create_default_context()  # verifies the certificate and hostname
    try:
        if security == "ssl":
            smtp = smtplib.SMTP_SSL(host, port, timeout=15, context=context)
        else:
            smtp = smtplib.SMTP(host, port, timeout=15)
        with smtp:
            smtp.ehlo()
            if security == "starttls":
                smtp.starttls(context=context)  # encrypt first ...
                smtp.ehlo()
            if user:
                try:
                    smtp.login(user, password)  # ... only then send the password
                except smtplib.SMTPAuthenticationError as exc:
                    raise MailError(f"the mail server rejected the login (code {exc.smtp_code}). {LOGIN_HINT}") from None
                except smtplib.SMTPServerDisconnected:
                    # Some servers just hang up on bad credentials.
                    raise MailError(f"the mail server closed the connection during login. {LOGIN_HINT}") from None
            smtp.send_message(msg)
    except smtplib.SMTPRecipientsRefused:
        raise MailError("the mail server refused the recipient address") from None
    except (smtplib.SMTPException, OSError) as exc:
        raise MailError(f"could not send through {host}:{port} ({type(exc).__name__})") from None


@click.command("send-test-mail")
@click.argument("to")
@with_appcontext
def send_test_mail_command(to):
    """Send one test email using the settings in .env, and explain any failure."""
    cfg = current_app.config
    if not cfg["SMTP_HOST"]:
        click.echo("SMTP_HOST is not set, so emails would only be printed to the console.\n"
                   "Copy .env.example to .env and fill it in first.")
        sys.exit(1)
    click.echo(f"Sending a test email to {to} via {cfg['SMTP_HOST']}:{cfg['SMTP_PORT']} "
               f"({cfg['SMTP_SECURITY']}) as {cfg['SMTP_USER'] or '(no login)'} ...")
    try:
        send_mail(to, "SecureShop test email",
                  "If you can read this, SecureShop can send email. Verification codes will work.\n")
    except MailError as exc:
        click.echo(f"FAILED: {exc}")
        sys.exit(1)
    click.echo("OK: the mail server accepted the message. Check the inbox (and the spam folder).")


def init_app(app):
    app.cli.add_command(send_test_mail_command)

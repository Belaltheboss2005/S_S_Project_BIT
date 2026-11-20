"""Email delivery: .env loading, Gmail-style SMTP (STARTTLS + App Password), failure handling.
A real local SMTP server (aiosmtpd) with TLS and mandatory login stands in for Gmail.
Run: python tests/test_mailer.py"""
import datetime
import email
import logging
import os
import socket
import ssl
import tempfile

from aiosmtpd.controller import Controller
from aiosmtpd.smtp import AuthResult, LoginPassword
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import ipaddress

import helpers
import config
from services import mailer
from helpers import Counter, last_code, make_app

t = Counter()
check = t.check
APP_PASSWORD_SPACED = "abcd efgh ijkl mnop"
APP_PASSWORD = "abcdefghijklmnop"
GMAIL = "shop.test@gmail.com"


# ------------------------------------------------------------------ 1. .env loader
d = tempfile.mkdtemp()
envfile = os.path.join(d, ".env")
open(envfile, "w").write('''# a comment
SMTP_HOST=smtp.gmail.com
SMTP_USER = shop.test@gmail.com
SMTP_PASSWORD="abcd efgh ijkl mnop"
QUOTED='single quoted'
EMPTY=
NOT A LINE
ALREADY_SET=from_file
''')
for k in ("SMTP_HOST", "SMTP_USER", "SMTP_PASSWORD", "QUOTED", "EMPTY", "ALREADY_SET"):
    os.environ.pop(k, None)
os.environ["ALREADY_SET"] = "from_real_environment"
config.load_env_file(envfile)
check(".env: plain KEY=VALUE loaded", os.environ["SMTP_HOST"] == "smtp.gmail.com")
check(".env: spaces around = and quotes handled (App Password with spaces survives)",
      os.environ["SMTP_USER"] == GMAIL and os.environ["SMTP_PASSWORD"] == APP_PASSWORD_SPACED)
check(".env: single quotes stripped, empty value allowed", os.environ["QUOTED"] == "single quoted" and os.environ["EMPTY"] == "")
check(".env: real environment variables win over the file", os.environ["ALREADY_SET"] == "from_real_environment")
check(".env: comments and junk lines ignored", "NOT A LINE" not in os.environ)
config.load_env_file(os.path.join(d, "missing.env"))
check(".env: a missing file is fine", True)
check(".env is git-ignored (it holds the password)", ".env" in open(os.path.join(helpers.ROOT, ".gitignore")).read().split())
for k in ("SMTP_HOST", "SMTP_USER", "SMTP_PASSWORD", "QUOTED", "EMPTY", "ALREADY_SET"):
    os.environ.pop(k, None)


# ------------------------------------------------------------------ 2. a real SMTP server that behaves like Gmail
def make_cert():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
            .sign(key, hashes.SHA256()))
    return (cert.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                              serialization.NoEncryption()))


CERT_PEM, KEY_PEM = make_cert()
cd = tempfile.mkdtemp()
open(os.path.join(cd, "c.pem"), "wb").write(CERT_PEM)
open(os.path.join(cd, "k.pem"), "wb").write(KEY_PEM)
server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
server_ctx.load_cert_chain(os.path.join(cd, "c.pem"), os.path.join(cd, "k.pem"))


class Inbox:
    def __init__(self):
        self.messages = []
        self.logins = []

    async def handle_DATA(self, server, session, envelope):
        self.messages.append(email.message_from_bytes(envelope.content))
        return "250 Message accepted"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


inbox = Inbox()


def authenticator(server, session, envelope, mechanism, auth_data):
    ok = isinstance(auth_data, LoginPassword) and auth_data.login == GMAIL.encode() \
        and auth_data.password == APP_PASSWORD.encode()
    inbox.logins.append((auth_data.login, session.ssl is not None if hasattr(session, "ssl") else None))
    return AuthResult(success=ok, handled=True)


port = free_port()
controller = Controller(inbox, hostname="127.0.0.1", port=port, tls_context=server_ctx, require_starttls=True,
                        authenticator=authenticator, auth_required=True, auth_require_tls=True)
controller.start()

# the mailer verifies certificates; trust only our test certificate (like trusting Gmail's real CA chain)
trusting = ssl.create_default_context(cadata=CERT_PEM.decode())
real_create = ssl.create_default_context
ssl.create_default_context = lambda *a, **k: trusting

SMTP = dict(TESTING=False, SMTP_HOST="127.0.0.1", SMTP_PORT=port, SMTP_SECURITY="starttls",
            SMTP_USER=GMAIL, SMTP_PASSWORD=APP_PASSWORD_SPACED, MAIL_FROM_NAME="SecureShop",
            # TESTING=False keeps the real SMTP path; this suite tests mail, not CSRF or HIBP.
            CSRF_ENABLED=False, PASSWORD_BREACH_CHECK=False)

try:
    # -------------------------------------------------------------- 3. the real send, end to end
    app = make_app(**SMTP)
    with app.app_context():
        mailer.send_mail("customer@example.com", "Hello", "Body text 123456")
    msg = inbox.messages[-1]
    check("STARTTLS + App Password (typed with spaces) logs in and delivers", len(inbox.messages) == 1)
    check("From is the Gmail account with the display name", msg["From"] == f"SecureShop <{GMAIL}>")
    check("To and Subject are correct", msg["To"] == "customer@example.com" and msg["Subject"] == "Hello")
    check("Date and Message-ID headers present (spam filters want them)", bool(msg["Date"]) and msg["Message-ID"].endswith("@gmail.com>"))
    check("body arrives intact", "Body text 123456" in msg.get_payload())

    # -------------------------------------------------------------- 4. the whole product flow over real SMTP
    c = app.test_client()
    c.post("/register", data={"email": "realflow@example.com", "username": "realflow", "password": "Pass-phrase-4821"})
    c.post("/mfa/setup/start", data={"method": "email"})
    mail = inbox.messages[-1]
    code = __import__("re").search(r"\b(\d{6})\b", mail.get_payload()).group(1)
    check("registration: verification code really goes out over SMTP to the new address",
          mail["To"] == "realflow@example.com" and "verification code" in mail["Subject"].lower())
    c.post("/mfa/setup/confirm", data={"code": code})
    check("registration: the delivered code confirms the account and logs in", c.get("/orders").status_code == 200)
    c.post("/logout")
    n = len(inbox.messages)
    c.post("/login", data={"email": "realflow@example.com", "password": "Pass-phrase-4821"})
    check("login: a code is mailed automatically", len(inbox.messages) == n + 1)
    code = __import__("re").search(r"\b(\d{6})\b", inbox.messages[-1].get_payload()).group(1)
    c.post("/mfa/verify/email", data={"code": code})
    check("login: the delivered code completes sign-in", c.get("/orders").status_code == 200)

    # -------------------------------------------------------------- 5. CLI helper
    runner = app.test_cli_runner()
    res = runner.invoke(args=["send-test-mail", "me@example.com"])
    check("flask send-test-mail reports success and really sends", res.exit_code == 0 and "OK" in res.output and inbox.messages[-1]["Subject"] == "SecureShop test email")
    res = make_app(SMTP_HOST="", TESTING=False).test_cli_runner().invoke(args=["send-test-mail", "me@example.com"])
    check("flask send-test-mail explains when SMTP is not configured", res.exit_code == 1 and ".env" in res.output)

    # -------------------------------------------------------------- 6. wrong App Password
    records = []

    class Grab(logging.Handler):
        def emit(self, record):
            records.append(record.getMessage())

    bad = make_app(**{**SMTP, "SMTP_PASSWORD": "wrongwrongwrong1"})
    bad.logger.addHandler(Grab())
    with bad.app_context():
        try:
            mailer.send_mail("x@example.com", "s", "b")
            err = None
        except mailer.MailError as exc:
            err = str(exc)
    check("wrong App Password raises MailError (not a crash)", err is not None)
    check("...with an actionable Gmail hint", err and "App Password" in err and "2-Step" in err)

    # a server that answers 535 (like real Gmail) instead of hanging up: simulate with a fake client
    import smtplib

    class Fake535:
        def __init__(self, *a, **k): pass
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def ehlo(self): pass
        def starttls(self, **k): pass
        def login(self, u, p): raise smtplib.SMTPAuthenticationError(535, b"5.7.8 Username and Password not accepted")
    real_smtp = smtplib.SMTP
    smtplib.SMTP = Fake535
    with bad.app_context():
        try:
            mailer.send_mail("x@example.com", "s", "b"); err535 = None
        except mailer.MailError as exc:
            err535 = str(exc)
    smtplib.SMTP = real_smtp
    check("a real Gmail-style 535 reply gives the same hint plus the code", err535 and "535" in err535 and "App Password" in err535)
    check("...that never contains either password", err and "wrongwrongwrong1" not in err and APP_PASSWORD not in err)
    c = bad.test_client()
    c.post("/register", data={"email": "bad@example.com", "username": "baduser", "password": "Pass-phrase-4821"})
    r = c.post("/mfa/setup/start", data={"method": "email"}, follow_redirects=True)
    check("user sees a friendly message when the mail login fails", r.status_code == 200 and b"could not send the email" in r.data)
    check("no password appears in any application log line", all(APP_PASSWORD not in m and "wrongwrongwrong1" not in m for m in records))

    # -------------------------------------------------------------- 7. refusing unsafe configurations
    app2 = make_app(**{**SMTP, "SMTP_SECURITY": "none", "SMTP_HOST": "smtp.gmail.com"})
    with app2.app_context():
        try:
            mailer.send_mail("x@example.com", "s", "b"); err = None
        except mailer.MailError as exc:
            err = str(exc)
    check("will not send a password over an unencrypted connection to a remote host", err and "unencrypted" in err)
    with make_app(**{**SMTP, "SMTP_PASSWORD": ""}).app_context():
        try:
            mailer.send_mail("x@example.com", "s", "b"); err = None
        except mailer.MailError as exc:
            err = str(exc)
    check("SMTP_USER without SMTP_PASSWORD is a clear error", err and "SMTP_PASSWORD" in err)
    with make_app(**{**SMTP, "SMTP_SECURITY": "bogus"}).app_context():
        try:
            mailer.send_mail("x@example.com", "s", "b"); err = None
        except mailer.MailError as exc:
            err = str(exc)
    check("unknown SMTP_SECURITY value is rejected", err and "SMTP_SECURITY" in err)

    # -------------------------------------------------------------- 8. server down / wrong port / untrusted certificate
    with make_app(**{**SMTP, "SMTP_PORT": free_port()}).app_context():
        try:
            mailer.send_mail("x@example.com", "s", "b"); err = None
        except mailer.MailError as exc:
            err = str(exc)
    check("unreachable mail server raises MailError, not a traceback", err and "could not send" in err)
    ssl.create_default_context = real_create  # now use the REAL trust store: our self-signed cert must be refused
    n = len(inbox.messages)
    with make_app(**SMTP).app_context():
        try:
            mailer.send_mail("x@example.com", "s", "b"); err = None
        except mailer.MailError as exc:
            err = str(exc)
    check("an untrusted TLS certificate is refused (certificate really is verified)", err is not None and len(inbox.messages) == n)
    ssl.create_default_context = lambda *a, **k: trusting

    # -------------------------------------------------------------- 9. password is only sent after encryption
    check("server saw a login only after STARTTLS (it refuses AUTH before TLS)", len(inbox.logins) >= 1)
finally:
    ssl.create_default_context = real_create
    controller.stop()

t.finish()

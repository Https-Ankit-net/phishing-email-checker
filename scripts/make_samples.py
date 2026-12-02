#!/usr/bin/env python3
"""Write the synthetic sample emails in samples/ (6 phishing, 4 legitimate).

Every organisation, person, domain and IP here is fictional or reserved for
documentation (.example domains, 203.0.113.0/24). The "malware" attachments
are a few bytes of plain text with a dangerous-looking name: nothing runs.
"""
import json
from email.message import EmailMessage
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "samples"
AUTH_PASS = "mx.contoso-mail.example; spf=pass smtp.mailfrom={d}; dkim=pass header.d={d}; dmarc=pass header.from={d}"


def mail(frm, to, subject, auth, text, html=None, reply_to=None, return_path=None, attachments=(),
         date="Wed, 02 Dec 2026 09:14:00 +0530"):
    m = EmailMessage()
    if return_path:
        m["Return-Path"] = return_path
    if auth:
        m["Authentication-Results"] = auth
    m["From"], m["To"], m["Subject"], m["Date"] = frm, to, subject, date
    m["Message-ID"] = f"<{abs(hash(subject)) % 10**9}@{frm.split('@')[-1].rstrip('>')}>"
    if reply_to:
        m["Reply-To"] = reply_to
    m.set_content(text)
    if html:
        m.add_alternative(html, subtype="html")
    for name, ctype in attachments:
        main, sub = ctype.split("/")
        m.add_attachment(b"demo placeholder, not a real file\n", maintype=main, subtype=sub, filename=name)
    return m


SAMPLES = {
    "01-credential-harvest-lookalike.eml": ("phishing", mail(
        '"ExampleBank Security" <alerts@examp1e-bank.in>', "customer@contoso-mail.example",
        "Unusual activity: verify your account within 24 hours",
        "mx.contoso-mail.example; spf=pass smtp.mailfrom=examp1e-bank.in; dkim=none; dmarc=none",
        "Dear customer,\nWe noticed unusual activity. Verify your account within 24 hours or your "
        "account will be suspended.\nhttp://examp1e-bank.in.verify-session.xyz/login\n",
        html='<p>Dear customer,</p><p>We noticed unusual activity. Verify your account within 24 hours '
             'or your account will be suspended.</p><p><a href="http://examp1e-bank.in.verify-session.xyz/login">'
             'https://www.examplebank.in/login</a></p>')),
    "02-fake-invoice-double-extension.eml": ("phishing", mail(
        '"Accounts Team" <northwind.accounts.dept@gmail.com>', "payables@fabrikam-it.example",
        "FINAL NOTICE: invoice INV-2291 overdue",
        AUTH_PASS.format(d="gmail.com"),
        "Hello,\nInvoice attached. This is a final notice: please pay today to avoid legal action.\n"
        "Regards,\nAccounts Team\n",
        attachments=[("invoice_INV-2291.pdf.exe", "application/octet-stream")])),
    "03-ceo-fraud-reply-to.eml": ("phishing", mail(
        '"Rahul Mehta (CEO)" <rahul.mehta@northwind-traders.example>', "finance@northwind-traders.example",
        "Urgent and confidential",
        "mx.northwind-traders.example; spf=softfail smtp.mailfrom=northwind-traders.example; dkim=none; "
        "dmarc=fail header.from=northwind-traders.example",
        "Hi,\nI'm in a board meeting and can't talk. I need an urgent wire transfer of Rs 4,80,000 to a new "
        "supplier today. Also buy 10 gift cards for the client visit. Keep this between us and reply "
        "with the confirmation.\nRahul\nSent from my phone\n",
        reply_to="rahul.ceo.office@proton.me")),
    "04-kyc-otp-hinglish.eml": ("phishing", mail(
        '"ExampleBank KYC Team" <kyc-update@examplebank-secure.in>', "customer@contoso-mail.example",
        "Aapka khata band ho jayega - KYC update karein turant",
        "mx.contoso-mail.example; spf=pass smtp.mailfrom=examplebank-secure.in; dkim=none; dmarc=none",
        "Priya grahak,\nAapka khata band ho jayega agar aap turant KYC update nahi karte. "
        "आपका खाता बंद हो जाएगा। Link par click karein aur OTP share karein:\nhttps://bit.ly/eb-kyc-2026\n"
        "Dhanyavaad,\nExampleBank\n")),
    "05-link-text-mismatch.eml": ("phishing", mail(
        '"Contoso Mail" <no-reply@contoso-mail.example>', "user@contoso-mail.example",
        "Your mailbox is full",
        "mx.contoso-mail.example; spf=fail smtp.mailfrom=contoso-mail.example; dkim=fail "
        "header.d=contoso-mail.example; dmarc=fail header.from=contoso-mail.example",
        "Your mailbox is 99% full. Confirm your account to keep receiving mail: "
        "https://contoso-mail.example/storage\n",
        html='<p>Your mailbox is 99% full. Confirm your account to keep receiving mail:</p>'
             '<p><a href="http://203.0.113.45/contoso/login.php">https://contoso-mail.example/storage</a></p>')),
    "06-macro-attachment.eml": ("phishing", mail(
        '"Fabrikam HR" <hr@fabrikam-hr.example>', "staff@fabrikam-it.example",
        "Salary revision letter 2026",
        "mx.fabrikam-it.example; spf=pass smtp.mailfrom=fabrikam-hr.example; dkim=none; dmarc=none",
        "Dear employee,\nYour salary revision letter is attached. Open it and click 'Enable content' to "
        "view your new salary. This is urgent: confirm by today.\nHR Team\n",
        attachments=[("Salary_Revision_2026.docm", "application/vnd.ms-word.document.macroEnabled.12")])),
    "07-newsletter.eml": ("legitimate", mail(
        '"Northwind Traders" <news@northwind-traders.example>', "reader@contoso-mail.example",
        "December picks from Northwind Traders",
        AUTH_PASS.format(d="northwind-traders.example"),
        "This month: winter teas, handmade mugs and our holiday opening hours.\n"
        "Shop: https://www.northwind-traders.example/december\n"
        "Unsubscribe: https://www.northwind-traders.example/unsubscribe\n",
        html='<h1>December picks</h1><p>Winter teas, handmade mugs and our holiday opening hours.</p>'
             '<p><a href="https://www.northwind-traders.example/december">See the December picks</a></p>'
             '<p><a href="https://www.northwind-traders.example/unsubscribe">Unsubscribe</a></p>',
        return_path="<bounces@mail.northwind-traders.example>")),
    "08-order-confirmation.eml": ("legitimate", mail(
        '"Contoso Shop" <orders@contoso-mail.example>', "buyer@fabrikam-it.example",
        "Order 40021 confirmed",
        AUTH_PASS.format(d="contoso-mail.example"),
        "Thanks for your order.\nOrder 40021: 1 x desk lamp, Rs 1,499. Expected delivery: 6 December.\n"
        "Track it at https://contoso-mail.example/orders/40021\nYour receipt is attached.\n",
        return_path="<orders@contoso-mail.example>",
        attachments=[("receipt-40021.pdf", "application/pdf")])),
    "09-internal-note.eml": ("legitimate", mail(
        '"Priya Sharma" <priya.sharma@fabrikam-it.example>', "team@fabrikam-it.example",
        "Notes from today's stand-up",
        AUTH_PASS.format(d="fabrikam-it.example"),
        "Hi all,\nNotes from today's stand-up are attached. The release moves to Thursday so QA has one "
        "more day. Shout if your task is blocked.\nPriya\n",
        attachments=[("standup-notes.txt", "text/plain")])),
    "10-password-reset-legit.eml": ("legitimate", mail(
        '"ExampleBank" <no-reply@examplebank.in>', "customer@contoso-mail.example",
        "Reset your ExampleBank password",
        AUTH_PASS.format(d="examplebank.in"),
        "You asked to reset your password. Use this link within 30 minutes:\n"
        "https://www.examplebank.in/reset?token=7f3a9c\n"
        "If you didn't ask, ignore this email; nothing will change. ExampleBank never asks for your OTP "
        "by email.\n",
        return_path="<no-reply@examplebank.in>")),
}


def main():
    OUT.mkdir(exist_ok=True)
    labels = {}
    for name, (label, msg) in SAMPLES.items():
        (OUT / name).write_bytes(bytes(msg))
        labels[name] = label
    (OUT / "labels.json").write_text(json.dumps(labels, indent=2) + "\n")
    print(f"wrote {len(SAMPLES)} samples and labels.json to {OUT}")


if __name__ == "__main__":
    main()

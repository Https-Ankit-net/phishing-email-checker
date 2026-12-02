"""Attachment rules: files that can run code."""
import re

from ..score import Finding

DANGEROUS = {".exe", ".scr", ".js", ".jse", ".vbs", ".vbe", ".bat", ".cmd", ".com", ".pif", ".ps1",
             ".msi", ".hta", ".jar", ".iso", ".img", ".lnk", ".wsf", ".cpl"}
MACRO = {".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".xlam"}
ARCHIVES = {".zip", ".rar", ".7z"}
DOCUMENT_LOOK = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".txt"}
PASSWORD_HINT = re.compile(r"(password|passcode|pwd|पासवर्ड)\s*(is|:|-|=)?\s*\S+", re.IGNORECASE)


def ext(name):
    return "." + name.lower().rsplit(".", 1)[-1] if "." in name else ""


def check(email):
    found = []
    for att in email.attachments:
        name = att.filename
        e = ext(name)
        parts = name.lower().split(".")
        if len(parts) >= 3 and "." + parts[-2] in DOCUMENT_LOOK and e in DANGEROUS:
            found.append(Finding("double-extension", "attachments", 40, "Double extension",
                                 f"'{name}' looks like a {parts[-2].upper()} but is really a {e} program. "
                                 "Windows hides known extensions, so people see only the first part.", name))
        elif e in DANGEROUS:
            found.append(Finding("dangerous-attachment", "attachments", 40, f"Dangerous attachment type ({e})",
                                 "This file type can run code on your computer the moment it's opened.", name))
        if e in MACRO:
            found.append(Finding("macro-attachment", "attachments", 30, "Macro-enabled Office file",
                                 "Macros are small programs inside documents; 'Enable content' lets them install malware.",
                                 name))
        if e in ARCHIVES and PASSWORD_HINT.search(email.text):
            found.append(Finding("password-archive", "attachments", 25, "Password-protected archive",
                                 "Sending the password in the same email adds no security. It's done so virus "
                                 "scanners can't look inside.", f"{name} + '{PASSWORD_HINT.search(email.text).group(0)}'"))
    return found

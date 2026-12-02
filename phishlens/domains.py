"""Domain tricks: lookalikes (typosquatting), digits for letters, extra words,
and punycode homographs (Cyrillic "а" that looks like Latin "a")."""
from pathlib import Path

DATA = Path(__file__).parent / "data"
TWO_PART_SUFFIXES = {"co.in", "org.in", "net.in", "gov.in", "ac.in", "firm.in", "gen.in", "ind.in",
                     "co.uk", "org.uk", "ac.uk", "com.au", "co.jp", "com.br"}
# Letters from other alphabets that look like Latin ones (Cyrillic а, е, о, р, с ...)
CONFUSABLES = str.maketrans({"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
                             "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "ӏ": "l", "ɡ": "g"})
DIGIT_SWAPS = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b"})


def load_list(name):
    lines = (DATA / name).read_text(encoding="utf-8").splitlines()
    return [ln.strip().lower() for ln in lines if ln.strip() and not ln.startswith("#")]


def registered_domain(host):
    """mail.examplebank.co.in -> examplebank.co.in (the part someone actually registered)."""
    host = host.lower().strip(".").split(":")[0]
    labels = host.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in TWO_PART_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def name_and_suffix(domain):
    reg = registered_domain(domain)
    name, _, suffix = reg.partition(".")
    return name, suffix


def edit_distance(a, b):
    """Levenshtein distance: how many single-letter edits turn a into b."""
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def squash(name):
    """Drop hyphens and swap look-alike digits: 'examp1e-bank' -> 'examplebank'."""
    return name.replace("-", "").translate(DIGIT_SWAPS)


def lookalike(domain, protected):
    """If `domain` imitates one of the `protected` domains, return (protected, how). Else None."""
    domain = domain.lower()
    if not domain:
        return None
    reg = registered_domain(domain)
    if reg in protected:
        return None  # the real thing (or one of its subdomains)
    name, _ = name_and_suffix(domain)
    if "xn--" in domain:
        # Decode the punycode and fold look-alike letters back to Latin to see what it imitates.
        try:
            shown = name.encode().decode("idna").translate(CONFUSABLES)
        except UnicodeError:
            shown = name
        target = next((r for r in protected if squash(name_and_suffix(r)[0]) == squash(shown)), "")
        return target, ("punycode (xn--) domain: it can show letters from other alphabets that look "
                        "identical to the real ones (a homograph attack)")
    for real in protected:
        real_name, _ = name_and_suffix(real)
        if squash(name) == squash(real_name):
            return real, "same name with digits or hyphens swapped in"
        if len(real_name) >= 5 and edit_distance(squash(name), squash(real_name)) <= 2:
            return real, "one or two letters changed, swapped or doubled (typosquatting)"
        if len(real_name) >= 5 and squash(real_name) in squash(name):
            return real, "the real name with extra words added (combosquatting)"
    return None

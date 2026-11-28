# WSTG-ATHN-04: Testing for Insufficient Authentication Mechanisms

Insufficient authentication occurs when an application allows access
to sensitive functionality without properly verifying identity, or
allows authentication to be bypassed through predictable tokens,
missing rate limiting, or weak session handling.

Common indicators: no account lockout after repeated failed attempts,
predictable "remember me" tokens, password reset flows that leak
whether an account exists, and login endpoints with no rate limiting
that permit automated credential stuffing.

CWE mapping: CWE-307 (Improper Restriction of Excessive Authentication
Attempts), CWE-640 (Weak Password Recovery Mechanism).

Typical severity: Medium to High, depending on what the authenticated
area protects and whether MFA is also absent.

---

# CWE-79: Improper Neutralization of Input During Web Page Generation
(Cross-site Scripting)

Occurs when user-controllable input is included in a web page without
proper validation or escaping, allowing an attacker to inject client-
side script that executes in another user's browser session.

Reflected XSS: the payload is part of the request and immediately
reflected in the response, with no persistence.
Stored XSS: the payload is saved server-side and served to other
users later, generally higher severity since it doesn't require
tricking a victim into clicking a crafted link.

Typical severity: Medium (reflected) to High (stored, especially in
an authenticated context where it can be used for session hijacking).

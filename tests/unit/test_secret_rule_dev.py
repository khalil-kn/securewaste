"""Development set for the secret rule (SCRUM-40, defect D5). Fictional values only.

Written separately from tests/fixtures/holdout_s5 and used to tune SecretRule. The holdout must never be used for
tuning; it is only re-measured afterwards (docs/ml-evaluation-s5.md).
"""

import pytest

from securewaste.core.detection.rules.label import ConfidentialityLabelRule
from securewaste.core.detection.rules.secret import SecretRule
from securewaste.core.extraction import PageText


def found(rule, text):
    return [c.raw_value for c in rule.find(PageText(page_number=1, text=text))]


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        # key names with prefixes or suffixes
        ("REDIS_PASS=Hx9!pL2#qW7z", "Hx9!pL2#qW7z"),
        ("export MAILER_SECRET_KEY='Vb6$nM1@kR8t'", "Vb6$nM1@kR8t"),
        ("app.oauth.client-secret: Qz4&Wx8!Ec2#", "Qz4&Wx8!Ec2#"),
        ("NPM_TOKEN=npm_D3vFict1onal0nlyT0k3nXy", "npm_D3vFict1onal0nlyT0k3nXy"),
        ("stripeKey = 'Lk3#Pq8!Zm5$'", "Lk3#Pq8!Zm5$"),
        # sentences without ':' or '='
        ("The mailbox password is Yu7%Hn3!Bg5k for the shared inbox.", "Yu7%Hn3!Bg5k"),
        ("Use passphrase Mz8@Tr5#Ql2v to unlock the keystore.", "Mz8@Tr5#Ql2v"),
        ("le mot de passe du NAS est Ns4!Kp9#Wd2r", "Ns4!Kp9#Wd2r"),
        ("VPN secret for the branch office: shared Gv5$Jc8!Rt3m", "Gv5$Jc8!Rt3m"),
        ("db login root / password Pw2#Lk9!Mx4c", "Pw2#Lk9!Mx4c"),
        # token formats
        ("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJkZXYifQ.Zm9vYmFyRmljdGlvbmFs", None),
        ("CI token glpat-AbCdEfGh12345678Fictional", "glpat-AbCdEfGh12345678Fictional"),
        # recovery material and PINs
        ("Backup codes for the admin mailbox: 5531-0098 7764-2210", "5531-0098"),
        ("The door alarm PIN is 4417.", "4417"),
    ],
)
def test_dev_secrets_are_found(text, secret):
    values = found(SecretRule(), text)
    assert values, text
    if secret:
        assert secret in values


@pytest.mark.parametrize(
    "text",
    [
        "Reset your password from the account settings page.",
        "Password policy: at least 12 characters, rotated every 90 days.",
        "The token bucket algorithm limits the request rate.",
        "Our secret ingredient is fresh mint from the garden.",
        "API key management is described in chapter 4.",
        "token: see vault path apps/billing",
        "password = ${DB_PASSWORD}",
        "secret_key = os.getenv('SECRET_KEY')",
        "The PIN pad on the card reader was replaced on 2026-11-20.",
        "Order reference 2026-1120-AB is ready for pickup.",
        "Contact the password reset team at it-help@example.tn.",
    ],
)
def test_dev_non_secrets_are_ignored(text):
    assert found(SecretRule(), text) == []


@pytest.mark.parametrize("text", ["REDIS_SECRET=abc", "MY_RESTRICTED_FLAG=1", "SECRET_KEY_BASE", "x_CONFIDENTIAL_y"])
def test_label_rule_ignores_identifiers(text):
    assert found(ConfidentialityLabelRule(), text) == []

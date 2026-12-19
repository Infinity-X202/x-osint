"""Email Intelligence: syntax validation and the mail security posture of the domain."""
from __future__ import annotations

from .. import mailsec
from ..models import LOCAL
from . import Plugin, register


@register
class EmailIntel(Plugin):
    name = "email"
    title = "Email Intelligence"
    description = "Syntax validation, MX, SPF, DMARC, known-selector DKIM, MTA-STS and a mail security grade."
    accepts = ("email",)

    def run(self, ctx, target):
        domain = target.meta["domain"]
        out = [
            self.found("Email syntax", "Valid address syntax", confidence=LOCAL, category="validation",
                       source="local validation", evidence={"local_part": target.meta["local"], "domain": domain}),
            self.unavailable("Mailbox existence", "Not checked by design: probing a mailbox requires contacting the "
                             "mail server as a sender, which is unreliable and intrusive.", category="validation"),
        ]
        out += mailsec.assess(ctx, self.name, domain)
        return out

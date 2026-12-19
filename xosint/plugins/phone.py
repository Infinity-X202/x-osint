"""Global Phone Intelligence from the international numbering plan (libphonenumber data)."""
from __future__ import annotations

from ..models import HEURISTIC, LOCAL, UNVERIFIED
from . import Plugin, register

SRC = "libphonenumber numbering plan"


@register
class PhoneIntel(Plugin):
    name = "phone"
    title = "Global Phone Intelligence"
    description = "Validation, region, calling code, number type, formats, time zones and original carrier."
    accepts = ("phone",)

    def run(self, ctx, target):
        try:
            import phonenumbers as pn
            from phonenumbers import carrier, geocoder, timezone
        except ImportError:
            return [self.unavailable("Phone analysis", "The 'phonenumbers' library is not installed. Run install.sh.")]
        try:
            number = pn.parse(target.value, None)
        except pn.NumberParseException as exc:
            return [self.failed("Phone parsing", f"Could not parse number: {exc}", category="validation")]

        def f(title, value, **kw):
            kw.setdefault("confidence", LOCAL)
            kw.setdefault("source", SRC)
            kw.setdefault("category", "numbering-plan")
            return self.found(title, value, **kw)

        valid, possible = pn.is_valid_number(number), pn.is_possible_number(number)
        types = {getattr(pn.PhoneNumberType, n): n.lower() for n in dir(pn.PhoneNumberType) if n.isupper()}
        out = [
            f("Validity", {"valid": valid, "possible": possible}, category="validation",
              evidence={"meaning": "Matches the numbering plan; does not prove the number is in service"}),
            f("Country calling code", f"+{number.country_code}"),
            f("Formats", {
                "e164": pn.format_number(number, pn.PhoneNumberFormat.E164),
                "international": pn.format_number(number, pn.PhoneNumberFormat.INTERNATIONAL),
                "national": pn.format_number(number, pn.PhoneNumberFormat.NATIONAL),
                "rfc3966": pn.format_number(number, pn.PhoneNumberFormat.RFC3966),
            }),
        ]
        region = pn.region_code_for_number(number)
        if region:
            out.append(f("Region", {"iso_code": region, "description": geocoder.description_for_number(number, "en") or None}))
        else:
            out.append(self.unavailable("Region", "No geographic region for this number (for example a global service code)",
                                        category="numbering-plan"))
        if not valid:
            out.append(f("Number classification", "Not a valid number in any numbering plan; further details are not reliable"))
            return out
        out.append(f("Number classification", types.get(pn.number_type(number), "unknown")))
        zones = [z for z in timezone.time_zones_for_number(number) if z != "Etc/Unknown"]
        out.append(f("Time zones", zones) if zones else self.unavailable("Time zones", "Not derivable from this number",
                                                                          category="numbering-plan"))
        name = carrier.name_for_number(number, "en")
        if name:
            out.append(f("Original carrier", name, status=UNVERIFIED, confidence=HEURISTIC, evidence={
                "note": "Carrier the number range was originally assigned to. Numbers can be ported to another "
                        "operator; live portability lookups need a paid HLR service and are not performed."}))
        else:
            out.append(self.unavailable("Original carrier", "No carrier data for this range (typical for landlines "
                                        "and for countries with number portability)", category="numbering-plan"))
        out.append(self.unavailable("Subscriber identity and live location", "Not available and not attempted. Numbering-plan "
                                    "data describes the number range only, never the owner or a device position.",
                                    category="privacy"))
        return out

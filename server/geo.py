"""Approximate location of an IP address, from an optional local database."""

import ipaddress
import logging

from flask import current_app

log = logging.getLogger(__name__)


def locate(ip):
    if not ipaddress.ip_address(ip).is_global:
        return "Private or reserved address"
    path = current_app.config["GEOIP_DB"]
    if not path:
        return ""
    try:
        import geoip2.database
        import geoip2.errors

        with geoip2.database.Reader(path) as reader:
            place = reader.city(ip)
        return ", ".join(filter(None, [place.city.name, place.country.name]))
    except geoip2.errors.AddressNotFoundError:
        return ""
    except (OSError, ValueError) as error:
        log.warning("Location lookup failed: %s", error)
        return ""

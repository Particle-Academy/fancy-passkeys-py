"""Who your site is to an authenticator, and which origins may finish a ceremony."""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence

from fido2.rpid import verify_rp_id

from .encoding import is_text
from .errors import ConfigurationError

OriginSource = Sequence[str] | Callable[[], Sequence[str]]

# Exactly what a browser reports: scheme, lower-case ASCII host, a port only when it is
# not the default. Everything else would never match, so it is refused early.
_ORIGIN = re.compile(r"(https?)://([a-z0-9_.-]+)(?::([1-9][0-9]{0,4}))?")
_LABEL = re.compile(r"[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?")
_DEFAULT_PORT = {"https": "443", "http": "80"}


class RelyingParty:
    """A validated RP ID, name and exact-match list of origins.

    `origins` may be a function, for an app that learns its port when it starts. It runs
    on every verification and its answer is held to the same rules as a fixed list.
    Never build the list from the request being verified.
    """

    def __init__(self, id: str, name: str, origins: OriginSource) -> None:
        self.id = _domain(id)
        if not is_text(name) or not name.strip():
            raise ConfigurationError("The relying party name must be text; the browser shows it.")
        self.name = name.strip()
        self._origins = self._accept(origins)

    def origins(self) -> tuple[str, ...]:
        """The list for the verification about to run."""
        source = self._origins
        return source if isinstance(source, tuple) else self._validate(source())

    def set_origins(self, origins: OriginSource) -> None:
        """Replace the list. If the new one is refused, the old one stays."""
        self._origins = self._accept(origins)

    def _accept(self, origins: OriginSource) -> tuple[str, ...] | Callable[[], Sequence[str]]:
        return origins if callable(origins) else self._validate(origins)

    def _validate(self, origins: object) -> tuple[str, ...]:
        if not isinstance(origins, (list, tuple)) or not origins:
            raise ConfigurationError("origins must be a list with at least one origin.")
        for origin in origins:
            self._check(origin)
        return tuple(origins)

    def _check(self, origin: object) -> None:
        match = _ORIGIN.fullmatch(origin) if isinstance(origin, str) else None
        if match is None:
            raise ConfigurationError(
                f"{origin!r} is not an origin as a browser writes it, such as https://example.com: "
                "lower case, no path, no trailing slash."
            )
        scheme, host, port = match.groups()
        if port is not None and (port == _DEFAULT_PORT[scheme] or int(port) > 65535):
            raise ConfigurationError(f"{origin!r} has the default port, which browsers leave out, or no real port.")
        _domain(host)
        if scheme != "https" and host != "localhost" and not host.endswith(".localhost"):
            raise ConfigurationError(f"{origin!r} must use https. Only localhost and *.localhost may use http.")
        # The browser's own rule, including the public suffix list: "com" is nobody's RP ID.
        if not verify_rp_id(self.id, f"{scheme}://{host}"):
            raise ConfigurationError(
                f"The relying party ID {self.id!r} is neither the host of {origin!r} nor a registrable parent of it."
            )


def _domain(value: object) -> str:
    domain = value.strip().lower() if isinstance(value, str) else ""
    labels = domain.split(".")
    if not all(_LABEL.fullmatch(label) for label in labels):
        raise ConfigurationError(f"{value!r} is not a bare domain name, such as example.com.")
    # The URL standard reads a host as an IPv4 address when its last label is a number.
    if re.fullmatch(r"[0-9]+|0x[0-9a-f]*", labels[-1]):
        raise ConfigurationError(f"{value!r} is an IP address. Browsers want a name; use localhost in development.")
    return domain

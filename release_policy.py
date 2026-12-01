"""Release permissions come from the build and request origin, never JSON."""

from . import _channel


def staging() -> bool:
    return _channel.CHANNEL == "staging"


def staging_origin(base: str | None) -> bool:
    """Only the API compiled into a staging build may advertise previews."""
    return staging() and base == _channel.DEFAULT_BASE_URL


def prereleases(base: str | None, metadata: dict) -> bool:
    # "stable" is the API manifest's compatibility channel, independently of
    # the package's build channel. A JSON channel cannot opt a build in.
    return staging_origin(base) and metadata.get("channel") == "stable"

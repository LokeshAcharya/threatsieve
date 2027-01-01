"""Local threat-intelligence aggregator."""

__version__ = "0.2.0"
# Sent with requests to feeds, blogs and lookup services.
USER_AGENT = f"Mozilla/5.0 (X11; Linux x86_64) threatsieve/{__version__}"
# The same for services that ask automated clients for a contact address (CIRCL).
USER_AGENT_CONTACT = f"threatsieve/{__version__} (+https://github.com/LokeshAcharya/threatsieve)"

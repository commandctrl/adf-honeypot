"""adf-honeypot: a passive decoy web application that wastes AI offensive frameworks' (AOFs') time and fingerprints them.

It never executes, fetches or forwards anything a visitor sends; every "vulnerable" response is canned text.
Every response carries an honest notice that the system is a monitored honeypot."""

__version__ = "0.1.0"
SCHEMA = "adfhp.event/v1"
USER_AGENT = f"adf-honeypot/{__version__}"

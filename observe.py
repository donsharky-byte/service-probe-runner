"""Measure public HTTPS contracts. Send at most one incident state per observation."""
import http.client
import json
import os
import re
import ssl
import sys
import time
from urllib.parse import urlsplit

from probe import sample


def confirmed(first, second):
    return sorted(set(first) & set(second))


def signal(endpoint, failures):
    url = urlsplit(endpoint)
    if (url.scheme != "https" or url.hostname != "hc-ping.com" or url.port not in (None, 443)
            or url.username or url.password or url.query or url.fragment
            or not re.fullmatch(r"/[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", url.path)):
        raise ValueError("Invalid signal configuration")
    body = ("Confirmed check IDs: " + ", ".join(str(i + 1) for i in failures)) if failures else "OK"
    for attempt in range(3):
        connection = http.client.HTTPSConnection(url.hostname, timeout=12, context=ssl.create_default_context())
        try:
            connection.request("POST", url.path + ("/fail" if failures else ""), body, {"Content-Type": "text/plain"})
            response = connection.getresponse()
            if response.status == 200 and response.read(64).strip() == b"OK":
                return
        except (OSError, http.client.HTTPException):
            pass
        finally:
            connection.close()
        if attempt < 2:
            time.sleep(2 + attempt)
    raise RuntimeError("Signal was not accepted")


def run():
    checks = json.loads(os.environ["CHECK_RULES"])
    test = os.environ.get("TEST_TRANSITIONS") == "true"
    endpoint = os.environ.get("TEST_SIGNAL" if test else "SIGNAL", "")
    if test and not endpoint:
        raise ValueError("Separate test channel is required")
    if test and endpoint == os.environ.get("SIGNAL"):
        raise ValueError("Test channel must be isolated")
    first = [0] if test else sample(checks)
    if test:
        signal(endpoint, [])
    if not first:
        if endpoint:
            signal(endpoint, [])
        print("All checks passed.")
        return
    time.sleep(300)
    second = [0] if test else sample(checks)
    outage = confirmed(first, second)
    if outage:
        if endpoint:
            signal(endpoint, outage)
        if test:
            time.sleep(35)
            signal(endpoint, outage)
            time.sleep(35)
            signal(endpoint, [])
            print("Isolated incident and recovery signals accepted.")
            return
        raise RuntimeError("Repeated check failure")
    if not second and endpoint:
        signal(endpoint, [])
    # A different new failure needs confirmation in the following observation.
    print("No repeated check failure.")


if __name__ == "__main__":
    try:
        run()
    except Exception as exc:
        # Keep every URL, identifier, response body and secret out of public logs.
        print("Observation failed (" + type(exc).__name__ + ").", file=sys.stderr)
        sys.exit(1)

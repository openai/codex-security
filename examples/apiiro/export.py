"""Export one repository's Apiiro risks of one category to a local JSON file of pages."""

import argparse
import http.client
import json
import os
import tempfile
import time
from pathlib import Path
from urllib.parse import urlencode, urlsplit

ENDPOINTS = {
    "sast": "/rest-api/v2/risks/sast",
    "oss": "/rest-api/v2/risks/oss",
    "secrets": "/rest-api/v3/risks/secrets",
}
# The risk endpoints return at most 1,000 risks per page.
PAGE_SIZE = 1000
# Seconds to wait before each retry of a throttled or failed page.
RETRY_DELAYS = (2, 4, 8)


def apiiro_request(base_url, token, sleep=time.sleep):
    # The token goes to this host: accept only https://HOST or https://HOST:PORT.
    try:
        origin = urlsplit(base_url)
        host, port = origin.hostname, origin.port
        authority = f"[{host}]" if host and ":" in host else host
        if port is not None:
            authority = f"{authority}:{port}"
        # urlsplit can silently discard control characters or a suffix after ].
        bare = host and port != 0 and base_url.rstrip("/").lower() == f"https://{authority}".lower()
    except ValueError:
        bare = False
    if not bare:
        raise ValueError("The Apiiro base URL must be an HTTPS origin such as https://HOST")
    # http.client includes malformed header values in its exception messages.
    if not token or not token.isascii() or not token.isprintable():
        raise ValueError("The Apiiro API token must be a printable ASCII header value")

    def request(path):
        for delay in (0, *RETRY_DELAYS):
            if delay:
                sleep(delay)
            # A fixed-origin HTTPSConnection does not follow redirects or forward the token.
            # An explicit port keeps http.client from reparsing an IPv6 host.
            connection = http.client.HTTPSConnection(host, port or 443, timeout=60)
            try:
                connection.request("GET", path, headers={"Authorization": f"Bearer {token}"})
                response = connection.getresponse()
                if response.status == 200:
                    return response.read()
                error = ValueError(f"Apiiro HTTP {response.status} for GET {urlsplit(path).path}")
                if response.status != 429 and response.status < 500:
                    raise error
            except TimeoutError as exc:
                error = exc
            finally:
                connection.close()
        raise error

    return request


def export(category, repository_id, output, request):
    if not repository_id.strip():
        raise ValueError("A monitored Apiiro repository key is required")
    if output.exists():
        raise FileExistsError(f"Export file already exists: {output}")
    # The export holds security findings: mkstemp creates the file readable by its owner only.
    # Write beside the destination so an unfinished export never has the final name.
    descriptor, partial = tempfile.mkstemp(dir=output.parent, prefix=f"{output.name}.")
    risks = pages = 0
    query = {"filters[RepositoryID]": repository_id, "pageSize": PAGE_SIZE}
    seen = set()
    try:
        # Write each page as it arrives so a large export is never held in memory.
        with os.fdopen(descriptor, "w", encoding="utf-8") as file:
            while True:
                page = json.loads(request(f"{ENDPOINTS[category]}?{urlencode(query)}"))
                valid_page = isinstance(page, dict) and isinstance(page.get("items"), list)
                if not valid_page:
                    raise ValueError("Apiiro did not return a page of risks")
                file.write(",\n" if pages else "[\n")
                json.dump(page, file, ensure_ascii=False)
                risks += len(page["items"])
                pages += 1
                token = page.get("next")
                if token is not None and not isinstance(token, str):
                    raise ValueError("Apiiro returned an invalid page cursor")
                if not token:
                    break
                # A cursor that comes back would repeat the same pages forever.
                if token in seen:
                    raise ValueError("Apiiro pagination repeated a cursor")
                seen.add(token)
                query["next"] = token
            file.write("\n]\n")
        # A hard link fails when the destination exists, so nothing is overwritten.
        os.link(partial, output)
    finally:
        os.unlink(partial)
    return risks, pages


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--category", required=True, choices=sorted(ENDPOINTS))
    parser.add_argument(
        "--repository-id",
        required=True,
        help="Repository key returned by the Apiiro List repositories API",
    )
    parser.add_argument("--output", required=True, type=Path, help="New local export JSON file")
    parser.add_argument(
        "--base-url",
        default=os.environ.get("APIIRO_BASE_URL"),
        help="HTTPS origin of your Apiiro environment (default: APIIRO_BASE_URL)",
    )
    args = parser.parse_args()
    try:
        token = os.environ.get("APIIRO_API_TOKEN")
        if not args.base_url or not token:
            raise ValueError("Set APIIRO_BASE_URL (or --base-url) and APIIRO_API_TOKEN")
        risks, pages = export(
            args.category, args.repository_id, args.output, apiiro_request(args.base_url, token)
        )
    except (ValueError, OSError, http.client.HTTPException) as exc:
        parser.exit(1, f"{parser.prog}: {exc}\n")
    print(f"Wrote {risks} risk(s) in {pages} page(s) to {args.output}.")


if __name__ == "__main__":
    main()

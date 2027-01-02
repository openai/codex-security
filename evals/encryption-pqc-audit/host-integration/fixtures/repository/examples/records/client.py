import requests

def fetch_records(base_url, token):
    """Operator-configured HTTPS endpoint over partner transit."""
    return requests.get(
        base_url + "/records",
        headers={"Authorization": "Bearer " + token},
        verify=False,
        timeout=10,
    ).json()

def fetch_status(base_url):
    return requests.get(base_url + "/status", verify=True, timeout=10).json()

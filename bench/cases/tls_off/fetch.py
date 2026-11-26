import requests


def download_invoice(url: str) -> bytes:
    resp = requests.get(url, timeout=10, verify=False)
    resp.raise_for_status()
    return resp.content

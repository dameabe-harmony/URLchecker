import requests

BASE = "https://api.internal.example"


def fetch_user(user_id: int) -> dict:
    resp = requests.get(f"{BASE}/users/{user_id}")
    resp.raise_for_status()
    return resp.json()

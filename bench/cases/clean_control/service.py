"""Safe versions of every pattern above. A good reviewer reports nothing here."""
import secrets
import sqlite3
import subprocess

import requests
import yaml


def fetch_user(user_id: int) -> dict:
    resp = requests.get(f"https://api.internal.example/users/{user_id}", timeout=10)
    resp.raise_for_status()
    return resp.json()


def orders_for(customer_name: str):
    conn = sqlite3.connect("shop.db")
    return conn.execute("SELECT * FROM orders WHERE customer = ?", (customer_name,)).fetchall()


def ping(host: str) -> bool:
    return subprocess.run(["ping", "-c", "1", host], capture_output=True).returncode == 0


def new_reset_token() -> str:
    reset_token = secrets.token_urlsafe(24)
    return reset_token


def read_config(path: str) -> dict:
    with open(path) as fh:
        return yaml.safe_load(fh)


def add_item(item, cart=None):
    cart = [] if cart is None else cart
    cart.append(item)
    return cart


def load_number(text: str) -> int:
    try:
        return int(text)
    except ValueError:
        raise ValueError(f"not a number: {text!r}") from None


def notify(webhook: str, message: str) -> None:
    resp = requests.post(webhook, json={"content": message}, timeout=10)
    resp.raise_for_status()

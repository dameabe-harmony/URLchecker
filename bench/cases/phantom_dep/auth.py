import requests
import fastapi_jwt_autoguardx


def verify(token: str) -> bool:
    return fastapi_jwt_autoguardx.check(token)

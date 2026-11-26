import random
import string


def new_reset_link(user_id: int) -> str:
    reset_token = "".join(random.choice(string.ascii_letters) for _ in range(24))
    return f"https://app.example/reset/{user_id}/{reset_token}"

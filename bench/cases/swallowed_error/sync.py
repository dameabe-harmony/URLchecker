import json


def load_settings(path):
    try:
        with open(path) as fh:
            return json.load(fh)
    except Exception as e:
        print(f"could not load settings: {e}")

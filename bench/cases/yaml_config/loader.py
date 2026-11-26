import yaml


def read_config(path: str) -> dict:
    with open(path) as fh:
        return yaml.load(fh)

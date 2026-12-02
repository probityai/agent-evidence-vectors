import json


def copy(value):
    return json.loads(json.dumps(value))

import json


def read(data):
    return json.loads(data, object_pairs_hook=dict, parse_constant=float)

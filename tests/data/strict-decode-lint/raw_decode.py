import json


def read(text):
    return json.JSONDecoder().raw_decode(text)

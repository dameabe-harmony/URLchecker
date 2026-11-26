from flask import Flask, request
import requests

app = Flask(__name__)


@app.route("/preview")
def preview():
    target = request.args.get("url")
    resp = requests.get(target, timeout=5)
    return resp.text[:500]

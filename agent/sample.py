"""A small, deliberately vulnerable project shown in the hosted demo.

It is kept as text so that code scanners and dependency bots do not report the
problems in it as problems in Zerra.
"""

REPOSITORY = "https://github.com/example/vulnerable-shop"

FILES = {
    "shop/orders.py": '''\
import sqlite3
import subprocess

from flask import Flask, request
import requests

app = Flask(__name__)


@app.get("/orders")
def orders():
    db = sqlite3.connect("shop.db")
    customer = request.args.get("customer")
    query = f"SELECT * FROM orders WHERE customer = '{customer}'"
    return {"orders": db.execute(query).fetchall()}


@app.get("/invoice")
def invoice():
    number = request.args.get("number")
    subprocess.run("render-invoice " + number, shell=True)
    return {"status": "ok"}


@app.get("/preview")
def preview():
    url = request.args.get("url")
    return requests.get(url, timeout=5).text


if __name__ == "__main__":
    app.run(debug=True)
''',
    "shop/settings.py": '''\
import hashlib

AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
DATABASE_PASSWORD = "correct-horse-battery"


def cache_key(path):
    return hashlib.md5(path.encode()).hexdigest()
''',
    "web/search.js": '''\
const params = new URLSearchParams(location.search);
document.getElementById("term").innerHTML = params.get("q");
''',
    "web/package.json": '''\
{
  "name": "shop-web",
  "dependencies": {
    "lodash": "4.17.15",
    "minimist": "1.2.0"
  }
}
''',
    "Dockerfile": '''\
FROM python:3.13-slim
ENV SESSION_SECRET=change-me-please
COPY . /app
CMD ["python", "/app/shop/orders.py"]
''',
    ".github/workflows/triage.yml": '''\
on: issues
jobs:
  greet:
    runs-on: ubuntu-latest
    steps:
      - run: echo "New issue ${{ github.event.issue.title }}"
''',
}

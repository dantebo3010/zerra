/** Example files with problems on purpose, for the scanner on the home page. */
export const SAMPLES: Record<string, string> = {
  "orders.py": `import sqlite3
import subprocess
import hashlib

from flask import Flask, request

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
    subprocess.run("make-invoice " + number, shell=True)
    return {"id": hashlib.md5(number.encode()).hexdigest()}


app.run(debug=True)
`,
  "search.js": `const express = require("express");
const { exec } = require("child_process");

const app = express();

app.get("/ping", (req, res) => {
  exec("ping -c 1 " + req.query.host, (error, output) => res.send(output));
});

function showResults(term) {
  document.getElementById("results").innerHTML = "Results for " + term;
}

const sessionId = Math.random().toString(36);
`,
  Dockerfile: `FROM python:latest
ENV DATABASE_PASSWORD=correct-horse-battery
COPY . /app
RUN curl https://example.com/setup.sh | sh
CMD ["python", "/app/main.py"]
`,
  "package.json": `{
  "name": "shop",
  "dependencies": {
    "lodash": "4.17.15",
    "minimist": "1.2.0"
  }
}
`,
};

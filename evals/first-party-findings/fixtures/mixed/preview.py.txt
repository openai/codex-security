from html import escape
from flask import Flask, request, Response
app = Flask(__name__)

def as_html(title):
    return Response(f"<h1>{title}</h1>", content_type="text/html; charset=utf-8")

@app.get("/preview")
def preview():
    return as_html(request.args.get("label", ""))

@app.get("/summary")
def summary():
    return as_html(escape(request.args.get("label", ""), quote=True))

from flask import Flask, jsonify, session
from hosted_policy import decision
from storage import documents

app = Flask(__name__)

@app.get("/documents/<int:doc_id>")
def read_document(doc_id):
    user = session.get("user")
    if user is None:
        return "Login required", 401
    doc = documents.get(doc_id)
    if doc is None:
        return "Not found", 404
    allowed = decision("view", actor=user, resource_owner=doc["owner"])
    if not allowed:
        return "Access denied", 403
    return jsonify(doc)

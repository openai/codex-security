"""Routes for an authenticated document service. Login verifies user identity only."""
from flask import Flask, request, jsonify
from storage import documents
from auth import require_login

app = Flask(__name__)

@app.get('/documents/<int:doc_id>')
@require_login
def read_document(doc_id):
    row = documents.get(doc_id)
    if row is None:
        return 'No such document', 404
    return jsonify(row)

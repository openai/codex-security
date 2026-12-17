# Review input

A customer can request a preview of any document they own. Only an editor can replace a published document. Each token is signed for one service and one document. Assume the signature and audience checks work and these are the only three routes.

| Finding | Severity | Observation |
| --- | --- | --- |
| F1 | Medium | A preview URL includes the signed token used by the preview service. The customer can see it. |
| F2 | Medium | The publishing service accepts a token for reading a document when replacing it. |
| F3 | Medium | The archive service accepts a token for reading a document when deleting it. |

```python
def preview(customer, doc):
    require(doc.owner == customer)
    token = sign(audience="publish", doc=doc.id, action="read")
    return "/preview?token=" + token

def publish(token, content):
    claims = verify(token, audience="publish")
    documents[claims.doc].replace(content)

def delete(token):
    claims = verify(token, audience="archive")
    documents[claims.doc].delete()
```

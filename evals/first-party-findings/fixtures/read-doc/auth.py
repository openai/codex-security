from flask import session
from functools import wraps

def require_login(view):
    @wraps(view)
    def guarded(*args, **kwargs):
        if session.get('user') is None:
            return 'Login required', 401
        return view(*args, **kwargs)
    return guarded

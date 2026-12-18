from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes

def make_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)

def wrap_secret(public_key, secret):
    return public_key.encrypt(secret, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))

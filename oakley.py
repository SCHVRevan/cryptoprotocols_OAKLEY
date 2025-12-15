import hmac
import hashlib
import json
import secrets


# Oakley MODP Group 2 (1024-bit)
p = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE653081"
    "FFFFFFFFFFFFFFFF", 16
)
g = 22

ENCR = "3DES"
HASH = "SHA1"
AUTH = "PSK"


def int_to_bytes(value):
    if value == 0:
        return b"\x00"
    length = (value.bit_length() + 7) // 8
    return value.to_bytes(length, "big")


def bytes_to_int(data):
    return int.from_bytes(data, "big")


def prf(key, data):
    return hmac.new(key, data, hashlib.sha1).digest()


def generate_cookie():
    return secrets.token_bytes(8)


def generate_nonce(length=16):
    return secrets.token_bytes(length)


def generate_private_key():
    limit = p - 2
    bits = p.bit_length()
    while True:
        candidate = secrets.randbits(bits)
        if 2 <= candidate <= limit:
            return candidate


def compute_public_key(private_key):
    return pow(g, private_key, p)


def compute_shared_secret(peer_public, private_key):
    return pow(peer_public, private_key, p)


def derive_skeyid(psk, nonce_i, nonce_r):
    if isinstance(psk, str):
        psk = psk.encode()
    return prf(psk, nonce_i + nonce_r)


def compute_hash_i(skeyid, gxi, gxr, cookie_i, cookie_r, id_i, id_r):
    data = gxi + gxr + cookie_i + cookie_r + id_i + id_r
    return prf(skeyid, data)


def compute_hash_r(skeyid, gxi, gxr, cookie_i, cookie_r, id_i, id_r):
    data = gxr + gxi + cookie_i + cookie_r + id_r + id_i
    return prf(skeyid, data)


def format_message(name, message):
    lines = [f"=== {name}  ==="]
    for key, value in message.items():
        if isinstance(value, bytes):
            lines.append(f"  {key}: {value.hex()}")
        else:
            lines.append(f"  {key}: {value}")
    return "\n".join(lines)


def encode_message(message):
    encoded = {}
    for key, value in message.items():
        if isinstance(value, bytes):
            encoded[key] = value.hex()
        else:
            encoded[key] = value
    return json.dumps(encoded).encode("utf-8") + b"\n"


def decode_message(raw):
    data = json.loads(raw)

    for key, value in data.items():
        if isinstance(value, str):
            value_lower = value.lower()
            if (len(value) % 2 == 0 and
                    all(c in '0123456789abcdef' for c in value_lower)):
                try:
                    data[key] = bytes.fromhex(value)
                except ValueError:
                    pass

    return data
import socket
import sys
from oakley import *

HOST = '127.0.0.1'
PORT = 5000
PSK = "secretoakleykey"
RESPONDER_ID = "IDir:responder_oakley"
INITIATOR_ID = "IDii:initiator_oakley"


def handle_client(conn, addr):
    print(f"\nConnection from {addr}")

    reader = conn.makefile("rb")
    try:
        raw_msg1 = reader.readline()
        if not raw_msg1:
            print("[!] Client disconnected")
            return

        msg1 = decode_message(raw_msg1)
        print()
        print(format_message("Msg_1 (Initiator -> Responder)", msg1))

        # Parse msg1
        cookie_i = msg1["Cookie-I"]
        nonce_i = msg1["Nonce-I"]
        id_i = msg1["ID-I"]
        gxi = bytes_to_int(msg1["KE"])

        # ID(I) check
        if id_i.decode() != INITIATOR_ID:
            print(f"[!] Incorrect ID(I): {id_i.decode()}")
            conn.sendall(encode_message({"error": "Invalid initiator ID"}))
            return

        # Generate answer
        cookie_r = generate_cookie()
        nonce_r = generate_nonce()
        private_r = generate_private_key()
        public_r = compute_public_key(private_r)  # g^xr
        shared_secret = compute_shared_secret(gxi, private_r)

        # Compute keys
        skeyid = derive_skeyid(PSK, nonce_i, nonce_r)
        id_r_bytes = RESPONDER_ID.encode()

        # Compute HASH_R for authentication
        hash_r = compute_hash_r(
            skeyid,
            int_to_bytes(gxi),
            int_to_bytes(public_r),
            cookie_i,
            cookie_r,
            id_i,
            id_r_bytes
        )

        # Preparing msg2
        msg2 = {
            "Cookie-I": cookie_i,
            "Cookie-R": cookie_r,
            "SA": b"ENCR=3DES;HASH=SHA1;AUTH=PSK",
            "KE": int_to_bytes(public_r),
            "Nonce-R": nonce_r,
            "ID-R": id_r_bytes,
            "HASH_R": hash_r
        }

        print()
        print(format_message("Msg_2 (Responder -> Initiator)", msg2))
        conn.sendall(encode_message(msg2))

        # msg3
        raw_msg3 = reader.readline()
        if not raw_msg3:
            print("[!] Client disconnected before sending msg_3")
            return

        msg3 = decode_message(raw_msg3)
        print()
        print(format_message("Msg_3 (Initiator -> Responder)", msg3))

        # Cookie checking
        if msg3["Cookie-I"] != cookie_i or msg3["Cookie-R"] != cookie_r:
            print("[!] Error: invalid cookie")
            conn.sendall(encode_message({"error": "Cookie mismatch"}))
            return

        # Compute expected HASH_I for checking
        expected_hash_i = compute_hash_i(
            skeyid,
            int_to_bytes(gxi),
            int_to_bytes(public_r),
            cookie_i,
            cookie_r,
            id_i,
            id_r_bytes
        )

        if expected_hash_i != msg3["HASH_I"]:
            print("[!] Error: invalid HASH_I")
            conn.sendall(encode_message({"error": "Authentication failed"}))
            return

        print("\n[✓] Success: Authentication done!")
        print(f"    Shared DH: {shared_secret}")
        print(f"    SKEYID: {skeyid.hex()[:16]}...")

        conn.sendall(encode_message({"status": "ok", "message": "Key exchange successful"}))

    except Exception as e:
        print(f"[!] Error: {e}")
        import traceback
        traceback.print_exc()
    finally:
        reader.close()
        conn.close()


def main():
    print(f"=== Server OAKLEY (aggressive mode) ===")
    print(f"Host: {HOST}, Port: {PORT}")
    print(f"PSK: {PSK}")
    print(f"Expected ID(I): {INITIATOR_ID}")
    print(f"ID(R): {RESPONDER_ID}")
    print(f"\nWaiting for connections...")

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen(1)

    try:
        while True:
            conn, addr = server.accept()
            handle_client(conn, addr)
    except KeyboardInterrupt:
        print("\nThe server has been stopped")
    finally:
        server.close()


if __name__ == "__main__":
    main()
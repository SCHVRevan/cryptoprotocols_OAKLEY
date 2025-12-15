import socket
import sys
from oakley import *

HOST = '127.0.0.1'
PORT = 5000
PSK = "secretoakleykey"
INITIATOR_ID = "IDii:initiator_oakley"
RESPONDER_ID = "IDir:responder_oakley"


def main():
    if len(sys.argv) != 2:
        print("Usage: python ./client.py <mode>")
        print("Modes: 0 - normal, 1 - attack HASH_I, 2 - attack cookie")
        return

    try:
        attack_mode = int(sys.argv[1])
        if attack_mode not in [0, 1, 2]:
            print("Error: mode must be from [0, 1, 2, ]")
            return
    except ValueError:
        print("Error: mode must be a number")
        return

    print(f"=== Client OAKLEY (aggressive mode) ===")
    print(f"Connecting to {HOST}:{PORT}")
    mode_names = ["normal", "attack HASH_I", "attack cookie"]
    print(f"Mode: {mode_names[attack_mode]}")
    print(f"PSK: {PSK}")
    print(f"ID(I): {INITIATOR_ID}")
    print(f"Expected ID(R): {RESPONDER_ID}")

    try:
        sock = socket.create_connection((HOST, PORT))
        reader = sock.makefile("rb")

        # Preparing msg1
        cookie_i = generate_cookie()
        nonce_i = generate_nonce()
        private_i = generate_private_key()
        public_i = compute_public_key(private_i)  # g^xi
        id_i_bytes = INITIATOR_ID.encode()

        msg1 = {
            "Cookie-I": cookie_i,
            "Cookie-R": b"",
            "SA": b"ENCR=3DES;HASH=SHA1;AUTH=PSK",
            "KE": int_to_bytes(public_i),
            "Nonce-I": nonce_i,
            "ID-I": id_i_bytes
        }

        print("\n" + format_message("Msg_1 (Initiator -> Responder)", msg1))
        sock.sendall(encode_message(msg1))


        raw_msg2 = reader.readline()
        if not raw_msg2:
            print("[!] Server disconnected")
            return

        msg2 = decode_message(raw_msg2)

        # Checking for error
        if "error" in msg2:
            print(f"[!] Server error: {msg2['error']}")
            return

        print()
        print(format_message("Msg_2 (Responder -> Initiator)", msg2))

        # Cookie check
        if msg2["Cookie-I"] != cookie_i:
            print("[!] Error: invalid Cookie-I")
            return

        # Parsing msg_2
        cookie_r = msg2["Cookie-R"]
        nonce_r = msg2["Nonce-R"]
        gxr = bytes_to_int(msg2["KE"])  # g^xr
        id_r = msg2["ID-R"]

        # ID(R) check
        if id_r.decode() != RESPONDER_ID:
            print(f"[!] Invalid ID(R): {id_r.decode()}")
            return

        # Compute shared secret and keys
        shared_secret = compute_shared_secret(gxr, private_i)
        skeyid = derive_skeyid(PSK, nonce_i, nonce_r)

        # HASH_R check
        expected_hash_r = compute_hash_r(
            skeyid,
            int_to_bytes(public_i),
            int_to_bytes(gxr),
            cookie_i,
            cookie_r,
            id_i_bytes,
            id_r
        )

        if expected_hash_r != msg2["HASH_R"]:
            print("[!] Error: incorrect HASH_R")
            return

        hash_i = compute_hash_i(
            skeyid,
            int_to_bytes(public_i),
            int_to_bytes(gxr),
            cookie_i,
            cookie_r,
            id_i_bytes,
            id_r
        )

        msg3 = {
            "Cookie-I": cookie_i,
            "Cookie-R": cookie_r,
            "HASH_I": hash_i
        }

        # Execute an attack if chosen
        if attack_mode == 1:  # Messing HASH_I
            msg3["HASH_I"] = b"\xFF" * len(msg3["HASH_I"])
            print("[!] HASH_I corrupted")
        elif attack_mode == 2:  # Messing cookie
            cookie_bytes = bytearray(msg3["Cookie-R"])
            cookie_bytes[0] ^= 0xFF
            msg3["Cookie-R"] = bytes(cookie_bytes)
            print("[!] Cookie-R corrupted")

        print()
        print(format_message("Msg_3 (Initiator -> Responder)", msg3))
        sock.sendall(encode_message(msg3))


        raw_response = reader.readline()
        if not raw_response:
            print("[!] Server disconnected")
            return

        response = decode_message(raw_response)

        if response.get("status") == "ok":
            print("\n[✓] Success: key exchange done!")
            print(f"    Shared DH: {shared_secret}")
            print(f"    SKEYID: {skeyid.hex()[:16]}...")
        else:
            print(f"\n[!] Error: {response.get('error', 'Unknown error')}")

    except ConnectionRefusedError:
        print(f"[!] Couldn't connect to {HOST}:{PORT}")
    except Exception as e:
        print(f"[!] Error: {e}")
        import traceback
        traceback.print_exc()
    finally:
        try:
            reader.close()
            sock.close()
        except:
            pass


if __name__ == "__main__":
    main()
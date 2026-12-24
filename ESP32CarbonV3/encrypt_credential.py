import sys
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# Must match AES_KEY in ESP32CarbonV3.ino
KEY = b"MeshtasticAES16!"


def encrypt(value: str) -> str:
    data = value.encode("utf-8")
    if len(data) > 16:
        raise SystemExit(f"ERROR: value is {len(data)} bytes, max is 16 (single AES-128 block).")
    block = data.ljust(16, b"\x00")  # zero-padding (matches decryptCredential)
    encryptor = Cipher(algorithms.AES(KEY), modes.ECB()).encryptor()
    ct = encryptor.update(block) + encryptor.finalize()
    return "{ " + ", ".join("0x%02X" % x for x in ct) + " }"


if __name__ == "__main__":
    if len(sys.argv) > 1:
        value = sys.argv[1]
    else:
        value = input("Enter new value (max 16 chars, empty = disable telnet): ")

    print()
    print("Encrypted C array (copy into ESP32CarbonV3.ino):")
    print(encrypt(value))

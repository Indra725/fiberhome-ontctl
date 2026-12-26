import hashlib
import re
import sys

UPPER = "ACDFGHJMNPRSTUWXY"
LOWER = "abcdfghjkmpstuwxy"
DIGIT = "2345679"
SYMBOL = "!@$&%"


def generate(mac: str) -> str:
    mac = mac.strip().upper()

    if not re.match(r"^([0-9A-F]{2}:){5}[0-9A-F]{2}$", mac):
        raise ValueError("Invalid MAC address format")

    # MD5 is used intentionally here to replicate the vendor's own algorithm;
    # this tool generates the same password the router itself produces.
    digest = hashlib.md5((mac + "AEJLY").encode()).hexdigest()  # noqa: S324

    vals = [int(digest[i], 16) for i in range(20)]

    # Generate base password
    password = [""] * 16
    for i in range(16):
        v = vals[i]
        sel = v % 4

        if sel == 0:
            password[i] = UPPER[(v * 2) % 17]
        elif sel == 1:
            password[i] = LOWER[(v * 2 + 1) % 17]
        elif sel == 2:
            password[i] = DIGIT[6 - (v % 7)]
        else:
            password[i] = SYMBOL[4 - (v % 5)]

    pos = [
        (vals[16] + 1) % 16,
        (vals[17] + 1) % 16,
        (vals[18] + 1) % 16,
        (vals[19] + 1) % 16,
    ]

    used = set()
    unique_pos = []
    for p in pos:
        while p in used:
            p = (p + 1) % 16
        used.add(p)
        unique_pos.append(p)

    password[unique_pos[0]] = UPPER[(vals[16] * 2) % 17]
    password[unique_pos[1]] = LOWER[(vals[17] * 2 + 1) % 17]
    password[unique_pos[2]] = DIGIT[6 - (vals[18] % 7)]
    password[unique_pos[3]] = SYMBOL[4 - (vals[19] % 5)]

    return "".join(password)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python generator.py <MAC_ADDRESS>")
        print("Example: python generator.py AA:BB:CC:DD:EE:FF")
        sys.exit(1)

    mac_address = sys.argv[1]
    try:
        password = generate(mac_address)
        print(f"Password: {password}")
    except ValueError as e:
        print(f"Error: {e}")
        sys.exit(1)

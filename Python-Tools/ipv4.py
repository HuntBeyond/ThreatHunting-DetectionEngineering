"""Offline normalization of single-integer IPv4 candidates; no network access."""
import ipaddress
import re

def normalize(value: str) -> str:
    value = value.strip()
    if re.fullmatch(r'0[xX][0-9a-fA-F]+', value):
        number = int(value, 16)
    elif re.fullmatch(r'0[0-7]+', value):
        number = int(value, 8)
    elif re.fullmatch(r'(?:0|[1-9][0-9]*)', value):
        number = int(value, 10)
    else:
        return str(ipaddress.IPv4Address(value))
    return str(ipaddress.IPv4Address(number))

if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('address')
    args = parser.parse_args()
    try:
        print(normalize(args.address))
    except ValueError as exc:
        parser.error(str(exc))

"""Recognize portable IPv4 pseudonyms while keeping their display labels."""
from ipaddress import IPv4Address
import re

PSEUDONYM = r'ip4~[0-9a-f]{8}'
IPV4_LITERAL = r'(?:[0-9]{1,3}\.){3}[0-9]{1,3}'
IPV4_SUFFIX = rf'(?:/(?:{IPV4_LITERAL}|[0-9]{{1,3}}))?'
PSEUDONYM_HOST = re.compile(PSEUDONYM + r'\Z')


def ipv4_label(address):
    return f'ip4~{int(address):08x}'


def is_pseudonym(value):
    return PSEUDONYM_HOST.fullmatch(value.partition('/')[0]) is not None


def numeric_address(value):
    """Use a decoded value only for parsing and subnet membership checks."""
    host, separator, suffix = value.partition('/')
    if PSEUDONYM_HOST.fullmatch(host):
        return str(IPv4Address(int(host[4:], 16))) + separator + suffix
    return value

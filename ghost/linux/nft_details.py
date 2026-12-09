"""Loss-aware projection of the libnftables JSON expression language."""
from ipaddress import ip_interface
import re

from address_labels import numeric_address

REFERENCES = {
    'ct': {'state', 'status', 'direction', 'mark', 'zone', 'expiration', 'helper', 'label', 'packets', 'bytes',
           'avgpkt', 'l3proto', 'protocol', 'saddr', 'daddr', 'src', 'dst', 'proto-src', 'proto-dst'},
    'meta': {'iif', 'oif', 'iifname', 'oifname', 'iiftype', 'oiftype', 'l4proto', 'nfproto', 'protocol',
             'mark', 'length', 'pkttype', 'priority', 'cpu', 'ibrname', 'obrname', 'iifgroup', 'oifgroup'},
    'payload': {'saddr', 'daddr', 'sport', 'dport', 'protocol', 'nexthdr', 'flags', 'type', 'code', 'id',
                'ttl', 'hoplimit', 'dscp', 'ecn', 'length', 'version', 'frag-off', 'hdrlength', 'priority'},
}
PROTOCOLS = {'ip', 'ip6', 'inet', 'ipv4', 'ipv6', 'tcp', 'udp', 'sctp', 'dccp', 'udplite', 'icmp', 'icmpv6',
             'arp', 'ether', 'vlan', 'gre', 'esp', 'ah', 'igmp', 'th'}
SYMBOLS = PROTOCOLS | {'new', 'established', 'related', 'invalid', 'untracked', 'original', 'reply',
                       'expected', 'seen-reply', 'assured', 'confirmed', 'snat', 'dnat', 'dying', 'offload',
                       'hw-offload', 'syn', 'fin', 'rst', 'ack', 'urg', 'psh', 'ecn', 'cwr',
                       'echo-request', 'echo-reply', 'destination-unreachable', 'port-unreachable', 'time-exceeded',
                       'packet-too-big', 'nd-router-solicit', 'nd-router-advert', 'nd-neighbor-solicit',
                       'nd-neighbor-advert', 'multicast', 'broadcast', 'unicast', 'host', 'otherhost',
                       'local', 'blackhole', 'unreachable', 'prohibit', 'default', 'tcp-reset'}
REL = {'==', '!=', '<', '>', '<=', '>=', 'in', 'not in'}
LOGIC = {'&', '|', '^', '<<', '>>', 'and', 'or', 'not'}
COLLECTIONS = {'set', 'range', 'concat', 'list'}
VERDICTS = {'accept', 'drop', 'return', 'continue', 'jump', 'goto', 'reject', 'notrack'}
NAT = {'dnat', 'snat', 'redirect', 'masquerade'}
NAT_FLAGS = {'random', 'fully-random', 'persistent'}
TIMES = {'second', 'minute', 'hour', 'day', 'week', 'seconds', 'minutes', 'hours', 'days', 'weeks'}
UNITS = {'packets', 'bytes', 'kbytes', 'mbytes', 'gbytes'}
REJECT_TYPES = {'tcp reset', 'tcp', 'icmp', 'icmpv6', 'icmpx', 'default'}
UNSUPPORTED = {'unknown', 'match', 'selector', 'operand', 'limit', 'nat', 'counter', 'queue', 'log',
               'mangle', 'map', 'vmap', 'flow', 'flowtable', 'fwd', 'dup', 'synproxy', 'quota', 'ct helper',
               'ct timeout', 'ct expectation', 'xt', 'element', 'list_limit', 'field'}
LABEL = re.compile(r'(?:[a-z]+-[0-9]{1,6}|filter|nat|mangle|raw|security|input|output|forward|prerouting|postrouting)\Z')
IFACE = re.compile(r'[A-Za-z0-9_.:@+*-]{1,32}\Z')
MAX_TERMS = 96
MAX_DEPTH = 10
SET_CHUNK = 128


def atom(value, allowed):
    return isinstance(value, str) and value in allowed


def number(value):
    return type(value) is int and 0 <= value < 2**64


def address(value):
    if not isinstance(value, str) or len(value) > 50 or '%' in value:
        return False
    try:
        ip_interface(numeric_address(value))
    except ValueError:
        return False
    return True


def string_match(value, pattern):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def valid(node, depth=0):
    if not isinstance(node, dict) or depth > MAX_DEPTH or not isinstance((op := node.get('op')), str):
        return False
    fields = node.keys() - {'op'}
    child = lambda value: valid(value, depth + 1)
    if op in COLLECTIONS | LOGIC:
        values = node.get('items')
        return (fields == {'items'} and isinstance(values, list) and len(values) <= SET_CHUNK
                and (op != 'range' or len(values) == 2) and all(child(item) for item in values))
    if op == 'match':
        return fields == {'operator', 'left', 'right'} and atom(node['operator'], REL) and child(node['left']) and child(node['right'])
    if op in REFERENCES:
        return (fields <= {'key', 'protocol', 'direction', 'family'} and 'key' in fields
                and atom(node['key'], REFERENCES[op]) and ('protocol' not in node or atom(node['protocol'], PROTOCOLS))
                and ('direction' not in node or atom(node['direction'], {'original', 'reply'}))
                and ('family' not in node or atom(node['family'], {'ip', 'ip6', 'inet', 'ipv4', 'ipv6'})))
    if op in ('number', 'symbol', 'address', 'interface', 'set_ref', 'unsupported'):
        checks = {'number': number, 'symbol': lambda value: atom(value, SYMBOLS), 'address': address,
                  'interface': lambda value: string_match(value, IFACE), 'set_ref': lambda value: string_match(value, LABEL),
                  'unsupported': lambda value: atom(value, UNSUPPORTED)}
        return fields == {'value'} and checks[op](node['value'])
    if op in VERDICTS:
        if op in ('jump', 'goto'):
            return fields == {'target'} and string_match(node['target'], LABEL)
        if op == 'reject':
            return (fields <= {'type', 'code'} and ('type' not in fields or atom(node['type'], REJECT_TYPES))
                    and ('code' not in fields or child(node['code'])))
        return not fields
    if op == 'counter':
        return (fields <= {'packets', 'bytes', 'name'} and all(number(node[k]) for k in ('packets', 'bytes') if k in node)
                and ('name' not in fields or string_match(node['name'], LABEL)))
    if op == 'limit':
        checks = {'rate': number, 'burst': number, 'per': lambda val: atom(val, TIMES), 'inv': lambda val: type(val) is bool,
                  'rate_unit': lambda val: atom(val, UNITS), 'burst_unit': lambda val: atom(val, UNITS),
                  'unit': lambda val: atom(val, UNITS), 'name': lambda val: string_match(val, LABEL)}
        return fields <= checks.keys() and bool(fields & {'rate', 'name'}) and all(checks[key](node[key]) for key in fields)
    if op in NAT:
        return (fields <= {'addr', 'port', 'family', 'flags'} and all(child(node[key]) for key in ('addr', 'port') if key in node)
                and ('family' not in fields or atom(node['family'], {'ip', 'ip6', 'inet'}))
                and ('flags' not in fields or isinstance(node['flags'], list) and len(node['flags']) <= 3
                     and all(atom(flag, NAT_FLAGS) for flag in node['flags'])))
    if op == 'element':
        return fields <= {'value', 'timeout', 'expires'} and 'value' in fields and child(node['value']) and all(
            number(node[key]) for key in ('timeout', 'expires') if key in node)
    return False


def unsupported(kind):
    return {'op': 'unsupported', 'value': kind if kind in UNSUPPORTED else 'unknown'}


def operand(raw, label, interface=False, depth=0):
    if depth >= MAX_DEPTH - 2:
        return unsupported('list_limit')
    recur = lambda item: operand(item, label, interface, depth + 1)
    if number(raw):
        return {'op': 'number', 'value': raw}
    if isinstance(raw, list):
        return ({'op': 'list', 'items': [recur(item) for item in raw]} if len(raw) <= SET_CHUNK
                else unsupported('list_limit'))
    if isinstance(raw, str):
        if raw.startswith('@'):
            return {'op': 'set_ref', 'value': label(raw[1:], 'set')}
        if interface and string_match(raw, IFACE):
            return {'op': 'interface', 'value': raw}
        if address(raw):
            return {'op': 'address', 'value': raw}
        if raw in SYMBOLS:
            return {'op': 'symbol', 'value': raw}
        return unsupported('operand')
    if not isinstance(raw, dict) or len(raw) != 1:
        return unsupported('operand')
    op, value = next(iter(raw.items()))
    if op in REFERENCES and isinstance(value, dict):
        key_name = 'field' if op == 'payload' else 'key'
        node = {'op': op, 'key': value.get(key_name)}
        for original, name in (('protocol', 'protocol'), ('dir', 'direction'), ('family', 'family')):
            if original in value:
                node[name] = value[original]
        return node if set(value) <= {key_name, 'protocol', 'dir', 'family'} and valid(node) else unsupported('selector')
    if op == 'prefix' and isinstance(value, dict) and 'addr' in value and 'len' in value:
        value = f"{value['addr']}/{value['len']}"
        return {'op': 'address', 'value': value} if address(value) else unsupported('operand')
    if op in COLLECTIONS | LOGIC and isinstance(value, list):
        node = {'op': op, 'items': [recur(item) for item in value[:SET_CHUNK]]}
        return node if len(value) <= SET_CHUNK and valid(node) else unsupported('list_limit')
    if op == 'elem' and isinstance(value, dict):
        node = {'op': 'element', 'value': recur(value.get('val'))}
        node.update({key: value[key] for key in ('timeout', 'expires') if key in value})
        return node if valid(node) else unsupported('element')
    return unsupported(op)


def statement(raw, label):
    if not isinstance(raw, dict) or len(raw) != 1:
        return unsupported('unknown')
    op, value = next(iter(raw.items()))
    node = {'op': op}
    if op == 'match' and isinstance(value, dict):
        left = operand(value.get('left'), label)
        interface = left.get('op') == 'meta' and left.get('key') in ('iifname', 'oifname', 'ibrname', 'obrname')
        node.update(operator=value.get('op'), left=left, right=operand(value.get('right'), label, interface))
    elif op in ('jump', 'goto') and isinstance(value, dict):
        node['target'] = label(value.get('target'), 'chain')
    elif op == 'reject' and isinstance(value, dict):
        if 'type' in value:
            node['type'] = value['type']
        if 'expr' in value:
            node['code'] = operand(value['expr'], label)
        if set(value) - {'type', 'expr'}:
            return unsupported('field')
    elif op in ('counter', 'limit') and isinstance(value, str):
        node['name'] = label(value, op)
    elif op in ('counter', 'limit') and isinstance(value, dict):
        if 'op' in value:
            return unsupported(op)
        node.update(value)
    elif op in NAT and isinstance(value, dict):
        if 'op' in value:
            return unsupported('nat')
        node.update({key: operand(raw, label) if key in ('addr', 'port') else
                     [raw] if key == 'flags' and isinstance(raw, str) else raw for key, raw in value.items()})
    elif value is not None or op not in VERDICTS | NAT | {'counter'}:
        return unsupported(op)
    return node if valid(node) else unsupported(op)


def incomplete(value):
    if isinstance(value, dict):
        return value.get('op') == 'unsupported' or any(incomplete(item) for item in value.values())
    return isinstance(value, list) and any(incomplete(item) for item in value)


def redact(node, address_mask, interface_mask):
    if isinstance(node, list):
        return [redact(item, address_mask, interface_mask) for item in node]
    if not isinstance(node, dict):
        return node
    if node.get('op') == 'address':
        return {**node, 'value': address_mask(node['value'])}
    if node.get('op') == 'interface':
        return {**node, 'value': interface_mask(node['value'])}
    return {key: redact(value, address_mask, interface_mask) for key, value in node.items()}

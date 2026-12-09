"""Read-only views of Linux packet filtering."""
import json
import re
import shlex

import nft_details as detail
from policy_records import ACTIONS, FAMILIES, FIREWALL_SERVICES, HOOKS, MAX_RECORDS, PROTOCOLS
from policy_records import SHAPES, condition, is_int, is_ip, port

STANDARD = {'filter', 'nat', 'mangle', 'raw', 'security', 'input', 'output', 'forward', 'prerouting', 'postrouting'}
NEGATED = {'!=': 'neq', '==': 'eq', 'in': 'member', 'not in': 'not_member'}
NAT = {'dnat', 'snat', 'redirect', 'masquerade'}
NFT_FIELDS = {'saddr': 'source', 'daddr': 'destination', 'sport': 'source_port', 'dport': 'destination_port',
              'iifname': 'in_interface', 'oifname': 'out_interface', 'l4proto': 'protocol', 'state': 'state',
              'protocol': 'protocol', 'nexthdr': 'protocol'}


def labels():
    used = {}

    def label(value, kind):
        if not isinstance(value, str) or not value:
            return 'unknown-0'
        if value.lower() in STANDARD:
            return value.lower()
        key = (kind, value)
        return used.setdefault(key, f'{kind}-{len(used) + 1}')

    return label


def match(field, value, op='eq'):
    if field and isinstance(value, (str, int)):
        item = {'field': field, 'op': op, 'value': str(value)}
        if condition(item):
            return item
    return None


def add_counter(item, counter):
    if isinstance(counter, dict):
        for key in ('packets', 'bytes'):
            if is_int(counter.get(key)):
                item[key] = counter[key]


def nft_condition(expr, label):
    if not isinstance(expr, dict) or not isinstance(expr.get('left'), dict):
        return None
    left = expr['left']
    spec = next((left[k] for k in ('payload', 'meta', 'ct') if isinstance(left.get(k), dict)), {})
    field = NFT_FIELDS.get(spec.get('field', spec.get('key')))
    right = expr.get('right')
    op = NEGATED.get(expr.get('op'), 'eq')
    if expr.get('op') not in NEGATED:
        return None
    if isinstance(right, str) and right.startswith('@') and field:
        cond = {'field': 'set', 'value': label(right[1:], 'set'), 'selector': field,
                'op': 'not_member' if op in ('neq', 'not_member') else 'member'}
        return cond if condition(cond) else None
    if isinstance(right, dict):
        if isinstance(right.get('prefix'), dict):
            prefix = right['prefix']
            right = f"{prefix.get('addr')}/{prefix.get('len')}"
        elif isinstance(right.get('range'), list) and len(right['range']) == 2:
            right = '-'.join(map(str, right['range']))
        elif isinstance(right.get('set'), list):
            values = [str(x) for x in right['set'] if isinstance(x, (str, int))]
            cond = {'field': field, 'values': values, 'op': 'not_in' if op in ('neq', 'not_member') else 'in'}
            return cond if len(values) == len(right['set']) and condition(cond) else None
    return match(field, right, op)


def nft_rules(raw, maximal=False):
    data = json.loads(raw)
    if not isinstance(data, dict) or not isinstance(data.get('nftables'), list):
        raise ValueError('Некорректный вывод nftables.')
    label = labels()
    counters = {(obj.get('family'), obj.get('table'), obj.get('name')): obj
                for entry in data['nftables'] if isinstance(entry, dict)
                and isinstance((obj := entry.get('counter')), dict)
                and all(isinstance(obj.get(k), str) for k in ('family', 'table', 'name'))}
    order = {}
    out = []
    for entry in data['nftables']:
        if not isinstance(entry, dict) or len(entry) != 1:
            raise ValueError('Некорректный элемент nftables.')
        kind, value = next(iter(entry.items()))
        if kind == 'metainfo' or not maximal and kind in ('table', 'counter'):
            continue
        if not isinstance(value, dict):
            raise ValueError('Некорректный элемент nftables.')
        allowed = ('chain', 'rule', 'set', 'map', 'flowtable', 'quota', 'table', 'counter', 'limit')
        if kind not in allowed:
            item = {'mechanism': 'nftables', 'type': 'engine'}
            if maximal:
                item.update(expressions=[detail.unsupported(kind)], unsupported_count=1)
            out.append((item, 'partial'))
            continue
        family = value.get('family')
        item = {'mechanism': 'nftables', 'type': kind if kind in ('chain', 'rule', 'set') else 'engine',
                'family': family if family in FAMILIES else 'unknown', 'table': label(value.get('table'), 'table')}
        chain = value.get('chain') if kind == 'rule' else value.get('name')
        mode = 'runtime'
        if maximal and is_int(value.get('handle')):
            item['handle'] = value['handle']
        if kind == 'chain':
            item['chain'] = label(chain, 'chain')
            for key, allowed in (('hook', HOOKS), ('policy', ACTIONS)):
                if value.get(key) in allowed:
                    item[key] = value[key]
            if is_int(value.get('prio'), -2**31, 2**31-1):
                item['priority'] = value['prio']
            if maximal:
                if value.get('type') in ('filter', 'nat', 'route'):
                    item['chain_type'] = value['type']
                if detail.string_match(value.get('dev'), detail.IFACE):
                    item['interface'] = value['dev']
        elif kind == 'set':
            item['target'] = label(value.get('name'), 'set')
            entries = value.get('elem', [])
            if isinstance(entries, list):
                item['entry_count'] = len(entries)
                item['entries'] = [x for x in entries[:64] if is_ip(x)]
                if len(item['entries']) != len(entries):
                    mode = 'partial'
                if maximal:
                    flags = value.get('flags', [])
                    types = value.get('type', [])
                    if isinstance(types, str):
                        types = [types]
                    mode = 'runtime'
                    if SHAPES['firewall']['set_flags'](flags):
                        item['set_flags'] = flags
                    else:
                        mode = 'partial'
                    if SHAPES['firewall']['set_types'](types):
                        item['set_types'] = types
                    else:
                        mode = 'partial'
                    for offset in range(0, len(entries), detail.SET_CHUNK):
                        terms = [detail.operand(term, label, 'ifname' in types)
                                 for term in entries[offset:offset + detail.SET_CHUNK]]
                        skipped = sum(detail.incomplete(term) for term in terms)
                        out.append(({**{k: v for k, v in item.items() if k != 'entries'}, 'type': 'set_elements', 'order': offset,
                                     'expressions': terms, 'unsupported_count': skipped},
                                    'partial' if skipped else 'runtime'))
                        if skipped:
                            mode = 'partial'
        elif kind == 'rule':
            item['chain'] = label(chain, 'chain')
            key = (item['family'], item['table'], item['chain'])
            order[key] = order.get(key, 0) + 1
            item.update(order=order[key], conditions=[], actions=[])
            exprs = value.get('expr')
            if not isinstance(exprs, list):
                raise ValueError('Некорректное выражение nftables.')
            for expr in exprs[:32]:
                if not isinstance(expr, dict) or len(expr) != 1:
                    mode = 'partial'
                    continue
                op, argument = next(iter(expr.items()))
                if op == 'match':
                    cond = nft_condition(argument, label)
                    if cond:
                        item['conditions'].append(cond)
                        payload = argument['left'].get('payload')
                        if isinstance(payload, dict) and payload.get('protocol') in PROTOCOLS:
                            implicit = match('protocol', payload['protocol'])
                            if implicit not in item['conditions'] and len(item['conditions']) < 32:
                                item['conditions'].append(implicit)
                    else:
                        mode = 'partial'
                elif op == 'counter':
                    counter = counters.get((family, value.get('table'), argument)) if isinstance(argument, str) else argument
                    add_counter(item, counter)
                elif op in ACTIONS:
                    if len(item['actions']) < 15:
                        item['actions'].append(op)
                    if op not in ('log', 'limit'):
                        item['action'] = op
                    if op in ('jump', 'goto') and isinstance(argument, dict):
                        item['target'] = label(argument.get('target'), 'chain')
                    if op in NAT and isinstance(argument, dict):
                        if is_ip(argument.get('addr')):
                            item['translated_address'] = argument['addr']
                        if port(str(argument.get('port'))):
                            item['translated_port'] = str(argument['port'])
                        if set(argument) - {'addr', 'port', 'family'} or ('addr' in argument and 'translated_address' not in item):
                            mode = 'partial'
                else:
                    mode = 'partial'
            if len(exprs) > 32 or len(item['conditions']) > 32:
                mode = 'partial'
                item['conditions'] = item['conditions'][:32]
            if maximal:
                terms = [detail.statement(expr, label) for expr in exprs[:detail.MAX_TERMS]]
                skipped = sum(detail.incomplete(term) for term in terms) + max(0, len(exprs) - detail.MAX_TERMS)
                item.update(expressions=terms, unsupported_count=skipped)
                mode = 'partial' if skipped else 'runtime'
        elif kind == 'table' and maximal:
            item.update(type='table', table=label(value.get('name'), 'table'))
        elif kind in ('counter', 'limit') and maximal:
            node = detail.statement({kind: {k: v for k, v in value.items() if k not in ('name', 'family', 'table', 'handle')}}, label)
            skipped = int(detail.incomplete(node))
            item.update(type=kind + '_object', target=label(value.get('name'), kind),
                        expressions=[node], unsupported_count=skipped)
            mode = 'partial' if skipped else 'runtime'
        else:
            mode = 'partial'
            if maximal:
                item.update(expressions=[detail.unsupported(kind)], unsupported_count=1)
        out.append((item, mode))
        if len(out) > (16000 if maximal else MAX_RECORDS['firewall']):
            break
    return out


XT_FIELDS = {'-s': 'source', '--source': 'source', '-d': 'destination', '--destination': 'destination',
             '-i': 'in_interface', '--in-interface': 'in_interface', '-o': 'out_interface',
             '--out-interface': 'out_interface', '-p': 'protocol', '--protocol': 'protocol',
             '--sport': 'source_port', '--source-port': 'source_port', '--dport': 'destination_port',
             '--destination-port': 'destination_port', '--ctstate': 'state', '--state': 'state'}
XT_LIST_FIELDS = {'--sports': 'source_port', '--source-ports': 'source_port',
                  '--dports': 'destination_port', '--destination-ports': 'destination_port',
                  '--ctstate': 'state', '--state': 'state'}
XT_HOOKS = {item.upper(): item for item in HOOKS if item != 'unknown'}
COUNTER = re.compile(r'^\[([0-9]{1,20}):([0-9]{1,20})\]\s*')


def translation(value, item):
    host, sep, number = value.rpartition(':')
    if is_ip(value):
        item['translated_address'] = value
    elif sep and is_ip(host.strip('[]')) and port(number):
        item.update(translated_address=host.strip('[]'), translated_port=number)
    else:
        return False
    return True


def xt_rules(raw, mechanism):
    label = labels()
    family = 'ip6' if mechanism.startswith('ip6') else 'ip'
    if mechanism == 'ebtables':
        family = 'bridge'
    table = 'unknown-0'
    order = {}
    out = []
    for line in raw.splitlines():
        if line.startswith(('#', 'COMMIT')) or not line.strip():
            continue
        if line.startswith('*'):
            table = label(line[1:], 'table')
            continue
        base = {'mechanism': mechanism, 'family': family, 'table': table}
        if line.startswith(':'):
            parts = line[1:].split()
            if len(parts) < 2:
                raise ValueError('Некорректная цепочка iptables.')
            chain, policy = parts[:2]
            row = {**base, 'type': 'chain', 'chain': label(chain, 'chain')}
            if policy.lower() in ACTIONS:
                row['policy'] = policy.lower()
            if chain in XT_HOOKS:
                row['hook'] = XT_HOOKS[chain]
            if len(parts) > 2 and (c := COUNTER.match(parts[2])):
                add_counter(row, {'packets': int(c[1]), 'bytes': int(c[2])})
            out.append((row, 'runtime'))
        else:
            c = COUNTER.match(line)
            args = shlex.split(line[c.end():] if c else line)
            if len(args) < 2 or args[0] != '-A':
                out.append(({**base, 'type': 'engine'}, 'partial'))
                continue
            chain = label(args[1], 'chain')
            key = table, chain
            order[key] = order.get(key, 0) + 1
            row = {**base, 'type': 'rule', 'chain': chain, 'order': order[key], 'conditions': []}
            if c:
                add_counter(row, {'packets': int(c[1]), 'bytes': int(c[2])})
            words = iter(args[2:])
            negate = False
            mode = 'runtime'
            for word in words:
                if word == '!':
                    negate = True
                    continue
                if word in XT_LIST_FIELDS:
                    field = XT_LIST_FIELDS[word]
                    values = next(words, '').lower().split(',')
                    cond = {'field': field, 'op': 'not_in' if negate else 'in', 'values': values}
                    if condition(cond) and len(row['conditions']) < 32:
                        row['conditions'].append(cond)
                    else:
                        mode = 'partial'
                elif word in XT_FIELDS:
                    field = XT_FIELDS[word]
                    cond = match(field, next(words, ''), 'neq' if negate else 'eq')
                    if cond and len(row['conditions']) < 32:
                        row['conditions'].append(cond)
                    else:
                        mode = 'partial'
                elif word in ('-j', '--jump', '-g', '--goto'):
                    target = next(words, '')
                    if target.lower() in ACTIONS:
                        row['action'] = target.lower()
                    else:
                        row.update(action='goto' if word in ('-g', '--goto') else 'jump', target=label(target, 'chain'))
                elif word in ('--to-destination', '--to-source'):
                    if not translation(next(words, ''), row):
                        mode = 'partial'
                elif word in ('--to-ports', '--to-port'):
                    number = next(words, '')
                    if port(number):
                        row['translated_port'] = number
                    else:
                        mode = 'partial'
                elif word in ('-m', '--match'):
                    if next(words, '') not in PROTOCOLS | {'state', 'conntrack', 'comment', 'multiport'}:
                        mode = 'partial'
                elif word == '--comment':
                    next(words, '')
                else:
                    mode = 'partial'
                negate = False
            out.append((row, mode))
        if len(out) > MAX_RECORDS['firewall']:
            break
    return out


def firewalld(raw, policies=False):
    label = labels()
    rows = []
    current = None
    for line in raw.splitlines():
        if not line.strip():
            current = None
            continue
        if line[0] not in ' \t':
            fields = line.split()
            current = {'mechanism': 'firewalld', 'type': 'policy' if policies else 'zone',
                       'chain': label(fields[0], 'policy' if policies else 'zone')}
            if '(active)' in fields:
                current['active'] = True
            rows.append((current, 'partial'))
            continue
        if current is None:
            continue
        key, _, content = line.strip().partition(':')
        content = content.strip()
        if key == 'target' and content.lower() in ACTIONS:
            current['policy'] = content.lower()
        if key == 'masquerade' and content in ('yes', 'no'):
            current['masquerade'] = content == 'yes'
        if key == 'services':
            for value in content.split()[:32]:
                service = value if value in FIREWALL_SERVICES else label(value, 'service')
                rows.append(({**current, 'type': 'rule', 'action': 'accept', 'service': service}, 'partial'))
        if key in ('interfaces', 'sources', 'ports', 'protocols'):
            for value in content.split()[:32]:
                row = {**current, 'type': 'rule', 'conditions': []}
                if key == 'ports':
                    number, _, protocol = value.partition('/')
                    parts = [match('destination_port', number), match('protocol', protocol)]
                else:
                    field = {'interfaces': 'in_interface', 'sources': 'source', 'protocols': 'protocol'}[key]
                    parts = [match(field, value)]
                if all(parts):
                    row['conditions'] = parts
                    if key in ('ports', 'protocols'):
                        row['action'] = 'accept'
                    rows.append((row, 'partial'))
        if key == 'forward-ports':
            for spec in content.split()[:32]:
                fields = dict(re.findall(r'(port|proto|toport|toaddr)=([^:\s]+)', spec))
                row = {**current, 'type': 'rule', 'action': 'redirect', 'conditions': []}
                for field, key in [('destination_port', 'port'), ('protocol', 'proto')]:
                    if (part := match(field, fields.get(key))):
                        row['conditions'].append(part)
                if port(fields.get('toport')):
                    row['translated_port'] = fields['toport']
                if is_ip(fields.get('toaddr')):
                    row.update(action='dnat', translated_address=fields['toaddr'])
                if row['conditions']:
                    rows.append((row, 'partial'))
    return rows


def ufw_rules(raw):
    status = re.search(r'^Status: (active|inactive)\s*$', raw, re.MULTILINE)
    if status is None:
        raise ValueError('Не распознано состояние UFW.')
    rows = [({'mechanism': 'ufw', 'type': 'engine', 'enabled': status[1] == 'active'}, 'runtime')]
    actions = {'allow': 'accept', 'deny': 'drop', 'reject': 'reject', 'limit': 'limit'}
    for policy, mode in re.findall(r'(allow|deny|reject|limit)\s*\((incoming|outgoing|routed)\)', raw):
        hook = {'incoming': 'input', 'outgoing': 'output', 'routed': 'forward'}[mode]
        rows.append(({'mechanism': 'ufw', 'type': 'chain', 'hook': hook, 'policy': actions[policy]}, 'runtime'))
    for line in raw.splitlines():
        item = re.match(r'^(.+?)\s{2,}(ALLOW|DENY|REJECT|LIMIT)(?:\s+(IN|OUT|FWD))?\s{2,}(.+)$', line)
        if item is None:
            continue
        destination, action, direction, source = item.groups()
        row = {'mechanism': 'ufw', 'type': 'rule', 'action': actions[action.lower()],
               'hook': {'IN': 'input', 'OUT': 'output', 'FWD': 'forward'}.get(direction, 'input'),
               'order': len(rows), 'conditions': []}
        for field, value in (('destination', destination), ('source', source)):
            token = value.split()[0]
            number, _, protocol = token.partition('/')
            piece = match(field, token)
            if piece:
                row['conditions'].append(piece)
            elif field == 'destination' and port(number):
                row['conditions'].append(match('destination_port', number))
                if (piece := match('protocol', protocol)):
                    row['conditions'].append(piece)
        if '(v6)' in destination or '(v6)' in source:
            row['family'] = 'ip6'
        rows.append((row, 'partial'))
    return rows


def collect_firewall(sources):
    observe = sources.observe
    status = observe('firewall', 'nftables', ['nft', '-j', 'list', 'ruleset'],
                     lambda raw: nft_rules(raw, sources.maximal))
    for name in ('iptables', 'ip6tables'):
        version = sources.sources.run([name, '--version'])[0] if sources.maximal and status in ('available', 'empty') else ''
        nft_backend = '(nf_tables)' in (version or '')

        def parse(raw, name=name):
            backend = name + '-nft' if nft_backend or '(nf_tables)' in raw else name
            return xt_rules(raw, backend)

        if sources.maximal and status in ('available', 'empty'):
            def projected(raw, parse=parse):
                rows = parse(raw)
                if nft_backend or '(nf_tables)' in raw:
                    return [], len(rows)
                return rows, 0
            sources.observe_filtered('firewall', name, [name + '-save', '-c'], projected, 'duplicate_view')
        else:
            observe('firewall', name, [name + '-save', '-c'], parse)
    observe('firewall', 'firewalld', ['firewall-cmd', '--list-all-zones'], firewalld)
    observe('firewall', 'firewalld', ['firewall-cmd', '--list-all-policies'], lambda raw: firewalld(raw, True))
    observe('firewall', 'ufw', ['ufw', 'status', 'verbose'], ufw_rules)

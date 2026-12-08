"""Documentation addresses and synthetic interface names for UX screenshots."""
from test_intelligence import make_fixture, intel, wire

snapshot = make_fixture(second=True)
source = 'ip -j address'
extra = [
    dict(kind='address', entity='2001:db8:31a:1140:face:9ab0:cafe:8d2e/64',
         source=source, detail='', via='test0', confidence='confirmed'),
    dict(kind='segment', entity='2001:db8:31a:1140::/64',
         source=source, detail='Prefix of local interface address', via='test0', confidence='inferred'),
    dict(kind='neighbor', entity='2001:db8:31a:1140:face:feed:abba:10f6',
         source='ip -j neigh', detail='NUD=STALE · MAC=02:00:00:00:00:44',
         via='test0', confidence='confirmed'),
]
for item in extra:
    item['time'] = snapshot['time']
snapshot['facts'].extend(extra)
snapshot['notes'] = intel.Intelligence().update(snapshot)
print((b'H\t1\t1\n' + b''.join(wire.frames(snapshot, 3))).hex())

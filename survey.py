"""survey.py: the public DNS records behind the study.

    python3 survey.py names.txt raw.json

names.txt holds one domain on a line (a "rank,domain" line works too). Only DNS questions are asked, ten for each domain,
at most 200 a second spread over four public resolvers. Python 3.8 or later, nothing to install.
"""
import asyncio
import json
import random
import struct
import sys
import time

SERVERS = ['1.1.1.1', '8.8.8.8', '9.9.9.9', '1.0.0.1']
TYPES = {'A': 1, 'NS': 2, 'MX': 15, 'TXT': 16, 'AAAA': 28, 'DS': 43, 'CAA': 257}


def question(name, rtype, qid):
    head = struct.pack('>HHHHHH', qid, 0x0100, 1, 0, 0, 1)
    body = b''.join(bytes([len(p)]) + p.encode('ascii') for p in name.split('.')) + b'\0'
    return head + body + struct.pack('>HH', TYPES[rtype], 1) + b'\0' + struct.pack('>HHIH', 41, 1232, 0, 0)


def read_name(d, i):
    out, jumped, end, n = [], False, i, 0
    while True:
        n += 1
        if n > 120:
            raise ValueError('loop')
        k = d[i]
        if k & 0xC0:
            if not jumped:
                end = i + 2
            i = ((k & 0x3F) << 8) | d[i + 1]
            jumped = True
            continue
        if k == 0:
            return '.'.join(out).lower(), (end if jumped else i + 1)
        out.append(d[i + 1:i + 1 + k].decode('latin-1'))
        i += k + 1


def answers(d, rtype):
    flags, qd, an = struct.unpack('>HHH', d[2:8])
    i = 12
    for _ in range(qd):
        _, i = read_name(d, i)
        i += 4
    out = []
    for _ in range(an):
        _, i = read_name(d, i)
        t, _, _, n = struct.unpack('>HHIH', d[i:i + 10])
        i += 10
        if t == TYPES[rtype]:
            r = d[i:i + n]
            if rtype == 'TXT':
                j, s = 0, b''
                while j < n:
                    s += r[j + 1:j + 1 + r[j]]
                    j += r[j] + 1
                out.append(s.decode('utf-8', 'replace'))
            elif rtype == 'MX':
                out.append(read_name(d, i + 2)[0])
            elif rtype == 'NS':
                out.append(read_name(d, i)[0])
            elif rtype == 'CAA':
                out.append(r[2:2 + r[1]].decode('latin-1'))
            else:
                out.append(1)
        i += n
    return flags & 15, bool(flags & 0x0200), out


class Resolver(asyncio.DatagramProtocol):
    def __init__(self, ip):
        self.ip, self.waiting, self.next = ip, {}, 0.0

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        f = self.waiting.pop(struct.unpack('>H', data[:2])[0], None)
        if f and not f.done():
            f.set_result(data)

    async def slot(self):
        now = time.monotonic()
        self.next = max(self.next + 0.02, now)          # 50 questions a second to each
        await asyncio.sleep(self.next - now)

    async def ask(self, name, rtype):
        await self.slot()
        qid = random.randrange(65536)
        while qid in self.waiting:
            qid = random.randrange(65536)
        f = asyncio.get_running_loop().create_future()
        self.waiting[qid] = f
        q = question(name, rtype, qid)
        self.transport.sendto(q)
        try:
            data = await asyncio.wait_for(f, 5)
        finally:
            self.waiting.pop(qid, None)
        rcode, cut, out = answers(data, rtype)
        if cut:
            r, w = await asyncio.wait_for(asyncio.open_connection(self.ip, 53), 6)
            w.write(struct.pack('>H', len(q)) + q)
            n = struct.unpack('>H', await asyncio.wait_for(r.readexactly(2), 6))[0]
            rcode, cut, out = answers(await asyncio.wait_for(r.readexactly(n), 6), rtype)
            w.close()
        return rcode, out


async def main():
    todo = [line.strip().split(',')[-1].lower() for line in open(sys.argv[1]) if line.strip()]
    loop = asyncio.get_running_loop()
    pool = [(await loop.create_datagram_endpoint(lambda ip=ip: Resolver(ip), remote_addr=(ip, 53)))[1] for ip in SERVERS]
    result, done = {}, 0

    async def ask(name, rtype):
        order = random.sample(pool, len(pool))
        for r in order:                                 # another resolver when one fails or times out
            try:
                rcode, out = await r.ask(name, rtype)
                if rcode in (0, 3):
                    return {'rcode': rcode, 'out': out}
            except Exception:
                pass
        return {'rcode': -1, 'out': []}

    gate = asyncio.Semaphore(60)

    async def one(d):
        nonlocal done
        async with gate:
            asks = [(d, 'MX'), (d, 'TXT'), ('_dmarc.' + d, 'TXT'), (d, 'DS'), (d, 'A'), (d, 'AAAA'), ('www.' + d, 'AAAA'), (d, 'CAA'),
                    ('_mta-sts.' + d, 'TXT'), (d, 'NS')]
            got = await asyncio.gather(*(ask(n, t) for n, t in asks))
            result[d] = dict(zip(['mx', 'txt', 'dmarc', 'ds', 'a', 'aaaa', 'www6', 'caa', 'mtasts', 'ns'], got))
            done += 1
            if done % 500 == 0:
                print(done, len(todo), round(time.monotonic() - start), flush=True)

    start = time.monotonic()
    await asyncio.gather(*(one(d) for d in todo))
    with open(sys.argv[2], 'w') as f:
        json.dump(result, f)
    failed = sum(1 for r in result.values() for k in r if r[k]['rcode'] == -1)
    print('done', len(result), 'domains,', failed, 'questions without an answer')


if len(sys.argv) != 3:
    sys.exit(__doc__)
asyncio.run(main())

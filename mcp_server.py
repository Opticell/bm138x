# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Opticell Limited
# Derived from cgminer's driver-gekko.c (GPL-3.0-or-later); see NOTICE.
"""MCP server exposing proof-of-work stamp minting to agents.

Speaks MCP over stdio as line-delimited JSON-RPC 2.0. No dependencies beyond
the standard library, so it runs wherever Python does.

Tools:
    mint_stamp     burn work to produce a stamp bound to a payload
    verify_stamp   check a stamp (cheap; no hardware needed)
    backend_status what is doing the hashing and how fast
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from bm138x.pow import stamp
from bm138x.pow.backends import select_backend

PROTOCOL_VERSION = '2024-11-05'
SERVER_INFO = {'name': 'bm138x-pow', 'version': '0.1.0'}
MAX_BITS = 48
MAX_TIMEOUT = 300.0

_state = {'backend': None, 'all': []}


def get_backend():
    if _state['backend'] is None:
        chosen, allb = select_backend(prefer_asic=True)
        _state['backend'], _state['all'] = chosen, allb
    return _state['backend']


TOOLS = [
    {
        'name': 'mint_stamp',
        'description': (
            'Mint a proof-of-work stamp bound to a payload. The stamp proves '
            'that real computational work was burned for this specific payload '
            'and identity, which a server can use for rate-limiting or sybil '
            'resistance without requiring an account. Cost roughly doubles per '
            'added bit: 20 bits is sub-second, 32 bits is minutes on CPU. It '
            'proves expenditure, not trustworthiness or authorisation.'),
        'inputSchema': {
            'type': 'object',
            'properties': {
                'payload': {
                    'type': 'string',
                    'description': 'What the stamp is bound to, e.g. a request URI or body hash.'},
                'bits': {
                    'type': 'integer', 'minimum': 1, 'maximum': MAX_BITS,
                    'description': 'Difficulty in leading zero bits. Each +1 doubles expected work.'},
                'identity': {'type': 'string', 'description': 'Optional agent identity to bind.'},
                'context': {'type': 'string', 'description': 'Optional server-issued challenge (anti-replay).'},
                'timeout_s': {'type': 'number', 'description': 'Give up after this long. Default 60.'},
            },
            'required': ['payload', 'bits'],
        },
    },
    {
        'name': 'verify_stamp',
        'description': (
            'Verify a proof-of-work stamp. Costs one double-SHA256, so a server '
            'can call it per request. Checks the work meets the claimed '
            'difficulty, that the stamp is bound to the expected payload and '
            'identity, and that it has not expired.'),
        'inputSchema': {
            'type': 'object',
            'properties': {
                'stamp': {'type': 'string', 'description': 'Hex-encoded 80-byte stamp.'},
                'payload': {'type': 'string', 'description': 'Payload it must be bound to.'},
                'identity': {'type': 'string', 'description': 'Identity it must be bound to.'},
                'min_bits': {'type': 'integer', 'description': 'Reject stamps below this difficulty.'},
                'max_age_s': {'type': 'number', 'description': 'Reject stamps older than this. Default 300.'},
            },
            'required': ['stamp'],
        },
    },
    {
        'name': 'backend_status',
        'description': 'Report which backend is minting (ASIC or CPU) and its throughput.',
        'inputSchema': {'type': 'object', 'properties': {}},
    },
]


def call_tool(name, args):
    if name == 'mint_stamp':
        bits = int(args['bits'])
        if not 1 <= bits <= MAX_BITS:
            raise ValueError('bits must be between 1 and %d' % MAX_BITS)
        timeout = min(float(args.get('timeout_s', 60.0)), MAX_TIMEOUT)
        hdr = stamp.build_header(args['payload'], bits,
                                 identity=args.get('identity'),
                                 context=args.get('context', ''))
        backend = get_backend()
        result = backend.mint(hdr, bits, timeout=timeout)
        if result is None:
            return {'ok': False,
                    'reason': 'no stamp found within %.0fs at %d bits' % (timeout, bits),
                    'hint': 'lower the difficulty or raise timeout_s',
                    'backend': backend.name}
        out = result.to_dict()
        out['ok'] = True
        return out

    if name == 'verify_stamp':
        ok, why, info = stamp.verify(
            args['stamp'], payload=args.get('payload'),
            identity=args.get('identity'), min_bits=args.get('min_bits'),
            max_age_s=args.get('max_age_s', 300))
        return {'ok': ok, 'reason': why, **info}

    if name == 'backend_status':
        get_backend()
        return {'selected': _state['backend'].name,
                'backends': [b.status() for b in _state['all']]}

    raise ValueError('unknown tool: %s' % name)


def handle(msg):
    method = msg.get('method')
    mid = msg.get('id')

    if method == 'initialize':
        return {'jsonrpc': '2.0', 'id': mid, 'result': {
            'protocolVersion': PROTOCOL_VERSION,
            'capabilities': {'tools': {}},
            'serverInfo': SERVER_INFO}}

    if method in ('notifications/initialized', 'notifications/cancelled'):
        return None

    if method == 'tools/list':
        return {'jsonrpc': '2.0', 'id': mid, 'result': {'tools': TOOLS}}

    if method == 'tools/call':
        params = msg.get('params') or {}
        try:
            payload = call_tool(params.get('name'), params.get('arguments') or {})
            return {'jsonrpc': '2.0', 'id': mid, 'result': {
                'content': [{'type': 'text', 'text': json.dumps(payload, indent=2)}],
                'isError': not payload.get('ok', True)}}
        except Exception as e:
            return {'jsonrpc': '2.0', 'id': mid, 'result': {
                'content': [{'type': 'text', 'text': '%s: %s' % (type(e).__name__, e)}],
                'isError': True}}

    if mid is None:
        return None
    return {'jsonrpc': '2.0', 'id': mid,
            'error': {'code': -32601, 'message': 'method not found: %s' % method}}


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = handle(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + '\n')
            sys.stdout.flush()


if __name__ == '__main__':
    main()

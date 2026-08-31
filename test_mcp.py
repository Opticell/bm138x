# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Opticell Limited
# Derived from cgminer's driver-gekko.c (GPL-3.0-or-later); see NOTICE.
"""Drive the MCP server over stdio exactly as a client would."""
import json
import subprocess
import os
import sys

REQS = [
    {'jsonrpc': '2.0', 'id': 1, 'method': 'initialize',
     'params': {'protocolVersion': '2024-11-05', 'capabilities': {},
                'clientInfo': {'name': 'test', 'version': '0'}}},
    {'jsonrpc': '2.0', 'method': 'notifications/initialized'},
    {'jsonrpc': '2.0', 'id': 2, 'method': 'tools/list'},
    {'jsonrpc': '2.0', 'id': 3, 'method': 'tools/call',
     'params': {'name': 'backend_status', 'arguments': {}}},
    {'jsonrpc': '2.0', 'id': 4, 'method': 'tools/call',
     'params': {'name': 'mint_stamp',
                'arguments': {'payload': 'mcp://registry/agents/register',
                              'bits': 40, 'identity': 'agent-alpha',
                              'context': 'chal-7f3a', 'timeout_s': 240}}},
]

proc = subprocess.run(
    [sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'mcp_server.py')],
    input='\n'.join(json.dumps(r) for r in REQS) + '\n',
    capture_output=True, text=True, timeout=300)

if proc.stderr.strip():
    print('--- stderr ---')
    print(proc.stderr.strip()[:2000])
    print()

minted = None
for line in proc.stdout.splitlines():
    if not line.strip():
        continue
    msg = json.loads(line)
    mid = msg.get('id')
    res = msg.get('result', {})
    if mid == 1:
        print('initialize   ->', res['serverInfo'], res['protocolVersion'])
    elif mid == 2:
        print('tools/list   ->', [t['name'] for t in res['tools']])
    elif mid == 3:
        print('backend      ->', res['content'][0]['text'])
    elif mid == 4:
        print('mint_stamp   ->', res['content'][0]['text'])
        payload = json.loads(res['content'][0]['text'])
        if payload.get('ok'):
            minted = payload['stamp']

# Round-trip: verify the minted stamp in a second server invocation.
if minted:
    checks = [
        {'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {}},
        {'jsonrpc': '2.0', 'id': 5, 'method': 'tools/call',
         'params': {'name': 'verify_stamp',
                    'arguments': {'stamp': minted,
                                  'payload': 'mcp://registry/agents/register',
                                  'identity': 'agent-alpha', 'min_bits': 40}}},
        {'jsonrpc': '2.0', 'id': 6, 'method': 'tools/call',
         'params': {'name': 'verify_stamp',
                    'arguments': {'stamp': minted,
                                  'payload': 'mcp://registry/agents/register',
                                  'min_bits': 32}}},
    ]
    p2 = subprocess.run([sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'mcp_server.py')],
                        input='\n'.join(json.dumps(r) for r in checks) + '\n',
                        capture_output=True, text=True, timeout=120)
    for line in p2.stdout.splitlines():
        msg = json.loads(line)
        if msg.get('id') in (5, 6):
            label = 'verify(ok)  ' if msg['id'] == 5 else 'verify(32b) '
            print(label, '->', msg['result']['content'][0]['text'].replace('\n', ' '))

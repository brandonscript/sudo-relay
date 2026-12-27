"""Real subprocess disconnects must never replay mutating requests."""
import json,os,select,subprocess,sys,tempfile,time,unittest
from pathlib import Path

BACKEND='''import json,os,sys,time
from pathlib import Path
control,log=map(Path,sys.argv[1:])
for line in sys.stdin:
 m=json.loads(line);method=m.get('method');mode=control.read_text()
 with log.open('a') as out:out.write(json.dumps(m)+'\\n')
 if method=='initialize':
  if mode=='offline':sys.exit(1)
  result={'protocolVersion':'2025-03-26','capabilities':{'tools':{},'resources':{}},'serverInfo':{'name':'fixture','version':'1'}}
  if mode=='changed':result['protocolVersion']='incompatible'
 elif method in ('tools/call','approve'):
  if mode=='drop':sys.exit(1)
  if m.get('params',{}).get('name')=='hold':
   held=m['id'];print(json.dumps({'jsonrpc':'2.0','method':'fixture/holding'}),flush=True);continue
  result={'content':[{'type':'text','text':'status returned'}],'structuredContent':{'state':'complete'}}
 elif method=='notifications/cancelled':
  print(json.dumps({'jsonrpc':'2.0','id':held,'error':{'code':-32800,'message':'cancelled'}}),flush=True);continue
 elif method=='tools/list':result={'tools':[]}
 elif method=='resources/read':result={'contents':[{'text':control.read_text()}]}
 elif method=='server-request':
  print(json.dumps({'jsonrpc':'2.0','id':0,'method':'ping'}),flush=True);continue
 elif 'method' not in m:
  print(json.dumps({'jsonrpc':'2.0','method':'fixture/reverse-result','params':{'original_id':m['id']}}),flush=True);continue
 else:continue
 print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':result}),flush=True)
'''

class BridgeTests(unittest.TestCase):
    def setUp(self):
        self.directory=tempfile.TemporaryDirectory();self.root=Path(self.directory.name)
        self.control=self.root/'control';self.control.write_text('ready');self.log=self.root/'log'
        backend=self.root/'backend.py';backend.write_text(BACKEND)
        self.child=subprocess.Popen([sys.executable,'-I',str(Path(__file__).with_name('mcp_bridge.py')),'--',sys.executable,'-u',str(backend),str(self.control),str(self.log)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0)
        self.notifications=[]
        self.send({'id':1,'method':'initialize','params':{'protocolVersion':'2025-03-26','capabilities':{},'clientInfo':{'name':'any-client','version':'1'}}})
        self.initial=self.response(1)
        self.send({'method':'notifications/initialized'})
    def tearDown(self):
        self.child.stdin.close()
        try:self.child.wait(timeout=3)
        except subprocess.TimeoutExpired:self.child.kill();self.child.wait()
        self.child.stdout.close();self.child.stderr.close();self.directory.cleanup()
    def send(self,message):
        self.child.stdin.write((json.dumps({'jsonrpc':'2.0',**message})+'\n').encode());self.child.stdin.flush()
    def message(self):
        if not select.select([self.child.stdout],[],[],5)[0]:self.fail('bridge response timed out')
        line=self.child.stdout.readline()
        if not line:self.fail('bridge terminated: '+self.child.stderr.read().decode())
        return json.loads(line)
    def response(self,identifier):
        while True:
            value=self.message()
            if value.get('id')==identifier:return value
            self.notifications.append(value)
    def calls(self):return [json.loads(line) for line in self.log.read_text().splitlines()]
    def test_drop_after_command_or_approval_never_replays_and_status_recovers(self):
        for number,name in enumerate(('request_execution','approve'),10):
            self.control.write_text('drop')
            self.send({'id':number,'method':'tools/call','params':{'name':name,'arguments':{'id':'known-execution'}}})
            error=self.response(number)['error'];self.assertEqual(error['data']['delivery'],'unknown');self.assertFalse(error['data']['retry_safe'])
            self.assertIsNone(self.child.poll())
            self.control.write_text('ready')
            self.send({'id':number+100,'method':'tools/call','params':{'name':'execution_status','arguments':{'id':'known-execution'}}})
            self.assertEqual(self.response(number+100)['result']['structuredContent']['state'],'complete')
        for name in ('request_execution','approve'):
            self.assertEqual(sum(m.get('params',{}).get('name')==name for m in self.calls()),1)
        self.assertEqual(sum(m.get('method')=='initialize' for m in self.calls()),3)
        self.assertTrue(any(m.get('method')=='notifications/tools/list_changed' for m in self.notifications))
    def test_incompatible_reconnection_rejects_new_command_before_forwarding(self):
        self.control.write_text('drop');self.send({'id':2,'method':'tools/call','params':{'name':'execution_status'}});self.response(2)
        self.control.write_text('changed');self.send({'id':3,'method':'tools/call','params':{'name':'request_execution'}})
        self.assertEqual(self.response(3)['error']['data']['delivery'],'not_sent')
        self.assertFalse(any(m.get('params',{}).get('name')=='request_execution' for m in self.calls()))
        self.control.write_text('ready');self.send({'id':4,'method':'resources/read','params':{'uri':'ui://card'}})
        self.assertEqual(self.response(4)['result']['contents'][0]['text'],'ready')
    def test_reconnection_failure_keeps_client_open_and_new_request_unsent(self):
        self.control.write_text('drop');self.send({'id':2,'method':'tools/call','params':{'name':'execution_status'}});self.response(2)
        self.control.write_text('offline');self.send({'id':3,'method':'tools/call','params':{'name':'approve'}})
        self.assertEqual(self.response(3)['error']['data']['delivery'],'not_sent');self.assertIsNone(self.child.poll())
        self.control.write_text('ready');self.send({'id':4,'method':'tools/call','params':{'name':'execution_status'}})
        self.assertIn('result',self.response(4))
        self.assertFalse(any(m.get('params',{}).get('name')=='approve' for m in self.calls()))
    def test_explicit_refresh_reconnects_without_forwarding_the_refresh_as_a_command(self):
        self.send({'id':2,'method':'tools/list','params':{}})
        tools=self.response(2)['result']['tools'];self.assertIn('sudo_relay_reconnect',[tool['name'] for tool in tools])
        self.send({'id':3,'method':'tools/call','params':{'name':'sudo_relay_reconnect','arguments':{}}})
        self.assertEqual(self.response(3)['result']['structuredContent'],{'reconnected':True,'requests_replayed':0})
        self.assertEqual(sum(m.get('method')=='initialize' for m in self.calls()),2)
        self.assertFalse(any(m.get('params',{}).get('name')=='sudo_relay_reconnect' for m in self.calls()))
    def test_explicit_refresh_refuses_to_interrupt_an_active_request(self):
        self.send({'id':2,'method':'tools/call','params':{'name':'hold'}});self.message()
        self.send({'id':3,'method':'tools/call','params':{'name':'sudo_relay_reconnect','arguments':{}}})
        self.assertTrue(self.response(3)['result']['isError'])
        self.assertEqual(sum(m.get('method')=='initialize' for m in self.calls()),1)
        self.send({'method':'notifications/cancelled','params':{'requestId':2}});self.response(2)

    def test_cancellation_references_only_the_current_wire_request(self):
        self.send({'id':7,'method':'tools/call','params':{'name':'hold'}})
        self.assertEqual(self.message()['method'],'fixture/holding')
        self.send({'method':'notifications/cancelled','params':{'requestId':7}})
        self.assertEqual(self.response(7)['error']['code'],-32800)
        calls=self.calls();hold=next(m for m in calls if m.get('params',{}).get('name')=='hold')
        cancel=next(m for m in calls if m.get('method')=='notifications/cancelled')
        self.assertEqual(cancel['params']['requestId'],hold['id']);self.assertNotEqual(hold['id'],7)
    def test_raw_approval_is_not_replayed_either(self):
        self.control.write_text('drop');self.send({'id':2,'method':'approve','params':{'id':'execution','signature':'fixture'}})
        self.assertEqual(self.response(2)['error']['data']['delivery'],'unknown')
        self.control.write_text('ready');self.send({'id':3,'method':'tools/call','params':{'name':'execution_status'}});self.response(3)
        self.assertEqual(sum(m.get('method')=='approve' for m in self.calls()),1)

    def test_server_request_zero_id_round_trips_and_ids_are_namespaced(self):
        self.assertTrue(self.initial['result']['capabilities']['tools']['listChanged'])
        self.send({'id':3,'method':'server-request'})
        ping=self.message();self.assertEqual(ping['method'],'ping');self.assertNotEqual(ping['id'],0)
        self.send({'id':ping['id'],'result':{}})
        event=self.message();self.assertEqual(event['params']['original_id'],0)
        self.send({'id':4,'method':'tools/call','params':{'name':'execution_status'}})
        self.response(4)
        self.assertFalse(any(m.get('id') in (1,3,4) for m in self.calls()))


class QueueCancellation(unittest.TestCase):
    def test_cancel_before_handshake_removes_only_unsent_request(self):
        from mcp_bridge import ReconnectingBridge
        for hop in (True, False):
            with self.subTest(relay_hop=hop):
                replies, writes, triggers = [], [], []
                bridge = ReconnectingBridge([], replies.append, triggers.append, relay_hop=hop)
                bridge.initial_reply = dict(protocolVersion='v', capabilities={}, serverInfo={'name':'fixture'})
                bridge.init_wire = 'handshake'
                bridge.connect = lambda: None
                bridge.write = writes.append
                for identifier, name in [(1,'request_execution'), ('1','execution_status')]:
                    bridge.client(dict(id=identifier, method='tools/call', params=dict(name=name)))
                for identifier in [True, 1.0, None]:
                    bridge.client(dict(method='notifications/cancelled',params=dict(requestId=identifier)))
                self.assertEqual(len(bridge.waiting), 2)
                for _ in range(2):
                    bridge.client(dict(method='notifications/cancelled',params=dict(requestId=1)))
                bridge.backend(dict(id='handshake', result=bridge.initial_reply))
                self.assertEqual([request['params']['name'] for request in writes], ['execution_status'])
                self.assertEqual([request['id'] for request in triggers], ['1'])
                self.assertEqual(len(replies), 1)
                self.assertEqual(replies[0]['error']['data']['delivery'], 'not_sent')
                self.assertEqual(replies[0]['error']['code'], -32800)

class IdleHop(unittest.TestCase):
    def test_only_quiescent_remote_hops_release_their_slot(self):
        from mcp_bridge import ReconnectingBridge
        from unittest.mock import patch
        with patch('mcp_bridge.time.monotonic', return_value=0) as clock:
            bridge = ReconnectingBridge([], self.fail, relay_hop=True)
            bridge.ready = True
            clock.return_value = 100
            bridge.release_idle_hop()
            self.assertTrue(bridge.ready)
            bridge.client_initialized = True
            for field in ['inflight', 'waiting', 'reverse', 'reconnect_waiter']:
                with patch.object(bridge, field, [1]):
                    bridge.release_idle_hop()
                    self.assertTrue(bridge.ready)
            with patch.object(bridge, 'relay_hop', False):
                bridge.release_idle_hop()
                self.assertTrue(bridge.ready)
            bridge.release_idle_hop()
            self.assertFalse(bridge.ready)

    def test_error_does_not_reserve_a_review_slot(self):
        from mcp_bridge import ReconnectingBridge
        bridge = ReconnectingBridge([], self.fail, relay_hop=True)
        request = dict(method='tools/call', params=dict(name='request_execution'))
        for reply in [dict(error=dict(code=-32602)), dict(result=dict(isError=True))]:
            bridge.protect_review(request, reply)
            self.assertEqual(bridge.review_until, 0)

    def test_review_window_outlives_request_rpc(self):
        from mcp_bridge import ReconnectingBridge
        from unittest.mock import patch
        for envelope, ttl in [({'created_at':30, 'expires_at':330}, 300), ({}, 86400)]:
            with patch('mcp_bridge.time.monotonic', return_value=10) as clock:
                bridge = ReconnectingBridge([], lambda _: None, relay_hop=True)
                bridge.ready = bridge.client_initialized = True
                bridge.inflight['a'] = dict(id=1, method='tools/call', params=dict(name='request_execution'))
                bridge.backend(dict(id='a', result=dict(structuredContent=dict(envelope=envelope))))
                clock.return_value = 10 + ttl + 59
                bridge.release_idle_hop()
                self.assertTrue(bridge.ready)
                clock.return_value += 1
                bridge.release_idle_hop()
                self.assertFalse(bridge.ready)

    def test_idle_child_exits_then_only_new_status_is_forwarded(self):
        from mcp_bridge import ReconnectingBridge
        from unittest.mock import patch
        import threading, queue
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, log, control = root/'backend.py', root/'log', root/'control'
            control.write_text('ready')
            source.write_text(BACKEND)
            replies = queue.Queue()
            bridge = ReconnectingBridge([sys.executable,'-u',str(source),str(control),str(log)],
                                        replies.put, relay_hop=True)
            with patch('mcp_bridge.HOP_IDLE_SECONDS', 0.25):
                r, w = os.pipe()
                with os.fdopen(r,'rb') as incoming, os.fdopen(w,'wb',buffering=0) as outgoing:
                    worker = threading.Thread(target=bridge.run, args=(incoming,), daemon=True)
                    worker.start()
                    def send(**frame):
                        outgoing.write((json.dumps(dict(jsonrpc='2.0',**frame))+'\n').encode())
                    try:
                        send(id=1,method='initialize')
                        self.assertEqual(replies.get(timeout=5)['id'],1)
                        send(method='notifications/initialized')
                        send(id=2,method='tools/list')
                        self.assertEqual(replies.get(timeout=5)['id'],2)
                        child = bridge.child
                        child.wait(timeout=5)
                        send(id=3,method='tools/call',params=dict(name='execution_status'))
                        for _ in range(3):
                            response = replies.get(timeout=5)
                            if 'id' in response:break
                        self.assertEqual(response['id'],3)
                        self.assertIn('result',response)
                        self.assertEqual([json.loads(line)['method'] for line in log.read_text().splitlines()],
                            ['initialize','notifications/initialized','tools/list',
                             'initialize','notifications/initialized','tools/call'])
                    finally:
                        outgoing.close()
                        worker.join(timeout=5)
                    self.assertFalse(worker.is_alive())

if __name__=='__main__':unittest.main()

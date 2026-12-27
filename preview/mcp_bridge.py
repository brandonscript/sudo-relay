"""Client-neutral stdio reconnection. Only MCP initialization is ever replayed."""
from __future__ import annotations
import copy,json,os,queue,subprocess,sys,threading,time,uuid

MAX_LINE=16*1024*1024
MAX_PENDING=128
HOP_IDLE_SECONDS=60
RECONNECT_TOOL={
    'name':'sudo_relay_reconnect',
    'description':'Reconnect this MCP backend and refresh its tool/resource catalog without restarting the chat client. Does not replay commands or approvals. Refuses while RPCs are in flight.',
    'inputSchema':{'type':'object','properties':{},'additionalProperties':False},
    'annotations':{'readOnlyHint':False,'destructiveHint':False,'idempotentHint':True,'openWorldHint':False},
}


class ReconnectingBridge:
    def __init__(self,command,send,on_request=lambda message:None,on_response=lambda message:None,timeout=10,relay_hop=False):
        self.relay_hop=relay_hop
        self.last_activity=time.monotonic()
        self.review_until=0
        self.command=command;self.send=send;self.on_request=on_request;self.on_response=on_response;self.timeout=timeout
        self.events=queue.Queue(maxsize=8);self.child=None;self.generation=0;self.counter=0
        self.inflight={};self.waiting=[];self.reverse={};self.initialize=None;self.initial_reply=None
        self.reconnect_waiter=None;self.client_initialized=False;self.ready=False;self.initial_id=None;self.init_wire=None;self.deadline=None
        self.stopped=threading.Event()

    def emit(self,message):
        self.send(message)
        try:self.on_response(message)
        except (ValueError,OSError,RuntimeError):print('Protected review could not be opened; inspect execution status.',file=sys.stderr)

    def failure(self,message,sent):
        identifier=message.get('id')
        if identifier is None:return
        self.emit({'jsonrpc':'2.0','id':identifier,'error':{'code':-32001,
            'message':'Backend connection lost. Outcome may be unknown; do not resubmit commands or approvals automatically.' if sent else 'Backend unavailable. This request was not forwarded.',
            'data':{'delivery':'unknown' if sent else 'not_sent','retry_safe':False}}})

    def wire_id(self):
        self.counter+=1
        return 'sr-'+str(self.generation)+'-'+str(self.counter)+'-'+uuid.uuid4().hex

    def read(self,stream,kind,generation):
        def enqueue(event):
            while not self.stopped.is_set():
                try:self.events.put(event,timeout=.1);return
                except queue.Full:pass
        pending=b''
        try:
            while not self.stopped.is_set():
                data=os.read(stream.fileno(),65536)
                if not data:break
                pending+=data
                while b'\n' in pending:
                    line,pending=pending.split(b'\n',1)
                    if len(line)+1>MAX_LINE:raise ValueError('invalid bounded MCP frame')
                    message=json.loads(line)
                    if not isinstance(message,dict) or message.get('jsonrpc')!='2.0':raise ValueError('MCP object required')
                    enqueue((kind,generation,message))
                if len(pending)>=MAX_LINE:raise ValueError('invalid bounded MCP frame')
        except (OSError,ValueError):pass
        finally:enqueue((kind+'_closed',generation,None))

    def write(self,message):
        if self.child is None:raise BrokenPipeError('backend unavailable')
        self.child.stdin.write((json.dumps(message,separators=(',',':'))+'\n').encode());self.child.stdin.flush()

    def connect(self):
        if self.child is not None:return
        self.generation+=1;self.ready=False
        try:
            self.child=subprocess.Popen(self.command,stdin=subprocess.PIPE,stdout=subprocess.PIPE)
            threading.Thread(target=self.read,args=(self.child.stdout,'backend',self.generation),daemon=True).start()
            self.init_wire=self.wire_id();self.deadline=time.monotonic()+self.timeout
            self.write({**self.initialize,'id':self.init_wire})
        except OSError:self.disconnect()

    def release_idle_hop(self):
        # Only the outer forwarding process is disposable. The Mac adapter owns
        # the reviewer, which may still be waiting after the RPC has returned.
        if (not self.relay_hop or not self.ready or not self.client_initialized
                or self.inflight or self.waiting or self.reverse or self.reconnect_waiter is not None):
            return
        if time.monotonic() >= max(self.last_activity, self.review_until) + HOP_IDLE_SECONDS:
            self.disconnect()

    def protect_review(self, original, message):
        params = original.get('params')
        if (original.get('method') != 'tools/call' or not isinstance(params, dict)
                or params.get('name') != 'request_execution'):
            return
        result = message.get('result')
        if 'error' in message or not isinstance(result, dict) or result.get('isError'):
            return  # The Mac adapter never opens a reviewer for a failed request.
        # Use the full broker TTL from receipt, independent of wall clock skew.
        # A malformed reply cannot shorten the window for a possible open review.
        ttl = 86400
        try:
            envelope = result['structuredContent']['envelope']
            start, end = envelope['created_at'], envelope['expires_at']
            if type(start) is int and type(end) is int and 1 <= end-start <= ttl:
                ttl = end-start
        except (KeyError, TypeError):
            pass
        self.review_until = max(self.review_until, time.monotonic() + ttl)

    def disconnect(self):
        self.review_until=0
        child=self.child;self.child=None;self.ready=False;self.deadline=None;self.init_wire=None
        if child is not None:
            if child.poll() is None:child.terminate()
            try:child.wait(timeout=1)
            except subprocess.TimeoutExpired:child.kill();child.wait(timeout=1)
            child.stdin.close();child.stdout.close()
        pending=list(self.inflight.values());self.inflight.clear();self.reverse.clear()
        waiting=self.waiting;self.waiting=[]
        for message in pending:self.failure(message,True)
        for message in waiting:self.failure(message,False)
        if self.reconnect_waiter is not None:
            waiter=self.reconnect_waiter;self.reconnect_waiter=None;self.failure(waiter,False)
        if self.initial_id is not None:
            self.failure({'id':self.initial_id},False);self.initial_id=None

    def forward(self,message):
        identifier=message.get('id')
        forwarded=message
        if identifier is not None:
            wire=self.wire_id();self.inflight[wire]=message;forwarded={**message,'id':wire}
        try:
            # Register before sending: even a broken write can have delivered bytes.
            self.on_request(message);self.write(forwarded)
        except (OSError,ValueError,RuntimeError):self.disconnect()

    def client(self,message):
        identifier=message.get('id');method=message.get('method')
        if identifier is not None and type(identifier) not in (str,int):raise ValueError('invalid RPC ID')
        if method=='initialize':
            if identifier is None:raise ValueError('initialize requires a request ID')
            if self.initial_reply is not None or self.initial_id is not None:
                self.failure(message,False);return
            self.initialize=copy.deepcopy(message);self.initial_id=identifier;self.connect();return
        if not isinstance(method,str):
            reference=self.reverse.pop(identifier,None)
            if reference is not None and self.ready:
                try:self.write({**message,'id':reference})
                except OSError:self.disconnect()
            return
        if method=='notifications/initialized':
            self.client_initialized=True
            if self.ready:
                try:self.write(message)
                except OSError:self.disconnect()
            return
        if method=='notifications/cancelled':
            params=message.get('params',{})
            original=params.get('requestId') if isinstance(params,dict) else None
            if type(original) not in (str,int):return
            # During the handshake there is no backend ID to cancel yet.
            for index,request in enumerate(self.waiting):
                if request['id']==original:
                    self.waiting.pop(index)
                    self.emit({'jsonrpc':'2.0','id':original,'error':{'code':-32800,
                        'message':'Request cancelled before forwarding.',
                        'data':{'delivery':'not_sent','retry_safe':False}}})
                    return
            wire=next((wire for wire,request in self.inflight.items() if request.get('id')==original),None)
            if wire is not None and self.ready:
                try:self.write({**message,'params':{**params,'requestId':wire}})
                except OSError:self.disconnect()
            return
        if self.initial_reply is None:
            self.failure(message,False);return
        if not self.relay_hop and method=='tools/call' and isinstance(message.get('params'),dict) and message['params'].get('name')==RECONNECT_TOOL['name']:
            if self.inflight or self.waiting or self.reverse or self.reconnect_waiter is not None or message['params'].get('arguments',{})!={}:
                self.emit({'jsonrpc':'2.0','id':identifier,'result':{'isError':True,'content':[{'type':'text','text':'Reconnect refused: another RPC is active or arguments are invalid. Nothing was replayed.'}]}});return
            self.disconnect();self.reconnect_waiter=message;self.connect();return
        if identifier is not None:
            active=[item.get('id') for item in self.inflight.values()]+[item.get('id') for item in self.waiting]+([self.reconnect_waiter['id']] if self.reconnect_waiter is not None else [])
            if identifier in active:raise ValueError('duplicate active RPC ID')
            if len(active)>=MAX_PENDING:self.failure(message,False);return
        if not self.ready:
            # Retain only new requests, never requests sent on the previous connection.
            if identifier is None:return
            self.waiting.append(message);self.connect()
        else:self.forward(message)

    def backend(self,message):
        identifier=message.get('id');method=message.get('method')
        if identifier==self.init_wire and method is None:
            if 'error' in message or not isinstance(message.get('result'),dict):self.disconnect();return
            result=message['result']
            if not isinstance(result.get('protocolVersion'),str) or not isinstance(result.get('capabilities'),dict) or not isinstance(result.get('serverInfo'),dict):self.disconnect();return
            if self.initial_reply is not None:
                old=self.initial_reply
                if result.get('protocolVersion')!=old.get('protocolVersion') or result.get('capabilities')!=old.get('capabilities') or result.get('serverInfo',{}).get('name')!=old.get('serverInfo',{}).get('name'):
                    self.disconnect();return
            else:
                self.initial_reply=copy.deepcopy(result)
                advertised=copy.deepcopy(result)
                for kind in ('tools','resources'):
                    if kind in advertised.get('capabilities',{}):advertised['capabilities'][kind]['listChanged']=True
                self.emit({'jsonrpc':'2.0','id':self.initial_id,'result':advertised});self.initial_id=None
            self.ready=True;self.deadline=None;self.init_wire=None
            if self.client_initialized:self.write({'jsonrpc':'2.0','method':'notifications/initialized'})
            if self.generation>1:
                for kind in ('tools','resources'):
                    if kind in result.get('capabilities',{}):self.emit({'jsonrpc':'2.0','method':'notifications/'+kind+'/list_changed'})
            if self.reconnect_waiter is not None:
                waiter=self.reconnect_waiter;self.reconnect_waiter=None
                self.emit({'jsonrpc':'2.0','id':waiter['id'],'result':{'content':[{'type':'text','text':'Backend reconnected. No commands or approvals were replayed.'}],'structuredContent':{'reconnected':True,'requests_replayed':0}}})
            queued=self.waiting;self.waiting=[]
            for request in queued:
                if self.ready:self.forward(request)
                else:self.failure(request,False)
            return
        if not self.ready:return
        if isinstance(method,str):
            if identifier is not None:
                if len(self.reverse)>=MAX_PENDING:self.disconnect();return
                client_id=self.wire_id();self.reverse[client_id]=identifier;message={**message,'id':client_id}
            self.emit(message);return
        original=self.inflight.pop(identifier,None)
        if original is not None:
            if self.relay_hop:self.protect_review(original, message)
            if not self.relay_hop and original.get('method')=='tools/list' and isinstance(message.get('result'),dict):
                tools=message['result'].get('tools')
                if not isinstance(tools,list) or any(isinstance(tool,dict) and tool.get('name')==RECONNECT_TOOL['name'] for tool in tools):self.failure(original,False);return
                message=copy.deepcopy(message);message['result']['tools'].append(RECONNECT_TOOL)
            self.emit({**message,'id':original['id']})

    def run(self,stream):
        threading.Thread(target=self.read,args=(stream,'client',0),daemon=True).start()
        try:
            while True:
                if self.deadline is not None and time.monotonic()>=self.deadline:self.disconnect()
                try:kind,generation,message=self.events.get(timeout=.1)
                except queue.Empty:
                    self.release_idle_hop()
                    continue
                self.last_activity=time.monotonic()
                if kind=='client_closed':break
                if kind=='client':self.client(message)
                elif generation==self.generation:
                    if kind=='backend_closed':self.disconnect()
                    elif self.child is not None:
                        try:self.backend(message)
                        except (OSError,ValueError,TypeError,KeyError):self.disconnect()
        finally:self.stopped.set();self.disconnect()


def forward(command,on_request=lambda message:None,on_response=lambda message:None,relay_hop=False,timeout=10):
    def send(message):
        sys.stdout.buffer.write((json.dumps(message,separators=(',',':'))+'\n').encode());sys.stdout.buffer.flush()
    ReconnectingBridge(command,send,on_request,on_response,relay_hop=relay_hop,timeout=timeout).run(sys.stdin.buffer)


if __name__=='__main__':
    if len(sys.argv)<3 or sys.argv[1] not in ('--','--relay-hop'):raise SystemExit('Usage: mcp_bridge.py -- MCP_COMMAND [ARG ...]')
    forward(sys.argv[2:],relay_hop=sys.argv[1]=='--relay-hop')

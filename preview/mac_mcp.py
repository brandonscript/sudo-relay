"""Unprivileged stdio MCP bridge; opens a protected reviewer, never signs proofs."""
from __future__ import annotations
from contextlib import nullcontext
import errno
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import threading
from typing import Any
import uuid

sys.path.insert(0,str(Path(__file__).resolve().parent))


def protected(path: Path) -> None:
    if not path.is_absolute():raise PermissionError('absolute protected path required')
    for item in (path,*path.parents):
        info=item.lstat()
        if info.st_uid!=0 or info.st_mode & 0o022 or stat.S_ISLNK(info.st_mode):raise PermissionError('unprotected adapter path')
        if sys.platform=='darwin':
            listing=subprocess.check_output(['/bin/ls','-lde',str(item)],text=True)
            if '+' in listing.split()[0]:raise PermissionError('extended ACL on protected path')


def load(path: Path) -> dict[str,Any]:
    protected(path)
    if path.stat().st_size>16384:raise ValueError('oversized adapter configuration')
    value=json.loads(path.read_text())
    base={'version','mcp_command','reviewer','enrollment'}
    if set(value) not in (base,base|{'carrier_command','local_port'}) or type(value['version']) is not int or value['version']!=1:raise ValueError('invalid adapter configuration')
    if 'carrier_command' in value:
        carrier=value['carrier_command']
        if not isinstance(carrier,list) or not carrier or not all(isinstance(x,str) and '\x00' not in x for x in carrier) or not Path(carrier[0]).is_absolute():raise ValueError('invalid carrier command')
        if type(value['local_port']) is not int or not 0<=value['local_port']<=65535:raise ValueError('invalid local port')
    command=value['mcp_command']
    if not isinstance(command,list) or not command or len(command)>64 or not all(isinstance(x,str) and '\x00' not in x for x in command):raise ValueError('invalid MCP command')
    for name in ('reviewer','enrollment'):
        if not isinstance(value[name],str):raise ValueError('invalid protected reference')
        protected(Path(value[name]))
    protected(Path(command[0]))
    return value


class ReviewTrigger:
    def __init__(self,reviewer: str,enrollment: str,session_port: int|None=None) -> None:
        self.session_port=session_port
        self.reviewer=reviewer;self.enrollment=enrollment
        self.pending:set[str|int]=set();self.seen:set[str]=set();self.lock=threading.Lock()
        self.child:subprocess.Popen[bytes]|None=None

    def request(self,message: dict[str,Any]) -> None:
        if not isinstance(message,dict):raise ValueError('MCP message must be an object')
        params=message.get('params',{})
        if message.get('method')=='tools/call' and isinstance(params,dict) and params.get('name')=='request_execution':
            identifier=message.get('id')
            if type(identifier) not in (str,int):return
            with self.lock:
                if len(self.pending)>=128:raise RuntimeError('too many outstanding MCP requests')
                self.pending.add(identifier)

    def response(self,message: dict[str,Any]) -> None:
        if not isinstance(message,dict):raise ValueError('MCP message must be an object')
        identifier=message.get('id')
        if type(identifier) not in (str,int):return
        with self.lock:
            if identifier not in self.pending:return
            self.pending.remove(identifier)
        result=message.get('result',{})
        if not isinstance(result,dict) or result.get('isError') or 'error' in message:return
        content=result.get('structuredContent',{})
        if not isinstance(content,dict):return
        envelope=content.get('envelope',{})
        if not isinstance(envelope,dict):return
        request_id=envelope.get('id')
        if not isinstance(request_id,str) or len(request_id)!=36 or str(uuid.UUID(request_id))!=request_id:return
        if request_id in self.seen:return
        if len(self.seen)>=10000:raise ValueError('review reference limit reached; restart adapter')
        self.seen.add(request_id)
        if self.child is not None and self.child.poll() is None:
            print('A protected review is already open; cancel this request or open it manually after reviewing.',file=sys.stderr);return
        arguments=[self.reviewer,self.enrollment,request_id]
        if self.session_port is not None:
            arguments.extend(['--loopback-port',str(self.session_port)])
        self.child=subprocess.Popen(arguments,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL)

    def stop(self) -> None:
        if self.child is not None and self.child.poll() is None:
            self.child.terminate()
            try:self.child.wait(timeout=5)
            except subprocess.TimeoutExpired:self.child.kill();self.child.wait(timeout=5)


def session_config(config: dict[str,Any], port: int) -> dict[str,Any]:
    command=config['mcp_command']
    if (type(port) is not int or not 1024<=port<=65535 or config['local_port']!=0
            or command[0]!='/usr/bin/ssh' or command.count('-p')!=1
            or command[-3:-1]!=['-p','0'] or not command[-1].endswith('@127.0.0.1')):
        raise ValueError('expected pinned loopback SSH command with session port placeholder')
    return dict(config,mcp_command=command[:-2]+[str(port),command[-1]],session_port=port)


def bridge(config: dict[str,Any]) -> None:
    carrier=nullcontext()
    if "carrier_command" in config:
        path=Path(__file__).resolve().with_name("loopback.py")
        spec=importlib.util.spec_from_file_location("preview_loopback",path)
        if spec is None or spec.loader is None:raise RuntimeError("carrier unavailable")
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        try:
            carrier=module.LoopbackRelay("","preview",command=config["carrier_command"],port=config["local_port"],connections=4,idle_timeout=None)
        except OSError as error:
            if config["local_port"]==0 or error.errno!=errno.EADDRINUSE:raise
            # The inner SSH connection authenticates the pinned host even on a shared byte carrier.
            # Compatibility for signed reviewers pinned to a fixed port.
            carrier=nullcontext()
    with carrier as active:
        if config.get('local_port')==0:
            config=session_config(config,active.port)
        forward(config)


def forward(config: dict[str,Any]) -> None:
    from mcp_bridge import forward as reconnecting_forward
    trigger=ReviewTrigger(config['reviewer'],config['enrollment'],config.get('session_port'))
    timeout=60 if '-oConnectTimeout=45' in config['mcp_command'] else 10
    try:reconnecting_forward(config['mcp_command'],trigger.request,trigger.response,timeout=timeout)
    finally:trigger.stop()

def main() -> None:
    if sys.platform!='darwin' or os.geteuid()==0 or len(sys.argv)!=2:raise RuntimeError('ordinary Mac account and protected adapter config required')
    if os.stat('/dev/console').st_uid!=os.getuid():raise RuntimeError('log out of the signing account and use the approving Mac console account')
    protected(Path(__file__).resolve());protected(Path(__file__).with_name('mcp_bridge.py').resolve())
    bridge(load(Path(sys.argv[1])))

if __name__=='__main__':main()

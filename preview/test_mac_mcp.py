"""Exercise MCP request/result correlation without native UI or signatures."""
import unittest
from unittest.mock import patch,Mock
import uuid
from mac_mcp import ReviewTrigger
class TriggerTests(unittest.TestCase):
    def test_only_correlated_success_opens_exact_request_once(self):
        trigger=ReviewTrigger('/protected/reviewer','/protected/enrollment')
        request={'method':'tools/call','id':7,'params':{'name':'request_execution'}}
        identifier=str(uuid.uuid4())
        response={'id':7,'result':{'structuredContent':{'envelope':{'id':identifier}}}}
        with patch('mac_mcp.subprocess.Popen') as launch:
            launch.return_value.poll.return_value=0
            trigger.response(response);launch.assert_not_called()
            trigger.request(request);trigger.response(response)
            self.assertEqual(launch.call_args.args[0],['/protected/reviewer','/protected/enrollment',identifier])
            trigger.request(request);trigger.response(response);self.assertEqual(launch.call_count,1)
    def test_errors_other_tools_and_injected_references_do_not_open(self):
        with patch('mac_mcp.subprocess.Popen') as launch:
            for result in ({'isError':True},{'structuredContent':{'envelope':{'id':'--enroll'}}},{'structuredContent':{'envelope':{'id':'../../other'}}}):
                t=ReviewTrigger('/reviewer','/enrollment');t.request({'id':1,'method':'tools/call','params':{'name':'request_execution'}})
                try:t.response({'id':1,'result':result})
                except ValueError:pass
            t=ReviewTrigger('/reviewer','/enrollment');t.request({'id':1,'method':'tools/call','params':{'name':'execution_status'}})
            t.response({'id':1,'result':{'structuredContent':{'envelope':{'id':str(uuid.uuid4())}}}})
            launch.assert_not_called()
class SharedCarrierTests(unittest.TestCase):
    def test_existing_carrier_keeps_pinned_mcp_command_and_other_errors_fail(self):
        import errno
        import mac_mcp
        config={'carrier_command':['/protected/carrier'],'local_port':12345,
                'mcp_command':['/usr/bin/ssh','-o','StrictHostKeyChecking=yes','-o','HostKeyAlias=pinned-target']}
        for code in (errno.EADDRINUSE,errno.EACCES):
            module=Mock();module.LoopbackRelay.side_effect=OSError(code,'bind failed')
            with patch.object(mac_mcp.importlib.util,'module_from_spec',return_value=module),patch.object(mac_mcp.importlib.util,'spec_from_file_location') as spec,patch.object(mac_mcp,'forward') as forward:
                spec.return_value.loader.exec_module.return_value=None
                if code==errno.EADDRINUSE:
                    mac_mcp.bridge(config);forward.assert_called_once_with(config)
                else:
                    with self.assertRaises(OSError):mac_mcp.bridge(config)
                    forward.assert_not_called()
class IndependentCarrierTests(unittest.TestCase):
    def setUp(self):
        self.command=['/usr/bin/ssh','-o','StrictHostKeyChecking=yes','-o','HostKeyAlias=sudo-relay-linux',
                      '-i','/protected/agent','-p','0','agent@127.0.0.1']
        self.config=dict(mcp_command=self.command.copy(),local_port=0,carrier_command=['/bin/cat'])

    def test_reviewer_and_agent_use_same_port_and_keep_pins(self):
        import mac_mcp
        bound=mac_mcp.session_config(self.config,53456)
        self.assertEqual(bound['mcp_command'],self.command[:-2]+['53456',self.command[-1]])
        self.assertEqual(self.config['mcp_command'],self.command)
        trigger=ReviewTrigger('/reviewer','/enrollment',bound['session_port'])
        reference=str(uuid.uuid4())
        with patch('mac_mcp.subprocess.Popen') as launch:
            trigger.request({'method':'tools/call','id':8,'params':{'name':'request_execution'}})
            trigger.response({'id':8,'result':{'structuredContent':{'envelope':{'id':reference}}}})
            self.assertEqual(launch.call_args.args[0],['/reviewer','/enrollment',reference,'--loopback-port','53456'])

    def test_no_external_target_or_fixed_port_override(self):
        import mac_mcp
        for command in (self.command[:-1]+['agent@elsewhere'],self.command[:-2]+['22',self.command[-1]],
                        self.command[:1]+['-p','1234']+self.command[1:]):
            with self.assertRaises(ValueError):
                mac_mcp.session_config(dict(self.config,mcp_command=command),54321)
        for port in (None,0,22,65536,True):
            with self.assertRaises(ValueError):mac_mcp.session_config(self.config,port)

    def test_four_open_sessions_each_have_room_for_review(self):
        import importlib.util, socket
        from pathlib import Path
        import mac_mcp

        # Exercise bridge() with the module that the installer places next to it.
        source = Path(__file__).resolve().parents[1]/'security-lab/native-execution/loopback.py'
        load_spec = importlib.util.spec_from_file_location
        ports = set()

        def route(config):
            port = config['session_port']
            self.assertEqual(int(config['mcp_command'][-2]), port)
            self.assertNotIn(port, ports)
            ports.add(port)
            address = ('127.0.0.1', port)
            with socket.create_connection(address, timeout=4) as agent:
                agent.sendall(b'a')
                self.assertEqual(agent.recv(1), b'a')
                if len(ports) < 4:
                    mac_mcp.bridge(self.config)
                with socket.create_connection(address, timeout=4) as reviewer:
                    reviewer.sendall(b'r')
                    self.assertEqual(reviewer.recv(1), b'r')
                agent.sendall(b'b')
                self.assertEqual(agent.recv(1), b'b')

        with patch.object(mac_mcp.importlib.util, 'spec_from_file_location',
                          side_effect=lambda name, path: load_spec(name, source)), \
             patch.object(mac_mcp, 'forward', route):
            mac_mcp.bridge(self.config)
        self.assertEqual(len(ports), 4)

    def test_closing_either_client_leaves_other_stream_alive(self):
        import contextlib, importlib.util, socket
        from pathlib import Path
        import mac_mcp
        path=Path(__file__).resolve().parents[1]/'security-lab/native-execution/loopback.py'
        spec=importlib.util.spec_from_file_location('test_loopback',path)
        module=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        for first in (0,1):
            with contextlib.ExitStack() as stack:
                carriers=[contextlib.ExitStack(),contextlib.ExitStack()]
                ports=[]
                streams=[]
                for owner in carriers:
                    stack.enter_context(owner)
                    carrier=owner.enter_context(module.LoopbackRelay('', 'preview',command=['/bin/cat'],port=0))
                    bound=mac_mcp.session_config(self.config,carrier.port)
                    ports.append(int(bound['mcp_command'][-2]))
                    streams.append(stack.enter_context(socket.create_connection(('127.0.0.1',ports[-1]),timeout=3)))
                    streams[-1].sendall(b'a')
                    self.assertEqual(streams[-1].recv(1),b'a')
                self.assertNotEqual(*ports)
                streams[first].close()
                carriers[first].close()
                other=streams[1-first]
                other.sendall(b'b')
                self.assertEqual(other.recv(1),b'b')

if __name__=='__main__':unittest.main(verbosity=2)

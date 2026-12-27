"""Exercise the real MCP executable against a nonprivileged fixture socket."""
import json,os,select,socket,subprocess,tempfile,threading,unittest
from pathlib import Path

@unittest.skipUnless(os.environ.get('SUDO_RELAY_MCP_BINARY'),'set SUDO_RELAY_MCP_BINARY to a candidate executable')
class FeedbackStdioTests(unittest.TestCase):
    def test_running_completion_and_text_output_through_standard_mcp(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);path=root/'broker.sock';html=root/'card.html';html.write_text('<p>fixture</p>')
            listener=socket.socket(socket.AF_UNIX);listener.bind(str(path));listener.listen();listener.settimeout(10)
            errors=[]
            def broker():
                try:
                    for state in ('running','complete'):
                        connection,_=listener.accept()
                        with connection,connection.makefile('rb') as incoming:
                            request=json.loads(incoming.readline())
                            self.assertEqual(request,{'method':'execution_status','id':'fixture'})
                            value={'id':'fixture','state':state,'output_shared':True,'outcome':None if state=='running' else {'exit_code':0,'stdout':'fixture output','stderr':''}}
                            connection.sendall((json.dumps({'ok':True,'value':value})+'\n').encode())
                except BaseException as error:errors.append(error)
            thread=threading.Thread(target=broker,daemon=True);thread.start()
            child=subprocess.Popen([os.environ['SUDO_RELAY_MCP_BINARY'],str(path),str(html)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
            def send(value):child.stdin.write((json.dumps(value)+'\n').encode());child.stdin.flush()
            def receive():
                self.assertTrue(select.select([child.stdout],[],[],15)[0],'MCP response timed out')
                return json.loads(child.stdout.readline())
            try:
                send({'jsonrpc':'2.0','id':1,'method':'initialize','params':{'protocolVersion':'2025-03-26','capabilities':{},'clientInfo':{'name':'generic-fixture','version':'1'}}});self.assertIn('result',receive())
                send({'jsonrpc':'2.0','method':'notifications/initialized'})
                send({'jsonrpc':'2.0','id':2,'method':'tools/list','params':{}})
                self.assertIn('wait_execution',[item['name'] for item in receive()['result']['tools']])
                send({'jsonrpc':'2.0','id':3,'method':'tools/call','params':{'name':'wait_execution','arguments':{'id':'fixture'}}})
                result=receive()['result'];self.assertEqual(result['structuredContent']['state'],'complete')
                self.assertIn('fixture output',result['content'][0]['text'])
                thread.join(5);self.assertFalse(thread.is_alive());self.assertEqual(errors,[])
            finally:
                child.terminate();child.wait(timeout=5);child.stdin.close();child.stdout.close();listener.close()

    def test_resource_replacement_is_visible_on_the_same_mcp_connection(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);html=root/'card.html';html.write_text('original card')
            child=subprocess.Popen([os.environ['SUDO_RELAY_MCP_BINARY'],str(root/'unused.sock'),str(html)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
            def send(value):child.stdin.write((json.dumps(value)+'\n').encode());child.stdin.flush()
            def receive():
                self.assertTrue(select.select([child.stdout],[],[],10)[0],'MCP resource response timed out')
                return json.loads(child.stdout.readline())
            try:
                send({'jsonrpc':'2.0','id':1,'method':'initialize','params':{'protocolVersion':'2025-03-26','capabilities':{},'clientInfo':{'name':'generic-resource-client','version':'1'}}});receive()
                send({'jsonrpc':'2.0','method':'notifications/initialized'})
                for identifier,text in [(2,'original card'),(3,'updated card')]:
                    html.write_text(text)
                    send({'jsonrpc':'2.0','id':identifier,'method':'resources/read','params':{'uri':'ui://sudo-relay/approval.html'}})
                    response=receive();self.assertEqual(response['result']['contents'][0]['text'],text)
                self.assertIsNone(child.poll())
            finally:
                child.terminate();child.wait(timeout=5);child.stdin.close();child.stdout.close()

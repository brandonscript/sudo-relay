"""Render a non-installing Mac review plan. No service, account, or key changes."""
from pathlib import Path
import argparse,json,os,plistlib,re,subprocess,time,uuid

BASE=Path('/Library/Application Support/sudo-relay/mac-console')
STATE=Path('/private/var/db/sudo-relay')
def plan(uid,agent,gid,sponsor,expires,key_id,machine,key,now):
    if uid<501 or agent<=0 or agent==uid or gid<=0 or expires<=now:raise ValueError('invalid identities or expiry')
    if not re.fullmatch('[a-zA-Z_][a-zA-Z0-9_-]*',sponsor):raise ValueError('invalid sponsor')
    if key_id not in ('human','human-owner') or not re.fullmatch('p256-sha256:04[0-9a-f]{128}',key):raise ValueError('approval key required')
    if str(uuid.UUID(machine))!=machine:raise ValueError('invalid machine id')
    ipc=STATE/'ipc'/str(uid)
    config=dict(machine_id=machine,agent_uid=agent,approver_uid=uid,socket_gid=gid,state_dir=str(STATE/str(uid)),
                socket=str(ipc/'broker.sock'),approval_ttl_secs=300,max_execution_secs=30)
    policy=dict(config=config,sponsor=sponsor,authorized_until=expires,key_id=key_id)
    enrollment=dict(version=1,purpose='mac-console-v1',approver_uid=uid,machine_id=machine,
                    machine_name=os.uname().nodename,operating_system='macOS',account=sponsor,
                    signing_key=key,signing_key_id=key_id,command_policy='id-only')
    adapter=dict(version=1,mcp_command=['/usr/bin/nc','-U',str(ipc/'agent.sock')],
                 reviewer=str(BASE/'sudo-relay.app/Contents/MacOS/sudo-relay'),enrollment=str(BASE/'enrollment.json'))
    broker=dict(Label='com.brandonscript.sudo-relay.broker',ProgramArguments=[str(BASE/'mac-console'),'broker'],
                UserName='root',RunAtLoad=True,KeepAlive=True,ThrottleInterval=30)
    # Access requires traversal of root-owned 0750 ipc/<uid>, plus a console peer check.
    agent_spec=dict(Label='com.brandonscript.sudo-relay.agent',ProgramArguments=[str(BASE/'mac-console'),'agent'],
                    UserName='_sudorelay',inetdCompatibility={'Wait':False},
                    Sockets={'Listeners':dict(SockPathName=str(ipc/'agent.sock'),SockPathMode=0o666,SockType='stream')})
    return {'policy.json':policy,'enrollment.json':enrollment,'adapter.json':adapter,
            'broker.plist':broker,'agent.plist':agent_spec}

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('uid','agent','gid','expires'):parser.add_argument('--'+name,required=True,type=int)
    for name in ('sponsor','key-id','key'):parser.add_argument('--'+name,required=True)
    parser.add_argument('--validator', required=True, type=Path, help='path to the locally built mac-console binary')
    args=parser.parse_args()
    validator=vars(args).pop('validator').resolve(strict=True)
    files=plan(**vars(args),machine=str(uuid.uuid4()),now=int(time.time()))
    subprocess.run([validator,'check-plan'],input=json.dumps(files).encode(),timeout=5,check=True)
    out=Path.home()/'Downloads'/('sudo-relay-review-'+uuid.uuid4().hex)
    out.mkdir(mode=0o700)
    for name,value in files.items():
        (out/(name+'.example')).write_bytes(plistlib.dumps(value) if name.endswith('.plist') else json.dumps(value,indent=2).encode())
    print(out)

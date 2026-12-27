"""Ordinary-user byte carrier; the inner SSH connection authenticates the relay."""
import os
import re
import sys


def command_for(target: str, port: int) -> list[str]:
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError('valid loopback port required')
    helper = ['/usr/bin/python3', '-I', '/usr/local/libexec/sudo-relay/ssh_stdio.py', str(port)]
    if target.startswith('ssh:'):
        host = target[4:]
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,252}', host):
            raise ValueError('SSH host name or configured alias required')
        # The outer user's SSH config transports bytes; protected inner host/key pins authorize the endpoint.
        return ['/usr/bin/ssh', '-T', '-o', 'BatchMode=yes', '-o', 'ForwardAgent=no',
                '-o', 'ClearAllForwardings=yes', host, ' '.join(helper)]
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}', target):
        raise ValueError('Lima VM name or ssh:HOST required')
    return ['/opt/homebrew/bin/limactl', 'shell', '--workdir=/', target, *helper]


def main() -> None:
    if len(sys.argv) != 3 or not sys.argv[2].isdigit():
        raise ValueError('target and loopback port required')
    command = command_for(sys.argv[1], int(sys.argv[2]))
    environment = dict(os.environ)
    environment.pop('LIMA_HOME', None)
    os.execve(command[0], command, environment)


if __name__ == '__main__':
    main()

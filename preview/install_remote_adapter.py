# Appended to the verified adapter installer after the common file checks.
def install_adapter(root,uid,pins,source,action):
    if os.geteuid() or os.environ.get('SUDO_UID')!=str(uid) or os.stat('/dev/console').st_uid!=uid:
        raise PermissionError('Original console administrator required')
    protected(root.parent)
    os.umask(0o077)
    if action=='remove':
        protected(root)
        read_inputs(root,pins)
        if {str(p.relative_to(root)) for p in root.rglob('*') if not p.is_dir()}!=set(pins):
            raise ValueError('Unexpected files, removal stopped')
        shutil.rmtree(root)
        return
    if action!='install':raise ValueError('Invalid operation')
    files=read_inputs(source,pins)
    root.mkdir(mode=0o700)
    try:
        for name,data in files.items():
            target=root/name
            for parent in reversed(target.parents):
                if not parent.exists():directory(parent,0o755)
            write(target,data,0o755 if name=='sudo-relay.app/Contents/MacOS/sudo-relay' else 0o644)
        run('/usr/bin/codesign','--verify','--strict',str(root/'sudo-relay.app'))
        root.chmod(0o755)
        print(json.dumps(dict(installed=True,machine_id=root.name,execution_requested=False),indent=2))
    except BaseException:
        shutil.rmtree(root)
        raise

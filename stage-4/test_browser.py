import socket
import subprocess
import test_http as h
from test_http import call,reset
if __name__ == '__main__':
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0))
        h.port=sock.getsockname()[1]
    h.db=':memory:'
    server=h.start()
    try:
        call('_test/reset',reset,status=204)
        packages=[]
        for eco in ['plain','crane','wren','heron']:
            entry=dict(package='p',ecosystem=eco,version='1.0.0')
            call('releases',dict(entry,day=0),'f',201)
            packages.append(entry)
            for i in range(15):
                call('advisories',dict(advisory_id=eco+str(i),package='p',ecosystem=eco,ranges=[dict(introduced=None,fixed=None)],day=0,severity=90,likelihood=0),'f',201)
        call(h.scan,dict(day=0,packages=packages),'s')
        call('advisories/crane0/exploited',dict(day=8),'f')
        for i in ('crane0', 'crane1'):
            call('acceptances', dict(deployment_id='d', advisory_id=i, day=8, until=12), 't', 201)
        subprocess.run(['node','test_dashboard.js','http://127.0.0.1:'+str(h.port)],check=True)
    finally:
        server.kill()
        server.wait()

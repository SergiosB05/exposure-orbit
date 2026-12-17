"""Stage 2 HTTP integration and migration checks. Run from stage-2."""
import socket
import tempfile
import os
from concurrent.futures import ThreadPoolExecutor
import test_http as h
from test_http import call, reset, scan
from versions import version


def versions():
    for eco, texts in {
        'plain': '0.0.0 0.1.0 1.9.9 1.10.0 999999999.0.0',
        'wren': '1.0.0-A 1.0.0-a 1.0.0-a.1 1.0.0-0 1.0.0-9 1.0.0-10 1.0.0',
        'heron': '1.dev0 1a0 1b0 1rc1 1rc10 1 1.post0 1.0.0.0.1 1!0',
        'crane': '1~~ 1~ 1 1A 1a 1a1 1a10 1. 1+ 2-~ 2 2-1 2-10 1:0'
    }.items():
        keys = [version(eco, v) for v in texts.split()]
        assert keys == sorted(set(keys)), eco
    for eco, texts in {
        'heron':'01 01!1 1.2.3.4.5.6 1a01 1.post0a1 1.0dev1',
        'wren':'1.0.0-01 1.0.0-1000000000 1.0.0+ 1.0.0--..a 1.0.0-α',
        'crane':'1: a 1- a1 01:2 1-1-2 1a0000000000 1_0'
    }.items():
        for v in texts.split():
            call('releases',dict(day=0,ecosystem=eco,package='p',version=v),'f',422)
    for eco in ['other',None,[],False,'']:
        call('releases',dict(day=0,ecosystem=eco,package='p',version='1.0.0'),'f',422)
    call('releases',dict(day=0,ecosystem='wren',package='q',version='1.0.0+'+'a'*58),'f',201)
    call('releases',dict(day=0,ecosystem='wren',package='q',version='1.0.0+'+'a'*59),'f',422)


def exercise():
    call('_test/reset',reset,status=204)
    versions()
    packages = []
    for eco, old, alias, new, alias2 in [
        ('wren','1.0.0+a','1.0.0+b','2.0.0+prod','2.0.0'),
        ('heron','1.0','0!1','2.0','2'),
        ('crane','1.2','0:01.02-00','2','02-0'),
        ('plain','1.0.0','1.0.0','2.0.0','2.0.0')]:
        p = dict(ecosystem=eco,package='p')
        advisory = dict(p,day=0,advisory_id=eco,severity=0,likelihood=0,
                        ranges=[dict(introduced=old,fixed=alias2)])
        call('advisories',dict(advisory,ranges=[dict(introduced=old,fixed=alias)]),'f',422)
        call('advisories',advisory,'f',201)
        for v in (old,new):
            call('releases',dict(p,day=0,version=v),'f',201)
        call('releases',dict(p,day=0,version=alias),'f',409,'already_released')
        packages.append(dict(p,version=alias))
        if eco=='heron':
            yank=dict(p,day=0,version=alias2)
            target=new
    for d in 'de':
        call('deployments/'+d+'/scans',dict(day=0,packages=packages),'s')
    call(scan,dict(day=0,packages=packages+[h.pair('1.0.0')]),'s',422)
    assert call(h.read)['deployment']['packages']==sorted(packages,key=lambda x:x['ecosystem'])
    call('exposures?ecosystem=',status=422)
    assert call('exposures?ecosystem=wren&limit=1')['has_more']
    assert not call('exposures?ecosystem=wren&limit=1',token='t')['has_more']
    assert call('exposures?ecosystem=wren&deployment_id=d&after=d/plain')['exposures'][0]['version']=='1.0.0+b'
    assert len(call('plans',dict(day=0,slots=1),status=201)['plan']['upgrades'])==2
    assert len(call('plans',dict(day=7,slots=5),status=201)['plan']['upgrades'])==8
    yank['day']=7
    call('yanks',yank,'s',403)
    call('yanks',yank,'f',422,key='')
    call('yanks',dict(yank,version='8'),'f',409,'unknown_release',key='unknown')
    with ThreadPoolExecutor(12) as pool:
        assert all(r['yank']['version']==target for r in pool.map(
            lambda _:call('yanks',yank,'f',key='y'),range(12)))
    call('yanks',yank,'f',409,'already_yanked')
    freeze={'deployment_id':'d','from':14,'until':21,'day':7}
    call('freezes',freeze,'u',404,key='foreign')
    call('freezes',freeze,'s',403)
    call('freezes',dict(freeze,until=13),'t',422)
    call('freezes',freeze,'t',201,key='z')
    call('freezes',dict(freeze,until=28),'o',201)
    call('tokens',dict(team_id='t',token='new',day=8))
    for day in (14,21,28,35):
        upgrades=call('plans',dict(day=day,slots=1000),status=201)['plan']['upgrades']
        assert len(upgrades)==(6 if day==35 else 3)
        assert all(x['ecosystem']!='heron' and (day==35 or x['deployment_id']=='e') for x in upgrades)
    call(scan,dict(day=35,packages=[dict(ecosystem='heron',package='p',version='2')]),'s')
    return freeze,yank


def verify(inputs):
    freeze,yank=inputs
    call('freezes',freeze,'new',201,key='z')
    call('freezes',freeze,'u',404,key='foreign')
    call('yanks',yank,'f',key='y')
    call('yanks',dict(yank,version='8'),'f',409,'unknown_release',key='unknown')
    call('yanks',dict(yank,day=35),'f',409,'idempotency_key_reuse',key='y')


def run():
    with tempfile.TemporaryDirectory() as tmp:
        with socket.socket() as sock:
            sock.bind(('127.0.0.1',0))
            h.port=sock.getsockname()[1]
        h.db=os.path.join(tmp,'legacy')
        here=os.getcwd()
        os.chdir('../stage-1')
        old=h.start()
        try:
            import runpy
            legacy = runpy.run_path('test_http.py', init_globals={'port': h.port})
            snapshot=legacy['check']()
            previous=call('plans',dict(day=9,slots=1000),status=201,key='p')
        finally:
            old.kill()
            old.wait()
            os.chdir(here)
        h.db=os.path.join(tmp,'current')
        child=h.start()
        try:
            call('_test/import',snapshot,status=204)
            h.replay(snapshot)
            assert call('plans',dict(day=9,slots=1000),status=201,key='p')==previous
            assert call(h.read)['deployment']['packages'][0]['ecosystem']=='plain'
            call('releases',dict(package='q',ecosystem='heron',version='1',day=12),'x',201)
            mixed=call('_test/export')
            call('_test/import',mixed,status=204)
            child.kill()
            child.wait()
            child=h.start()
            assert call('plans',dict(day=9,slots=1000),status=201,key='p')==previous
            inputs=exercise()
            doc=call('_test/export')
            call('_test/reset',reset,status=204)
            call('_test/import',doc,status=204)
            verify(inputs)
            child.kill()
            child.wait()
            child=h.start()
            verify(inputs)
            print('Stage 2 and frozen migration passed')
        finally:
            child.kill()
            child.wait()


if __name__=='__main__':
    run()

#!/usr/bin/python3
"""Real browser engines + two isolated network namespaces, no host routes changed.

Run with tests/headless/run.sh -- python3 tests/headless/check-browsers.py.
The fixture namespace has ONLY loopback, with synthetic public/private addresses.
The browser namespace has ONLY its own loopback and the destination broker socket.
"""
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'lib'))
PUBLIC = '93.184.216.34'
PRIVATE = '10.77.0.1'


def fixtures(work):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from privacyos.browser import network
    for address in (PUBLIC + '/32', PRIVATE + '/32'):
        subprocess.run(['ip','addr','add',address,'dev','lo'],check=True)
    subprocess.run(['ip','link','set','lo','up'],check=True)
    real_destinations=network.destinations
    real_resolve=socket.getaddrinfo
    def destinations(mode,host,port,resolver=None):
        def resolve(name,p,**kw):
            if name == 'same.fixture':
                name=PUBLIC if mode == 'web' else PRIVATE
            return real_resolve(name,p,**kw)
        return real_destinations(mode,host,port,resolve)
    network.destinations=destinations
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args): pass
        def do_GET(self):
            private=self.server.server_address[0] == PRIVATE
            other=PUBLIC if private else PRIVATE
            name='private' if private else 'web'
            if self.path.startswith('/redirect'):
                self.send_response(302);self.send_header('Location',f'http://{other}:18080/forbidden');self.end_headers();return
            if self.path == '/forbidden':
                (work/'unexpected-request').write_text('a cross-boundary redirect reached its target')
            self.send_response(200)
            if self.path == '/broken-download':
                self.send_header('Content-Disposition','attachment; filename="broken.txt"')
                self.send_header('Content-Type','application/octet-stream')
                self.send_header('Content-Length','1000000');self.end_headers()
                self.wfile.write(b'incomplete');self.wfile.flush();return
            if self.path == '/download':
                self.send_header('Content-Disposition','attachment; filename="../../fixture.txt"')
                self.send_header('Content-Type','application/octet-stream');self.end_headers()
                self.wfile.write(b'isolated download');return
            self.send_header('Content-Type','text/html');self.end_headers()
            self.wfile.write(f'<html><title>{name} fixture</title><h1>{name} browser test</h1></html>'.encode())
    for address in (PUBLIC,PRIVATE):
        server=ThreadingHTTPServer((address,18080),Handler)
        threading.Thread(target=server.serve_forever,daemon=True).start()
        secure=ThreadingHTTPServer((address,18443),Handler)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(work/'cert.pem',work/'key.pem')
        secure.socket=ctx.wrap_socket(secure.socket,server_side=True)
        threading.Thread(target=secure.serve_forever,daemon=True).start()
    brokers=[]
    for mode in ('web','private'):
        broker=network.Broker(str(work/f'{mode}.sock'),mode)
        threading.Thread(target=broker.serve_forever,daemon=True).start()
        brokers.append(broker)
    (work/'ready').touch()
    while not (work/'stop').exists(): time.sleep(.1)
    for broker in brokers: broker.shutdown();broker.server_close()


class Marionette:
    """Small sequential client; enabled only by this isolated test driver."""
    def __init__(self, child):
        end=time.monotonic()+30
        while True:
            try:
                self.socket=socket.create_connection(('127.0.0.1',2828),timeout=1)
                break
            except OSError:
                if child.poll() is not None or time.monotonic()>end:
                    raise AssertionError('LibreWolf automation did not start')
                time.sleep(.1)
        self.socket.settimeout(30)
        self.stream=self.socket.makefile('rb')
        self.counter=0
        self.read()
        self.call('WebDriver:NewSession', {'capabilities': {'alwaysMatch': {
            'acceptInsecureCerts': False, 'pageLoadStrategy': 'normal'}}})
        self.call('WebDriver:SetTimeouts', {'pageLoad':15000, 'script':15000})

    def read(self):
        length=b''
        while True:
            byte=self.stream.read(1)
            if not byte: raise EOFError('LibreWolf automation closed')
            if byte==b':': break
            length+=byte
        return json.loads(self.stream.read(int(length)))

    def call(self, name, args=None):
        self.counter+=1
        data=json.dumps([0,self.counter,name,args or {}]).encode()
        self.socket.sendall(str(len(data)).encode()+b':'+data)
        kind,seq,error,result=self.read()
        assert kind==1 and seq==self.counter
        if error: raise RuntimeError(error['error']+': '+error['message'])
        return result

    def js(self, code, chrome=False):
        self.call('Marionette:SetContext', {'value':'chrome' if chrome else 'content'})
        result=self.call('WebDriver:ExecuteScript', {'script':code,'args':[], 'newSandbox':False})
        return result.get('value') if isinstance(result,dict) else result

    def navigate(self, url, failure=False):
        self.call('Marionette:SetContext', {'value':'content'})
        try: self.call('WebDriver:Navigate', {'url':url})
        except RuntimeError:
            if not failure: raise


def inside(mode, repeat):
    sys.path.insert(0,'/app')
    from privacyos.browser import TITLES
    from privacyos.browser.network import Relay
    from privacyos.browser.librewolf import command, START
    def wait(predicate, timeout=15):
        end=time.monotonic()+timeout
        while time.monotonic()<end:
            if predicate(): return
            time.sleep(.1)
        raise AssertionError('Timed out waiting for browser condition')
    def passed(message): print('PASS  '+mode+': '+message,flush=True)
    for target in (PUBLIC,PRIVATE):
        with socket.socket() as sock:
            sock.settimeout(.2)
            try: sock.connect((target,18080))
            except OSError: pass
            else: raise AssertionError('Direct network bypass worked')
    assert not Path('/run/dbus/system_bus_socket').exists()
    assert not os.environ.get('DBUS_SESSION_BUS_ADDRESS')
    assert not Path('/home/user').exists()
    assert not Path('/etc/wireguard').exists()
    assert not list(Path('/sys/devices').iterdir())
    passed('direct sockets, host home, WireGuard files and host buses unavailable')
    with Relay('/run/browser/network.sock') as relay:
        threading.Thread(target=relay.serve_forever,daemon=True).start()
        env=dict(os.environ, MOZ_REMOTE_ALLOW_SYSTEM_ACCESS='1')
        child=subprocess.Popen(command(mode)+['--marionette'], env=env)
        try:
            client=Marionette(child)
            client.navigate(START)
            assert client.js('return document.title')==TITLES[mode]
            checks=client.js("""
                return {proxy:Services.prefs.getIntPref('network.proxy.type'),
                  host:Services.prefs.getStringPref('network.proxy.socks'),
                  port:Services.prefs.getIntPref('network.proxy.socks_port'),
                  locked:Services.prefs.prefIsLocked('network.proxy.type'),
                  dns:Services.prefs.getBoolPref('network.proxy.socks_remote_dns'),
                  fallback:Services.prefs.getBoolPref('network.proxy.failover_direct'),
                  doh:Services.prefs.getIntPref('network.trr.mode'),
                  rtc:Services.prefs.getBoolPref('media.peerconnection.enabled'),
                  sandbox:Services.prefs.getIntPref('security.sandbox.content.level'),
                  label:getComputedStyle(document.querySelector('#navigator-toolbox'),'::before').content};
                """,chrome=True)
            assert checks['proxy']==1 and checks['host']=='127.0.0.1' and checks['port']==8765,checks
            assert checks['locked'] and checks['dns'] and not checks['fallback'],checks
            assert checks['doh']==5 and not checks['rtc'] and checks['sandbox']>0,checks
            assert ('VPN & LOCAL' if mode=='private' else 'WEB') in checks['label'],checks
            passed('LibreWolf start page, visible mode label and locked proxy/privacy policies')
            # Synthetic fixtures use HTTP. Do not change production HTTPS-only defaults.
            client.js("Services.prefs.setBoolPref('dom.security.https_only_mode',false); return true;",chrome=True)
            client.navigate('http://same.fixture:18080/')
            assert client.js('return document.title')==mode+' fixture'
            if repeat:
                marker=client.js("return Services.prefs.getStringPref('privacyos.test.compartment','')",chrome=True)
                assert marker==mode,marker
                passed('own profile persists across a separate process launch')
                return
            assert client.js('return document.cookie')==''
            assert client.js('return localStorage.getItem("compartment")') is None
            client.js(f'document.cookie="compartment={mode};max-age=3600";localStorage.setItem("compartment","{mode}");return true;')
            client.js(f"Services.prefs.setStringPref('privacyos.test.compartment','{mode}'); return true;",chrome=True)
            passed('hostname resolved through broker; cookie and storage start separate')
            # Inspect actual running content processes, not only a configured preference.
            content_pid=client.js('return gBrowser.selectedBrowser.browsingContext.currentWindowGlobal.osPid',chrome=True)
            status=Path(f'/proc/{content_pid}/status').read_text()
            assert 'Seccomp:\t2' in status and 'NoNewPrivs:\t1' in status,status
            passed('rendering content process has seccomp and no-new-privileges enabled')
            client.navigate('http://same.fixture:18080/redirect',failure=True)
            assert client.js('return document.title')!=mode+' fixture'
            passed('cross-boundary redirect blocked by the broker')
            (Path.home()/'error-screenshot-ready').touch()
            wait(lambda:(Path.home()/'error-screenshot-done').exists())
            client.navigate('http://same.fixture:18080/')
            old_handle=client.call('WebDriver:GetWindowHandle')['value']
            new_handle=client.call('WebDriver:NewWindow',{'type':'tab'})['handle']
            client.call('WebDriver:SwitchToWindow',{'handle':new_handle})
            client.navigate('http://same.fixture:18080/')
            assert 'compartment='+mode in client.js('return document.cookie')
            client.call('WebDriver:CloseWindow')
            client.call('WebDriver:SwitchToWindow',{'handle':old_handle})
            passed('tabs share only their own browser profile')
            downloads=Path.home()/'Downloads'
            (downloads/'fixture.txt').write_text('keep existing')
            client.js("let a=document.createElement('a');a.href='/download';a.download='fixture.txt';document.body.append(a);a.click();return true;")
            # Unknown MIME types deliberately require a native Save File confirmation.
            wait(lambda:client.js("return [...Services.wm.getEnumerator(null)].some(w=>w.document.documentURI.includes('unknownContentType'))",chrome=True))
            client.js("[...Services.wm.getEnumerator(null)].find(w=>w.document.documentURI.includes('unknownContentType')).focus();return true;",chrome=True)
            time.sleep(2)
            client.js("let w=[...Services.wm.getEnumerator(null)].find(w=>w.document.documentURI.includes('unknownContentType'));w.document.getElementById('mode').selectedItem=w.document.getElementById('save');w.document.querySelector('dialog').acceptDialog();return true;",chrome=True)
            wait(lambda:any(p.read_bytes()==b'isolated download' for p in downloads.iterdir() if p.is_file()))
            assert (downloads/'fixture.txt').read_text()=='keep existing'
            assert not (Path.home()/'fixture.txt').exists()
            passed('download confined to own folder without overwriting existing files')
            address=PUBLIC if mode=='web' else PRIVATE
            client.navigate(f'https://{address}:18443/',failure=True)
            assert client.js('return document.documentURI').startswith('about:certerror')
            # Recent Gecko renders this page in a shadow-root component; older
            # native versions use the document directly. Wait for the real UI.
            error_root="document.querySelector('net-error-card')?.shadowRoot || document"
            wait(lambda:client.js(f"const r={error_root};return !!r.querySelector('h1,h2');"))
            (Path.home()/'tls-screenshot-ready').touch()
            wait(lambda:(Path.home()/'tls-screenshot-done').exists())
            policy=client.js("return Services.policies.getActivePolicies().DisableSecurityBypass.InvalidCertificate",chrome=True)
            assert policy==(mode=='web')
            if mode=='web':
                assert client.js(f"const r={error_root};const b=r.querySelector('#exception-button,#exceptionDialogButton');return !b || b.hidden;")
                passed('invalid TLS rejected with no certificate override')
            else:
                client.js(f"const r={error_root};r.querySelector('#advanced-button,#advancedButton')?.click();return true;")
                wait(lambda:client.js(f"const r={error_root};const b=r.querySelector('#exception-button,#exceptionDialogButton');return b && !b.hidden && !b.disabled;"))
                client.js(f"const r={error_root};r.querySelector('#exception-button,#exceptionDialogButton').click();return true;")
                wait(lambda:client.js('return document.title')==mode+' fixture')
                passed('invalid TLS rejected, then accepted only after explicit native confirmation')
            client.navigate(START)
            (Path.home()/'screenshot-ready').touch()
            wait(lambda:(Path.home()/'screenshot-done').exists())
        finally:
            try:
                client.call('Marionette:Quit', {'flags':['eAttemptQuit']})
                child.wait(timeout=10)
            except Exception:
                child.terminate()
                try: child.wait(timeout=10)
                except subprocess.TimeoutExpired: child.kill();child.wait()
            relay.shutdown()


def run():
    from privacyos.browser.launcher import BWRAP, sandbox_command, check_helper
    from privacyos.browser.librewolf import prepare_bundle, package_directory
    check_helper()
    package=package_directory()
    with tempfile.TemporaryDirectory(prefix='privacy-browser-check-') as temp:
        work=Path(temp)
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1',
            '-subj','/CN=browser-fixture','-keyout',str(work/'key.pem'),'-out',str(work/'cert.pem')],
            check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        # Ubuntu restricts generic unshare user namespaces. Use the installed,
        # verified browser entry point's per-application AppArmor allowance for
        # this separate fixture namespace too; no global security changes.
        fixture=subprocess.Popen([str(BWRAP),'--unshare-user','--unshare-net',
            '--uid','0','--gid','0','--cap-add','CAP_NET_ADMIN',
            '--ro-bind','/','/','--bind',str(work),str(work),'--proc','/proc',
            '--die-with-parent','--',sys.executable,'-B',
            str(Path(__file__).resolve()),'--fixtures',str(work)])
        children=[]
        try:
            for _ in range(150):
                if (work/'ready').exists(): break
                if fixture.poll() is not None: raise AssertionError('Fixture namespace could not start')
                time.sleep(.1)
            assert (work/'ready').exists(),'Fixture timeout'
            for repeat in (False,True):
                for mode in ('web','private'):
                    profile=work/mode;downloads=work/(mode+'-downloads')
                    profile.mkdir(exist_ok=True);downloads.mkdir(exist_ok=True)
                    bundle=work/(mode+'-bundle');bundle.mkdir(exist_ok=True)
                    prepare_bundle(bundle,mode,package)
                    # Test driver uses exactly the production sandbox mounts.
                    code='__file__="/app/tests/headless/check-browsers.py"\n'+Path(__file__).read_text()
                    command=sandbox_command(mode,profile,downloads,work/f'{mode}.sock',
                        Path(os.environ['XDG_RUNTIME_DIR'])/os.environ['WAYLAND_DISPLAY'],
                        ['/usr/bin/python3','-IB','-','--inside',mode,str(int(repeat))],bundle=bundle,package=package)
                    # __file__ for the driver only; no additional filesystem exposure.
                    child=subprocess.Popen(command,stdin=subprocess.PIPE);children.append(child)
                    child.stdin.write(code.encode());child.stdin.close()
                    end=time.monotonic()+150
                    shots=set()
                    while child.poll() is None and time.monotonic()<end:
                        for prefix in ('', 'error-', 'tls-'):
                            if not repeat and prefix not in shots and (profile/(prefix+'screenshot-ready')).exists():
                                path=Path(os.environ['POS_TEST_DIR'])/'shots'/f'browser-{mode}-{prefix or "home-"}preview.png'
                                subprocess.run(['gdbus','call','--session','--dest','org.privacyos.TestHelper',
                                    '--object-path','/org/privacyos/TestHelper','--method','org.privacyos.TestHelper.Screenshot',str(path)],
                                    check=True,stdout=subprocess.DEVNULL)
                                if os.environ.get('POS_BROWSER_SHOTS'):
                                    target=Path(os.environ['POS_BROWSER_SHOTS']);target.mkdir(parents=True,exist_ok=True)
                                    shutil.copyfile(path,target/path.name)
                                (profile/(prefix+'screenshot-done')).touch();shots.add(prefix)
                        time.sleep(.1)
                    if child.poll() is None:
                        child.kill();raise AssertionError('Browser test timeout')
                    assert child.returncode==0,f'{mode} browser tests exited {child.returncode}'
            assert not (work/'unexpected-request').exists()
            print('PASS  no cross-boundary target received a request',flush=True)
            print('all checks passed',flush=True)
        finally:
            for child in children:
                if child.poll() is None: child.kill()
                child.wait()
            (work/'stop').touch()
            try:fixture.wait(timeout=5)
            except subprocess.TimeoutExpired:fixture.kill();fixture.wait()


if __name__ == '__main__':
    if len(sys.argv)>1 and sys.argv[1]=='--fixtures': fixtures(Path(sys.argv[2]))
    elif len(sys.argv)>1 and sys.argv[1]=='--inside': inside(sys.argv[2],bool(int(sys.argv[3])))
    else: run()

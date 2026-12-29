"""Loopback-only integration tests. CTest uses the stdlib server; --real uses WsgiDAV."""

import argparse
import base64
import contextlib
import http.server
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
from urllib.parse import quote, unquote, urlsplit
from xml.sax.saxutils import escape


class Dav(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, body=b'', tag=None):
        self.send_response(status)
        if tag:
            self.send_header('ETag', tag)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(body)

    def handle_dav(self):
        # The fixture terminates absolute-form requests itself. No DNS lookup
        # or forwarding to a real LAN server is needed for HTTP policy tests.
        target = urlsplit(self.path)
        if target.netloc and target.netloc != 'webdav.test':
            return self.reply(400)
        if target.netloc:
            self.server.remote_calls += 1
        path = unquote(target.path)
        method = self.command
        files, dirs = self.server.files, self.server.dirs
        body = self.rfile.read(int(self.headers.get('Content-Length', 0)))
        if path.startswith('/denied/'):
            return self.reply(403)
        if path.startswith('/auth/'):
            if self.headers.get('Authorization') != self.server.auth:
                return self.reply(401)
        if path.startswith('/bad/'):
            return self.reply(207, b'<D:multistatus xmlns:D="DAV:"><D:response>')
        if self.server.fault == 'lost-root':
            return self.reply(404)
        if self.server.fault == 'broken-child' and path.endswith('/blobs/'):
            return self.reply(403)
        if self.server.fault == 'no-delete' and method == 'DELETE':
            return self.reply(403)
        if self.server.fault == 'no-read' and method == 'GET':
            return self.reply(403)
        if self.server.fault == 'transient':
            self.server.fault = None
            return self.reply(503)
        if method == 'MKCOL':
            if path.endswith('/shared/'):
                self.server.shared_mkdirs += 1
            if path in dirs:
                return self.reply(405)
            dirs.add(path)
            return self.reply(201)
        if method == 'PUT':
            if path.rsplit('/', 1)[0] + '/' not in dirs:
                return self.reply(409)
            if path in files and self.headers.get('If-None-Match') == '*':
                return self.reply(412)
            files[path] = body
            return self.reply(201)
        if method == 'PROPFIND':
            if path + '/' in dirs:
                path += '/'
            if path not in dirs and path not in files:
                return self.reply(404)
            entries = [path]
            if self.headers.get('Depth') == '1':
                entries.extend(p for p in dirs | set(files) if p.startswith(path) and p != path
                               and '/' not in p[len(path):].rstrip('/'))
            xml = ['<multistatus xmlns="DAV:">']
            for entry in entries:
                href = 'http://' + self.headers['Host'] + quote(entry, safe='/+&')
                typ = '<collection/>' if entry in dirs else ''
                xml.append(f'<response><href>{escape(href)}</href><propstat><prop>'
                           f'<resourcetype>{typ}</resourcetype><getcontentlength>{len(files.get(entry, b""))}</getcontentlength>'
                           '</prop><status>HTTP/1.1 200 OK</status></propstat>'
                           '<propstat><prop><getlastmodified/></prop><status>HTTP/1.1 404 Not Found</status></propstat>'
                           '</response>')
            return self.reply(207, (''.join(xml) + '</multistatus>').encode())
        if path not in files:
            return self.reply(404)
        if method == 'DELETE':
            del files[path]
            return self.reply(204)
        if self.headers.get('If-None-Match') == '"v1"':
            return self.reply(304)
        return self.reply(200, files[path], '"v1"')

    do_HEAD = do_GET = do_DELETE = do_PUT = do_MKCOL = do_PROPFIND = handle_dav


@contextlib.contextmanager
def server(root, real):
    if real:
        from cheroot.wsgi import Server
        from wsgidav.wsgidav_app import WsgiDAVApp
        shares = {'/dav': True, '/auth': {'test': {'password': '<TEST_ONLY>', 'roles': []}}}
        app = WsgiDAVApp({'provider_mapping': {'/dav': str(root), '/auth': str(root)}, 'verbose': 0,
                          'logging': {'enable': False}, 'simple_dc': {'user_mapping': shares}})
        srv = Server(('127.0.0.1', 0), app)
        srv.prepare()
        port, start, stop = srv.bind_addr[1], srv.serve, srv.stop
    else:
        srv = http.server.HTTPServer(('127.0.0.1', 0), Dav)
        srv.dirs, srv.files, srv.fault = {'/dav/', '/auth/'}, {}, None
        srv.shared_mkdirs = 0
        srv.remote_calls = 0
        srv.auth = 'Basic ' + base64.b64encode(b'test:<TEST_ONLY>').decode()
        port, start, stop = srv.server_port, srv.serve_forever, srv.shutdown
    t = threading.Thread(target=start, daemon=True)
    t.start()
    try:
        yield srv, f'http://127.0.0.1:{port}'
    finally:
        stop()
        t.join(5)
        if not real:
            srv.server_close()


def exercise(args, home, srv, url):
    env = {'HOME': str(home), 'XDG_CONFIG_HOME': str(home / 'cfg'), 'XDG_DATA_HOME': str(home / 'data'),
           'XDG_RUNTIME_DIR': str(home), 'NO_PROXY': '*', 'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8',
           'QT_QPA_PLATFORM': 'offscreen', 'CR_BUNDLED_CLI': str(args.cli.resolve()),
           'CR_DAV_TEST_SANDBOX': '1', 'DBUS_SESSION_BUS_ADDRESS': 'unix:path=/nonexistent'}
    profile = {'endpoint': url + '/dav/', 'directory': '档案 +/CR/', 'anonymous': True}
    remote_url = 'http://webdav.test/dav/'
    if not args.real:
        env.update(http_proxy=url, NO_PROXY='127.0.0.1,localhost')
    file = home / 'cfg/CloudRedirect/webdav.json'

    def cli(cmd, *extra, draft=None, ok=True):
        run = subprocess.run([args.cli, cmd, *extra], input=json.dumps(draft, ensure_ascii=False) + '\n',
                             text=True, capture_output=True, env=env, timeout=15)
        assert (run.returncode == 0) == ok, (cmd, run.returncode, run.stdout[:200])
        return json.loads(run.stdout)

    if args.ui:
        endpoints = [url + '/dav/', url + '/denied/']
        if not args.real:
            endpoints.append(remote_url)
        subprocess.run([args.ui, *endpoints], env=env, check=True, timeout=50)
        assert file.exists()
        file.unlink()
    cli('webdav-test', draft=profile)
    assert not file.exists()
    cli('webdav-save', draft=profile)
    assert file.exists() and cli('auth-status', 'webdav')['authenticated']
    subprocess.run([args.driver, file], env=env, check=True, timeout=30)
    assert cli('list-remote-app-ids', 'webdav', '123')['app_ids'] == ['456']
    assert cli('list-remote-app-files', 'webdav', '123', '456')['complete']
    assert cli('list-remote-app-files', 'webdav', '123', '999')['files'] == []
    for override in [{'directory': '../outside'}, {'endpoint': 'http://example.invalid/'},
                     {'endpoint': 'https://user@example.invalid/'}, {'directory': '/'}, {'anonymous': False}]:
        cli('webdav-save', draft=profile | override, ok=False)
    assert cli('list-remote-app-ids', 'webdav', '123')['app_ids'] == ['456']
    auth = {'endpoint': url + '/auth', 'username': 'test', 'directory': 'other', 'password': '<TEST_ONLY>'}
    if args.real:
        cli('webdav-test', draft=auth)
        if args.keyring:
            keyring_roundtrip(args, auth, env)
        print('WsgiDAV round trip passed')
        return

    calls = srv.remote_calls
    remote = profile | {'endpoint': remote_url}
    for opt in ({}, {'allow_insecure_http': False}, {'allow_insecure_http': 'true'}):
        assert 'HTTP' in cli('webdav-save', draft=remote | opt, ok=False)['error']
    assert srv.remote_calls == calls, 'no request before explicit HTTP consent'
    cli('webdav-save', draft=remote | {'allow_insecure_http': True})
    assert srv.remote_calls > calls
    # A fresh CLI process must honor the saved choice and reach the service.
    calls = srv.remote_calls
    assert cli('list-remote-app-ids', 'webdav', '123')['app_ids'] == ['456']
    assert srv.remote_calls > calls
    cli('webdav-save', draft=profile)

    # A bound but non-listening loopback socket deterministically refuses connections.
    with socket.socket() as offline:
        offline.bind(('127.0.0.1', 0))
        address = f'http://127.0.0.1:{offline.getsockname()[1]}/dav/'
        cli('webdav-save', draft=profile | {'endpoint': address}, ok=False)
    cli('webdav-test', draft=profile | {'endpoint': url.replace('http:', 'https:')}, ok=False)
    assert srv.shared_mkdirs == 1, 'concurrent uploads should coalesce MKCOL'
    initial = srv.files.copy()
    for suffix, reason in [('denied', '403'), ('auth', '401'), ('bad', '清单')]:
        result = cli('webdav-save', draft=profile | {'endpoint': url + '/' + suffix}, ok=False)
        assert reason in result['error']
    assert srv.files == initial
    srv.fault = 'transient'
    cli('webdav-test', draft=profile)
    srv.fault = 'no-read'
    cli('webdav-save', draft=profile, ok=False)
    assert srv.files == initial  # failed readback still removes probe files
    assert 'found' not in cli('download-blob', 'webdav', '123', '456', 'blobs/test', ok=False)
    srv.fault = 'lost-root'
    assert not cli('list-remote-app-files', 'webdav', '123', '456', ok=False)['complete']
    srv.fault = 'broken-child'
    assert not cli('list-remote-app-files', 'webdav', '123', '456', ok=False)['complete']
    srv.fault = 'no-delete'
    srv.files['/dav/档案 +/CR/123/456/blobs/test'] = b'keep'
    assert cli('delete-blobs', 'webdav', '123', '456', 'test', ok=False)['failed'] == 1
    srv.fault = None
    cli('delete-blobs', 'webdav', '123', '456', 'test')
    cli('webdav-test', draft=auth)
    # No session bus: never fall back to writing the password to disk.
    assert '密钥环' in cli('webdav-save', draft=auth, ok=False)['error']
    assert cli('list-remote-app-ids', 'webdav', '123')['app_ids'] == ['456']
    if args.keyring:
        keyring_roundtrip(args, auth, env)
    print('Loopback DAV, error handling, config isolation and CLI checks passed')


def keyring_roundtrip(args, draft, env):
    # Always launch a private session bus and isolated keyring, never the desktop's.
    import sys
    script = '''import json,subprocess,sys
daemon,cli = sys.argv[1:]
profile = json.load(sys.stdin)
server = subprocess.Popen([daemon, '--foreground', '--unlock', '--components=secrets'],
                          stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    server.stdin.write(b'<ISOLATED_TEST_ONLY>')
    server.stdin.close()
    subprocess.run(['gdbus', 'wait', '--session', '--timeout', '8', 'org.freedesktop.secrets'], check=True)
    for cmd in ['webdav-save', 'webdav-test']:
        result = subprocess.run([cli, cmd], input=json.dumps(profile)+'\\n', text=True, capture_output=True, timeout=12)
        assert result.returncode == 0, (cmd, result.stdout[:160])
        profile.pop('password', None)
    subprocess.run([cli, 'list-remote-app-ids', 'webdav', '123'], check=True, stdout=subprocess.DEVNULL)
finally:
    server.terminate()
    server.wait(5)
'''
    subprocess.run(['dbus-run-session', '--', sys.executable, '-c', script, args.keyring, args.cli],
                   env=env, text=True, input=json.dumps(draft), check=True, timeout=35)
    print('Isolated Secret Service save, lookup and authenticated listing passed')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('cli', type=Path)
    parser.add_argument('driver', type=Path)
    parser.add_argument('--real', action='store_true')
    parser.add_argument('--ui', type=Path)
    parser.add_argument('--keyring', type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=args.cli.resolve().parent) as tmp:
        root = Path(tmp) / 'dav-root'
        root.mkdir()
        with server(root, args.real) as (srv, url):
            exercise(args, Path(tmp), srv, url)

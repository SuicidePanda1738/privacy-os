"""Destination and protocol boundaries; real namespace/UI checks are separate."""
import os
import errno
from pathlib import Path
import socket
import struct
import tempfile
import threading
import unittest
from unittest import mock

from tests import ROOT
from privacyos.browser import APP_IDS
from privacyos.browser import network, launcher, librewolf
from privacyos.probe.apps import parse_cgroup


class AddressBoundary(unittest.TestCase):
    def test_all_requested_private_ranges_and_boundaries(self):
        private = ['10.0.0.0', '10.255.255.255', '172.16.0.1', '172.31.255.254',
                   '192.168.0.1', '192.168.255.254', '100.64.0.1', '100.127.255.254',
                   'fc00::1', 'fdff:ffff::1', '::ffff:192.168.0.1']
        for ip in private:
            with self.subTest(ip=ip):
                self.assertTrue(network.allowed('private', ip))
                self.assertFalse(network.allowed('web', ip))

    def test_public_addresses_belong_only_to_web(self):
        for ip in ['9.255.255.254', '11.0.0.1', '172.15.255.254', '172.32.0.1',
                   '100.63.255.254', '100.128.0.1', '1.1.1.1', '2606:4700:4700::1111', '::ffff:1.1.1.1']:
            with self.subTest(ip=ip):
                self.assertTrue(network.allowed('web', ip))
                self.assertFalse(network.allowed('private', ip))

    def test_neither_browser_can_reach_special_or_transition_addresses(self):
        for ip in ['127.0.0.1','127.0.0.53','::1','::ffff:127.0.0.1','169.254.169.254',
                   'fe80::1','fe80::1%eth0','224.0.0.1','ff02::1','0.0.0.0','::','240.0.0.1',
                   '192.0.2.1','198.51.100.1','203.0.113.1','2001:db8::1','64:ff9b::a00:1',
                   '64:ff9b:1::a00:1','2002:0a00:0001::1','2001::a00:1','not-an-ip']:
            for mode in APP_IDS:
                with self.subTest(mode=mode, ip=ip):
                    self.assertFalse(network.allowed(mode, ip))

    def test_unknown_mode_fails_closed(self):
        self.assertFalse(network.allowed('invalid','1.1.1.1'))
        with self.assertRaises(ValueError):
            network.Broker('/tmp/unused-browser-test', 'invalid')

    @staticmethod
    def answer(ip):
        return (socket.AF_INET6 if ':' in ip else socket.AF_INET, socket.SOCK_STREAM, 6, '',
                (ip,443,0,0) if ':' in ip else (ip,443))

    def test_mixed_dns_answers_fail_closed_in_both_directions(self):
        resolver = mock.Mock(return_value=[self.answer('1.1.1.1'),self.answer('10.0.0.1')])
        for mode in APP_IDS:
            with self.assertRaises(PermissionError):
                network.destinations(mode,'mixed.example',443,resolver)

    def test_rebinding_is_rechecked_on_each_connection(self):
        resolver = mock.Mock(side_effect=[[self.answer('1.1.1.1')], [self.answer('10.0.0.1')]])
        self.assertTrue(network.destinations('web','rebind.example',443,resolver))
        with self.assertRaises(PermissionError):
            network.destinations('web','rebind.example',443,resolver)

    def test_connect_uses_only_the_validated_numeric_address(self):
        sock = mock.MagicMock()
        with mock.patch.object(network.socket,'getaddrinfo', return_value=[self.answer('1.1.1.1')]) as dns, \
             mock.patch.object(network.socket,'socket', return_value=sock):
            self.assertIs(network.connect_destination('web','public.example',443),sock)
        dns.assert_called_once()
        sock.connect.assert_called_once_with(('1.1.1.1',443))

    def test_disabled_ipv6_does_not_prevent_a_validated_ipv4_connection(self):
        sock = mock.MagicMock()
        answers = [self.answer('2606:4700:4700::1111'), self.answer('1.1.1.1')]
        with mock.patch.object(network.socket, 'getaddrinfo', return_value=answers), \
             mock.patch.object(network.socket, 'socket', side_effect=[OSError(errno.EAFNOSUPPORT, 'IPv6 disabled'), sock]):
            self.assertIs(network.connect_destination('web', 'public.example', 443), sock)
        sock.connect.assert_called_once_with(('1.1.1.1', 443))

    def test_failed_connect_preserves_the_actual_connection_error(self):
        sock = mock.MagicMock()
        sock.connect.side_effect = ConnectionRefusedError(errno.ECONNREFUSED, 'refused')
        with mock.patch.object(network.socket, 'getaddrinfo', return_value=[self.answer('1.1.1.1')]), \
             mock.patch.object(network.socket, 'socket', return_value=sock):
            with self.assertRaises(ConnectionRefusedError):
                network.connect_destination('web', 'public.example', 443)
        sock.close.assert_called_once()

    def test_empty_unknown_and_excessive_dns_answers_fail_closed(self):
        for answers in [[], [(socket.AF_UNIX,1,0,'',('1.1.1.1',443))], [self.answer('1.1.1.1')]*65]:
            with self.assertRaises(PermissionError):
                network.destinations('web','test.example',443,lambda *a,**k: answers)

    def test_invalid_destinations_are_rejected_before_dns(self):
        resolver=mock.Mock()
        for host,port in [('',80),('x'*254,80),('a b',80),('a\x00b',80),('a/b',80),('a%b',80),
                          ('a@b',80),('[::1]',80),('x',0),('x',65536)]:
            with self.subTest(host=host,port=port), self.assertRaises(PermissionError):
                network.destinations('web',host,port,resolver)
        resolver.assert_not_called()


class SocksBoundary(unittest.TestCase):
    def setUp(self):
        self.work=tempfile.TemporaryDirectory()
        self.addCleanup(self.work.cleanup)
        self.path=str(Path(self.work.name)/'proxy.sock')
        self.server=network.Broker(self.path,'web')
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True)
        self.thread.start()
        self.addCleanup(self.close)

    def close(self):
        self.server.shutdown(); self.server.server_close(); self.thread.join()

    def client(self):
        client=socket.socket(socket.AF_UNIX)
        client.settimeout(2);client.connect(self.path)
        self.addCleanup(client.close)
        client.sendall(b'\x05\x01\x00')
        self.assertEqual(network.receive(client,2),b'\x05\x00')
        return client

    def test_bind_and_udp_are_not_supported(self):
        for command in (2,3):
            c=self.client();c.sendall(bytes([5,command,0,1]))
            self.assertEqual(network.receive(c,10)[1],2)

    def test_private_ip_is_rejected_without_opening_socket(self):
        c=self.client()
        with mock.patch.object(network.socket,'socket', wraps=socket.socket) as connect:
            c.sendall(b'\x05\x01\x00\x01'+socket.inet_aton('10.0.0.1')+struct.pack('!H',443))
            self.assertEqual(network.receive(c,10)[1],2)
            connect.assert_not_called()

    def test_authentication_methods_not_supported_are_refused(self):
        c=socket.socket(socket.AF_UNIX);self.addCleanup(c.close);c.settimeout(2);c.connect(self.path)
        c.sendall(b'\x05\x01\x02')
        self.assertEqual(network.receive(c,2),b'\x05\xff')

    def test_malformed_request_is_refused(self):
        for data in (b'\x04\x01\x00\x01', b'\x05\x01\x01\x01', b'\x05\x01\x00\x07',
                     b'\x05\x01\x00\x03\x00\x00\x50'):
            c=self.client();c.sendall(data)
            self.assertEqual(network.receive(c,10)[1],2)

    def test_dns_and_connection_errors_are_not_mislabeled_as_destination_blocks(self):
        cases = ((socket.gaierror(socket.EAI_NONAME, 'DNS failed'), 4),
                 (ConnectionRefusedError(errno.ECONNREFUSED, 'refused'), 5),
                 (OSError(errno.ENETUNREACH, 'no route'), 3),
                 (OSError(errno.EHOSTUNREACH, 'host unreachable'), 4),
                 (TimeoutError('timed out'), 6),
                 (OSError(errno.EIO, 'unexpected failure'), 1),
                 (PermissionError(errno.EACCES, 'denied'), 2))
        for error, expected in cases:
            with self.subTest(error=error):
                client = self.client()
                with mock.patch.object(network, 'connect_destination', side_effect=error):
                    client.sendall(b'\x05\x01\x00\x03\x04test\x00\x50')
                    self.assertEqual(network.receive(client, 10)[1], expected)

    def test_streams_are_relayed_and_half_close_does_not_drop_response(self):
        c=self.client(); peer,upstream=socket.socketpair()
        self.addCleanup(peer.close);self.addCleanup(upstream.close)
        with mock.patch.object(network,'connect_destination',return_value=upstream):
            c.sendall(b'\x05\x01\x00\x03\x04test\x00\x50')
            self.assertEqual(network.receive(c,10)[1],0)
            c.sendall(b'request');c.shutdown(socket.SHUT_WR)
            self.assertEqual(network.receive(peer,7),b'request')
            self.assertEqual(peer.recv(1),b'')
            peer.sendall(b'response');peer.shutdown(socket.SHUT_WR)
            self.assertEqual(network.receive(c,8),b'response')


class LaunchBoundary(unittest.TestCase):
    def test_both_launch_scope_names_map_to_their_own_application(self):
        for app in APP_IDS.values():
            path=f'user.slice/user-1000.slice/user@1000.service/app.slice/app-{app}-'+('a'*32)+'.scope'
            self.assertEqual(parse_cgroup(path).app_id,app)

    def test_outdated_or_unsafe_helper_is_refused(self):
        with tempfile.TemporaryDirectory() as work:
            path=Path(work)/'bwrap';path.write_text('old helper');path.chmod(0o755)
            with mock.patch.object(launcher,'BWRAP',path), self.assertRaisesRegex(RuntimeError,'update'):
                launcher.check_helper()

    def test_sandbox_environment_contains_no_host_bus_or_proxy_inheritance(self):
        args=launcher.sandbox_command('web',Path('/profile'),Path('/downloads'),Path('/broker'),Path('/wayland'),
            bundle=Path('/bundle'),package=Path('/usr/share/librewolf'))
        self.assertIn('--clearenv',args);self.assertIn('--unshare-all',args)
        self.assertNotIn('/run/dbus',args);self.assertNotIn('/run/user/1000/bus',args)
        self.assertNotIn('--share-net',args)
        self.assertFalse(any('DISABLE' in arg and 'SANDBOX' in arg for arg in args))
        self.assertFalse(any('marionette' in arg.lower() for arg in args))
        self.assertIn('/bundle/policies.json',args)
        self.assertIn('/usr/share/librewolf/distribution/policies.json',args)
        self.assertNotIn('/home/user',args)

    def test_profile_symlink_is_refused(self):
        with tempfile.TemporaryDirectory() as work:
            path=Path(work)/'profile';path.symlink_to(work)
            with self.assertRaises(RuntimeError):
                launcher.private_directory(path)


class NativePolicies(unittest.TestCase):
    def test_package_defaults_survive_without_mutating_original(self):
        original={'policies': {'DisableAppUpdate':True, 'ExtensionSettings': {'example':{}},
                  'Preferences': {'privacy.resistFingerprinting': {'Value':True,'Status':'locked'}}}}
        for mode in APP_IDS:
            rules=librewolf.policies(mode,original)['policies']
            self.assertTrue(rules['DisableAppUpdate'])
            self.assertEqual(rules['ExtensionSettings'],{'example':{}})
            self.assertTrue(rules['Preferences']['privacy.resistFingerprinting']['Value'])
        self.assertNotIn('Proxy',original['policies'])
        self.assertNotIn('network.proxy.no_proxies_on',original['policies']['Preferences'])

    def test_conflicting_proxy_and_escape_preferences_are_overridden_and_locked(self):
        old={'policies':{'Proxy':{'Mode':'none'}, 'DNSOverHTTPS':{'Enabled':True},
             'Preferences': {'network.proxy.failover_direct':True, 'network.trr.mode':3}}}
        for mode in APP_IDS:
            rules=librewolf.policies(mode,old)['policies']
            self.assertEqual(rules['Proxy'],{'Mode':'manual','Locked':True,
                'SOCKSProxy':'127.0.0.1:8765','SOCKSVersion':5,'UseProxyForDNS':True,'Passthrough':''})
            self.assertEqual(rules['DNSOverHTTPS'],{'Enabled':False,'Locked':True})
            for pref,value in [('network.proxy.failover_direct',False),('network.trr.mode',5),
                               ('media.peerconnection.enabled',False),('network.proxy.no_proxies_on','')]:
                self.assertEqual(rules['Preferences'][pref],{'Value':value,'Status':'locked'})
            self.assertEqual(rules['DisableSecurityBypass']['InvalidCertificate'],mode=='web')
            self.assertFalse(any('security.sandbox' in key for key in rules['Preferences']))

    def test_binary_is_native_and_cannot_reuse_personal_browser(self):
        for mode in APP_IDS:
            command=librewolf.command(mode)
            self.assertEqual(command[0],'/usr/bin/librewolf')
            self.assertIn('--no-remote',command);self.assertIn('--new-instance',command)
            self.assertEqual(command[command.index('--profile')+1],'/home/browser/profile')
            self.assertEqual(command[command.index('--name')+1],APP_IDS[mode])
            self.assertNotIn('--marionette',command)
        with self.assertRaisesRegex(RuntimeError,'native LibreWolf'):
            librewolf.package_directory(Path('/nonexistent/privacy-os-librewolf'))
        with tempfile.TemporaryDirectory() as work:
            binary=Path(work)/'librewolf';binary.write_text('#!/bin/sh');binary.chmod(0o755)
            with self.assertRaisesRegex(RuntimeError,'native LibreWolf'):
                librewolf.package_directory(binary)

    def test_policy_bundle_validates_input_and_only_writes_its_temporary_directory(self):
        import json
        with tempfile.TemporaryDirectory() as work:
            root=Path(work);package=root/'package';(package/'distribution').mkdir(parents=True)
            source=package/'distribution/policies.json';source.write_text('{"policies":{"DisableAppUpdate":true}}')
            bundle=root/'bundle';bundle.mkdir()
            librewolf.prepare_bundle(bundle,'private',package)
            self.assertEqual(json.loads(source.read_text()),{'policies':{'DisableAppUpdate':True}})
            self.assertEqual({p.name for p in bundle.iterdir()},{'policies.json','start.html','userChrome.css'})
            self.assertIn('100.64.0.0/10',(bundle/'start.html').read_text())
            for malformed in ('[]','{"policies":[]}','{"policies":{"Preferences":[]}}'):
                source.write_text(malformed)
                with self.assertRaises(RuntimeError): librewolf.prepare_bundle(bundle,'web',package)
            source.write_text(' '*(1024*1024+1))
            with self.assertRaisesRegex(RuntimeError,'large'): librewolf.prepare_bundle(bundle,'web',package)

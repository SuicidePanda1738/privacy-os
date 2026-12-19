"""Fresh setup is tested with recorded commands; no package or host change occurs."""
import contextlib
import importlib.util
import io
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

from tests import ROOT
from privacyos import setup


class RecordedSetup(setup.Setup):
    def __init__(self, failure=None, answers=(False, False)):
        super().__init__()
        self.calls=[]
        self.failure=failure
        self.answers=iter(answers)
        self.questions=[]

    def ask(self, question):
        self.questions.append(question)
        return next(self.answers)

    def run(self, argv, *, read_only=False):
        self.calls.append((argv,read_only))
        if self.failure and self.failure(argv):
            raise subprocess.CalledProcessError(17,argv)
        if argv[-1]=='--print-architecture': return 'amd64'
        if argv[-1]=='--version': return 'GNOME Shell 50.2'
        return ''


class FreshSetup(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.profile=Path(self.temp.name)/'profile'
        for patcher in (
            mock.patch.object(setup,'SYSTEM_PROFILE',self.profile),
            mock.patch.object(setup.platform,'freedesktop_os_release',return_value={'ID':'ubuntu','VERSION_ID':'26.04'}),
            mock.patch.object(setup.os,'getuid',return_value=1000),
            mock.patch.dict(os.environ,{'XDG_SESSION_TYPE':'wayland','XDG_CURRENT_DESKTOP':'ubuntu:GNOME'}),
            mock.patch('privacyos.browser.librewolf.package_directory'),
            mock.patch('privacyos.browser.launcher.check_helper'),
        ):
            patcher.start();self.addCleanup(patcher.stop)
        self.output=io.StringIO();redirect=contextlib.redirect_stdout(self.output);redirect.__enter__();self.addCleanup(redirect.__exit__,None,None,None)

    def test_complete_flow_installs_declared_packages_native_browser_and_both_components(self):
        task=RecordedSetup();task.install()
        commands=[argv for argv,_ in task.calls]
        installs=[argv for argv in commands if '/usr/bin/apt-get' in argv and 'install' in argv]
        for package in setup.package_list(ROOT/'packaging/dependencies.yaml'):
            self.assertTrue(any(package in argv for argv in installs),package)
        self.assertIn('pkexec',setup.package_list(ROOT/'packaging/dependencies.yaml'))
        self.assertTrue(any('extrepo' in argv for argv in installs))
        self.assertTrue(any('librewolf' in argv for argv in installs))
        enable=commands.index(['/usr/bin/sudo','/usr/bin/extrepo','enable','librewolf'])
        update=commands.index(['/usr/bin/sudo','/usr/bin/extrepo','update','librewolf'])
        backend=commands.index(['/usr/bin/sudo',str(ROOT/'install.sh'),'--network','--yes'])
        desktop=commands.index([str(ROOT/'install.sh'),'--desktop','--yes'])
        self.assertLess(enable,update);self.assertLess(update,backend);self.assertLess(backend,desktop)
        self.assertNotIn('--production',sum(commands,[]));self.assertNotIn('--enforce-from-boot',sum(commands,[]))
        self.assertNotIn('curl',sum(commands,[]))
        boot=commands.index(['/usr/bin/sudo','/usr/lib/privacy-os/privacy-os-boot','enable-if-unset'])
        self.assertLess(desktop,boot)
        self.assertFalse(any('reboot' in argv for argv in commands))
        for argv in installs:
            self.assertIn('--no-remove',argv)
            self.assertNotIn('--allow-unauthenticated',argv)
        self.assertIn('both LibreWolf browsers are installed',self.output.getvalue())

    def test_ipv6_and_reboot_require_independent_yes_answers_and_finish_after_checks(self):
        for ipv6_answer, reboot_answer in ((False,False),(True,False),(False,True),(True,True)):
            task=RecordedSetup(answers=(ipv6_answer,reboot_answer));task.install()
            commands=[argv for argv,_ in task.calls]
            ipv6=['/usr/bin/sudo','/usr/lib/privacy-os/privacy-os-ipv6','disable']
            reboot=['/usr/bin/sudo','/usr/bin/systemctl','reboot']
            self.assertEqual(ipv6 in commands,ipv6_answer)
            self.assertEqual(reboot in commands,reboot_answer)
            self.assertIn('IPv6',task.questions[0]);self.assertIn('Reboot',task.questions[1])
            if reboot_answer:self.assertEqual(commands[-1],reboot)
            if ipv6_answer:
                self.assertLess(commands.index(['/usr/bin/systemctl','is-active','--quiet','privacy-os-netpolicy.service']),commands.index(ipv6))

    def test_startup_or_ipv6_failure_never_reboots_or_reports_success(self):
        for helper in ('/usr/lib/privacy-os/privacy-os-boot','/usr/lib/privacy-os/privacy-os-ipv6'):
            task=RecordedSetup(lambda argv:helper in argv,answers=(True,True))
            with self.assertRaises(subprocess.CalledProcessError):task.install()
            self.assertFalse(any('reboot' in argv for argv,_ in task.calls))
            self.assertEqual(len(task.questions),1)
            self.assertNotIn('both LibreWolf browsers are installed',self.output.getvalue())

    def test_prompts_default_to_no_and_never_read_input_without_a_terminal(self):
        task=setup.Setup()
        with mock.patch.object(setup.sys.stdin,'isatty',return_value=True):
            for answer in ('','n','no'):
                with mock.patch('builtins.input',return_value=answer):self.assertFalse(task.ask('Test?'))
            with mock.patch('builtins.input',side_effect=['maybe','YES']):self.assertTrue(task.ask('Test?'))
            with mock.patch('builtins.input',side_effect=EOFError):self.assertFalse(task.ask('Test?'))
        with mock.patch.object(setup.sys.stdin,'isatty',return_value=False),mock.patch('builtins.input') as prompt:
            self.assertFalse(task.ask('Test?'));prompt.assert_not_called()
        with mock.patch('builtins.input') as prompt:
            self.assertFalse(setup.Setup(dry_run=True).ask('Test?'));prompt.assert_not_called()

    def test_failed_package_or_repository_step_never_starts_privacy_installation(self):
        failures=[lambda a:'/usr/bin/apt-get' in a,
                  lambda a:'/usr/bin/extrepo' in a and 'enable' in a,
                  lambda a:'/usr/bin/extrepo' in a and 'update' in a,
                  lambda a:'/usr/bin/apt-get' in a and 'librewolf' in a]
        for failure in failures:
            task=RecordedSetup(failure)
            with self.assertRaises(subprocess.CalledProcessError): task.install()
            self.assertFalse(any(str(ROOT/'install.sh') in argv for argv,_ in task.calls))

    def test_backend_failure_prevents_desktop_install_and_desktop_failure_is_not_success(self):
        for option in ('--network','--desktop'):
            task=RecordedSetup(lambda argv:option in argv)
            with self.assertRaises(subprocess.CalledProcessError): task.install()
            if option=='--network':
                self.assertFalse(any('--desktop' in argv for argv,_ in task.calls))
            self.assertNotIn('both LibreWolf browsers are installed',self.output.getvalue())

    def test_missing_native_browser_or_bad_helper_is_a_failure(self):
        for method in ('privacyos.browser.librewolf.package_directory','privacyos.browser.launcher.check_helper'):
            with mock.patch(method,side_effect=RuntimeError('bad installation')):
                with self.assertRaises(RuntimeError): RecordedSetup().install()
        self.assertNotIn('both LibreWolf browsers are installed',self.output.getvalue())

    def test_unsupported_machine_is_rejected_before_any_privileged_command(self):
        patches=[mock.patch.object(setup.os,'getuid',return_value=0),
                 mock.patch.object(setup.platform,'freedesktop_os_release',return_value={'ID':'ubuntu','VERSION_ID':'24.04'}),
                 mock.patch.dict(os.environ,{'XDG_SESSION_TYPE':'x11'}),
                 mock.patch.dict(os.environ,{'XDG_CURRENT_DESKTOP':'KDE'})]
        for patcher in patches:
            with patcher:
                task=RecordedSetup()
                with self.assertRaises(setup.SetupError): task.install()
                self.assertFalse(any(not read_only for _,read_only in task.calls))
        for output in ('arm64','GNOME Shell 49.1'):
            task=RecordedSetup()
            original=task.run
            def changed(argv,read_only=False):
                if argv[-1]==('--print-architecture' if output=='arm64' else '--version'): return output
                return original(argv,read_only=read_only)
            task.run=changed
            with self.assertRaises(setup.SetupError): task.install()

    def test_existing_production_or_unknown_profile_is_not_overwritten(self):
        for value in ('production','unexpected'):
            self.profile.write_text(value)
            task=RecordedSetup()
            with self.assertRaises(setup.SetupError): task.install()
            self.assertFalse(any(not read_only for _,read_only in task.calls))
        self.profile.write_text('development')
        RecordedSetup().preflight()

    def test_dry_run_never_authenticates_installs_or_checks_an_uninstalled_service(self):
        def read_only(argv,**kwargs):
            self.assertIn(argv[0],('/usr/bin/dpkg','/usr/bin/gnome-shell'))
            return subprocess.CompletedProcess(argv,0,'amd64' if argv[0].endswith('dpkg') else 'GNOME Shell 50.2')
        with mock.patch.object(setup.subprocess,'run',side_effect=read_only):
            setup.Setup(dry_run=True).install()
            with mock.patch.object(setup,'package_list',side_effect=ImportError):
                setup.Setup(dry_run=True).install()
        self.assertIn('[dry-run]',self.output.getvalue())
        self.assertNotIn('both LibreWolf browsers are installed',self.output.getvalue())

    def test_package_manifest_rejects_missing_sections_and_argument_injection(self):
        import yaml
        data=yaml.safe_load((ROOT/'packaging/dependencies.yaml').read_text())
        path=Path(self.temp.name)/'deps.yaml'
        for broken in [[],{'schema':1},dict(data,network={'--allow-unauthenticated':'bad'}),dict(data,vpn={'bad;command':'bad'})]:
            path.write_text(yaml.safe_dump(broken))
            with self.assertRaises(setup.SetupError):setup.package_list(path)

    def test_inherited_test_and_shell_injection_variables_do_not_reach_installers(self):
        with mock.patch.dict(os.environ,{'POS_DRY_RUN':'1','POS_ROOT':'/bad','PYTHONPATH':'/bad','BASH_ENV':'/bad','APT_CONFIG':'/bad'}):
            env=setup.Setup().env
        for key in ('POS_DRY_RUN','POS_ROOT','PYTHONPATH','BASH_ENV','APT_CONFIG','PRIVACY_OS_TEST_ETC'):
            self.assertNotIn(key,env)


spec=importlib.util.spec_from_file_location('privacy_os_installer_builder',ROOT/'tools/build-installer.py')
builder=importlib.util.module_from_spec(spec);spec.loader.exec_module(builder)


class PortableInstaller(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='privacy bundle ');self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.source=self.root/'source';self.source.mkdir()
        self.home=self.root/'home';self.home.mkdir()
        entry=self.source/'setup.sh'
        entry.write_text('#!/bin/bash\nset -eu\nprintf "SETUP:%s\\n" "$*"\ntest -f "$(dirname "$0")/value.txt"\n')
        entry.chmod(0o755);(self.source/'value.txt').write_text('source bytes')
        self.output=self.root/'installer.run'
        builder.build(self.source,['setup.sh','value.txt'],self.output,'0.4.0-alpha.19')

    def invoke(self,*args):
        return subprocess.run(['/bin/bash',str(self.output),*args],env={**os.environ,'HOME':str(self.home)},text=True,capture_output=True,timeout=15)

    def test_portable_file_extracts_exact_source_with_working_permissions_and_spaces(self):
        result=self.invoke();self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn('SETUP:',result.stdout)
        sources=list((self.home/'PrivacyOS').glob('*'))
        self.assertEqual(len(sources),1)
        self.assertEqual((sources[0]/'value.txt').read_text(),'source bytes')
        self.assertTrue(os.access(sources[0]/'setup.sh',os.X_OK))
        self.assertFalse((sources[0]/'.git').exists())

    def test_dry_run_and_help_leave_no_persistent_source(self):
        for args in (('--dry-run',),('--help',)):
            result=self.invoke(*args);self.assertEqual(result.returncode,0,result.stderr)
            self.assertFalse((self.home/'PrivacyOS').exists())
            for line in result.stdout.splitlines():
                if line.startswith('Privacy OS source: '):self.assertFalse(Path(line.split(': ',1)[1]).exists())

    def test_corrupt_payload_never_extracts_or_executes(self):
        with self.output.open('ab') as stream:stream.write(b'corruption')
        result=self.invoke();self.assertNotEqual(result.returncode,0)
        self.assertIn('damaged',result.stderr)
        self.assertNotIn('SETUP:',result.stdout);self.assertFalse((self.home/'PrivacyOS').exists())

    def test_secrets_links_and_path_traversal_cannot_be_packaged(self):
        (self.source/'secret.key').write_text('private')
        (self.source/'link').symlink_to(self.source/'value.txt')
        for name in ('secret.key','link','../outside','/etc/passwd','.git/config','config/local.yaml'):
            with self.assertRaises(ValueError):builder.build(self.source,['setup.sh',name],self.output,'0.4.0-alpha.19')

    def test_unknown_option_does_not_extract(self):
        result=self.invoke('--production')
        self.assertEqual(result.returncode,2);self.assertFalse((self.home/'PrivacyOS').exists())

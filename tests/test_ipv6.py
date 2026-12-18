"""IPv6 boot setting transactions, failures and privilege boundaries in scratch trees."""
import contextlib
import fcntl
import io
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

from tests import ROOT
from privacyos import ipv6


def menu(flags=''):
    return f"menuentry 'test' {{\n  linux /vmlinuz-test root=UUID=test quiet {flags}\n  initrd /initrd-test\n}}\n".encode()


class Case(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(prefix='privacy-ipv6-test-')
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        for path, content in [('/etc/default/grub',b'GRUB_CMDLINE_LINUX="existing-option=1"\n'),
                              (ipv6.BOOT_CONFIG,menu()), (ipv6.GENERATOR,b'test tool'),
                              (ipv6.CHECKER,b'test tool'),('/sys/module/ipv6/parameters/disable',b'0\n')]:
            target=self.path(path)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
        self.boot=self.path(ipv6.BOOT_CONFIG)
        self.boot.chmod(0o640)
        self.dropin=self.path(ipv6.DROPIN)
        self.calls=[]
        self.failed=''
        self.generated=None
        self.external=False
        self.tool=ipv6.Configurator(self.root,run=self.run_command)

    def path(self,name):
        return self.root/name.lstrip('/')

    def run_command(self,argv):
        self.calls.append(argv)
        if argv[0] == self.failed:
            return subprocess.CompletedProcess(argv,1,'','deliberate failure')
        if argv[0] == ipv6.GENERATOR:
            flags='ipv6.disable=1' if self.dropin.exists() or self.external else ''
            Path(argv[2]).write_bytes(self.generated if self.generated is not None else menu(flags))
        elif shutil.which('grub-script-check'):
            return subprocess.run([ipv6.CHECKER,argv[1]],capture_output=True,text=True,check=False)
        return subprocess.CompletedProcess(argv,0,'','')

    def state(self):
        return ipv6.read_state(self.root)


class Transactions(Case):
    def test_disable_preserves_other_configuration_and_requires_restart(self):
        original=self.path('/etc/default/grub').read_bytes()
        message=self.tool.change(True)
        self.assertEqual(self.dropin.read_bytes(),ipv6.CONTENTS)
        self.assertIn(b'ipv6.disable=1',self.boot.read_bytes())
        self.assertEqual(self.path('/etc/default/grub').read_bytes(),original)
        self.assertEqual(stat.S_IMODE(self.boot.stat().st_mode),0o640)
        self.assertEqual(stat.S_IMODE(self.dropin.stat().st_mode),0o644)
        self.assertTrue(self.state().requested)
        self.assertFalse(self.state().disabled)
        self.assertIn('Restart',self.state().text)
        self.assertIn('not changed in this session',message)
        self.assertEqual([c[0] for c in self.calls],[ipv6.GENERATOR,ipv6.CHECKER])

    def test_restore_removes_only_our_restriction(self):
        self.tool.change(True)
        self.assertIn('Restart',self.tool.change(False))
        self.assertFalse(self.dropin.exists())
        self.assertEqual(self.boot.read_bytes(),menu())

    def test_restore_when_nothing_was_set_does_not_regenerate_boot(self):
        self.tool.change(False)
        self.assertEqual(self.calls,[])

    def test_repeated_disable_does_not_duplicate_kernel_options(self):
        self.tool.change(True)
        self.tool.change(True)
        self.assertEqual(self.boot.read_bytes().count(b'ipv6.disable=1'),1)

    def test_generator_and_syntax_failures_keep_working_boot_and_remove_new_setting(self):
        for command in (ipv6.GENERATOR,ipv6.CHECKER):
            with self.subTest(command=command):
                self.failed=command
                with self.assertRaises(ipv6.IPv6Error):
                    self.tool.change(True)
                self.assertEqual(self.boot.read_bytes(),menu())
                self.assertFalse(self.dropin.exists())

    def test_failed_restore_keeps_the_previous_disabled_setting(self):
        self.tool.change(True)
        before=self.boot.read_bytes()
        self.failed=ipv6.GENERATOR
        with self.assertRaises(ipv6.IPv6Error):
            self.tool.change(False)
        self.assertEqual(self.dropin.read_bytes(),ipv6.CONTENTS)
        self.assertEqual(self.boot.read_bytes(),before)

    def test_unverified_or_conflicting_kernel_entries_cannot_replace_the_menu(self):
        for generated in (menu(''),menu('ipv6.disable=1 ipv6.disable=0'),b'# empty menu\n',
                          menu('ipv6.disable=1')+menu(''),menu('ipv6.disable=${other}')):
            with self.subTest(generated=generated):
                self.generated=generated
                with self.assertRaises(ipv6.IPv6Error):
                    self.tool.change(True)
                self.assertEqual(self.boot.read_bytes(),menu())
                self.assertFalse(self.dropin.exists())

    def test_ubuntu_memory_tests_do_not_need_linux_ipv6_options(self):
        # Ubuntu's installed 20_memtest86+ emits `linux` even for the memory
        # tester. Its serial and EFI variants are not Linux operating systems.
        memory = (b'### BEGIN /etc/grub.d/20_memtest86+ ###\n'
                  b'menuentry "Memory test (mt86+x64)" --class memtest {\n'
                  b'  linux /boot/mt86+x64\n}\n'
                  b'menuentry "Memory test (mt86+ia32, serial console)" --class memtest {\n'
                  b'  linux /boot/mt86+ia32 console=ttyS0,115200\n}\n'
                  b'### END /etc/grub.d/20_memtest86+ ###\n')
        self.generated = menu('ipv6.disable=1') + memory
        self.tool.change(True)
        self.assertEqual(self.boot.read_bytes(), self.generated)
        self.assertTrue(self.state().requested)

    def test_memory_test_exemption_cannot_hide_an_unconfigured_linux_kernel(self):
        begin = b'### BEGIN /etc/grub.d/20_memtest86+ ###\n'
        end = b'### END /etc/grub.d/20_memtest86+ ###\n'
        for extra in (begin + menu('') + end,
                      begin + b'linux /boot/mt86+x64\n' + end + menu(''),
                      b'linux /boot/mt86+x64\n',
                      begin + b'linux /boot/mt86+x64-unknown\n' + end):
            with self.subTest(extra=extra):
                self.generated = menu('ipv6.disable=1') + extra
                with self.assertRaises(ipv6.IPv6Error):
                    self.tool.change(True)
                self.assertEqual(self.boot.read_bytes(), menu())
                self.assertFalse(self.dropin.exists())

    def test_only_memory_tests_cannot_replace_a_linux_boot_menu(self):
        self.generated = (b'### BEGIN /etc/grub.d/20_memtest86+ ###\n'
                          b'linux /boot/mt86+x64\n'
                          b'### END /etc/grub.d/20_memtest86+ ###\n')
        with self.assertRaisesRegex(ipv6.IPv6Error, 'no Linux boot entries'):
            self.tool.change(True)
        self.assertEqual(self.boot.read_bytes(), menu())
        self.assertFalse(self.dropin.exists())

    def test_external_disable_is_preserved_and_reported_on_restore(self):
        self.tool.change(True)
        self.external=True
        message=self.tool.change(False)
        self.assertFalse(self.dropin.exists())
        self.assertIn(b'ipv6.disable=1',self.boot.read_bytes())
        self.assertIn('another boot setting',message)

    def test_modified_owned_file_is_never_overwritten_or_removed(self):
        self.dropin.parent.mkdir(parents=True)
        self.dropin.write_bytes(ipv6.CONTENTS+b'# changed by administrator\n')
        for disabling in (True,False):
            with self.assertRaises(ipv6.IPv6Error):
                self.tool.change(disabling)
        self.assertIn(b'changed by administrator',self.dropin.read_bytes())
        self.assertEqual(self.calls,[])
        self.assertIsNone(self.state().requested)
        self.assertIn('outside Privacy OS',self.state().problem)

    def test_symlinks_and_fifo_at_the_dropin_are_refused_without_following(self):
        self.dropin.parent.mkdir(parents=True)
        other=self.root/'untouched'
        other.write_bytes(b'keep me')
        self.dropin.symlink_to(other)
        with self.assertRaises(ipv6.IPv6Error):
            self.tool.change(True)
        self.assertEqual(other.read_bytes(),b'keep me')
        self.dropin.unlink()
        os.mkfifo(self.dropin)
        with self.assertRaises(ipv6.IPv6Error):
            self.tool.change(True)
        self.assertEqual(self.calls,[])

    def test_symlinked_boot_file_is_refused(self):
        self.boot.unlink()
        other=self.root/'outside-boot'
        other.write_bytes(menu())
        self.boot.symlink_to(other)
        with self.assertRaises(ipv6.IPv6Error):
            self.tool.change(True)
        self.assertEqual(other.read_bytes(),menu())
        self.assertEqual(self.calls,[])

    def test_a_symlinked_parent_cannot_escape_the_scratch_root(self):
        self.dropin.parent.symlink_to(self.root.parent)
        with self.assertRaises(ipv6.IPv6Error):
            self.tool.change(True)
        self.assertEqual(self.calls,[])

    def test_oversized_dropin_is_refused(self):
        self.dropin.parent.mkdir(parents=True)
        self.dropin.write_bytes(b'x'*4097)
        with self.assertRaises(ipv6.IPv6Error):
            self.tool.change(True)
        self.assertEqual(self.calls,[])

    def test_concurrent_boot_update_is_preserved(self):
        def run(argv):
            result=self.run_command(argv)
            if argv[0] == ipv6.GENERATOR:
                self.boot.write_bytes(menu('another-admin-option'))
            return result
        self.tool.run=run
        with self.assertRaisesRegex(ipv6.IPv6Error,'changed during'):
            self.tool.change(True)
        self.assertEqual(self.boot.read_bytes(),menu('another-admin-option'))
        self.assertFalse(self.dropin.exists())

    def test_concurrent_dropin_update_is_preserved(self):
        def run(argv):
            result=self.run_command(argv)
            if argv[0] == ipv6.GENERATOR:
                self.dropin.write_bytes(b'# administrator change\n')
            return result
        self.tool.run=run
        with self.assertRaisesRegex(ipv6.IPv6Error,'changed during'):
            self.tool.change(True)
        self.assertEqual(self.dropin.read_bytes(),b'# administrator change\n')
        self.assertEqual(self.boot.read_bytes(),menu())

    def test_failed_commit_restores_setting_and_keeps_boot(self):
        original=os.replace
        def replace(src,dst):
            if Path(dst) == self.boot:
                raise OSError('boot disk unavailable')
            original(src,dst)
        with mock.patch('privacyos.ipv6.os.replace',side_effect=replace):
            with self.assertRaises(ipv6.IPv6Error):
                self.tool.change(True)
        self.assertFalse(self.dropin.exists())
        self.assertEqual(self.boot.read_bytes(),menu())

    def test_sync_failure_after_commit_rolls_back_both_files(self):
        original=self.tool._sync_parent
        failed=False
        def sync(path):
            nonlocal failed
            if path == self.boot and not failed:
                failed=True
                raise OSError('boot directory could not be synced')
            original(path)
        with mock.patch.object(self.tool,'_sync_parent',side_effect=sync):
            with self.assertRaises(ipv6.IPv6Error):
                self.tool.change(True)
        self.assertEqual(self.boot.read_bytes(),menu())
        self.assertFalse(self.dropin.exists())

    @unittest.skipUnless(shutil.which('grub-script-check'),'GRUB syntax checker unavailable')
    def test_invalid_grub_syntax_never_replaces_the_boot_menu(self):
        self.generated=menu('ipv6.disable=1')+b'if true; then\n'
        with self.assertRaises(ipv6.IPv6Error):
            self.tool.change(True)
        self.assertEqual(self.boot.read_bytes(),menu())
        self.assertFalse(self.dropin.exists())

    def test_helper_reports_success_only_after_the_transaction(self):
        out=io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(ipv6.helper_main(['disable'],euid=lambda:0,tool=self.tool),0)
        self.assertIn('restart',out.getvalue())
        self.assertEqual(self.dropin.read_bytes(),ipv6.CONTENTS)
        self.failed=ipv6.GENERATOR
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(ipv6.helper_main(['restore'],euid=lambda:0,tool=self.tool),1)
        self.assertEqual(self.dropin.read_bytes(),ipv6.CONTENTS)

    def test_second_writer_is_refused(self):
        lock=self.path('/run/privacy-os-ipv6/lock')
        lock.parent.mkdir(mode=0o700,parents=True)
        with lock.open('w') as stream:
            fcntl.flock(stream,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with self.assertRaisesRegex(ipv6.IPv6Error,'already running'):
                self.tool.change(True)
        self.assertEqual(self.calls,[])

    def test_unsupported_boot_setup_is_left_alone(self):
        self.path(ipv6.GENERATOR).unlink()
        with self.assertRaisesRegex(ipv6.IPv6Error,'GRUB'):
            self.tool.change(True)
        self.assertFalse(self.dropin.exists())


class Status(Case):
    def test_loaded_kernel_is_the_source_of_disabled_status(self):
        self.tool.change(True)
        for value,expected in ((b'1\n',True),(b'Y\n',True),(b'0\n',False),(b'N\n',False),(b'?',None)):
            self.path('/sys/module/ipv6/parameters/disable').write_bytes(value)
            self.assertIs(self.state().disabled,expected)

    def test_missing_kernel_state_is_not_reported_as_disabled(self):
        self.path('/sys/module/ipv6/parameters/disable').unlink()
        self.assertIsNone(self.state().disabled)
        self.assertIn('could not be confirmed',self.state().text)

    def test_external_kernel_disable_is_not_our_requested_setting(self):
        self.path('/sys/module/ipv6/parameters/disable').write_bytes(b'1\n')
        self.assertTrue(self.state().disabled)
        self.assertFalse(self.state().requested)


class Authorization(unittest.TestCase):
    def test_unprivileged_helper_cannot_change_anything(self):
        tool=mock.Mock()
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(ipv6.helper_main(['disable'],euid=lambda:1000,tool=tool),5)
        tool.change.assert_not_called()

    def test_helper_accepts_only_two_fixed_actions_and_no_paths(self):
        tool=mock.Mock()
        for args in ([],['--root','/tmp'],['disable','other'],['enable'],[';reboot']):
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(ipv6.helper_main(args,euid=lambda:0,tool=tool),2)
        tool.change.assert_not_called()

    def test_authentication_cancellation_and_denial_never_report_success(self):
        controller=ipv6.Controller()
        for code in (126,127):
            with mock.patch.object(controller,'unavailable',return_value=''), mock.patch(
                    'privacyos.ipv6.subprocess.run',return_value=subprocess.CompletedProcess([],code,'','')) as run:
                result=controller.change(True)
                self.assertFalse(result.ok)
                self.assertIn('No setting was changed',result.message)
                self.assertEqual(run.call_args.args[0],['/usr/bin/pkexec',ipv6.HELPER,'disable'])

    def test_generator_does_not_inherit_user_shell_or_grub_environment(self):
        with mock.patch('privacyos.ipv6.subprocess.run') as run:
            ipv6.Configurator._run([ipv6.GENERATOR,'-o','/test'])
        self.assertEqual(run.call_args.kwargs['env'],ipv6.ENV)
        self.assertEqual(run.call_args.kwargs['stdin'],subprocess.DEVNULL)

    def test_dropin_appends_without_reinterpreting_existing_arguments(self):
        with tempfile.TemporaryDirectory() as tmp:
            source=Path(tmp)/'setting'
            source.write_bytes(ipv6.CONTENTS)
            argument='quiet existing="two words" literal=$(false)'
            result=subprocess.run(['/bin/sh','-c','. "$1"; printf "%s" "$GRUB_CMDLINE_LINUX"','test',str(source)],
                                  env={'GRUB_CMDLINE_LINUX':argument},capture_output=True,text=True,check=True)
            self.assertEqual(result.stdout,argument+' ipv6.disable=1')

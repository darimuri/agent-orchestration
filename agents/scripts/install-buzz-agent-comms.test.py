"""Disposable stdlib tests. No production CLI update, credentials or network."""
import contextlib
import hashlib
import importlib.util
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

SPEC = importlib.util.spec_from_file_location('installer', Path(__file__).with_name('install-buzz-agent-comms.py'))
m = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(m)


def trusted_scratch():
    raw = os.environ.get('BUZZ_INSTALLER_TEST_SCRATCH')
    if not raw or not os.path.isabs(raw):
        raise RuntimeError('explicit absolute BUZZ_INSTALLER_TEST_SCRATCH required')
    scratch = Path(raw)
    checkout = Path(__file__).absolute().parents[2]
    if os.path.commonpath([str(checkout), str(scratch)]) == str(checkout):
        raise RuntimeError('scratch must be outside source checkout')
    with contextlib.ExitStack() as stack:
        fd, chain = m.open_chain(str(scratch), os.getuid(), stack)
        info = os.fstat(fd)
        m.require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700)
        m.check_chain(chain)
    return scratch


class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='.installer-test-', dir=trusted_scratch())
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).absolute()
        self.dest = self.root / 'bin' / 'buzz-agent-comms'
        self.dest.parent.mkdir(mode=0o700)
        self.src = self.root / 'source.sh'
        self.old = b'old reviewed helper\n'
        self.new = Path(__file__).with_name('buzz-agent-comms.sh').read_bytes()
        self.src.write_bytes(self.new)
        self.src.chmod(0o644)
        self.dest.write_bytes(self.old)
        self.dest.chmod(0o700)
        self.state = self.dest.parent / m.STATE

    def run_tx(self, action='update'):
        return m.transaction(action, str(self.dest), str(self.src), os.getuid(), m.digest(self.old), m.digest(self.new))

    def assert_reject(self, action='update'):
        with self.assertRaises((m.Rejected, OSError, ValueError)):
            self.run_tx(action)

    def test_happy_update_rollback_and_no_repeat(self):
        self.assertEqual(self.run_tx(), 'UPDATED')
        self.assertEqual(self.dest.read_bytes(), self.new)
        self.assertEqual(stat.S_IMODE(self.dest.stat().st_mode), 0o700)
        self.assertEqual((self.state/'backup').read_bytes(), self.old)
        self.assertEqual(stat.S_IMODE((self.state/'backup').stat().st_mode), 0o700)
        self.assertEqual(self.run_tx('rollback'), 'ROLLED_BACK')
        self.assertEqual(self.dest.read_bytes(), self.old)
        with self.assertRaises(m.Unknown):
            self.run_tx()
        with self.assertRaises(m.Unknown):
            self.run_tx('rollback')

    def test_pinned_production_contract(self):
        self.assertEqual(m.DEST, '/home/dormael/.local/bin/buzz-agent-comms')
        self.assertEqual(m.NEW, hashlib.sha256(self.new).hexdigest())
        self.assertEqual(m.OLD, 'e25ce2e39cfa44582f941823d1c178d4cfa9d122223ef4450d615354dfb3272b')
        self.assertEqual(Path(m.SOURCE).name, 'buzz-agent-comms.sh')
        for argv in [[], ['update', str(self.dest)], ['--source', str(self.src)], ['install'], ['--help']]:
            with mock.patch('sys.stderr'), mock.patch.object(m, 'transaction') as tx:
                self.assertEqual(m.main(argv), 2)
                tx.assert_not_called()
        with mock.patch.object(m.os, 'getuid', return_value=0), mock.patch('sys.stderr'), mock.patch.object(m, 'transaction') as tx:
            self.assertEqual(m.main(['update']), 2)
            tx.assert_not_called()

    def test_target_and_source_symlinks_hardlinks(self):
        for p in (self.src, self.dest):
            data, mode = p.read_bytes(), stat.S_IMODE(p.stat().st_mode)
            other = self.root / 'other'
            p.rename(other)
            p.symlink_to(other)
            self.assert_reject()
            p.unlink()
            other.rename(p)
            os.link(p, other)
            self.assert_reject()
            other.unlink()
            self.assertEqual(p.read_bytes(), data)
            self.assertEqual(stat.S_IMODE(p.stat().st_mode), mode)

    def test_unsafe_and_symlink_ancestry(self):
        self.dest.parent.chmod(0o777)
        self.assert_reject()
        self.dest.parent.chmod(0o700)
        real = self.root/'real'
        self.dest.parent.rename(real)
        self.dest.parent.symlink_to(real, target_is_directory=True)
        self.assert_reject()

    def test_wrong_modes_digests_and_cap(self):
        for p, mode in [(self.src, 0o600), (self.dest, 0o755)]:
            previous = stat.S_IMODE(p.stat().st_mode)
            p.chmod(mode)
            self.assert_reject()
            p.chmod(previous)
        self.src.write_bytes(b'x' * (m.LIMIT+1))
        self.assert_reject()
        self.src.write_bytes(self.new+b'x')
        self.assert_reject()
        self.src.write_bytes(self.new)
        self.dest.write_bytes(b'wrong')
        self.assert_reject()

    def test_wrong_owner(self):
        real = m.os.fstat
        def wrong(fd):
            s = real(fd)
            if stat.S_ISREG(s.st_mode):
                fields = list(s)
                fields[4] = os.getuid()+1
                return os.stat_result(fields)
            return s
        with mock.patch.object(m.os, 'fstat', side_effect=wrong):
            self.assert_reject()

    def test_lock_and_residue(self):
        self.state.mkdir(mode=0o700)
        lock = self.state/'lock'
        lock.write_bytes(b'')
        lock.chmod(0o700)
        with lock.open('rb') as f:
            m.fcntl.flock(f.fileno(), m.fcntl.LOCK_EX | m.fcntl.LOCK_NB)
            self.assert_reject()
        (self.state/'unexpected').write_bytes(b'x')
        self.assert_reject()
        self.assertEqual(self.dest.read_bytes(), self.old)

    def test_unsafe_state_and_lock(self):
        self.state.mkdir(mode=0o755)
        self.state.chmod(0o755)
        self.assert_reject()
        self.state.chmod(0o700)
        (self.state/'lock').symlink_to(self.src)
        self.assert_reject()

    def test_copy_and_fsync_failure_leave_residue(self):
        with mock.patch.object(m.os, 'write', side_effect=OSError('injected')):
            self.assert_reject()
        self.assertEqual(self.dest.read_bytes(), self.old)
        self.assert_reject()

    def test_fsync_before_intent_rejects(self):
        with mock.patch.object(m.os, 'fsync', side_effect=OSError('injected')):
            self.assert_reject()
        self.assertEqual(self.dest.read_bytes(), self.old)

    def test_rename_ambiguity_and_restart_no_retry(self):
        real = m.os.replace
        for committed in (False, True):
            # Independent fixture per ambiguous scenario.
            with self.subTest(committed=committed):
                if committed:
                    self.tearDown_fixture()
                def fail(*args, **kwargs):
                    if committed:
                        real(*args, **kwargs)
                    raise OSError('rename ambiguous')
                with mock.patch.object(m.os, 'replace', side_effect=fail):
                    with self.assertRaises(m.Unknown):
                        self.run_tx()
                with self.assertRaises(m.Unknown):
                    self.run_tx()
                self.assertEqual(self.dest.read_bytes(), self.new if committed else self.old)

    def tearDown_fixture(self):
        import shutil
        shutil.rmtree(self.state)

    def test_post_rename_fsync_and_readback_unknown(self):
        real = m.os.replace
        renamed = False
        def rename(*a, **kw):
            nonlocal renamed
            real(*a, **kw)
            renamed = True
        real_sync = m.os.fsync
        def sync(fd):
            if renamed:
                raise OSError('post rename fsync')
            real_sync(fd)
        with mock.patch.object(m.os, 'replace', side_effect=rename), mock.patch.object(m.os, 'fsync', side_effect=sync):
            with self.assertRaises(m.Unknown):
                self.run_tx()
        self.assertEqual(self.dest.read_bytes(), self.new)
        with self.assertRaises(m.Unknown):
            self.run_tx('rollback')

    def test_post_rename_readback_unknown(self):
        real = m.file_read
        renamed = False
        replace = m.os.replace
        def rename(*a, **kw):
            nonlocal renamed
            replace(*a, **kw)
            renamed = True
        def read(*a, **kw):
            if renamed:
                raise OSError('readback')
            return real(*a, **kw)
        with mock.patch.object(m.os, 'replace', side_effect=rename), mock.patch.object(m, 'file_read', side_effect=read):
            with self.assertRaises(m.Unknown):
                self.run_tx()

    def test_crash_after_intent(self):
        with mock.patch.object(m.os, 'replace', side_effect=KeyboardInterrupt):
            with self.assertRaises(m.Unknown):
                self.run_tx()
        with self.assertRaises(m.Unknown):
            self.run_tx()
        self.assertTrue((self.state/'intent').exists())

    def test_rollback_rejects_foreign_target_backup_receipt(self):
        self.run_tx()
        self.dest.write_bytes(self.new+b'x')
        self.assert_reject('rollback')
        self.dest.write_bytes(self.new)
        # Same bytes on a changed inode/ctime are not the approved transaction.
        self.assert_reject('rollback')

    def test_rollback_backup_drift(self):
        self.run_tx()
        (self.state/'backup').write_bytes(b'foreign')
        self.assert_reject('rollback')

    def test_stage_drift_stops_before_rename(self):
        real = m.exclusive
        def drift(parent, name, data, uid):
            result = real(parent, name, data, uid)
            if name == 'stage':
                (self.state/'stage').write_bytes(b'drift')
            return result
        with mock.patch.object(m, 'exclusive', side_effect=drift):
            with self.assertRaises(m.Unknown):
                self.run_tx()
        self.assertEqual(self.dest.read_bytes(), self.old)

    def test_rollback_receipt_and_backup_links(self):
        self.run_tx()
        backup = self.state/'backup'
        os.link(backup, self.state/'extra-link')
        self.assert_reject('rollback')
        (self.state/'extra-link').unlink()
        (self.state/'complete').write_bytes(b'{}')
        self.assert_reject('rollback')

    def test_cleanup_failures_are_unknown_for_both_actions(self):
        for action in ('update', 'rollback'):
            with self.subTest(action=action):
                if action == 'rollback':
                    self.tearDown_fixture()
                    self.dest.write_bytes(self.old)
                    self.run_tx()
                real_close = m.os.close
                real_replace = m.os.replace
                committed = False
                def replace(*args, **kwargs):
                    nonlocal committed
                    real_replace(*args, **kwargs)
                    committed = True
                def close(fd):
                    # Fail only directory/lock ExitStack cleanup, not file_read.
                    is_dir = stat.S_ISDIR(os.fstat(fd).st_mode)
                    real_close(fd)
                    if committed and is_dir:
                        raise OSError('cleanup failed')
                with mock.patch.object(m.os, 'replace', side_effect=replace), mock.patch.object(m.os, 'close', side_effect=close):
                    with self.assertRaises(m.Unknown):
                        self.run_tx(action)
                self.assertEqual(self.dest.read_bytes(), self.new if action == 'update' else self.old)

    def test_terminal_receipt_write_and_flush_unknown(self):
        import io
        import types
        for result, action in [('UPDATED', 'update'), ('ROLLED_BACK', 'rollback')]:
            for fault in ('write', 'flush'):
                class Output(io.StringIO):
                    def write(self, value):
                        if fault == 'write':
                            raise BrokenPipeError('write')
                        return super().write(value)
                    def flush(self):
                        if fault == 'flush':
                            raise BrokenPipeError('flush')
                output, errors = Output(), io.StringIO()
                with mock.patch.object(m.os, 'getuid', return_value=123), mock.patch.object(m.os, 'geteuid', return_value=123), mock.patch.object(m.pwd, 'getpwnam', return_value=types.SimpleNamespace(pw_uid=123)), mock.patch.object(m, 'transaction', return_value=result) as tx, mock.patch.object(m.sys, 'stdout', output), mock.patch.object(m.sys, 'stderr', errors):
                    self.assertEqual(m.main([action]), 3)
                    self.assertIn('OUTCOME_UNKNOWN', errors.getvalue())
                    self.assertNotIn('REJECTED', errors.getvalue())
                    tx.assert_called_once()
                    if fault == 'flush':
                        self.assertIn(result, output.getvalue())

    def test_scratch_missing_unsafe_or_in_source_rejected(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(RuntimeError):
                trusted_scratch()
        for value in ('relative', str(Path(__file__).absolute().parent), '/tmp'):
            with mock.patch.dict(os.environ, {'BUZZ_INSTALLER_TEST_SCRATCH': value}):
                with self.assertRaises((RuntimeError, m.Rejected)):
                    trusted_scratch()

    def test_rollback_rename_unknown(self):
        self.run_tx()
        with mock.patch.object(m.os, 'replace', side_effect=OSError('injected')):
            with self.assertRaises(m.Unknown):
                self.run_tx('rollback')
        with self.assertRaises(m.Unknown):
            self.run_tx('rollback')


if __name__ == '__main__':
    unittest.main()

#!/usr/bin/env python3
"""Fixed owner update/rollback, Linux only. Never executes the helper.

Advisory locking coordinates this installer, not hostile same-UID/root writers.
Uncertain durable transactions require manual reconciliation, never retry.
"""
import contextlib
import fcntl
import hashlib
import json
import os
import pwd
import stat
import sys

DEST = '/home/dormael/.local/bin/buzz-agent-comms'
SOURCE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'buzz-agent-comms.sh')
OLD = 'e25ce2e39cfa44582f941823d1c178d4cfa9d122223ef4450d615354dfb3272b'
NEW = '0d63279817877f05a2e2f04e7a64840a73c2c2d834744a1652d0c5479ba189cd'
STATE = '.buzz-agent-comms-install-r1'
LIMIT = 65536
DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK


class Rejected(Exception):
    pass


class Unknown(Exception):
    pass


def require(ok):
    if not ok:
        raise Rejected('validation failed')


def digest(data):
    return hashlib.sha256(data).hexdigest()


def identity(s):
    return [s.st_dev, s.st_ino, s.st_uid, s.st_gid, stat.S_IMODE(s.st_mode), s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns]


def file_read(parent, name, uid, mode, expected=None):
    with contextlib.ExitStack() as stack:
        fd = os.open(name, READ, dir_fd=parent)
        stack.callback(os.close, fd)
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_uid == uid
                and stat.S_IMODE(before.st_mode) == mode and before.st_nlink == 1
                and before.st_size <= LIMIT)
        data = bytearray()
        while len(data) <= LIMIT:
            part = os.read(fd, min(8192, LIMIT + 1 - len(data)))
            if not part:
                break
            data.extend(part)
        require(len(data) <= LIMIT and len(data) == before.st_size)
        require(identity(before) == identity(os.fstat(fd)))
        require(identity(before) == identity(os.stat(name, dir_fd=parent, follow_symlinks=False)))
        if expected is not None:
            require(digest(data) == expected)
        return bytes(data), identity(before)


def open_chain(path, uid, stack):
    require(os.path.isabs(path) and all(p not in ('.', '..') for p in path.split('/')))
    fd = os.open('/', DIR)
    stack.callback(os.close, fd)
    chain = []
    for name in path.split('/')[1:]:
        if not name:
            continue
        child = os.open(name, DIR, dir_fd=fd)
        stack.callback(os.close, child)
        s = os.fstat(child)
        require(s.st_uid in (0, uid) and not s.st_mode & 0o022)
        chain.append((fd, name, child, s.st_dev, s.st_ino, s.st_uid, stat.S_IMODE(s.st_mode)))
        fd = child
    return fd, chain


def check_chain(chain):
    for parent, name, child, dev, ino, uid, mode in chain:
        a = os.stat(name, dir_fd=parent, follow_symlinks=False)
        b = os.fstat(child)
        require(stat.S_ISDIR(a.st_mode) and (a.st_dev, a.st_ino) == (dev, ino)
                and (b.st_dev, b.st_ino) == (dev, ino) and not a.st_mode & 0o022
                and a.st_uid == b.st_uid == uid
                and stat.S_IMODE(a.st_mode) == stat.S_IMODE(b.st_mode) == mode)


def exclusive(parent, name, data, uid):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o700, dir_fd=parent)
    try:
        os.fchmod(fd, 0o700)
        view = memoryview(data)
        while view:
            n = os.write(fd, view)
            require(n > 0)
            view = view[n:]
        os.fsync(fd)
    finally:
        os.close(fd)
    result = file_read(parent, name, uid, 0o700, digest(data))
    os.fsync(parent)
    return result[1]


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode('ascii')


def transaction(action, destination, source, uid, old, new):
    """Internal test seam; CLI supplies only fixed constants, never user paths."""
    phase = {'uncertain': False}
    try:
        return _transaction(action, destination, source, uid, old, new, phase)
    except BaseException as exc:
        # Includes ExitStack callbacks after the body has returned successfully.
        if phase['uncertain']:
            raise Unknown('reconciliation required') from exc
        raise


def _transaction(action, destination, source, uid, old, new, phase):
    require(action in ('update', 'rollback'))
    with contextlib.ExitStack() as stack:
        parent, chain = open_chain(os.path.dirname(destination), uid, stack)
        require(os.fstat(parent).st_uid == uid)
        name = os.path.basename(destination)
        try:
            os.mkdir(STATE, 0o700, dir_fd=parent)
            os.fsync(parent)
        except FileExistsError:
            pass
        state = os.open(STATE, DIR, dir_fd=parent)
        stack.callback(os.close, state)
        ss = os.fstat(state)
        require(ss.st_uid == uid and stat.S_IMODE(ss.st_mode) == 0o700
                and ss.st_dev == os.fstat(parent).st_dev)
        chain.append((parent, STATE, state, ss.st_dev, ss.st_ino, ss.st_uid, stat.S_IMODE(ss.st_mode)))
        lock = os.open('lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, 0o700, dir_fd=state)
        stack.callback(os.close, lock)
        ls = os.fstat(lock)
        require(stat.S_ISREG(ls.st_mode) and ls.st_uid == uid and ls.st_nlink == 1
                and stat.S_IMODE(ls.st_mode) == 0o700 and ls.st_size == 0)
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        check_chain(chain)
        require(identity(ls) == identity(os.stat('lock', dir_fd=state, follow_symlinks=False)))
        names = set(os.listdir(state))
        # Any interrupted transaction is retained, even if the target looks valid.
        if 'intent' in names and 'complete' not in names or 'rollback-intent' in names:
            phase['uncertain'] = True
            raise Unknown('reconciliation required')
        uncertain = False
        try:
            if action == 'update':
                require(names == {'lock'})
                srcdir, srcchain = open_chain(os.path.dirname(source), uid, stack)
                payload, srcid = file_read(srcdir, os.path.basename(source), uid, 0o644, new)
                original, targetid = file_read(parent, name, uid, 0o700, old)
                backupid = exclusive(state, 'backup', original, uid)
                stageid = exclusive(state, 'stage', payload, uid)
                intent = encoded({'version': 1, 'destination': destination, 'old': old, 'new': new,
                                  'original': targetid, 'backup': backupid, 'installed': stageid})
                # From intent creation onward failures may leave a durable transaction.
                uncertain = phase['uncertain'] = True
                exclusive(state, 'intent', intent, uid)
                check_chain(chain + srcchain)
                require(file_read(srcdir, os.path.basename(source), uid, 0o644, new)[1] == srcid)
                require(file_read(parent, name, uid, 0o700, old)[1] == targetid)
                require(file_read(state, 'backup', uid, 0o700, old)[1] == backupid)
                require(file_read(state, 'stage', uid, 0o700, new)[1] == stageid)
                require(identity(ls) == identity(os.stat('lock', dir_fd=state, follow_symlinks=False)))
                require(set(os.listdir(state)) == {'lock', 'backup', 'stage', 'intent'})
                os.replace('stage', name, src_dir_fd=state, dst_dir_fd=parent)
                os.fsync(parent)
                os.fsync(state)
                # Rename changes ctime; bind persisted completion to read-back identity.
                installed = file_read(parent, name, uid, 0o700, new)[1]
                require(installed[:7] == stageid[:7])
                check_chain(chain)
                exclusive(state, 'complete', encoded({'intent': digest(intent), 'installed': installed}), uid)
                require(set(os.listdir(state)) == {'lock', 'backup', 'intent', 'complete'})
                return 'UPDATED'
            require(names == {'lock', 'backup', 'intent', 'complete'})
            raw, _ = file_read(state, 'intent', uid, 0o700)
            receipt, _ = file_read(state, 'complete', uid, 0o700)
            i, c = json.loads(raw), json.loads(receipt)
            require(set(i) == {'version', 'destination', 'old', 'new', 'original', 'backup', 'installed'}
                    and i['version'] == 1 and i['destination'] == destination
                    and i['old'] == old and i['new'] == new
                    and set(c) == {'intent', 'installed'} and c['intent'] == digest(raw))
            original, backupid = file_read(state, 'backup', uid, 0o700, old)
            require(backupid == i['backup'])
            require(file_read(parent, name, uid, 0o700, new)[1] == c['installed'])
            stageid = exclusive(state, 'rollback-stage', original, uid)
            uncertain = phase['uncertain'] = True
            exclusive(state, 'rollback-intent', encoded({'intent': digest(raw), 'stage': stageid}), uid)
            check_chain(chain)
            require(file_read(state, 'backup', uid, 0o700, old)[1] == backupid)
            require(file_read(parent, name, uid, 0o700, new)[1] == c['installed'])
            require(file_read(state, 'rollback-stage', uid, 0o700, old)[1] == stageid)
            require(identity(ls) == identity(os.stat('lock', dir_fd=state, follow_symlinks=False)))
            require(set(os.listdir(state)) == {'lock', 'backup', 'intent', 'complete', 'rollback-stage', 'rollback-intent'})
            os.replace('rollback-stage', name, src_dir_fd=state, dst_dir_fd=parent)
            os.fsync(parent)
            os.fsync(state)
            restored = file_read(parent, name, uid, 0o700, old)[1]
            require(restored[:7] == stageid[:7])
            check_chain(chain)
            exclusive(state, 'rolled-back', encoded({'intent': digest(raw), 'restored': restored}), uid)
            return 'ROLLED_BACK'
        except Exception as exc:
            if uncertain:
                raise Unknown('reconciliation required') from exc
            raise


def main(argv):
    if argv not in (['update'], ['rollback']):
        print('REJECTED: expected update or rollback only', file=sys.stderr)
        return 2
    receipt_pending = False
    try:
        uid = os.getuid()
        require(uid != 0 and os.geteuid() == uid and pwd.getpwnam('dormael').pw_uid == uid)
        result = transaction(argv[0], DEST, SOURCE, uid, OLD, NEW)
        receipt_pending = True
        print(result, flush=True)
        return 0
    except BaseException as exc:
        unknown = isinstance(exc, Unknown) or receipt_pending
        message = ('OUTCOME_UNKNOWN: stop; preserve transaction; owner reconciliation required'
                   if unknown else 'REJECTED: stop; preserve residue; no automatic retry')
        try:
            print(message, file=sys.stderr, flush=True)
        except BaseException:
            pass  # Even a failed diagnostic must not downgrade the exit status.
        if receipt_pending:
            # Do not retry a buffered terminal receipt during interpreter shutdown.
            sys.stdout = None
        return 3 if unknown else 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

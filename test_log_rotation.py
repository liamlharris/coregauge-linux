"""Unit tests for agent.log rotation (agent.py `_rotate_log_if_needed`).

Unattended operation depends on bounded log growth: agent.log must rotate to
agent.log.1 (one backup kept) once it reaches LOG_MAX_BYTES, and a rotation
failure must NEVER raise (worst case the log just keeps growing until the
next attempt — a raise here would kill whatever called log()).

Never touches the live agent.log (LOG_PATH is redirected to a temp dir);
never prints the token.

Usage:  python test_log_rotation.py
"""
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import agent

_tmpdir = tempfile.mkdtemp(prefix="pulse_rot_test_")
_REAL_LOG_PATH = agent.LOG_PATH
_REAL_MAX = agent.LOG_MAX_BYTES

PASS = 0
def check(name, cond):
    global PASS
    assert cond, f"FAIL: {name}"
    PASS += 1
    print(f"  ok: {name}")

try:
    logp = os.path.join(_tmpdir, "agent.log")
    bakp = logp + ".1"
    agent.LOG_PATH = logp
    agent.LOG_MAX_BYTES = 400  # small threshold so the battery stays fast

    # 1. below threshold -> no rotation, all lines kept
    for i in range(5):
        agent.log(f"line {i}")
    check("below threshold: no backup created", not os.path.exists(bakp))
    with open(logp, encoding="utf-8") as f:
        check("below threshold: all 5 lines kept", f.read().count("line ") == 5)

    # 2. crossing the threshold -> the NEXT log() call rotates first:
    #    backup gets the pre-rotation content, the fresh log starts clean.
    with open(logp, "a", encoding="utf-8") as f:
        f.write("x" * (agent.LOG_MAX_BYTES + 10) + "\n")
    agent.log("post-rotation")
    check("threshold crossed: backup created", os.path.exists(bakp))
    with open(bakp, encoding="utf-8") as f:
        backup_text = f.read()
    check("backup holds pre-rotation content",
          "line 4" in backup_text and "xxxxx" in backup_text)
    with open(logp, encoding="utf-8") as f:
        fresh = f.read()
    check("fresh log starts after rotation",
          "post-rotation" in fresh and "line 0" not in fresh)

    # 3. a second rotation REPLACES the old backup (one backup kept, ever)
    with open(logp, "a", encoding="utf-8") as f:
        f.write("y" * (agent.LOG_MAX_BYTES + 10) + "\n")
    agent.log("second-rotation")
    with open(bakp, encoding="utf-8") as f:
        backup2 = f.read()
    check("second rotation replaces backup (old x-pad gone, post-rotation kept)",
          "xxxxx" not in backup2 and "post-rotation" in backup2)
    with open(logp, encoding="utf-8") as f:
        now3 = f.read()
    check("fresh log again after second rotation",
          "second-rotation" in now3 and "post-rotation" not in now3)

    # 4. rotation failure (backup path undeletable) must never raise, and
    #    logging must keep working. Windows: read-only -> os.remove raises
    #    PermissionError. POSIX: file permissions never block deletion — the
    #    DIRECTORY's write permission does — so the portable "undeletable
    #    backup" is a directory sitting at the backup path (os.remove raises
    #    IsADirectoryError, os.replace would raise too; both OSError).
    with open(logp, "a", encoding="utf-8") as f:
        f.write("z" * (agent.LOG_MAX_BYTES + 10) + "\n")
    os.remove(bakp)                      # replace the backup FILE...
    os.makedirs(bakp)                    # ...with an undeletable DIRECTORY
    with open(os.path.join(bakp, "marker"), "w", encoding="utf-8") as f:
        f.write("post-rotation-marker")  # content that must survive
    agent.log("while-backup-locked")  # must not raise
    check("locked backup: rotation failure swallowed (no raise)", True)
    with open(logp, encoding="utf-8") as f:
        check("locked backup: logging still appends",
              "while-backup-locked" in f.read())
    check("locked backup: original backup left intact",
          os.path.isfile(os.path.join(bakp, "marker")))
    shutil.rmtree(bakp)  # undo so teardown can clean up

    # 5. unwritable LOG_PATH (a directory sits where the log should be) ->
    #    log() never raises; the agent must keep running without logging.
    dirpath = os.path.join(_tmpdir, "isdir")
    os.makedirs(dirpath)
    agent.LOG_PATH = dirpath
    agent.log("into-a-directory")  # must not raise
    check("unwritable log path: log() survives", True)

    # 6. missing log file (deleted between checks / first run) -> recreated
    agent.LOG_PATH = logp
    os.remove(logp)
    agent.log("fresh-start")
    check("missing log file: recreated on write",
          os.path.exists(logp) and "fresh-start" in open(logp, encoding="utf-8").read())

    # 7. rotation is checked BEFORE the append, so the rotated file contains
    #    everything up to the threshold and nothing after.
    agent.LOG_MAX_BYTES = 200
    with open(logp, "w", encoding="utf-8") as f:
        f.write("q" * 250 + "\n")
    agent.log("boundary")
    with open(logp, encoding="utf-8") as f:
        now = f.read()
    check("rotate-before-append: boundary line in the NEW log only",
          "boundary" in now and "qqqqq" not in now)

    print(f"ALL LOG ROTATION TESTS DONE ({PASS} checks)")
finally:
    agent.LOG_PATH = _REAL_LOG_PATH
    agent.LOG_MAX_BYTES = _REAL_MAX
    # teardown: clear read-only flag if we set one, then remove the tree
    try:
        if os.path.exists(bakp):
            os.chmod(bakp, 0o644)
    except OSError:
        pass
    shutil.rmtree(_tmpdir, ignore_errors=True)

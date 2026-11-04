#!/usr/bin/env python3
"""Install miniupnpd-nftables offline in one no-NIC guest, from the read-only payload only.

One fixed purpose: boot the same private QEMU over the immutable base, mount
install/001-preparation/payload.img read-only, prove its seven files by size and digest, write
the two local index files 007 proved, let the guest's own keys read them, ask apk for the
candidate, prove `apk add --help` really lists the two commit options this apk disables, and
only then run the one fixed install line. Afterwards the package database and the binary are
read back: a zero exit status on its own is never called a success.

The read-only probe in openwrt-console.py is loaded by exact path and is not edited: its
transport (Serial), path/overlay/QEMU/stop helpers and its test fakes are reused, while its
plan, its line table and its FORBIDDEN are left exactly as they are. This driver keeps its own
exact line table around the probe's bounded frame discipline, because the probe's guard is
about proving a repository, not about authorising an install.
"""
import argparse
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from unittest import mock

PROBE_PATH = Path(__file__).resolve().parent / 'openwrt-console.py'
_spec = importlib.util.spec_from_file_location('openwrt_console_probe', PROBE_PATH)
probe = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(probe)

LAB = probe.LAB
PREPARATION = LAB / 'install/001-preparation'
PAYLOAD = PREPARATION / 'payload.img'
INSTALLED_DB = '/lib/apk/db/installed'          # P:/V: blocks, read from the base by 001
MINIUPNPD_BINARY = '/usr/sbin/miniupnpd'        # the path the OpenWrt package installs
MAX_SEND_BYTES = probe.MAX_SEND_BYTES
# The one key 007 read from this guest. The boot gate wants this exact set, not merely a stable
# one: a guest that already carries another key would pass every before/after comparison.
KEY_PATH = '/etc/apk/keys/openwrt-25.12.pem'
KEY_DIGEST = '27d61d827d64ccf2f46dce5f52aec6279404d4a00686dafb22f52f3b4ee675f8'
EXPECTED_KEYS = {KEY_PATH: KEY_DIGEST}
# install/001-preparation/payload-tree.sha256, the seven files this payload image carries. The
# guest prints these back after mounting the payload read-only; the dict is only the expected
# side. Equal digests say the bytes 007 reviewed are still there, nothing about any signature.
EXPECTED_SHA256 = {
    'base/libuuid1-2.41.5-r1.apk':
        'a96bfcc3b0342770609dbbcb72719a0ccb65eb80490226843f3c9166293ae909',
    'base/packages.adb':
        'dc4be2fba0850a10f380d4f8aff82a29a31e4582df88170809bf1d8771a8f35f',
    'packages/libcap-ng-0.8.4-r2.apk':
        '4088409b3deb9492330602a725e36d8b0bfab3a4cf2e7577e165a7f1f41e4fee',
    'packages/libmnl0-1.0.5-r1.apk':
        '971eb9cffd0f85f0b2efb285cc1e2aeaef53c57d4f91fc0c8465e347592d5411',
    'packages/libnftnl11-1.3.1-r1.apk':
        '698ce141395be09db008ddcd2a520a2d07c5062b5c13371430a64fc87c0e7454',
    'packages/miniupnpd-nftables-2.3.9-r2.apk':
        'c231cdf1f25b6a08f1c6f2f3a44cd5ece3eb9a7219b31465a0d45d65e4d1eed9',
    'packages/packages.adb':
        'ac8377da9ab93899fc7f693e785b221834d251166dbd3efde5437d0b6823f344',
}
PAYLOAD_FILES = tuple(sorted(EXPECTED_SHA256))
# 001 read these four versions from the base's /lib/apk/db/installed: the closure only misses
# libcap-ng, so the install line names miniupnpd-nftables alone and these four must not move.
PREINSTALLED = {'libc': '1.2.5-r5', 'libmnl0': '1.0.5-r1',
                'libnftnl11': '1.3.1-r1', 'libuuid1': '2.41.5-r1'}
NEW_PACKAGES = {'miniupnpd-nftables': '2.3.9-r2', 'libcap-ng': '0.8.4-r2'}

MKDIR = 'mkdir -p /mnt/pkg'
MOUNT = 'mount -o ro /dev/vdb /mnt/pkg; rc=$?; echo MOUNT_RC=$rc; test $rc -eq 0'
MOUNT_RO = "grep -q ' /mnt/pkg ext4 ro' /proc/mounts; ro=$?; echo MNT_RO=$ro; test $ro -eq 0"
KEYS = 'sha256sum /etc/apk/keys/*.pem'
# The installed database is read with plain awk on the known path: one name/version line per
# package, so an echoed command line cannot be read as an installed package.
DB_LIBRARIES = ("awk '/^P:(libc|libmnl0|libnftnl11|libuuid1)$/"
                "{p=substr($0,3);getline;print p,substr($0,3)}' " + INSTALLED_DB)
DB_INSTALLED = ("awk '/^P:(miniupnpd-nftables|libcap-ng)$/"
                "{p=substr($0,3);getline;print p,substr($0,3)}' " + INSTALLED_DB)
BINARY = f'test -x {MINIUPNPD_BINARY} && ls -l {MINIUPNPD_BINARY}'
# A mode line for the known path; the mode itself must carry an execute (or set-id) bit, so a
# plain `-rw-r--r--` listing cannot pass as an executable binary.
BINARY_LINE = re.compile(r'(?m)^-([-rwxsStT]{9})\s.*' + re.escape(MINIUPNPD_BINARY) + r'\r?$')
# install/004 console.log: `ls -l` colours the path (`\x1b[1;32m…\x1b[m`). Only the binary check
# reads a colour-free copy; every raw byte, frame and `console.log` keeps the escapes as sent.
SGR = re.compile(r'\x1b\[[0-9;]*m')
# The exact flag shape 007 proved is accepted by this guest's apk3. This apk has no
# --no-scripts: install/002 console.log shows apk-tools 3.0.5 listing `--scripts[=BOOL]` and
# `--commit-hooks[=BOOL]` under "Commit options". A BOOL is `yes`/`no` only in 3.0.5
# (tag b5a31c0d…, the commit OpenWrt builds), so `=false` is not accepted; both options are
# disabled with `=no` and nothing about signature or keys changes.
APK_FLAGS = f'--no-network --repositories-file {probe.NEW_REPOS_FILE}'
UPDATE = f'apk {APK_FLAGS} update'
POLICY = f'apk {APK_FLAGS} policy {probe.TARGET_PACKAGE}'
# `--help` last, so the parser validates both `=no` values before it prints anything: the help
# frame only exists when the two options really parse. The echo of this line carries them too,
# which is exactly why the gate below accepts only banner/usage/option wording from the listing.
ADD_HELP = f'apk {APK_FLAGS} add --scripts=no --commit-hooks=no --help'
ADD = f'apk {APK_FLAGS} add --scripts=no --commit-hooks=no {probe.TARGET_PACKAGE}'
# The add applet's help as that log really printed it: apk-tools 3.0.5 ends `add --help` with
# rc 1, and the tty wraps each description onto its own lines. The gate collapses whitespace and
# then binds each option to its own "disabled" wording. An illegal argument makes apk print an
# error with no banner and no usage, so neither that nor the command echo can pass.
APK_TOOLS_BANNER = 'apk-tools 3.0.5'
USAGE_ADD = re.compile(r'Usage: apk add \[<OPTIONS>\.\.\.\]')
SCRIPTS_SEMANTICS = re.compile(r'--scripts\[=BOOL\] If disabled, prevents execution of all '
                               r'scripts')
COMMIT_SEMANTICS = re.compile(r'--commit-hooks\[=BOOL\] If disabled, skips the pre/post hook '
                              r'scripts \(but not other scripts\)')
# That listing legitimately names `--allow-untrusted`, so only the upper-case form apk prints
# when it refuses a package counts here; ERROR and unknown are never part of a help text.
HELP_REJECTED = re.compile(r'ERROR|unknown|unrecognized option|invalid option|BAD signature|'
                           r'invalid signature', re.I)
HELP_UNTRUSTED = re.compile(r'UNTRUSTED')


def require(condition, message):
    probe.require(condition, message)


def repositories_line():
    """The two index files 007 proved, written as the only repository file apk may read."""
    return (f"printf '%s\\n' {' '.join(probe.repo_urls())} > {probe.NEW_REPOS_FILE}; "
            f'cat {probe.NEW_REPOS_FILE}')


def file_check(name):
    """One payload file: non-empty, and its digest is what the guest prints back."""
    return f'test -s /mnt/pkg/{name} && sha256sum /mnt/pkg/{name}'


# Everything this driver may ever send, as whole lines. There is no user-supplied command and
# no second install form: the add-line is the one install step the parent authorised after
# install/002 showed this apk's own --scripts/--commit-hooks options, and any other string is
# refused before a byte reaches the guest.
# Both operands of the union are sets: a tuple cannot be `|`-ed with a set at import time.
WHITELIST = frozenset({MKDIR, MOUNT, MOUNT_RO, KEYS, DB_LIBRARIES, DB_INSTALLED, BINARY,
                       UPDATE, POLICY, ADD_HELP, ADD, repositories_line()} |
                      {file_check(name) for name in PAYLOAD_FILES})


class StepFailed(RuntimeError):
    """One fixed line returned a non-zero status, so nothing after it may run."""

    def __init__(self, stage, rc):
        self.stage, self.rc = stage, rc
        super().__init__(f'{stage} returned {rc}')


class Refused(RuntimeError):
    """A fact the install depends on is not proven, so no apk add is sent."""

    def __init__(self, stage, reason):
        self.stage, self.reason = stage, reason
        super().__init__(f'{stage}: {reason}')


class Shell(probe.Console):
    """The probe's bounded frame discipline, admitting only this driver's exact lines.

    Console.command in the probe is not edited: it still refuses whatever its own read-only
    table does not admit, and its FORBIDDEN list keeps the same meaning. Only the line check is
    replaced here, so this driver's table is what authorises the one install line, and the
    probe's module keeps no notion of installing anything.
    """

    def command(self, line, stage, rcs=(0,)):
        require(line in WHITELIST, f'{stage}: line is not in the exact install table')
        self.index += 1
        marker = f'__RT_INSTALL_{self.index}_DONE__'.encode()
        start = len(self.text)
        data = line.encode() + b'; echo ' + marker + b'=$?\n'
        require(len(data) <= MAX_SEND_BYTES,
                f'{stage} frame is {len(data)} bytes, above the {MAX_SEND_BYTES}-byte serial line')
        self.send(data)
        match = self.wait(rb'(?m)^' + marker + rb'=(\d+)\r?$', f'{stage} end marker')
        rc = int(match.group(1))
        self.steps.append({'stage': stage, 'line': line, 'rc': rc, 'bytes': len(data),
                           'marker': marker.decode(), 'start': start, 'end': self.pos})
        if rc not in rcs:
            raise StepFailed(stage, rc)
        return rc


def package_versions(text):
    """The `name version` lines one package-database read printed; an echo cannot look like one."""
    found = {}
    for line in text.splitlines():
        match = re.fullmatch(r'([a-z][a-z0-9+.-]*) ([0-9][0-9A-Za-z.+~_-]*)', line.strip())
        if match:
            found[match.group(1)] = match.group(2)
    return found


def executable_mode(text):
    """The mode of the binary when it really shows an execute bit, else None."""
    for match in BINARY_LINE.finditer(text):
        mode = match.group(1)
        if 'x' in mode or 's' in mode or 't' in mode:   # s/t imply x; S/T do not
            return mode
    return None


def help_evidence(frame, rc):
    """What `apk add --help` really printed; "supported" needs all of it, not just an rc.

    apk-tools 3.0.5 ends that call with rc 1 (install/002 console.log), so 0 and 1 are the only
    candidates here; every other stage of this driver still accepts 0 alone. An illegal
    argument produces no banner and no usage at all, so a refused parse can never look like a
    listing, whatever the echoed command line contains.
    """
    compact = ' '.join(frame.split())
    evidence = {'rc': rc, 'banner': APK_TOOLS_BANNER in compact,
                'usage': bool(USAGE_ADD.search(compact)),
                'scripts': bool(SCRIPTS_SEMANTICS.search(compact)),
                'commit_hooks': bool(COMMIT_SEMANTICS.search(compact)),
                'rejected': bool(HELP_REJECTED.search(compact)
                                 or HELP_UNTRUSTED.search(compact)),
                'output': frame}
    evidence['supported'] = (rc in (0, 1) and evidence['banner'] and evidence['usage']
                             and evidence['scripts'] and evidence['commit_hooks']
                             and not evidence['rejected'])
    return evidence


def activate(shell):
    """One bare Enter, exactly as in the probe: a command sent with it loses the prompt.

    After `apk update` this guest may rename its prompt to root@OpenWrt; no stage below ever
    waits for a prompt again, so that rename cannot confuse a frame.
    """
    shell.wait(probe.PRESS_ENTER, 'console activation prompt')
    shell.send(b'\n')
    shell.wait(probe.ROOT_PROMPT, 'root prompt')


def precheck_steps():
    """The disk precheck as short lines, in the only order that can produce evidence."""
    steps = [('precheck_mkdir', MKDIR), ('precheck_mount', MOUNT), ('precheck_ro', MOUNT_RO)]
    for name in PAYLOAD_FILES:
        steps.append((f'file:{name}', file_check(name)))
    return steps


class Plan:
    """The one fixed install plan: prove the payload and the indexes, then install and re-read."""

    def __init__(self, shell):
        self.shell = shell
        self.facts = {'stages': {}, 'mount_rc': None, 'mount_ro': None, 'sha256': {},
                      'keys': {}, 'packages_before': {}, 'packages_after': {},
                      'libraries_after': {}, 'help': {}, 'binary': {}, 'stopped': None}

    def run(self):
        try:
            activate(self.shell)
            self.precheck()
            self.keys('keys_before')
            self.key_set()
            self.repositories()
            self.update()
            self.policy()
            self.packages_before()
            self.keys('keys_preinstall')
            self.help()
            self.install()
            self.packages_after()
            self.libraries_after()
            self.binary()
            self.keys('keys_after')
        except StepFailed as failure:
            self.facts['stopped'] = {'stage': failure.stage, 'rc': failure.rc}
        except Refused as failure:
            self.facts['stopped'] = {'stage': failure.stage, 'reason': failure.reason}
        except probe.PrecheckFailed as failure:
            self.facts['stopped'] = {'stage': 'precheck', 'reason': str(failure)}
        return self.diagnosis()

    def precheck(self):
        try:
            for name, line in precheck_steps():
                self.stage(line, name)
        finally:
            self.record_precheck()
        self.check_precheck()

    def record_precheck(self):
        """What the precheck really printed, kept even when a line rejected it."""
        text = self.shell.text
        self.facts['mount_rc'] = probe.last_number(text, rb'MOUNT_RC=(\d+)')
        self.facts['mount_ro'] = probe.last_number(text, rb'MNT_RO=(\d+)')
        observed = {match.group(2).decode(): match.group(1).decode() for match in
                    re.finditer(rb'(?m)^([0-9a-f]{64})  (/mnt/pkg/\S+)\r?$', text)}
        for name in PAYLOAD_FILES:
            guest = observed.get('/mnt/pkg/' + name)
            expected = EXPECTED_SHA256[name]
            self.facts['sha256'][name] = {'guest': guest, 'expected': expected,
                                          'match': guest == expected}

    def check_precheck(self):
        """Only a read-only mount and 7/7 digests let any apk stage start."""
        facts = self.facts
        if facts['mount_rc'] != 0 or facts['mount_ro'] != 0:
            raise probe.PrecheckFailed(f'mount is not clean and read-only: '
                                       f'rc={facts["mount_rc"]} ro={facts["mount_ro"]}')
        for name in PAYLOAD_FILES:
            fact = facts['sha256'][name]
            if not fact['match']:
                raise probe.PrecheckFailed(f'sha256 mismatch on {name}: '
                                           f'guest={fact["guest"]} host={fact["expected"]}')

    def keys(self, name):
        """The guest's own key digests, read three times; a change cannot hide in between."""
        self.stage(KEYS, name)
        self.facts['keys'][name] = probe.digests_in(self.stage_output(name))

    def keys_equal(self, *names):
        values = [self.facts['keys'].get(name) for name in names]
        return bool(values[0]) and all(value == values[0] for value in values)

    def key_set(self):
        """The guest must carry exactly the key 007 proved, not merely a stable key set."""
        keys = self.facts['keys'].get('keys_before') or {}
        if keys != EXPECTED_KEYS:
            raise Refused('keys_before', f'the key set is not the frozen one: {sorted(keys)}')

    def repositories(self):
        self.stage(repositories_line(), 'repositories')

    def update(self):
        self.stage(UPDATE, 'apk_update')
        self.blockers()

    def policy(self):
        self.stage(POLICY, 'apk_policy')
        self.blockers()
        output = self.stage_output('apk_policy')
        feed = 'file:///mnt/pkg/' + probe.PACKAGES_FEED
        if probe.TARGET_VERSION not in output or feed not in output:
            raise Refused('apk_policy', f'no {probe.TARGET_PACKAGE} {probe.TARGET_VERSION} '
                                        f'from {feed} in the policy output')

    def blockers(self):
        """Any refusal, missing path, error or unsupported option stops the run here."""
        if self.warnings() or self.missing() or self.errors() or self.unavailable():
            raise Refused('apk_output', 'apk printed a refusal, an error or a missing path')

    def warnings(self):
        return sorted(set(probe.CRYPTO_REFUSED.findall(self.apk_output())))

    def missing(self):
        return sorted(set(probe.MISSING_INDEX.findall(self.apk_output())))

    def errors(self):
        return sorted(set(probe.ERROR_LINE.findall(self.apk_output())))

    def unavailable(self):
        return sorted(set(probe.UNAVAILABLE.findall(self.apk_output())))

    def apk_output(self):
        return self.stage_output('apk_update') + self.stage_output('apk_policy')

    def packages_before(self):
        """The base already carries these four, so re-adding them would be a blind reinstall."""
        self.stage(DB_LIBRARIES, 'db_libraries_before')
        self.facts['packages_before'] = package_versions(self.stage_output('db_libraries_before'))
        wrong = {name: self.facts['packages_before'].get(name) for name, version
                 in PREINSTALLED.items() if self.facts['packages_before'].get(name) != version}
        if wrong:
            raise Refused('db_libraries_before',
                          f'dependencies are not at the frozen versions: {wrong}')

    def help(self):
        """`apk add --help` is the only evidence about the add applet's own options.

        apk-tools 3.0.5 ends that call with rc 1 (install/002 console.log), so this one stage
        also accepts 1; the raw rc stays in the facts, and every other stage still accepts 0.
        """
        self.stage(ADD_HELP, 'apk_add_help', rcs=(0, 1))
        self.facts['help'] = help_evidence(self.stage_output('apk_add_help'),
                                          self.stage_rc('apk_add_help'))

    def install(self):
        """The one install line, sent only after every read-only gate above held."""
        help_facts = self.facts['help']
        if help_facts.get('supported') is not True:
            missing = {name: help_facts.get(name) for name in
                       ('rc', 'banner', 'usage', 'scripts', 'commit_hooks', 'rejected')}
            raise Refused('apk_add_help',
                          f'apk add --help lacks the required evidence: {missing}')
        if not self.keys_equal('keys_before', 'keys_preinstall'):
            raise Refused('keys_preinstall', 'the guest key set changed before the install')
        self.stage(ADD, 'apk_add')

    def packages_after(self):
        self.stage(DB_INSTALLED, 'db_installed_after')
        self.facts['packages_after'] = package_versions(self.stage_output('db_installed_after'))

    def libraries_after(self):
        self.stage(DB_LIBRARIES, 'db_libraries_after')
        self.facts['libraries_after'] = package_versions(self.stage_output('db_libraries_after'))

    def binary(self):
        """`test -x` plus `ls -l`: the binary exists and its mode shows an execute bit.

        `ls` colours the path on this guest (004: `\x1b[1;32m…\x1b[m`), so only this check reads
        a colour-free *copy*; the serial bytes, `console.log` and the kept frame stay exactly as
        received. Non-SGR escapes are not removed, so a frame carrying one still fails.
        """
        self.stage(BINARY, 'binary')
        output = self.stage_output('binary')
        plain = SGR.sub('', output)
        mode = executable_mode(plain)
        self.facts['binary'] = {'rc': self.stage_rc('binary'), 'output': output, 'plain': plain,
                                'mode': mode, 'executable': mode is not None}
        if mode is None:
            raise Refused('binary', f'no executable mode line for {MINIUPNPD_BINARY}')

    def stage(self, line, name, rcs=(0,)):
        """Run one stage, and keep its frame and rc even when the guest rejects it."""
        try:
            self.shell.command(line, name, rcs)
        finally:
            step = next((step for step in self.shell.steps if step['stage'] == name), None)
            self.facts['stages'][name] = {'rc': step['rc'] if step else None,
                                          'output': self.frame(step)}

    def frame(self, step):
        """One stage's bytes as the guest printed them, without the lines around them."""
        if step is None:
            return ''
        return self.shell.text[step['start']:step['end']].decode('utf-8', 'replace')

    def stage_rc(self, name):
        return self.facts['stages'].get(name, {}).get('rc')

    def stage_output(self, name):
        return self.facts['stages'].get(name, {}).get('output', '')

    def diagnosis(self):
        """The most this transcript proves; anything unproven is named as unproven."""
        facts = self.facts
        warnings, missing = self.warnings(), self.missing()
        errors, unavailable = self.errors(), self.unavailable()
        keys_unchanged = self.keys_equal('keys_before', 'keys_preinstall', 'keys_after')
        facts['keys_unchanged'] = keys_unchanged
        facts['keys_frozen'] = facts['keys'].get('keys_before') == EXPECTED_KEYS
        if facts['keys'].get('keys_after') and not keys_unchanged:
            warnings.append('apk keys changed during the run')
        blocked = bool(warnings or missing or errors or unavailable)
        update = self.stage_output('apk_update')
        policy = self.stage_output('apk_policy')
        feed = 'file:///mnt/pkg/' + probe.PACKAGES_FEED
        facts['repository_loaded'] = (self.stage_rc('apk_update') == 0 and not blocked
                                      and all(url in update for url in probe.repo_urls()))
        facts['proven_target_policy'] = (self.stage_rc('apk_policy') == 0 and not blocked
                                         and facts['keys_frozen']
                                         and self.keys_equal('keys_before', 'keys_preinstall')
                                         and probe.TARGET_VERSION in policy and feed in policy)
        help_supported = facts['help'].get('supported')
        add_sent = self.stage_rc('apk_add') is not None
        facts['add_sent'] = add_sent
        facts['installed_versions'] = {name: facts['packages_after'].get(name)
                                       for name in NEW_PACKAGES}
        facts['libraries_unchanged'] = (bool(facts['packages_before'])
                                        and facts['libraries_after'] == facts['packages_before'])
        facts['installed_verified'] = (self.stage_rc('apk_add') == 0 and not blocked
                                       and keys_unchanged and facts['keys_frozen']
                                       and facts['installed_versions'] == NEW_PACKAGES
                                       and facts['libraries_unchanged']
                                       and facts['binary'].get('executable') is True)
        stop = facts['stopped'] or {}
        stage = stop.get('stage') or ''
        if stage.startswith('precheck') or stage.startswith('file:'):
            verdict = 'mount_digest_failed'
        elif unavailable:
            verdict = 'command_unavailable'
        elif warnings:
            verdict = 'trust_refused'
        elif missing:
            verdict = 'repository_unavailable'
        elif errors:
            verdict = 'apk_error'
        elif stage.startswith('keys'):
            verdict = 'trust_refused'
        elif stage == 'apk_add_help' or (help_supported is False
                                         and self.stage_rc('apk_add_help') is not None):
            verdict = 'install_help_unsupported'
        elif stage == 'db_libraries_before':
            verdict = 'install_premise_failed'
        elif self.stage_rc('apk_add') not in (None, 0):
            verdict = 'install_failed'
        elif not facts['proven_target_policy']:
            verdict = 'candidate_not_offered'
        elif facts['installed_verified']:
            verdict = 'installed_verified'
        elif add_sent:
            verdict = 'installed_unverified'
        else:
            verdict = 'incomplete'
        return {'verdict': verdict, 'stopped': facts['stopped'],
                'repository_loaded': facts['repository_loaded'],
                'proven_target_policy': facts['proven_target_policy'],
                'help_options_proven': help_supported is True,
                'help_rc': facts['help'].get('rc'),
                'add_sent': add_sent,
                'installed_versions': facts['installed_versions'],
                'libraries_unchanged': facts['libraries_unchanged'],
                'binary_executable': facts['binary'].get('executable') is True,
                'binary_mode': facts['binary'].get('mode'),
                'installed_verified': facts['installed_verified'],
                'keys_unchanged': keys_unchanged,
                'keys_frozen': facts['keys_frozen'],
                'warnings': warnings, 'repository_unavailable': missing, 'errors': errors,
                'command_unavailable': unavailable}


def fixed():
    """The same private QEMU as the probe, but over 001's payload instead of 003's."""
    paths = {'base': probe.inside(probe.BASE), 'payload': probe.inside(PAYLOAD),
             'qemu': probe.inside(probe.QEMU_ROOT / 'bin/qemu-system-x86_64'),
             'qemu_img': probe.inside(probe.QEMU_ROOT / 'bin/qemu-img'),
             'lib': probe.inside(probe.QEMU_ROOT / 'lib'),
             'bios': probe.inside(probe.QEMU_ROOT / 'share/qemu')}
    for name in ('base', 'payload', 'qemu', 'qemu_img'):
        require(paths[name].is_file(), f'{name} is not a file: {paths[name]}')
    for name in ('lib', 'bios'):
        require(paths[name].is_dir(), f'{name} is not a directory: {paths[name]}')
    return paths


def passed(diagnosis, cleanup):
    """Only a proven install with a released session passes; an unproven cleanup never does."""
    return (diagnosis.get('verdict') == 'installed_verified'
            and cleanup.get('released') is True)


def run(value):
    os.umask(0o077)
    paths = fixed()
    directory = probe.new_run_directory(value)
    overlay = directory / 'overlay.qcow2'
    started = time.time()
    summary = {'directory': str(directory), 'deadline_s': probe.SESSION_SECONDS, 'steps': [],
               'guest': {}, 'diagnosis': {'verdict': 'incomplete', 'stopped': None},
               'base': str(paths['base']), 'payload': str(paths['payload'])}
    process = serial = shell = plan = None
    try:
        summary['overlay'] = probe.create_overlay(overlay, paths)
        # The probe's argv unchanged: the shape 007 verified (-nic none, read-only virtio
        # payload, no hostfwd/tap/bridge/netdev, -no-reboot). Only the payload file differs.
        summary['argv'] = probe.qemu_argv(paths, overlay)
        process = subprocess.Popen(summary['argv'], stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   bufsize=0, env=probe.qemu_env(paths), cwd=str(directory),
                                   start_new_session=True, close_fds=True)
        summary['pid'] = process.pid
        probe.write_json(directory / 'launch.json',
                         {'argv': summary['argv'], 'pid': process.pid, 'started': started,
                          'directory': str(directory),
                          'LD_LIBRARY_PATH': str(paths['lib']), 'base': str(paths['base']),
                          'payload': str(paths['payload']), 'overlay': summary['overlay']})
        serial = probe.Serial(process.stdout.fileno(), process.stdin.fileno())
        shell = Shell(serial, time.monotonic() + probe.SESSION_SECONDS)
        plan = Plan(shell)
        summary['diagnosis'] = plan.run()
    except (RuntimeError, OSError, subprocess.SubprocessError) as error:
        summary['diagnosis'] = {'verdict': 'incomplete', 'stopped': None,
                                'error': f'{type(error).__name__}: {error}'}
    finally:
        # A failing stop, log or summary write never replaces the run's own error, and a stop
        # we could not complete is written up as such instead of counting as released.
        try:
            summary['stop'] = (probe.stop_qemu(process) if process is not None else
                               {'released': False, 'still_alive': None, 'signals': [],
                                'error': 'no process was started'})
        except OSError as error:
            summary['stop'] = {'released': False, 'still_alive': None, 'signals': [],
                               'error': f'{type(error).__name__}: {error}'}
        if shell is not None:
            summary['steps'] = shell.steps
            summary['guest'] = plan.facts if plan is not None else {}
            summary['console'] = {'bytes': len(shell.text), 'eof': serial.eof}
            try:
                (directory / 'console.log').write_bytes(shell.text)
            except OSError as error:
                print(f'console.log not written: {error}', file=sys.stderr)
        if process is not None:
            for stream in (process.stdin, process.stdout):
                try:
                    stream.close()
                except OSError as error:
                    print(f'serial pipe not closed: {error}', file=sys.stderr)
        summary['cleanup'] = {'released': summary['stop'].get('released') is True,
                              'still_alive': summary['stop'].get('still_alive'),
                              'error': summary['stop'].get('error')}
        summary['passed'] = passed(summary['diagnosis'], summary['cleanup'])
        try:
            probe.write_json(directory / 'run.summary.json', summary)
        except OSError as error:
            print(f'run.summary.json not written: {error}', file=sys.stderr)
    return summary


def expect(condition, message):
    if not condition:
        raise AssertionError(message)


INDEX_FETCH = [b'fetch file:///mnt/pkg/base/packages.adb\r\n',
               b'fetch file:///mnt/pkg/packages/packages.adb\r\n',
               b'OK: 5465 distinct packages available\r\n']
TARGET_POLICY = [b'miniupnpd-nftables policy:\r\n', b'  2.3.9-r2:\r\n',
                 b'    file:///mnt/pkg/packages/packages.adb\r\n']
# install/002-no-nic-install/console.log: the add applet's real help on apk-tools 3.0.5, rc 1,
# including the tty wrapping (each description starts on its own line) and the global option
# name `--allow-untrusted`, which a help listing may legitimately contain.
ADD_HELP_OUTPUT = [
    b'apk-tools 3.0.5, compiled for x86_64.\r\n',
    b'\r\n',
    b'Usage: apk add [<OPTIONS>...] [CONSTRAINTS|_file_]...\r\n',
    b'\r\n',
    b'Global options:\r\n',
    b'  --allow-untrusted     Install packages with untrusted signature or no\r\n',
    b'                        signature\r\n',
    b'\r\n',
    b'Commit options:\r\n',
    b'  --clean-protected[=BOOL]\r\n',
    b'                        If disabled, prevents creation of .apk-new files in\r\n',
    b'                        configuration directories\r\n',
    b'  --commit-hooks[=BOOL]\r\n',
    b'                        If disabled, skips the pre/post hook scripts (but\r\n',
    b'                        not other scripts)\r\n',
    b'  --scripts[=BOOL]      If disabled, prevents execution of all scripts\r\n',
    b'  --simulate[=BOOL], -s\r\n',
    b'                        Simulate the requested operation without making any\r\n',
    b'                        changes\r\n',
]
# The one install line's own tail inside a frame; the help line ends in `--help`, so only ADD
# can contain this.
ADD_MARK = b'--commit-hooks=no miniupnpd-nftables'
ADD_OUTPUT = [b'(1/2) Installing libcap-ng (0.8.4-r2)\r\n',
              b'(2/2) Installing miniupnpd-nftables (2.3.9-r2)\r\n',
              b'OK: 388 MiB in 130 packages\r\n']
LIBRARIES = [b'libc 1.2.5-r5\r\n', b'libmnl0 1.0.5-r1\r\n', b'libnftnl11 1.3.1-r1\r\n',
             b'libuuid1 2.41.5-r1\r\n']
INSTALLED = [b'miniupnpd-nftables 2.3.9-r2\r\n', b'libcap-ng 0.8.4-r2\r\n']
# install/004-no-nic-install/console.log: `ls -l` colours the path, and the raw frame keeps it.
BINARY_OUTPUT = [b'-rwxr-xr-x    1 root     root        168707 Apr 21  2025 '
                 b'\x1b[1;32m/usr/sbin/miniupnpd\x1b[m\r\n']
DANGEROUS = (
    'apk add miniupnpd-nftables',
    f'apk {APK_FLAGS} add miniupnpd-nftables',
    f'apk {APK_FLAGS} add --no-scripts miniupnpd-nftables-2.3.9-r2',
    f'apk {APK_FLAGS} add --no-scripts --allow-untrusted miniupnpd-nftables',
    f'apk {APK_FLAGS} add --no-scripts --force-overwrite miniupnpd-nftables',
    f'apk {APK_FLAGS} add --simulate --no-scripts miniupnpd-nftables',
    f'apk {APK_FLAGS} add --no-scripts --keys-dir /tmp/keys miniupnpd-nftables',
    f'apk {APK_FLAGS} add --no-scripts miniupnpd-nftables libc',
    f'apk {APK_FLAGS} add --no-scripts miniupnpd-nftables; reboot',
    f'apk {APK_FLAGS} add --scripts=false --commit-hooks=false miniupnpd-nftables',
    f'apk {APK_FLAGS} add --scripts=false --commit-hooks=false --help',
    f'apk {APK_FLAGS} add --no-scripts miniupnpd-nftables',
    f'apk {APK_FLAGS} add --scripts=no miniupnpd-nftables',
    f'apk {APK_FLAGS} add --scripts=yes --commit-hooks=no miniupnpd-nftables',
    f'apk {APK_FLAGS} add --scripts=no --commit-hooks=no --help miniupnpd-nftables',
    f'apk {APK_FLAGS} add miniupnpd-nftables --scripts=no --commit-hooks=no',
    '/etc/init.d/miniupnpd start',
    '/etc/init.d/miniupnpd enable',
    'uci set network.wan=interface',
    'mount -o rw,remount /',
    'reboot',
)


def happy_guest(clock, mount_rc=0, ro_rc=None, digests=None, update=None, update_rc=0,
                policy=None, policy_rc=0, libraries=None, keys_before=None,
                keys_preinstall=None, help_output=None, help_rc=1, add_rc=0, add_output=None,
                installed=None, libraries_after=None, keys_after=None, binary=None,
                line_limit=MAX_SEND_BYTES):
    """One guest that answers every stage the way a working run would, unless a test says not."""
    digests = ({name: EXPECTED_SHA256[name] for name in PAYLOAD_FILES}
               if digests is None else digests)
    ro_rc = (0 if mount_rc == 0 else 1) if ro_rc is None else ro_rc
    guest = probe.FakeGuest(clock, line_limit)
    guest.push(b'Please press Enter to activate this console.\r\n')
    guest.rule(b'\n', [b'root@(none):~', b'# '], None)   # the prompt arrives in two reads
    guest.rule(b'mkdir -p /mnt/pkg', [])
    guest.rule(b'mount -o ro /dev/vdb /mnt/pkg', [f'MOUNT_RC={mount_rc}\r\n'.encode()],
               rc=0 if mount_rc == 0 else 1)
    guest.rule(b"grep -q ' /mnt/pkg ext4 ro'", [f'MNT_RO={ro_rc}\r\n'.encode()],
               rc=0 if ro_rc == 0 else 1)
    for name in PAYLOAD_FILES:
        guest.rule(f'test -s /mnt/pkg/{name}'.encode(),
                   [f'{digests[name]}  /mnt/pkg/{name}\r\n'.encode()])
    guest.rule(b'sha256sum /etc/apk/keys/',
               [f'{keys_before or KEY_DIGEST}  {KEY_PATH}\r\n'.encode()])
    guest.rule(b'cat /tmp/repositories',
               [b'file:///mnt/pkg/base/packages.adb\r\n',
                b'file:///mnt/pkg/packages/packages.adb\r\n'])
    guest.rule(b' update', INDEX_FETCH if update is None else update, rc=update_rc)
    guest.rule(b'policy miniupnpd-nftables', TARGET_POLICY if policy is None else policy,
               rc=policy_rc)
    guest.rule(b'(libc|libmnl0', LIBRARIES if libraries is None else libraries)
    guest.rule(b'sha256sum /etc/apk/keys/',
               [f'{keys_preinstall or KEY_DIGEST}  {KEY_PATH}\r\n'.encode()])
    guest.rule(b'--commit-hooks=no --help',
               ADD_HELP_OUTPUT if help_output is None else help_output, rc=help_rc)
    guest.rule(b'--commit-hooks=no miniupnpd-nftables',
               ADD_OUTPUT if add_output is None else add_output, rc=add_rc)
    guest.rule(b'(miniupnpd-nftables|libcap-ng)', INSTALLED if installed is None else installed)
    guest.rule(b'(libc|libmnl0', LIBRARIES if libraries_after is None else libraries_after)
    guest.rule(b'test -x /usr/sbin/miniupnpd', BINARY_OUTPUT if binary is None else binary)
    guest.rule(b'sha256sum /etc/apk/keys/',
               [f'{keys_after or KEY_DIGEST}  {KEY_PATH}\r\n'.encode()])
    return guest


def plan_for(guest, clock, seconds=8.0):
    return Plan(Shell(guest, clock.now + seconds, clock))


def test_happy_path_is_installed_verified():
    clock = probe.FakeClock()
    guest = happy_guest(clock)
    plan = plan_for(guest, clock)
    diagnosis = plan.run()
    expect(diagnosis['verdict'] == 'installed_verified', f'not verified: {diagnosis}')
    expect(diagnosis['keys_unchanged'] is True, 'the key set was read three times unchanged')
    expect(diagnosis['installed_versions'] == NEW_PACKAGES,
           f'the package database names both packages: {diagnosis["installed_versions"]}')
    expect(diagnosis['libraries_unchanged'] is True, 'no preinstalled dependency moved')
    expect(diagnosis['binary_executable'] is True, 'the binary exists and is executable')
    expect(diagnosis['binary_mode'] == 'rwxr-xr-x',
           f'the ls -l mode itself carries the execute bits: {diagnosis["binary_mode"]}')
    expect(diagnosis['help_options_proven'] is True,
           'the real apk-tools 3.0.5 listing proved both commit options')
    expect(diagnosis['help_rc'] == 1, 'the real help rc 1 is kept and was not a stop')
    expect(plan.facts['stopped'] is None, 'a tolerated help rc never becomes a stop')
    expect(all(step['rc'] == 0 for step in plan.shell.steps
               if step['stage'] != 'apk_add_help'),
           'no other stage may finish with a non-zero status')
    expect(passed(diagnosis, {'released': True}) is True, 'a verified install with a released '
                                                         'session passes')
    for write in guest.writes:
        expect(len(write) <= MAX_SEND_BYTES, f'{len(write)} bytes sent: {write[:40]!r}')
    writes = [write.decode() for write in guest.writes]
    adds = [line for line in writes if '--commit-hooks=no miniupnpd-nftables' in line]
    expect(len(adds) == 1, f'exactly one install line reached the guest: {adds}')
    order = [next(index for index, line in enumerate(writes) if needle in line)
             for needle in (' update', 'policy miniupnpd-nftables',
                            '--commit-hooks=no --help',
                            '--commit-hooks=no miniupnpd-nftables')]
    expect(order == sorted(order), 'update, policy, help, then the one add')


def test_activation_sends_one_bare_enter():
    clock = probe.FakeClock()
    guest = probe.FakeGuest(clock)
    guest.push(b'Please press Enter to activate this console.\r\n')
    guest.rule(b'\n', [b'root@(none):~', b'# '], None)
    activate(Shell(guest, clock.now + 8.0, clock))
    expect(guest.writes == [b'\n'], 'the activation sends one bare Enter and no command at all')
    expect(b'__RT_INSTALL_' not in guest.writes[0], 'it carries no end marker')


def test_mount_failure_blocks_everything():
    clock = probe.FakeClock()
    guest = happy_guest(clock, mount_rc=255)
    plan = plan_for(guest, clock)
    diagnosis = plan.run()
    expect(diagnosis['verdict'] == 'mount_digest_failed', f'unexpected verdict: {diagnosis}')
    expect(plan.facts['mount_rc'] == 255, 'the real mount rc is kept')
    expect(not any(write.startswith(b'apk ') for write in guest.writes),
           'no apk stage after a failed mount')


def test_read_only_mount_is_required():
    clock = probe.FakeClock()
    guest = happy_guest(clock, mount_rc=0, ro_rc=1)
    plan = plan_for(guest, clock)
    diagnosis = plan.run()
    expect(diagnosis['verdict'] == 'mount_digest_failed', f'unexpected verdict: {diagnosis}')
    expect(plan.facts['mount_ro'] == 1, 'a read-write payload mount is refused')
    expect(not any(b'/tmp/repositories' in write for write in guest.writes),
           'no repository file on a mount that is not read-only')


def test_any_payload_digest_mismatch_blocks_apk():
    for name in PAYLOAD_FILES:
        clock = probe.FakeClock()
        digests = {other: EXPECTED_SHA256[other] for other in PAYLOAD_FILES}
        digests[name] = 'f' * 64
        guest = happy_guest(clock, digests=digests)
        plan = plan_for(guest, clock)
        diagnosis = plan.run()
        expect(diagnosis['verdict'] == 'mount_digest_failed', f'{name}: {diagnosis}')
        expect(plan.facts['sha256'][name]['match'] is False, f'{name} mismatch is recorded')
        expect(not any(b'/tmp/repositories' in write for write in guest.writes),
               f'{name}: no repository file after any payload digest mismatch')


def test_untrusted_index_blocks_install():
    clock = probe.FakeClock()
    guest = happy_guest(clock, update=INDEX_FETCH + [b'WARNING: UNTRUSTED signature\r\n'])
    diagnosis = plan_for(guest, clock).run()
    expect(diagnosis['verdict'] == 'trust_refused', f'unexpected verdict: {diagnosis}')
    expect('UNTRUSTED' in diagnosis['warnings'], 'the refusal is kept as a fact')
    expect(not any(ADD_MARK in write for write in guest.writes),
           'no install after a refusal')


def test_wrong_candidate_blocks_install():
    clock = probe.FakeClock()
    guest = happy_guest(clock, policy=[b'miniupnpd-nftables policy:\r\n', b'  2.3.9-r1:\r\n',
                                      b'    file:///mnt/pkg/packages/packages.adb\r\n'])
    diagnosis = plan_for(guest, clock).run()
    expect(diagnosis['verdict'] == 'candidate_not_offered', f'unexpected verdict: {diagnosis}')
    expect(diagnosis['proven_target_policy'] is False, 'another version is not the candidate')
    expect(not any(ADD_MARK in write for write in guest.writes),
           'no install without the exact candidate from the local feed')


def test_foreign_source_is_not_the_candidate():
    clock = probe.FakeClock()
    guest = happy_guest(clock, policy=[b'miniupnpd-nftables policy:\r\n', b'  2.3.9-r2:\r\n',
                                      b'    https://downloads.openwrt.org/releases/x86_64/'
                                      b'packages/packages.adb\r\n'])
    diagnosis = plan_for(guest, clock).run()
    expect(diagnosis['proven_target_policy'] is False, 'a non-local source proves nothing')
    expect(diagnosis['verdict'] == 'candidate_not_offered', f'unexpected verdict: {diagnosis}')
    expect(not any(ADD_MARK in write for write in guest.writes),
           'no install when the candidate comes from another feed')


def test_changed_keys_block_the_install():
    clock = probe.FakeClock()
    guest = happy_guest(clock, keys_preinstall='b' * 64)
    plan = plan_for(guest, clock)
    diagnosis = plan.run()
    expect(diagnosis['verdict'] == 'trust_refused', f'unexpected verdict: {diagnosis}')
    expect(diagnosis['keys_unchanged'] is False, 'the change is recorded')
    expect(plan.facts['stopped']['stage'] == 'keys_preinstall', 'it stopped at the key gate')
    expect(not any(ADD_MARK in write for write in guest.writes),
           'no install with a changed key set')


def test_key_set_must_be_the_frozen_one():
    """Three equal reads are not enough: the key set must be the one 007 proved."""
    expect(EXPECTED_KEYS == {KEY_PATH: KEY_DIGEST} and len(EXPECTED_KEYS) == 1,
           f'exactly one frozen key: {EXPECTED_KEYS}')
    clock = probe.FakeClock()
    guest = happy_guest(clock, keys_before='c' * 64)
    plan = plan_for(guest, clock)
    diagnosis = plan.run()
    expect(diagnosis['keys_frozen'] is False, f'the other key set is recorded: {diagnosis}')
    expect(diagnosis['verdict'] == 'trust_refused', f'unexpected verdict: {diagnosis}')
    expect(plan.facts['stopped']['stage'] == 'keys_before', 'it stops at the key gate')
    expect(not any(write.startswith(b'apk ') for write in guest.writes),
           'no apk command before the key set is proven frozen')


def test_help_without_disable_options_blocks_install():
    """This apk has no --no-scripts: without both commit options nothing is installed."""
    clock = probe.FakeClock()
    guest = happy_guest(clock, help_output=[b'apk-tools 3.0.5, compiled for x86_64.\r\n',
                                            b'\r\n',
                                            b'Usage: apk add [<OPTIONS>...] ',
                                            b'[CONSTRAINTS|_file_]...\r\n'])
    plan = plan_for(guest, clock)
    diagnosis = plan.run()
    expect(diagnosis['verdict'] == 'install_help_unsupported', f'unexpected verdict: {diagnosis}')
    expect(diagnosis['help_options_proven'] is False, 'the missing options are recorded')
    expect(plan.facts['help']['scripts'] is False, 'no --scripts line in that frame')
    expect(plan.facts['help']['commit_hooks'] is False, 'no --commit-hooks line in that frame')
    expect(not any(ADD_MARK in write for write in guest.writes),
           'no install when the help listing lacks --scripts/--commit-hooks')


def test_help_rejected_by_apk_blocks_install():
    clock = probe.FakeClock()
    guest = happy_guest(clock, help_output=[b'apk: unrecognized option: --no-network\r\n'],
                        help_rc=1)
    diagnosis = plan_for(guest, clock).run()
    expect(diagnosis['verdict'] == 'install_help_unsupported', f'unexpected verdict: {diagnosis}')
    expect(not any(ADD_MARK in write for write in guest.writes),
           'no install when the help probe itself is rejected')


def test_help_echo_is_not_support():
    """The echo of the help line carries both options; only the listing they print counts."""
    expect('--scripts=no' in ADD_HELP and '--commit-hooks=no' in ADD_HELP,
           'the help line itself types both values, so its echo must not be evidence')
    clock = probe.FakeClock()
    guest = happy_guest(clock, help_output=[ADD_HELP.encode() + b'\r\n'])
    plan = plan_for(guest, clock)
    diagnosis = plan.run()
    expect(plan.facts['help']['banner'] is False, 'no banner in an echo')
    expect(plan.facts['help']['usage'] is False, 'no usage line in an echo')
    expect(diagnosis['verdict'] == 'install_help_unsupported', f'unexpected verdict: {diagnosis}')
    expect(not any(ADD_MARK in write for write in guest.writes),
           'an echoed command line is not evidence for an option')


def test_help_with_illegal_argument_proves_nothing():
    """002 source: a BOOL is yes/no, so a refused value prints no banner and no usage."""
    clock = probe.FakeClock()
    guest = happy_guest(clock, help_output=[b"ERROR: Invalid value for --scripts: 'false'\r\n"])
    plan = plan_for(guest, clock)
    diagnosis = plan.run()
    expect(plan.facts['help']['banner'] is False and plan.facts['help']['usage'] is False,
           'a refused parse prints neither banner nor usage')
    expect(plan.facts['help']['rejected'] is True, 'the error text is recorded as a refusal')
    expect(diagnosis['add_sent'] is False, 'no ADD_SENT on a refused parse')
    expect(not any(ADD_MARK in write for write in guest.writes), 'no install line was sent')
    expect(diagnosis['verdict'] == 'install_help_unsupported', f'unexpected verdict: {diagnosis}')


def test_help_semantics_must_bind_each_option():
    """Both options must appear, each with its own wording; a cross-wired listing is no proof."""
    clock = probe.FakeClock()
    guest = happy_guest(clock, help_output=[
        b'apk-tools 3.0.5, compiled for x86_64.\r\n',
        b'Usage: apk add [<OPTIONS>...] [CONSTRAINTS|_file_]...\r\n',
        b'  --commit-hooks[=BOOL] If disabled, prevents execution of all scripts\r\n',
        b'  --scripts[=BOOL]      If disabled, skips the pre/post hook scripts (but not ',
        b'other scripts)\r\n'])
    diagnosis = plan_for(guest, clock).run()
    expect(diagnosis['verdict'] == 'install_help_unsupported',
           f'an option carrying the other option wording proves nothing: {diagnosis}')


def test_help_other_rc_is_rejected():
    """Only rc 0 and 1 can be the real help; any other status stops before an install."""
    clock = probe.FakeClock()
    guest = happy_guest(clock, help_output=ADD_HELP_OUTPUT, help_rc=2)
    plan = plan_for(guest, clock)
    diagnosis = plan.run()
    expect(plan.facts['stopped'] == {'stage': 'apk_add_help', 'rc': 2},
           f'an rc outside 0/1 stops the plan: {plan.facts["stopped"]}')
    expect(diagnosis['verdict'] == 'install_help_unsupported', f'unexpected verdict: {diagnosis}')
    expect(not any(ADD_MARK in write for write in guest.writes), 'no install on rc 2')


def test_help_rc_one_with_error_is_rejected():
    clock = probe.FakeClock()
    guest = happy_guest(clock, help_output=ADD_HELP_OUTPUT + [b'ERROR: bad usage\r\n'],
                        help_rc=1)
    diagnosis = plan_for(guest, clock).run()
    expect(diagnosis['verdict'] == 'install_help_unsupported', f'unexpected verdict: {diagnosis}')
    expect(not any(ADD_MARK in write for write in guest.writes),
           'an error line in the help frame blocks the install')


def test_help_with_scripts_but_no_hooks_blocks_install():
    clock = probe.FakeClock()
    guest = happy_guest(clock, help_output=[line for line in ADD_HELP_OUTPUT
                                           if b'commit-hooks' not in line
                                           and b'not other scripts' not in line])
    plan = plan_for(guest, clock)
    diagnosis = plan.run()
    expect(plan.facts['help']['scripts'] is True, 'the --scripts line is still there')
    expect(plan.facts['help']['commit_hooks'] is False, 'but the hooks option is missing')
    expect(plan.facts['help']['supported'] is False, 'that is not enough')
    expect(diagnosis['verdict'] == 'install_help_unsupported', f'unexpected verdict: {diagnosis}')
    expect(not any(ADD_MARK in write for write in guest.writes),
           'no install when only one of the two options is offered')


def test_real_apk3_help_rc_one_is_accepted():
    """install/002 console.log: apk-tools 3.0.5 ends `add --help` with rc 1 and wrapped text."""
    expect(b'--commit-hooks[=BOOL]\r\n' in b''.join(ADD_HELP_OUTPUT),
           'the fake keeps the log wrapping of the hooks option, not a convenient one-liner')
    expect(b'untrusted signature' in b''.join(ADD_HELP_OUTPUT),
           'the listing really names --allow-untrusted, and that is not a refusal')
    clock = probe.FakeClock()
    guest = happy_guest(clock)
    plan = plan_for(guest, clock)
    diagnosis = plan.run()
    expect(plan.facts['stages']['apk_add_help']['rc'] == 1, 'the raw help rc is 1 and kept')
    expect(plan.facts['help']['banner'] is True, 'the apk-tools 3.0.5 banner is required')
    expect(plan.facts['help']['usage'] is True, 'the `Usage: apk add` line is required')
    expect(plan.facts['help']['rejected'] is False, 'no ERROR/unknown/UNTRUSTED in a real listing')
    expect(diagnosis['verdict'] == 'installed_verified', f'unexpected verdict: {diagnosis}')


def test_add_failure_is_not_a_success():
    clock = probe.FakeClock()
    guest = happy_guest(clock, add_rc=1,
                        add_output=[b'ERROR: miniupnpd-nftables-2.3.9-r2: BAD signature\r\n'])
    diagnosis = plan_for(guest, clock).run()
    expect(diagnosis['verdict'] == 'install_failed', f'unexpected verdict: {diagnosis}')
    expect(diagnosis['installed_verified'] is False, 'a failed add proves nothing')
    expect(diagnosis['add_sent'] is True, 'the add line really was sent')
    expect(not any(b'(miniupnpd-nftables|libcap-ng)' in write for write in guest.writes),
           'no package-database read after a failed add')


def test_package_database_mismatch_is_not_success():
    clock = probe.FakeClock()
    guest = happy_guest(clock, installed=[b'miniupnpd-nftables 2.3.9-r2\r\n',
                                          b'libcap-ng 0.8.3-r1\r\n'])
    diagnosis = plan_for(guest, clock).run()
    expect(diagnosis['verdict'] == 'installed_unverified', f'unexpected verdict: {diagnosis}')
    expect(diagnosis['installed_versions'] == {'miniupnpd-nftables': '2.3.9-r2',
                                              'libcap-ng': '0.8.3-r1'},
           'the database says what it says')
    expect(passed(diagnosis, {'released': True}) is False, 'a wrong version never passes')


def test_reinstalled_dependency_is_not_success():
    clock = probe.FakeClock()
    guest = happy_guest(clock, libraries_after=[b'libc 1.2.5-r5\r\n', b'libmnl0 1.0.5-r1\r\n',
                                               b'libnftnl11 1.3.1-r1\r\n',
                                               b'libuuid1 2.41.6-r1\r\n'])
    diagnosis = plan_for(guest, clock).run()
    expect(diagnosis['libraries_unchanged'] is False, 'the moved dependency is recorded')
    expect(diagnosis['verdict'] == 'installed_unverified', f'unexpected verdict: {diagnosis}')


def test_binary_missing_is_not_success():
    clock = probe.FakeClock()
    guest = happy_guest(clock, binary=[])
    plan = plan_for(guest, clock)
    diagnosis = plan.run()
    expect(diagnosis['verdict'] == 'installed_unverified', f'unexpected verdict: {diagnosis}')
    expect(plan.facts['stopped']['stage'] == 'binary', 'it stopped at the binary check')
    expect(diagnosis['binary_executable'] is False, 'a missing binary is not an install')


def test_binary_mode_without_execute_bit_is_not_verified():
    clock = probe.FakeClock()
    guest = happy_guest(clock, binary=[b'-rw-r--r--    1 root     root        144592 Jan  1 '
                                      b'00:00 /usr/sbin/miniupnpd\r\n'])
    plan = plan_for(guest, clock)
    diagnosis = plan.run()
    expect(plan.facts['stopped']['stage'] == 'binary', 'it stops at the binary check')
    expect(diagnosis['binary_executable'] is False, 'a mode without x is not executable')
    expect(diagnosis['verdict'] == 'installed_unverified', f'unexpected verdict: {diagnosis}')
    expect(passed(diagnosis, {'released': True}) is False, 'it never passes')
    expect(executable_mode('-rw-r--r--  1 r r 1 /usr/sbin/miniupnpd\n') is None,
           'a mode without x is not evidence')
    expect(executable_mode('-rwsr-xr-x  1 r r 1 /usr/sbin/miniupnpd\n') == 'rwsr-xr-x',
           'setuid plus x still counts')


def test_colored_executable_binary_is_accepted_and_raw_is_kept():
    """004: `ls -l` colours the path; only the binary check reads a colour-free copy."""
    clock = probe.FakeClock()
    guest = happy_guest(clock)
    plan = plan_for(guest, clock)
    diagnosis = plan.run()
    facts = plan.facts['binary']
    expect(facts['mode'] == 'rwxr-xr-x',
           f'the coloured mode line still shows an execute bit: {facts}')
    expect(diagnosis['verdict'] == 'installed_verified', f'unexpected verdict: {diagnosis}')
    expect(b'\x1b[1;32m/usr/sbin/miniupnpd\x1b[m' in plan.shell.text,
           'the serial bytes keep the SGR escapes exactly as received')
    expect('\x1b[1;32m' in facts['output'], 'the kept frame is the raw one, escapes included')
    expect('\x1b' not in facts['plain'], 'only the parsed copy is colour-free')


def test_colored_non_executable_mode_is_rejected():
    clock = probe.FakeClock()
    guest = happy_guest(clock, binary=[b'-rw-r--r--    1 root     root        168707 Apr 21  '
                                       b'2025 \x1b[1;32m/usr/sbin/miniupnpd\x1b[m\r\n'])
    plan = plan_for(guest, clock)
    diagnosis = plan.run()
    expect(plan.facts['stopped']['stage'] == 'binary', 'a coloured but non-executable mode stops')
    expect(plan.facts['binary']['mode'] is None, 'no execute bit, colour or not')
    expect(diagnosis['verdict'] == 'installed_unverified', f'unexpected verdict: {diagnosis}')
    expect(passed(diagnosis, {'released': True}) is False, 'it never passes')


def test_non_sgr_escape_or_bad_path_is_rejected():
    """Only SGR is ignored: another escape, or a path that is not exact, still fails."""
    clock = probe.FakeClock()
    guest = happy_guest(clock, binary=[b'-rwxr-xr-x    1 root     root        168707 Apr 21  '
                                      b'2025 /usr/sbin/miniupnpd\x1b[0K\r\n'])
    plan = plan_for(guest, clock)
    diagnosis = plan.run()
    expect(plan.facts['binary']['mode'] is None, 'a non-SGR escape is not stripped')
    expect(diagnosis['verdict'] == 'installed_unverified', f'unexpected verdict: {diagnosis}')
    clock = probe.FakeClock()
    guest = happy_guest(clock, binary=[b'-rwxr-xr-x    1 root     root        168707 Apr 21  '
                                      b'2025 /usr/sbin/miniupnpd.bak\r\n'])
    plan = plan_for(guest, clock)
    diagnosis = plan.run()
    expect(plan.facts['binary']['mode'] is None, 'a different path is not the binary')
    expect(diagnosis['verdict'] == 'installed_unverified', f'unexpected verdict: {diagnosis}')


def test_premise_dependencies_must_be_frozen():
    clock = probe.FakeClock()
    guest = happy_guest(clock, libraries=[b'libc 1.2.5-r5\r\n', b'libmnl0 1.0.3-r1\r\n',
                                         b'libnftnl11 1.3.1-r1\r\n',
                                         b'libuuid1 2.41.5-r1\r\n'])
    diagnosis = plan_for(guest, clock).run()
    expect(diagnosis['verdict'] == 'install_premise_failed', f'unexpected verdict: {diagnosis}')
    expect(not any(ADD_MARK in write for write in guest.writes),
           'no install when the base is not the frozen one')


def test_frame_cap_timeout_and_eof():
    # The 400-byte cap is the probe's measured serial-line limit; every line in this table has
    # to fit it with its marker, so nothing ever needs truncating or splitting.
    for line in WHITELIST:
        frame = (len(line.encode()) + len(b'; echo ') + len(b'__RT_INSTALL_22_DONE__')
                 + len(b'=$?\n'))
        expect(frame <= MAX_SEND_BYTES, f'{frame} bytes in one frame, for: {line}')
    clock = probe.FakeClock()
    guest = probe.FakeGuest(clock)
    with probe.raised(RuntimeError):
        Shell(guest, clock.now + 8.0, clock).command('x' * MAX_SEND_BYTES, 'outside_table')
    expect(not guest.writes, 'a line outside the table is refused before it is sent')
    clock = probe.FakeClock()
    guest = happy_guest(clock, line_limit=110)
    with probe.raised(probe.ConsoleTimeout):
        plan_for(guest, clock).run()
    expect(any(len(write) > guest.limit for write in guest.writes),
           'a frame really was longer than that guest takes')
    clock = probe.FakeClock()
    guest = probe.FakeGuest(clock)
    guest.eof = True
    guest.push(b'Please press Enter to activate this console.\r\n')
    with probe.raised(probe.ConsoleEOF):
        plan_for(guest, clock).run()
    guest = probe.FakeGuest(clock)
    guest.push(b'x' * (probe.MAX_CONSOLE_BYTES + 1))
    with probe.raised(probe.ConsoleTooLarge):
        plan_for(guest, clock).run()


def test_cleanup_unknown_is_not_released():
    verified = {'verdict': 'installed_verified'}
    expect(passed(verified, {'released': True}) is True, 'a released session can pass')
    expect(passed(verified, {'released': False}) is False, 'an unproven cleanup cannot pass')
    expect(passed(verified, {'released': None}) is False, 'an unknown cleanup cannot pass')
    expect(passed({'verdict': 'installed_unverified'}, {'released': True}) is False,
           'an unverified install can never pass')
    with mock.patch('os.getpgid', return_value=4242), mock.patch('os.killpg'):
        facts = probe.stop_qemu(probe.FakeProcess(exits=False), grace=0.0)
    expect(facts['still_alive'] is True, 'a process nobody saw exit is reported alive')
    expect(facts['released'] is False, 'an unknown cleanup is never a release')
    expect('SIGKILL' in facts['signals'], 'the grace expired, so the stop escalated')


class FakeStream:
    """A Popen stream stand-in: fileno() answers, close() can fail, nothing is a real pipe."""

    def __init__(self, error=None):
        self.error = error

    def fileno(self):
        return 7

    def close(self):
        if self.error:
            raise self.error


class FakeSession(probe.FakeProcess):
    """A Popen stand-in for run(): no real process, no signal, no wait."""

    def __init__(self):
        super().__init__()
        self.stdin = FakeStream()
        self.stdout = FakeStream(OSError('serial pipe close failed'))


class FakeLink:
    """The Serial stand-in: run() only reads text, eof and steps from it afterwards."""

    def __init__(self):
        self.text = b''
        self.eof = False
        self.steps = []


class FakeFile:
    def __init__(self, name, error=None):
        self.name, self.error = name, error

    def __str__(self):
        return self.name

    def write_bytes(self, data):
        if self.error:
            raise self.error
        return len(data)


class FakeDirectory:
    """A run-directory stand-in: every file write can fail without touching the filesystem."""

    def __init__(self, error=None):
        self.error = error

    def __str__(self):
        return '/fake-run'

    def __truediv__(self, name):
        return FakeFile('/fake-run/' + name, self.error)


def test_run_keeps_primary_error_when_stop_and_writes_fail():
    """run()'s except/finally with every OS touch mocked: the primary error wins, nothing passes."""
    attempts = []

    def fake_write_json(path, data):
        attempts.append(str(path))
        if str(path).endswith('run.summary.json'):
            raise OSError('summary not written')

    def fake_fixed():
        return {'base': 'base.img', 'payload': 'payload.img', 'qemu': 'qemu',
                'qemu_img': 'qemu-img', 'lib': 'lib', 'bios': 'bios'}

    stderr = io.StringIO()
    with mock.patch('os.umask'), mock.patch.dict(globals(), {'fixed': fake_fixed}), \
            mock.patch.object(probe, 'new_run_directory',
                              return_value=FakeDirectory(OSError('console log not written'))), \
            mock.patch.object(probe, 'create_overlay', return_value={'argv': []}), \
            mock.patch.object(probe, 'qemu_argv', return_value=['qemu']), \
            mock.patch.object(subprocess, 'Popen', return_value=FakeSession()), \
            mock.patch.object(probe, 'Serial', return_value=FakeLink()), \
            mock.patch.object(Plan, 'run', side_effect=RuntimeError('primary failure')), \
            mock.patch.object(probe, 'stop_qemu', side_effect=OSError('stop failed')), \
            mock.patch.object(probe, 'write_json', side_effect=fake_write_json), \
            contextlib.redirect_stderr(stderr):
        summary = run('/fake-run')
    expect(summary['diagnosis']['error'] == 'RuntimeError: primary failure',
           f'the primary error survives a failed stop: {summary["diagnosis"]}')
    expect(summary['cleanup'] == {'released': False, 'still_alive': None,
                                  'error': 'OSError: stop failed'},
           f'an unproven cleanup is never a release: {summary["cleanup"]}')
    expect(summary['passed'] is False, 'a primary error plus a failed stop never passes')
    expect(any(path.endswith('run.summary.json') for path in attempts),
           f'run.summary.json was attempted: {attempts}')
    expect(summary['stop']['signals'] == [], 'no signal was sent on this path')
    expect('console.log not written' in stderr.getvalue()
           and 'run.summary.json not written' in stderr.getvalue(),
           f'both write failures are reported, not raised: {stderr.getvalue()!r}')


def test_exact_table_refuses_dangerous_lines():
    clock = probe.FakeClock()
    guest = probe.FakeGuest(clock)
    shell = Shell(guest, clock.now + 8.0, clock)
    for line in DANGEROUS:
        with probe.raised(RuntimeError):
            shell.command(line, 'dangerous')
    expect(not guest.writes, 'not one dangerous line reached the guest')
    expect(ADD in WHITELIST and ADD_HELP in WHITELIST, 'the install line and its probe are admitted')
    expect(ADD not in [line for _, line in precheck_steps()], 'it is not a precheck line')
    expect('--scripts=no' in ADD and '--commit-hooks=no' in ADD,
           'the install line carries both disable options')


def test_whitelist_is_the_exact_nineteen_lines():
    """The table is a frozenset of exactly the 19 lines the plan sends; nothing may drift."""
    expect(isinstance(WHITELIST, frozenset), f'a frozenset, not {type(WHITELIST).__name__}')
    planned = [line for _, line in precheck_steps()] + [KEYS, repositories_line(), UPDATE,
                                                       POLICY, DB_LIBRARIES, ADD_HELP, ADD,
                                                       DB_INSTALLED, BINARY]
    for line in planned:
        expect(line in WHITELIST, f'{line} is not admitted by the exact table')
    expect(len(WHITELIST) == 19, f'exactly 19 distinct lines: {sorted(WHITELIST)}')
    expect(len(set(planned)) == 19, 'the plan itself sends exactly those 19 distinct lines')


def test_install_line_is_the_authorised_one():
    expect(ADD == 'apk --no-network --repositories-file /tmp/repositories add --scripts=no '
                  '--commit-hooks=no miniupnpd-nftables', ADD)
    for bad in ('--allow-untrusted', '--force', '--simulate', 'keys-dir', '--no-network=false',
                '--repositories-file=/etc/apk', '--no-scripts', '=false', '--help'):
        expect(bad not in ADD, f'{bad} must not appear in the install line: {ADD}')
    expect('--scripts=no' in ADD and '--commit-hooks=no' in ADD,
           f'both commit options are disabled with the only value 3.0.5 takes: {ADD}')
    expect(probe.TARGET_VERSION not in ADD, 'the candidate version is never typed')
    for word in ('--scripts', '--commit-hooks'):
        expect(word not in UPDATE and word not in POLICY,
               f'{word} is an add-applet option and stays off the read-only calls')


def test_help_line_validates_both_values_before_help():
    """`--help` is last and both `=no` values come first, so the parser checks them first."""
    expect(ADD_HELP == 'apk --no-network --repositories-file /tmp/repositories add '
                       '--scripts=no --commit-hooks=no --help', ADD_HELP)
    expect(ADD == ADD_HELP[:-len(' --help')] + ' miniupnpd-nftables',
           'the install line is the help line without --help, plus the package')
    expect(ADD_HELP.index('--scripts=no') < ADD_HELP.index('--commit-hooks=no')
           < ADD_HELP.index('--help') == len(ADD_HELP) - len('--help'),
           f'both values precede a single trailing --help: {ADD_HELP}')
    expect(ADD_HELP.count('--help') == 1, 'exactly one --help')
    expect('=false' not in ADD_HELP and '=false' not in ADD, 'BOOL is yes/no in 3.0.5')


def test_probe_guard_is_unchanged():
    """The read-only probe keeps refusing installation and only admits its two apk calls."""
    expect(b'apk add' in probe.FORBIDDEN, 'the probe still bars apk add')
    clock = probe.FakeClock()
    console = probe.Console(probe.FakeGuest(clock), clock.now + 8.0, clock)
    with probe.raised(RuntimeError):
        console.command('apk add miniupnpd-nftables', 'install')
    expect(not any('add' in command for command in probe.APK_COMMANDS),
           'the probe still admits only update and policy')
    expect(probe.PAYLOAD != PAYLOAD, 'the probe still boots 003 payload, this driver 001 payload')
    expect(not any(bad in ADD.encode() for bad in probe.FORBIDDEN),
           'the probe FORBIDDEN substrings do not describe an install line, which is why this '
           'driver keeps its own exact table instead of leaning on them')


def test_plan_cannot_start_services_or_change_the_network():
    lines = [line for _, line in precheck_steps()] + [KEYS, repositories_line(), UPDATE, POLICY,
                                                     DB_LIBRARIES, ADD_HELP, ADD, DB_INSTALLED,
                                                     BINARY]
    joined = ' '.join(lines)
    for word in ('init.d', 'uci', 'ifconfig', 'ip link', 'enable', 'start', 'reboot',
                 'remount', 'hostfwd', 'tap', 'bridge', 'netdev'):
        expect(word not in joined, f'{word} must not appear in any planned line: {joined}')


def test_launch_stays_private_and_read_only():
    argv = probe.qemu_argv({'qemu': 'qemu', 'bios': 'bios', 'payload': str(PAYLOAD),
                            'base': 'base.img'}, 'overlay.qcow2')
    joined = ' '.join(argv)
    for needle in ('-nic none', 'readonly=on', '-monitor none', '-display none', '-no-reboot'):
        expect(needle in joined, f'{needle} is missing from the argv: {joined}')
    for bad in ('hostfwd', 'tap', 'bridge', 'netdev', 'user,', '-virtfs', 'listen',
                '-serial tcp', 'pcnet'):
        expect(bad not in joined, f'{bad} must not appear in the argv: {joined}')
    expect(str(PAYLOAD) in joined, 'the argv mounts 001 payload.img read-only')


def selfcheck():
    tests = [test_happy_path_is_installed_verified, test_activation_sends_one_bare_enter,
             test_mount_failure_blocks_everything, test_read_only_mount_is_required,
             test_any_payload_digest_mismatch_blocks_apk, test_untrusted_index_blocks_install,
             test_wrong_candidate_blocks_install, test_foreign_source_is_not_the_candidate,
             test_changed_keys_block_the_install, test_key_set_must_be_the_frozen_one,
             test_help_without_disable_options_blocks_install,
             test_help_rejected_by_apk_blocks_install, test_help_echo_is_not_support,
             test_help_with_illegal_argument_proves_nothing,
             test_help_semantics_must_bind_each_option, test_help_other_rc_is_rejected,
             test_help_rc_one_with_error_is_rejected,
             test_help_with_scripts_but_no_hooks_blocks_install,
             test_real_apk3_help_rc_one_is_accepted, test_add_failure_is_not_a_success,
             test_package_database_mismatch_is_not_success,
             test_reinstalled_dependency_is_not_success, test_binary_missing_is_not_success,
             test_binary_mode_without_execute_bit_is_not_verified,
             test_colored_executable_binary_is_accepted_and_raw_is_kept,
             test_colored_non_executable_mode_is_rejected,
             test_non_sgr_escape_or_bad_path_is_rejected,
             test_premise_dependencies_must_be_frozen, test_frame_cap_timeout_and_eof,
             test_cleanup_unknown_is_not_released,
             test_run_keeps_primary_error_when_stop_and_writes_fail,
             test_exact_table_refuses_dangerous_lines,
             test_whitelist_is_the_exact_nineteen_lines,
             test_install_line_is_the_authorised_one,
             test_help_line_validates_both_values_before_help,
             test_probe_guard_is_unchanged,
             test_plan_cannot_start_services_or_change_the_network,
             test_launch_stays_private_and_read_only]
    for test in tests:
        test()
        print(f'ok {test.__name__}')
    print(f'{len(tests)} selfchecks passed, no QEMU and no network involved')
    return 0


def main():
    parser = argparse.ArgumentParser(
        description='One no-NIC boot that installs miniupnpd-nftables from the read-only payload.')
    parser.add_argument('--directory', help='new directory under target/openwrt-lab')
    parser.add_argument('--selfcheck', action='store_true',
                        help='run the offline install-plan tests')
    args = parser.parse_args()
    if args.selfcheck:
        return selfcheck()
    if not args.directory:
        parser.error('--directory is required')
    try:
        summary = run(args.directory)
    except RuntimeError as error:
        parser.error(str(error))
    print(json.dumps({'directory': summary['directory'], 'diagnosis': summary['diagnosis'],
                      'cleanup': summary['cleanup'], 'passed': summary['passed']}, indent=2))
    return 0 if summary['passed'] else 1


if __name__ == '__main__':
    sys.exit(main())

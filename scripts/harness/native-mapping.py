#!/usr/bin/env python3
"""Launch one independently approved, private Native mapping fixture. Never mint grants."""
import argparse
import ctypes
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import signal
import stat
import select
import subprocess
import sys
import time
import tempfile
from concurrent.futures import ThreadPoolExecutor

ROOT = Path(__file__).resolve().parents[2]
CASES = {name: f'connectivity::join_tests::native_mapping_tests::owned_native_{name}_mapping_lifecycle'
         for name in ('pmp', 'pcp', 'upnp')}
# The one-time rx budget negative: the same strict Upnp grant, but its own manifest, grant, review
# and consumption marker. It is supervised, so it reuses the namespace init instead of a new actor.
CASES['upnp-rx-budget'] = ('connectivity::join_tests::native_mapping_tests::'
                           'owned_native_upnp_rx_budget')
# The original 1 MiB/s Native I/O profile, with its own fixed gateway-source RX controller.
CASES['upnp-default-rx-budget'] = ('connectivity::join_tests::native_mapping_tests::'
                                   'owned_native_upnp_default_rx_budget')
CASES['dht'] = ('connectivity::join_tests::native_isolated_dht_tests::'
                'owned_native_isolated_dht_lookup')
CASES['dht-empty'] = ('connectivity::join_tests::native_isolated_dht_tests::'
                      'owned_native_isolated_dht_empty')
# B-10: the same lookup fixture, stopped three different ways. Only the stop differs, so these
# cases add no role, no endpoint and no grant shape.
CASES['dht-sigterm'] = ('connectivity::join_tests::native_isolated_dht_tests::'
                        'owned_native_isolated_dht_sigterm')
CASES['dht-cancel'] = ('connectivity::join_tests::native_isolated_dht_tests::'
                       'owned_native_isolated_dht_cancel')
CASES['dht-timeout'] = ('connectivity::join_tests::native_isolated_dht_tests::'
                        'owned_native_isolated_dht_timeout')
CASES['chain'] = ('connectivity::join_tests::native_isolated_dht_tests::'
                  'owned_native_chain_announce')
CASES['chain-degraded'] = ('connectivity::join_tests::native_isolated_dht_tests::'
                           'owned_native_chain_dht_unreachable')
CASES['chain-expiry'] = ('connectivity::join_tests::native_isolated_dht_tests::'
                         'owned_native_chain_mapping_expiry')
CASES['chain-change'] = ('connectivity::join_tests::native_isolated_dht_tests::'
                         'owned_native_chain_gateway_change')
CASES['chain-recovery'] = ('connectivity::join_tests::native_isolated_dht_tests::'
                           'owned_native_chain_recovery')
CASES['chain-removed'] = ('connectivity::join_tests::native_isolated_dht_tests::'
                          'owned_native_chain_member_removed')
CASES['chain-expired'] = ('connectivity::join_tests::native_isolated_dht_tests::'
                          'owned_native_chain_member_expired')
CASES['chain-replay'] = ('connectivity::join_tests::native_isolated_dht_tests::'
                         'owned_native_chain_replay_rejected')
CASES['chain-foreign'] = ('connectivity::join_tests::native_isolated_dht_tests::'
                          'owned_native_chain_foreign_interface')
CASES['chain-revoke'] = ('connectivity::join_tests::native_isolated_dht_tests::'
                         'owned_native_chain_capability_revoked')
CASES['chain-ticket'] = ('connectivity::join_tests::native_isolated_dht_tests::'
                         'owned_native_chain_ticket_revision')
CASES['chain-dht-denied'] = ('connectivity::join_tests::native_isolated_dht_tests::'
                            'owned_native_chain_dht_denied')
CASES['chain-mapping-denied'] = ('connectivity::join_tests::native_isolated_dht_tests::'
                               'owned_native_chain_mapping_denied')
CASES['chain-ticket-data'] = ('connectivity::join_tests::native_isolated_dht_tests::'
                              'owned_native_chain_ticket_data')
CASES['peer-version'] = ('connectivity::join_tests::native_peer_tests::'
                         'owned_native_peer_control_version_is_exact')
CASES['peer-restart'] = ('connectivity::join_tests::native_peer_tests::'
                         'owned_native_peer_asymmetric_restart_exact')
# The Native load ladder: the same two permitted peers, one Session and one Path, and the only
# variable is the offered packets per second.
CASES['peer-perf'] = ('connectivity::join_tests::native_peer_tests::'
                      'owned_native_peer_rate_ladder_exact')
# The declared interface really changes under a live Native pair: one `lo` down/up and one alias
# removal/restoration, both driven by the namespace init.
CASES['peer-flip'] = ('connectivity::join_tests::native_peer_tests::'
                      'owned_native_peer_interface_flip')
# Cases that run the chain fixture: the mapping legs and isolated DHT targets stay the same.
# Only Full and the separately authorized revision-two DATA case also need the dynamic-peer role.
CHAIN_CASES = frozenset({'chain', 'chain-degraded', 'chain-expiry', 'chain-change',
                         'chain-recovery', 'chain-removed', 'chain-expired', 'chain-replay',
                         'chain-foreign', 'chain-revoke', 'chain-mapping-denied',
                         'chain-dht-denied', 'chain-ticket', 'chain-ticket-data'})
# The CONTROL version case runs two permitted peers and nothing else: no mapping legs, no isolated
# DHT targets and no public DHT. Its only role is the dynamic-peer one, which the isolated 11.0.0.x
# interface addresses need before any socket may bind them. The restart case runs the same two
# peers, the rate ladder runs them once more with a fixed offered-load ladder, and the flip case
# changes exactly one of their declared interface facts, so all four reuse that shape instead of
# widening any chain role.
PEER_CASES = frozenset({'peer-version', 'peer-restart', 'peer-perf', 'peer-flip'})
# Cases that also restart one peer from its durable files, so their manifest must cover every file
# that writer owns: the sequence journal, the authorization store, the management store/binding/address
# store, the governance state and its checkpoint, plus the experiment helper and this module tree.
RESTART_CASES = frozenset({'peer-restart'})
RESTART_SOURCES = frozenset({
    'crates/bee-node/src/journal.rs', 'crates/bee-node/src/authorization.rs',
    'crates/bee-node/src/management/store.rs', 'crates/bee-node/src/management/mode.rs',
    'crates/bee-node/src/management/ipam_store.rs',
    'crates/bee-core/src/management/state.rs',
    'crates/bee-core/src/management/state/checkpoint.rs',
    'crates/bee-node/src/experiment.rs', 'crates/bee-node/src/connectivity.rs'})
PEER_SOURCES = frozenset({
    'crates/bee-node/src/connectivity/native_peer_tests.rs',
    'crates/bee-node/src/enrollment.rs', 'crates/bee-node/src/identity.rs',
    'crates/bee-node/src/lib.rs', 'crates/bee-node/src/management.rs',
    'crates/bee-node/src/native.rs', 'crates/bee-core/src/control.rs',
    'crates/bee-core/src/identity.rs', 'crates/bee-wire/src/control.rs',
    'crates/bee-wire/src/envelope.rs'})
# Files a case reads through shared helpers but does not own. The ladder and the flip both build
# their packet, their Session and their Path through `experiment`, so a manifest that omitted it
# would not bind the Source that produced the measured numbers. The rx case builds a real Member
# and a Native factory through the same helpers, so those files bind its Source too. Case-specific
# extras only: no old case's required set is widened here.
CASE_SOURCES = {'peer-perf': frozenset({'crates/bee-node/src/experiment.rs'}),
                'peer-flip': frozenset({'crates/bee-node/src/experiment.rs'}),
                'upnp-rx-budget': frozenset({
                    'crates/bee-node/src/connectivity.rs', 'crates/bee-node/src/enrollment.rs',
                    'crates/bee-node/src/identity.rs', 'crates/bee-node/src/lib.rs',
                    'crates/bee-node/src/management.rs', 'crates/bee-node/src/native.rs',
                    'crates/bee-node/src/native/member.rs',
                    'crates/bee-core/src/identity.rs'}),
                'chain-ticket': frozenset({
                    'crates/bee-node/src/enrollment.rs', 'crates/bee-node/src/authorization.rs',
                    'crates/bee-node/src/native/member.rs', 'crates/bee-node/src/identity.rs',
                    'crates/bee-node/src/journal.rs', 'crates/bee-node/src/management/store.rs',
                    'crates/bee-node/src/management/mode.rs',
                    'crates/bee-core/src/membership.rs', 'crates/bee-core/src/identity.rs',
                    'vendor/portmapper/src/task.rs', 'vendor/portmapper/src/network.rs',
                    'vendor/portmapper/src/binding.rs'})}
# Both revision modes exercise the same admission and withdrawal implementation. The DATA case
# adds only its own selector and peer role, never source requirements for an older case.
CASE_SOURCES['chain-ticket-data'] = CASE_SOURCES['chain-ticket'] | frozenset({
    'crates/bee-node/src/connectivity/candidate.rs'})
CASE_SOURCES['upnp-default-rx-budget'] = CASE_SOURCES['upnp-rx-budget']
# Only these two supervised cases may install a head rule, each from its fixed source tuple.
RX_SOURCES = {'upnp-rx-budget': 2, 'upnp-default-rx-budget': 3}
# The three lifecycle cases and the one stop each of them drives.
LIFECYCLE = frozenset({'dht-sigterm', 'dht-cancel', 'dht-timeout'})
LIFECYCLE_STOPS = {'dht-sigterm': 'sigterm', 'dht-cancel': 'cancel', 'dht-timeout': 'timeout'}
# Payloads that run under the namespace supervisor. The three B-10 cases keep exactly their own
# stops and probes; the flip and two rx cases ask for no stop at all.
SUPERVISED_CASES = LIFECYCLE | {'peer-flip'} | set(RX_SOURCES)
SUPERVISED_STOPS = {**LIFECYCLE_STOPS, 'peer-flip': 'none',
                    'upnp-rx-budget': 'none', 'upnp-default-rx-budget': 'none'}
# Each controller is part of the fixed supervisor table, never a caller-selected source address.
CONTROLLERS = {'peer-flip': 'flip', 'upnp-rx-budget': 'rx',
               'upnp-default-rx-budget': 'rx-default'}
# The ports each supervised payload binds, in the order the supervisor witnesses them. The flip
# case witnesses the two mesh tuples it used; the three B-10 cases keep their original two; the rx
# case adds its own dynamic control port from the arm line.
PROBE_PORTS = {'dht-sigterm': ('11.0.0.1:6883', '11.0.0.1:47817'),
               'dht-cancel': ('11.0.0.1:6883', '11.0.0.1:47817'),
               'dht-timeout': ('11.0.0.1:6883', '11.0.0.1:47817'),
               'peer-flip': ('11.0.0.1:47817', '11.0.0.2:47819'),
               'upnp-rx-budget': ('11.0.0.2:1900', '11.0.0.1:47817'),
               'upnp-default-rx-budget': ('11.0.0.3:1900', '11.0.0.1:47817')}
ISOLATED = {'dht', 'dht-empty'} | CHAIN_CASES | LIFECYCLE
SUMMARIES = {
    'dht': re.compile(r'^native_isolated_dht record=true .*undeclared_hits=0 .*rebound=true ',
                      re.MULTILINE),
    'dht-empty': re.compile(r'^native_isolated_dht empty=true .*undeclared_hits=0 .*rebound=true ',
                            re.MULTILINE),
    # One stop per case, and every downstream fact the shutdown has to produce: a joined worker, a
    # cleared cleanup slot, the released eighth connection slot and both rebound ports.
    'dht-sigterm': re.compile(
        r'^native_isolated_dht_lifecycle stop=sigterm inflight=true '
        r'get_peers_hits=[1-9][0-9]* .*joined=true '
        r'join_ms=[0-9]+ .*cleanup_cleared=true .*quota_after=true source_rebound=true '
        r'mesh_rebound=true .*probe=1 ',
        re.MULTILINE),
    'dht-cancel': re.compile(
        r'^native_isolated_dht_lifecycle stop=cancel inflight=true '
        r'get_peers_hits=[1-9][0-9]* .*joined=true '
        r'join_ms=[0-9]+ .*cleanup_cleared=true .*quota_after=true source_rebound=true '
        r'mesh_rebound=true .*probe=1 ',
        re.MULTILINE),
    'dht-timeout': re.compile(
        r'^native_isolated_dht_lifecycle stop=timeout inflight=true '
        r'get_peers_hits=[1-9][0-9]* .*joined=true '
        r'join_ms=[0-9]+ .*cleanup_cleared=true .*quota_after=true source_rebound=true '
        r'mesh_rebound=true .*probe=1 ',
        re.MULTILINE),
    'chain': re.compile(
        r'^native_isolated_chain put=true endpoint_from_observation=true .*noise=true data=true '
        r'.*rebound=true ',
        re.MULTILINE),
    'chain-ticket': re.compile(
        r'^native_isolated_ticket_revision revision_before=1 revision_after=2 '
        r'code=STALE_REVISION mapping_withdrawn=true owner_current=false '
        r'approval_gone=true generation_advanced=true '
        r'head_before=([1-9][0-9]*) head_after=\1 cycle=not_attempted '
        r'inflight_announces=(?:0|[1-9][0-9]*) rebound=true ',
        re.MULTILINE),
    'chain-ticket-data': re.compile(
        r'^native_isolated_ticket_data revision_before=1 revision_after=2 '
        r'code=STALE_REVISION mapping_withdrawn=true owner_current=false '
        r'approval_gone=true generation_advanced=true '
        r'head_before=([1-9][0-9]*) head_after=\1 cycle=not_attempted '
        r'inflight_announces=(?:0|[1-9][0-9]*) '
        r'seed_revision=2 peer_revision=2 own_revision=2 stranger_code=NOT_AUTHORIZED '
        r'noise=true session=true path=true data=true data_reverse=true rebound=true ',
        re.MULTILINE),
    # A socket the permit does not declare must be refused inside the same namespace.
    'chain-foreign': re.compile(
        r'^native_isolated_chain_negative interface=foreign code=[A-Z0-9_]+ denied=true '
        r'rebound=true ',
        re.MULTILINE),
    # A replayed operation must be refused and must not move the committed head.
    'chain-replay': re.compile(
        r'^native_isolated_chain_negative replay=refused code=[A-Z0-9_]+ head_unchanged=true '
        r'rebound=true ',
        re.MULTILINE),
    # A revoked capability must refuse the next peer op by name and must not move the head.
    'chain-revoke': re.compile(
        r'^native_isolated_chain_negative capability=revoked code=MANAGEMENT_REVOKED_CAPABILITY '
        r'granted=true accepted=true head_before=(\d+) head_after=\1 rebound=true ',
        re.MULTILINE),
    # A committed dht deny must stop the announcement and add no fixture traffic.
    'chain-dht-denied': re.compile(
        r'^native_isolated_chain_negative policy=dht_denied announces_before=(\d+) '
        r'announces_after=\1 requests_before=(\d+) requests_after=\2 '
        r'generation_before=\d+ generation_after=\d+ mapping_alive=true '
        r'head_before=\d+ head_after=\d+ new_announces=0 rebound=true ',
        re.MULTILINE),
    # A committed mapping deny must retire the live mapping and refuse the next start by policy.
    'chain-mapping-denied': re.compile(
        r'^native_isolated_chain_negative policy=mapping_denied observation_gone=true '
        r'restart_refused=PORT_MAPPING_[A-Z_]+ head_before=\d+ head_after=\d+ '
        r'new_announces=0 rebound=true ',
        re.MULTILINE),
    # An expired membership must withdraw the answer on its own deadline.
    'chain-expired': re.compile(
        r'^native_isolated_chain_negative member=expired observation_gone=true '
        r'new_announces=0 rebound=true ',
        re.MULTILINE),
    # Membership removal must withdraw the answer and stop announcing, with nothing faked.
    'chain-removed': re.compile(
        r'^native_isolated_chain_negative member=removed observation_gone=true '
        r'new_announces=0 rebound=true ',
        re.MULTILINE),
    # One fault and one recovery per window; ten archived runs make up the ten rounds.
    'chain-recovery': re.compile(
        r'^native_isolated_chain_recovery round=1 fault=true recovered=true .*rebound=true ',
        re.MULTILINE),
    # The change run proves the node announced the tuple the gateway started handing out.
    'chain-change': re.compile(
        r'^native_isolated_chain_degraded mapping=changed announced_before=11\.0\.0\.1:47900 '
        r'announced_after=11\.0\.0\.1:47901 .*new_announces=[1-9][0-9]* .*rebound=true ',
        re.MULTILINE),
    # The expiry run proves the tuple and the approval behind it are gone, never a reused lease.
    'chain-expiry': re.compile(
        r'^native_isolated_chain_degraded mapping=expired expired=true approval_gone=true '
        r'.*stored_before=true new_announces=0 rebound=true ',
        re.MULTILINE),
    # The IGD case must show a real discovery, a real mapping and a real cleanup.
    'upnp': re.compile(
        r'^native_mapping protocol=Upnp maps=(?!0\b|1\b)\d+ cleanup_attempts=(?!0\b)\d+ '
        r'control_sources=(?!0\b)\d+ scope_a=\d+ scope_b=\d+ mesh_cookie=\d+ '
        r'resources_rebound=true ',
        re.MULTILINE),
    # A genuine frame of the same shape is only unsolicited, each version-two one is refused as a bad
    # CONTROL payload, and nothing behind the decoder moves. Every number below is a measured
    # counter, and the head backreference requires the committed head to be unchanged.
    'peer-version': re.compile(
        r'^native_peer_version legal=v1 drop=UNSOLICITED_SESSION_READY unsolicited=1 '
        r'data=v2 code=BAD_CONTROL_PAYLOAD control=v2 code=BAD_CONTROL_PAYLOAD bad_control=2 '
        r'sent_frames=3 signature_checks=3 delivered=0 sessions=0 paths=0 '
        r'head_before=(\d+) head_after=\1 rebound=true', re.MULTILINE),
    # The restart case proves the state it restored and the one refusal the old frame earns: the
    # committed head and the identity file are unchanged, the journal continues, the replay is
    # refused exactly once by the label lookup, and the same packet is then delivered again. Every
    # number is a measured counter, and the backreference pins head_before == head_after.
    'peer-restart': re.compile(
        r'^native_peer_restart identity=loaded loaded_bytes=132 same_file=true '
        r'head_before=(\d+) head_after=\1 journal_next=\d+ op=resubmitted '
        r'code=MANAGEMENT_OP_RESUBMITTED state_bytes_unchanged=true payload=23 ipv4=43 wire=\d+ '
        r'old_label=\d+ labels_cleared=true invalid_label=1 replay_delivered=0 '
        r'redelivered=true sessions_after_restart=0 paths_after_restart=0 '
        r'same_fd=code_object_only a_still_bound=true released=true store_intact=true '
        r'reset=false', re.MULTILINE),
    # The ladder proves one load comparison, not a threshold: six segments at two fixed offered
    # rates on one Session and one Path, with the real send and delivery counts and an unmeasured
    # RSS. A different segment count, any send error, a zero delivery, a different payload size or
    # a claimed RSS is not this case.
    'peer-perf': re.compile(
        r'^native_peer_perf_summary segments=6 arms=A,B,B,A,A,B '
        r'rates=512,4096,4096,512,512,4096 send_errors=0 output_limited=0 '
        r'attempted=[1-9][0-9]* sent_ok=[1-9][0-9]* received=[1-9][0-9]* '
        r'in_flight_or_loss=[0-9]+ missed_slots=[0-9]+ payload_bytes=23 inner_ip_bytes=43 '
        r'wire_bytes=87 delivered_wire_bytes=[1-9][0-9]* measured_ms=[1-9][0-9]* '
        r'rss_bytes=null rss=not_measured ',
        re.MULTILINE),
    # The flip case proves the interface facts the payload really saw: one ENETUNREACH send while the
    # link is down, a full recovery on the same Session and Path, and one declared alias whose removal
    # closes the peer permanently. The backreference pins head_before == head_after.
    'peer-flip': re.compile(
        r'^native_peer_flip baseline=1 down=ENETUNREACH errno=101 permit_after_send=valid '
        r'up=recovered wire=87 counter_advanced=true '
        r'alias=NATIVE_FIXTURE_INTERFACE closed=NATIVE_CLOSED revived=false '
        r'head_before=(\d+) head_after=\1 rebind_candidates=0 noise_unchanged=true '
        r'payload_caps=zero nnp=1',
        re.MULTILINE),
    # The degraded run proves a stable refusal and no stored record, never a chain success.
    'chain-degraded': re.compile(
        r'^native_isolated_chain_degraded dht=unreachable '
        r'code=(?:DHT_PUT_[A-Z0-9_]+|DISCOVERY_LOOKUP_EMPTY) announced=(?:true|false) '
        r'.*stored=false .*rebound=true ',
        re.MULTILINE),
    # The rx budget negative: one datagram over the fixture's own narrow byte quota is refused by
    # name, the retired object and the shared permit are both described, and the same permit still
    # holds a real connection slot. The port group is what the run compares with the supervisor's
    # arm line and the installed rules.
    'upnp-rx-budget': re.compile(
        r'^native_upnp_rx port=([1-9][0-9]{0,4}) armed=true attack_bytes=32768 sent=1 '
        r'refused=true code=NATIVE_RATE_LIMIT http=1 permit_after_attack=valid retired=true '
        r'connection_limit=true revoked=true',
        re.MULTILINE),
    # Default Native I/O pressure only, not Node heap pressure or a complete UPnP exchange.
    # Counts and timing are checked numerically against the same run's OS evidence below.
    'upnp-default-rx-budget': re.compile(
        r'^native_upnp_default_rx port=([1-9][0-9]{0,4}) armed=true '
        r'profile=fixture-default max_connections=8 bytes_per_second=1048576 '
        r'control_per_second=32 source=11\.0\.0\.3:1900 packet_bytes=65507 '
        r'large_received=(?P<large_received>[1-9][0-9]*) '
        r'large_accepted_bytes=(?P<large_accepted_bytes>0|[1-9][0-9]*) '
        r'budget_rejected=1 burst_us=(?P<burst_us>0|[1-9][0-9]*) '
        r'code=NATIVE_RATE_LIMIT scope_retired=true permit_alive=true sibling_http=1 '
        r'connection_limit=true connection_recovered=true revoked=true resources_rebound=true$',
        re.MULTILINE),
}
DEFAULT_SUMMARY = re.compile(
    r'^native_mapping protocol=(?:NatPmp|Pcp) maps=\d+ .*resources_rebound=true ', re.MULTILINE)
SEALS = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
# A stop is bounded twice: SIGTERM to the whole group, this much grace, then SIGKILL, then this
# much time for the group to leave the process table.
STOP_GRACE = 3.0
STOP_SETTLE = 1.0
# Budget only for the three lifecycle cases: their namespace supervisor has to outlast a bounded SDK
# join, so the stop grace is larger and the payload window smaller than the lookup case's.
LIFECYCLE_GRACE = 8.0
LIFECYCLE_PAYLOAD = 20
# The lifecycle stop also waits longer for the group to leave: the supervisor has to reap its payload
# and write its facts after the join. Old paths keep STOP_SETTLE and never pass this.
LIFECYCLE_SETTLE = 5.0
# Linux PR_SET_CHILD_SUBREAPER / PR_GET_CHILD_SUBREAPER. Only the offline selfcheck turns the
# flag on, and it puts back whatever value it read there, never an assumed 0.
PR_SET_CHILD_SUBREAPER = 36
PR_GET_CHILD_SUBREAPER = 37
# One port is reserved inside the fixture namespace, so no ephemeral bind of the fixture can take
# it. The sysctl and the leaf name are fixed here on purpose: this is a namespace baseline, not a
# knob, and every case shares the same guard.
RESERVED_PORT = '47818'
RESERVED_PROC = '/proc/sys/net/ipv4/ip_local_reserved_ports'
RESERVED_LEAF = 'reserved-ports.txt'
# The setup script's own exit codes for that reservation: every one halts before `ready`.
GUARD_NO_ANCHOR = 93
GUARD_BASELINE = 95
GUARD_LEAF = 96
# How much of a synthetic selfcheck child's stderr is quoted back: enough for the head of a Python
# traceback, small enough that a chatty child cannot flood the parent.
CHILD_STDERR_LIMIT = 8192


def require(value, message):
    if not value:
        raise RuntimeError(message)


def peer_role_allowed(case, discovery_peers):
    """Whether this case's grant may declare the dynamic-peer role.

    The original cases keep their role decisions: `false` is accepted for all 24, and `true` only
    for Full and the four permitted-peer cases. The new revision-two DATA case requires `true` for
    its owned fixture peers; it grants no public DHT role. Non-bool flags are always refused.
    Copying a chain grant therefore cannot widen `chain-ticket`, `chain-revoke` or another case.
    """
    if discovery_peers is not True and discovery_peers is not False:
        return False
    if case == 'chain-ticket-data':
        return discovery_peers
    return not discovery_peers or case == 'chain' or case in PEER_CASES


def child_stderr(errors):
    """The bounded stderr our own synthetic child left behind.

    Only called after `bounded_process` returned or raised, i.e. after that child was stopped and
    reaped, and the file is a private temporary file rather than a pipe, so this read can neither
    block on a live writer nor deadlock a full pipe.
    """
    errors.seek(0)
    data = errors.read(CHILD_STDERR_LIMIT + 1)
    text = data[:CHILD_STDERR_LIMIT].decode('utf-8', 'replace')
    return text + (f'[truncated at {CHILD_STDERR_LIMIT} bytes]\n'
                   if len(data) > CHILD_STDERR_LIMIT else '')


def child_subreaper(enabled=None):
    """Read, or set, the reaper flag for orphaned descendants; return the value it replaced.

    Only the offline selfcheck uses this: an orphan that outlives its parent then turns up as our
    own child, so waitpid on a pid we already know can collect it instead of hoping init is quick.
    `enabled=None` only reads. The caller puts back the value it read, because the flag was not
    necessarily 0 when the selfcheck started; a real fixture run never touches it at all.
    """
    libc = ctypes.CDLL(None, use_errno=True)
    previous = ctypes.c_int(0)
    require(libc.prctl(PR_GET_CHILD_SUBREAPER, ctypes.byref(previous), 0, 0, 0) == 0,
            'child subreaper read')
    if enabled is None:
        return previous.value
    require(libc.prctl(PR_SET_CHILD_SUBREAPER, int(enabled), 0, 0, 0) == 0,
            'child subreaper control')
    return previous.value


def sha(data):
    return hashlib.sha256(data).hexdigest()


def private_bytes(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                and stat.S_IMODE(info.st_mode) == 0o600, 'private file protection')
        require(info.st_size <= 4_194_304, 'private metadata size')
        with os.fdopen(os.dup(fd), 'rb') as reader:
            return reader.read()
    finally:
        os.close(fd)


def write_json(path, data):
    """New run receipts are created once, 0600 by umask 077 and O_EXCL, and never chmod'ed later."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as output:
        json.dump(data, output, indent=2)
        output.write('\n')


def reserved_guard(proc_path, leaf_path):
    """Shell that reserves one port in this namespace and proves the read-back.

    The only source of this text: the setup script reaches it through `setup_head`, and the offline
    selfcheck calls it against a temporary file and synthetic anchors. It runs after the parent's
    `go` - so the child that was signalled is already proved ours - and before anything is
    configured in the namespace. A baseline that already carries another reservation is refused
    instead of parsed or merged into, the read-back must be exact, and the leaf is written once: an
    existing file is never overwritten, so a stale artifact stays red. The leaf is the namespace's
    own statement about what it read; it is not a kernel trace of every bind. No brace-expanded
    variable may appear below, because the setup script is an f-string.
    """
    proc, leaf = shlex.quote(str(proc_path)), shlex.quote(str(leaf_path))
    return f'''u=$(stat -Lc %i /proc/self/ns/user)
n=$(stat -Lc %i /proc/self/ns/net)
test -n "${{BEE_NATIVE_HOST_USERNS:-}}" -a -n "${{BEE_NATIVE_HOST_NETNS:-}}" || exit {GUARD_NO_ANCHOR}
test "$u" != "${{BEE_NATIVE_HOST_USERNS:-}}" -a "$n" != "${{BEE_NATIVE_HOST_NETNS:-}}" || exit {GUARD_NO_ANCHOR}
cur=$(cat {proc})
case "$cur" in
  '') printf '%s\\n' {RESERVED_PORT} > {proc} ;;
  {RESERVED_PORT}) : ;;
  *) exit {GUARD_BASELINE} ;;
esac
got=$(cat {proc})
test "$got" = {RESERVED_PORT} || exit {GUARD_BASELINE}
( umask 077; set -C; printf '%s\\n' "$got" > {leaf} ) || exit {GUARD_LEAF}
'''


def setup_head(gate_read, leaf):
    """The opening of the setup script: permission, then the reservation, then loopback.

    One source for that order, so the offline selfcheck asserts it on the same text the launch
    runs: nothing may configure the namespace before the parent's `go` and the reserved port.
    """
    return (f'set -euo pipefail\nread -r permission <&{gate_read}\ntest "$permission" = go\n'
            + reserved_guard(RESERVED_PROC, leaf) + 'ip link set lo up\n')


def source_check(manifest):
    head = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    require(head == manifest['base_head'], 'source HEAD changed')
    require(not subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=no'],
                                        cwd=ROOT), 'tracked source changes')
    require(1 <= len(manifest['files']) <= 128, 'source subset size')
    names = [entry['path'] for entry in manifest['files']]
    common = {'Cargo.toml', 'Cargo.lock', 'crates/bee-node/Cargo.toml',
              'crates/bee-node/src/permit.rs', 'crates/bee-node/src/connectivity/join_tests.rs',
              'crates/bee-core/src/native.rs', 'scripts/harness/native-mapping.py'}
    mapping = {'crates/bee-node/src/connectivity/mapping.rs',
               'crates/bee-node/src/connectivity/native_mapping_tests.rs',
               'crates/bee-node/src/native/mapping.rs', 'crates/bee-node/src/native/mapping/transport.rs',
               'crates/bee-core/src/native/mapping.rs', 'vendor/portmapper/Cargo.toml',
               'vendor/portmapper/src/lib.rs', 'vendor/portmapper/src/mapping.rs',
               'vendor/portmapper/src/pcp.rs', 'vendor/portmapper/src/nat_pmp.rs'}
    dht = {'crates/bee-node/src/native/dht.rs', 'crates/bee-node/src/connectivity/dht.rs',
           'crates/bee-node/src/connectivity/discovery.rs',
           'crates/bee-node/src/connectivity/native_isolated_dht_tests.rs',
           'crates/bee-node/src/connectivity.rs', 'crates/bee-node/src/lib.rs',
           'vendor/mainline/Cargo.toml', 'vendor/mainline/src/rpc/socket.rs'}
    if manifest.get('case') in CHAIN_CASES:
        required = common | mapping | dht | CASE_SOURCES.get(manifest.get('case'), frozenset())
    elif manifest.get('case') in PEER_CASES:
        required = common | PEER_SOURCES | CASE_SOURCES.get(manifest.get('case'), frozenset())
        if manifest.get('case') in RESTART_CASES:
            required |= RESTART_SOURCES
    elif manifest.get('case') in ISOLATED:
        required = common | dht
    else:
        required = common | mapping | CASE_SOURCES.get(manifest.get('case'), frozenset())
    if manifest.get('case') in SUPERVISED_CASES:
        # The namespace supervisor belongs to the supervised payloads and to no other case's subset.
        required = required | {'scripts/harness/lifecycle.py'}
    require(len(names) == len(set(names)) and required.issubset(names), 'essential source inputs omitted')
    for entry in manifest['files']:
        relative = Path(entry['path'])
        require(not relative.is_absolute() and '..' not in relative.parts, 'source path escape')
        path = ROOT / relative
        require(path.resolve().is_relative_to(ROOT) and not path.is_symlink(), 'source symlink escape')
        require(sha(path.read_bytes()) == entry['sha256'], 'source input changed')


def lead_seconds(grant, clock):
    # created_at is the effective window start; clock.json is the mint anchor.
    return grant['created_at'] - clock['wall']


def sampled_clock_check(grant, clock, now, steady, minimum=0):
    require(steady >= clock.get('last_monotonic', clock['monotonic'])
            and now >= clock.get('last_wall', clock['wall']), 'clock rollback')
    clock['last_monotonic'], clock['last_wall'] = steady, now
    start = clock['monotonic'] + lead_seconds(grant, clock)
    require(steady >= start and now >= grant['created_at'], 'authorization not yet effective')
    # A forward wall jump may reduce the grant, never extend the monotonic window.
    left = min(grant['expires_at'] - now, start + 90 - steady)
    require(left > minimum and left > 0, 'authorization window exhausted')
    return left


def receipt_order(report_mtime, receipt):
    # The operator writes the receipt after receiving the report; the reverse order is a
    # contradiction. Still only anomaly detection inside one UID trust boundary.
    require(report_mtime <= receipt['wall'], 'review receipt predates report')


def receipt_timing(receipt, grant, clock):
    require(set(receipt) == {'case', 'review_sha256', 'grant_sha256', 'source_sha256',
                             'wall', 'monotonic'}
            and type(receipt['wall']) in (int, float)
            and type(receipt['monotonic']) in (int, float), 'review receipt schema')
    require(clock['wall'] <= receipt['wall'] < grant['created_at']
            and clock['monotonic'] <= receipt['monotonic']
            < clock['monotonic'] + lead_seconds(grant, clock), 'review receipt timing')


def clock_check(grant, clock, minimum=0):
    return sampled_clock_check(grant, clock, time.time(), time.monotonic(), minimum)


def sealed_binary(path):
    require(hasattr(os, 'memfd_create') and os.execve in os.supports_fd, 'sealed fd execution unsupported')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid(), 'artifact identity')
        with os.fdopen(os.dup(fd), 'rb') as reader:
            data = reader.read()
    finally:
        os.close(fd)
    require(data.startswith(b'\x7fELF'), 'artifact is not ELF')
    sealed = os.memfd_create('native-mapping-fixture', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        view = memoryview(data)
        while view:
            n = os.write(sealed, view)
            require(n > 0, 'short artifact write')
            view = view[n:]
        os.fchmod(sealed, 0o700)
        fcntl.fcntl(sealed, fcntl.F_ADD_SEALS, SEALS)
        require(fcntl.fcntl(sealed, fcntl.F_GET_SEALS) & SEALS == SEALS, 'artifact not sealed')
        os.lseek(sealed, 0, os.SEEK_SET)
        with os.fdopen(os.dup(sealed), 'rb') as reader:
            require(sha(reader.read()) == sha(data), 'sealed artifact mismatch')
        os.lseek(sealed, 0, os.SEEK_SET)
        return sealed, sha(data)
    except BaseException:
        os.close(sealed)
        raise



EXPECTED_RULES = {
    'output': [
        'ip saddr 11.0.0.1-11.0.0.3 udp sport { 6881, 6882, 6883 } ip daddr 11.0.0.1-11.0.0.3 '
        'udp dport { 6881, 6882, 6883 } counter accept',
        'ip saddr 11.0.0.1-11.0.0.3 udp sport { 47817, 47819, 47821, 47900-47915 } '
        'ip daddr 11.0.0.1-11.0.0.3 udp dport { 47817, 47819, 47821, 47900-47915 } counter accept',
        'ip saddr 11.0.0.1-11.0.0.3 ip daddr 11.0.0.3 udp dport 5351 counter accept',
        'ip saddr 11.0.0.3 udp sport 5351 ip daddr 11.0.0.1-11.0.0.3 counter accept',
        'counter drop',
    ],
    'input': [
        'ip saddr 11.0.0.3 udp sport 5351 ip daddr 11.0.0.1-11.0.0.3 counter accept',
        'ip saddr 11.0.0.1-11.0.0.3 ip daddr 11.0.0.3 udp dport 5351 counter accept',
        'ip saddr 11.0.0.1-11.0.0.3 udp sport { 6881, 6882, 6883 } ip daddr 11.0.0.1-11.0.0.3 '
        'udp dport { 6881, 6882, 6883 } counter accept',
        'ip saddr 11.0.0.1-11.0.0.3 udp sport { 47817, 47819, 47821, 47900-47915 } '
        'ip daddr 11.0.0.1-11.0.0.3 udp dport { 47817, 47819, 47821, 47900-47915 } counter accept',
        'counter drop',
    ],
    'forward': [],
}



# The IGD legs, in one place: the expected ruleset and the installed ruleset both read these, so a
# later change can never widen one without the other. Every leg is bidirectional because the node
# and the fixture live in the same namespace: each direction crosses both output and input.
UPNP_OUTPUT = [
    'ip saddr 11.0.0.1-11.0.0.3 ip daddr 239.255.255.250 udp dport 1900 counter accept',
    'ip saddr 11.0.0.3 udp sport 1900 ip daddr 11.0.0.1-11.0.0.3 counter accept',
    'ip saddr 11.0.0.1-11.0.0.3 ip daddr 11.0.0.3 udp dport 1900 counter accept',
    'ip saddr 11.0.0.1-11.0.0.3 ip daddr 11.0.0.3 tcp dport 49152 counter accept',
    'ip saddr 11.0.0.3 tcp sport 49152 ip daddr 11.0.0.1-11.0.0.3 counter accept',
]
UPNP_INPUT = [
    'ip saddr 11.0.0.1-11.0.0.3 ip daddr 239.255.255.250 udp dport 1900 counter accept',
    'ip saddr 11.0.0.3 udp sport 1900 ip daddr 11.0.0.1-11.0.0.3 counter accept',
    'ip saddr 11.0.0.1-11.0.0.3 ip daddr 11.0.0.3 udp dport 1900 counter accept',
    'ip saddr 11.0.0.1-11.0.0.3 ip daddr 11.0.0.3 tcp dport 49152 counter accept',
    'ip saddr 11.0.0.3 tcp sport 49152 ip daddr 11.0.0.1-11.0.0.3 counter accept',
]

# The one tuple rule the rx case may add, at the head of both filter chains and nowhere else. The
# supervisor builds the same rule from the port it validated on the arm line; the offline selfcheck
# compares the two builders, so the post-run check and the installed rule cannot drift apart.
# Keep both UDP predicates adjacent, matching nft's observed canonical read-back order.
RX_HEAD = ('ip saddr 11.0.0.{source} udp sport 1900 udp dport {port} '
           'ip daddr 11.0.0.1 counter accept')
RX_CHAINS = ('output', 'input')


def rx_rule(port, source=2):
    require(type(source) is int and source in (2, 3), 'rx source')
    return RX_HEAD.format(port=port, source=source)


def rx_insert_argv(chain, port, source=2):
    """The exact insert argv the supervisor must record: `insert` lands at the chain head."""
    require(chain in RX_CHAINS, 'rx chain')
    require(type(source) is int and source in (2, 3), 'rx source')
    return ['nft', 'insert', 'rule', 'inet', 'meshfixture', chain,
            'ip', 'saddr', f'11.0.0.{source}', 'udp', 'sport', '1900', 'udp', 'dport', str(port),
            'ip', 'daddr', '11.0.0.1', 'counter', 'accept']


def rx_readback_argv(chain):
    """The exact read-back argv the supervisor must record for one chain."""
    require(chain in RX_CHAINS, 'rx chain')
    return ['nft', 'list', 'chain', 'inet', 'meshfixture', chain]


def rx_head_ok(text, port, source=2):
    """Re-check the controller's first rule, including its case-bound source and armed port."""
    rules = [COUNTERS.sub('counter', line.strip()) for line in text.splitlines()
             if line.strip() and line.strip() not in ('{', '}')
             and not line.strip().startswith(('table ', 'chain ', 'type '))]
    return bool(rules) and rules[0] == rx_rule(port, source)


def check_rx_evidence(case, found, port, drop_delta):
    """Bind the payload summary to the supervisor; the default case also proves byte pressure."""
    require(case in RX_SOURCES and found is not None and int(found.group(1)) == port,
            'rx summary port disagreement')
    if case == 'upnp-rx-budget':
        return 1
    received = int(found.group('large_received'))
    accepted = int(found.group('large_accepted_bytes'))
    require(1 <= received <= 24 and accepted == (received - 1) * 65_507 and accepted > 0,
            'default rx byte accounting')
    require(int(found.group('burst_us')) < 400_000, 'default rx burst deadline')
    # Rust's ordinary calculation test binds the initial 32 controls and the two real positive
    # controls. Even this run's entire burst cannot consume them; no invented counter is needed.
    require(received + 2 < 32, 'default rx exhausted control budget')
    # The attack is generated on the gateway alias inside this namespace, so it crosses output
    # first and is delivered on input. Both exact head counters must equal `received` downstream,
    # and those heads match this tuple before the default drop; a stray output drop therefore
    # cannot be one of the attack packets. An inbound default drop would mean the kernel, rather
    # than the product, consumed a datagram this case must charge, so only that direction is a
    # red. Stray output drops stay in result.json as fixture-side observations instead of being
    # read as the product's refusal.
    require(drop_delta.get('input') == 0
            and all(type(value) is int and value >= 0 for value in drop_delta.values()),
            'default rx inbound drop delta')
    return received


def mapping_grant(case):
    """The exact gateway role a wire case must carry: one protocol and, for the IGD, one HTTP port.

    Both rx cases require byte-for-byte the same grant as `upnp`. Only the original narrow case
    changes its Rust Spec's byte ceiling; the default case keeps the fixture's existing limits.
    """
    protocol = {'pcp': 'pcp', 'pmp': 'nat-pmp', 'upnp': 'upnp',
                'upnp-rx-budget': 'upnp', 'upnp-default-rx-budget': 'upnp'}[case]
    ports = [49_152] if case == 'upnp' or case in RX_SOURCES else []
    return {'gateway': '11.0.0.3', 'mesh': '11.0.0.1:47817',
            'protocols': [protocol], 'upnp_http_ports': ports}


def expected_rules(case):
    """The fixture ruleset for one case. UPnP needs its discovery and IGD HTTP legs, and the rx
    budget case starts from exactly that same prototype: its one extra rule is only ever added by
    the post-run check, never to the pre-run ruleset. Every other case keeps exactly the rules it
    always had."""
    rules = {name: list(lines) for name, lines in EXPECTED_RULES.items()}
    if case == 'upnp' or case in RX_SOURCES:
        rules['output'][-1:-1] = UPNP_OUTPUT
        rules['input'][-1:-1] = UPNP_INPUT
    return rules


TABLES = re.compile(r'table\s+(\w+)\s+(\w+)\s*\{')
COUNTERS = re.compile(r'counter packets \d+ bytes \d+')
CHAINS = re.compile(r'chain\s+(\w+)\s*\{')


def blocks(text, pattern):
    """Every `name { ... }` block of one kind, matched by brace depth."""
    found = {}
    for match in pattern.finditer(text):
        depth, body = 0, []
        for chunk in text[match.start():].splitlines():
            body.append(chunk)
            depth += chunk.count('{') - chunk.count('}')
            if depth == 0:
                break
        found.setdefault(match.group(1), []).append('\n'.join(body))
    return found


def chain_block(text, name):
    """One chain body, matched by brace depth so port sets do not end it early."""
    for match in re.finditer(rf'chain\s+{name}\s*\{{', text):
        depth, body = 0, []
        for line in text[match.start():].splitlines():
            body.append(line)
            depth += line.count('{') - line.count('}')
            if depth == 0:
                return '\n'.join(body)
    return None


def drop_packets(path, chain="output"):
    """Packets the given chain dropped, from a real counter line."""
    text = path.read_text()
    block = chain_block(text, chain) or ""
    match = re.search(r"counter packets (\d+) bytes \d+ drop", block)
    return int(match.group(1)) if match else 0


def check_ruleset(path, case='pmp', head=None, rx_packets=1):
    """The read-back must be exactly one fixture table with the three expected chains.

    Only a supervised rx case may insert `head`, exactly once in each filter chain. Its own accept
    counters must cover every consumed packet, including the one Native refused, so a default drop
    behind it cannot stand in for the product's budget refusal.
    """
    raw = path.read_text()
    expected = expected_rules(case)
    if head is not None:
        require(case in RX_SOURCES, 'rx head outside controlled case')
        match = re.fullmatch(
            rf'ip saddr 11\.0\.0\.{RX_SOURCES[case]} udp sport 1900 '
            r'udp dport ([1-9][0-9]{0,4}) ip daddr 11\.0\.0\.1 counter accept', head)
        require(match is not None and 1 <= int(match.group(1)) <= 65_535
                and int(match.group(1)) != 47_817, 'rx head tuple')
        require(type(rx_packets) is int
                and (1 <= rx_packets <= 24 if case == 'upnp-default-rx-budget'
                     else rx_packets == 1), 'rx packet count')
        for name in ('output', 'input'):
            expected[name].insert(0, head)
    # Keep raw counters until their per-rule checks; normalise only semantic rule comparisons.
    text = raw
    tables = blocks(text, TABLES)
    require(all(len(v) == 1 for v in tables.values()) and sum(len(v) for v in tables.values()) == 1,
            'nftables table set')
    require(list(tables) == ['inet'], 'nftables table family')
    header = re.search(r'table\s+inet\s+(\w+)\s*\{', text)
    require(header is not None and header.group(1) == 'meshfixture', 'nftables table name')
    table = blocks(text, TABLES)['inet'][0]
    chains = blocks(table, CHAINS)
    require(set(chains) == set(expected) and all(len(v) == 1 for v in chains.values()),
            'nftables chain set')
    for name, wanted in expected.items():
        block = chains[name][0]
        # nft prints the symbolic name for priority 0, so accept both spellings.
        header = re.search(rf'type filter hook {name} priority (0|filter); policy drop;', block)
        require(header is not None, f'nftables {name} policy')
        lines = [line.strip() for line in block.splitlines()
                 if line.strip() and line.strip() not in ('{', '}')
                 and not line.strip().startswith(('chain ', 'type '))]
        require([COUNTERS.sub('counter', line) for line in lines] == list(wanted),
                f'nftables {name} rules')
        if head is not None and name in ('output', 'input'):
            # Read from the raw line, not the normalised one: the counter is the proof that this
            # exact tuple accepted this very datagram, and zero packets is a red.
            counter = re.fullmatch(
                rf'ip saddr 11\.0\.0\.{RX_SOURCES[case]} udp sport 1900 udp dport ([0-9]+) '
                r'ip daddr 11\.0\.0\.1 counter packets ([0-9]+) bytes ([0-9]+) accept', lines[0])
            minimum = rx_packets * 65_507 if case == 'upnp-default-rx-budget' else 32_768
            require(counter is not None and int(counter.group(2)) == rx_packets
                    and int(counter.group(3)) >= minimum, 'rx accept counter')



def close_if_open(*fds):
    """Close every descriptor at most once; an already closed one is only a diagnostic."""
    for fd in fds:
        if fd is None:
            continue
        try:
            os.close(fd)
        except OSError:
            pass


class OwnedProcesses:
    """The processes we created, read one known /proc entry at a time.

    Membership never comes from a listing. The only seed is the leader we started, and every
    other member is a pid a known member reports in its own `children` field, so an unrelated
    process cannot enter the set. The only files read are /proc/<known pid>/stat and
    /proc/<known pid>/task/<known pid>/children; no directory is ever enumerated and no cmdline
    or environ is ever read.

    Identity is the pair (pid, starttime): a different start time proves the number was reused,
    so the reading is dropped instead of being attributed to our member. Identity is not what
    authorizes a signal; signals address the group only while the leader is unreaped.
    """

    # Field 22 of /proc/<pid>/stat, counted after the comm field and its closing paren.
    STARTTIME = 19

    def __init__(self, leader):
        self.pids = {leader}
        self.started = {}
        self.states = {}
        self.incomplete = set()

    def observe(self):
        """Refresh every known pid, then adopt the children of the ones still running."""
        # Rebuilt each round: a subtree stays unproven only while its owner can still be read,
        # so a member later proven gone also drops its `incomplete` entry.
        self.incomplete = set()
        for pid in sorted(self.pids):
            self.states[pid] = self.read_state(pid)
            if self.states[pid] == 'live':
                self.pids |= self._children(pid)
        return self.states

    def read_state(self, pid):
        """One known pid's state, from its own /proc entry and its own start time."""
        try:
            with open(f'/proc/{pid}/stat', 'rb') as handle:
                fields = handle.read().rsplit(b') ', 1)[-1].split()
        except FileNotFoundError:
            return 'gone'  # ENOENT: the kernel has no such process
        except OSError:
            return 'unknown'  # anything else proves nothing
        try:
            state, started = fields[0], int(fields[self.STARTTIME])
        except (IndexError, ValueError):
            return 'unknown'
        if self.started.setdefault(pid, started) != started:
            return 'gone'  # the number was reused: our member is gone
        return 'zombie' if state == b'Z' else 'live'

    def _children(self, pid):
        """The pids one known process reports as its children.

        The field is a kernel option; when it cannot be read the subtree of that process is
        unproven, so the pid is recorded instead of being treated as childless. A member can
        exit between the stat read above and this open, so the same pid is read once more
        first: an explicit gone is a fact, and only a pid still there keeps its subtree
        unproven.
        """
        try:
            with open(f'/proc/{pid}/task/{pid}/children', 'rb') as handle:
                return {int(entry) for entry in handle.read().split()}
        except (OSError, ValueError):
            self.states[pid] = self.read_state(pid)
            if self.states[pid] != 'gone':
                self.incomplete.add(pid)
            return set()

    def live(self):
        return {pid for pid, state in self.states.items() if state == 'live'}

    def zombies(self):
        return {pid for pid, state in self.states.items() if state == 'zombie'}


def reap_owned_zombies(zombies):
    """Collect the group zombies that are our own children.

    waitpid refuses every process that is not our child, so this ownership comes from the kernel
    rather than from a pid probe that cannot tell a zombie from a survivor.
    """
    reaped = []
    for pid in zombies:
        try:
            collected, _ = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            continue
        if collected:
            reaped.append(pid)
    return reaped


def stop_owned(process, record=None, grace=STOP_GRACE, settle=STOP_SETTLE):
    """Bounded stop of the owned process tree, and the facts it actually produced.

    SIGTERM to the group first, the grace second, SIGKILL only if the grace expires or a member
    survives. Both signals address the group id and are sent only while the leader is unreaped:
    the kernel keeps that number allocated to a zombie, and process, group and session ids share
    one number space, so the group addressed here is provably the one we started. Once the
    leader is out of the table the id may already be recycled, and this function only observes.

    SIGTERM still goes out when the leader is already a zombie, because known descendants may
    still sit in the group; `signals` therefore says what was delivered, never why the process
    stopped or that it shut down gracefully. Observation never leaves the owned tree, and an
    unproven cleanup is reported as such: a pid whose entry cannot be read is unknown rather
    than gone, and a subtree whose `children` field cannot be read is incomplete rather than
    empty. The facts cover the known process tree only (`observation_scope`), so
    `known_remaining` False means "no member we observed is left", never "the whole group is
    proven empty": descendants no known pid reports are outside this evidence
    (`descendant_coverage`), and the group being gone is only shown when the PID namespace is
    destroyed.
    """
    facts = {} if record is None else record
    pgid = process.pid
    tree = OwnedProcesses(pgid)
    facts.update(pgid=pgid, signals=[], escalated=False, reaped=process.returncode is not None,
                 leader_exit=process.returncode,
                 known_remaining=None, observation_scope='known_process_tree',
                 descendant_coverage='not_proven', observed_pids=[],
                 group_zombies=[], reaped_zombies=[], group_unknown=[], group_incomplete=[])
    # The subtree is read while the leader can still answer for its children: after it exits,
    # only the pids already learned stay observable. A leader that is already a zombie answers
    # for nothing, so that path observes the leader alone.
    tree.observe()
    # Recorded before any signal: a leader somebody else reaped is gone, and a zombie still
    # anchors the group id but can no longer report descendants.
    facts['leader_state_at_entry'] = ('gone' if process.returncode is not None
                                      else tree.states.get(pgid, 'unknown'))

    def anchor():
        """Whether the group id is still provably the group we started.

        Only an unreaped leader keeps the number allocated. `gone` means somebody else collected
        it, and then the same number may already belong to an unrelated group.
        """
        return process.returncode is None and tree.states.get(pgid) != 'gone'

    def leader_gone():
        """Whether the leader exited. It stays unreaped, which is what keeps the anchor valid."""
        return process.returncode is not None or tree.states.get(pgid) in ('zombie', 'gone')

    def signal_group(number):
        try:
            os.killpg(pgid, number)
        except ProcessLookupError:
            return False
        facts['signals'].append(signal.Signals(number).name)
        return True

    if anchor():
        # start_new_session=True made the child a session and group leader; verify that instead
        # of trusting the comment, because a wrong group id would signal our own harness.
        try:
            require(os.getpgid(pgid) == pgid, 'stop target is not the child process group')
        except ProcessLookupError:
            pass  # exited in between; killpg below finds nothing and says so
        signal_group(signal.SIGTERM)
        deadline = time.monotonic() + grace
        while True:
            tree.observe()
            # The grace belongs to the whole tree, not only to the leader: a descendant that
            # answers TERM gets the same window before the escalation.
            if (leader_gone() and not tree.live()) or time.monotonic() >= deadline:
                break
            time.sleep(0.02)
        if anchor() and (not leader_gone() or tree.live()):
            # Still anchored, so this SIGKILL cannot land in a recycled group.
            facts['escalated'] = signal_group(signal.SIGKILL)
        deadline = time.monotonic() + settle
        while True:
            tree.observe()
            if leader_gone() and not tree.live():
                break
            if time.monotonic() >= deadline:
                break
            time.sleep(0.02)
        # Releasing the leader releases the anchor, so the single reap happens after the last
        # signal and nowhere else. The wait spends what is left of the settle deadline above,
        # which keeps the whole stop bounded by grace + settle. A leader already out of the
        # table was collected by somebody else: a wait would prove nothing, so it is not
        # claimed as our reap.
        if anchor():
            try:
                process.wait(timeout=max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                pass
            facts['reaped'] = process.returncode is not None
    # The raw wait encoding, never clamped: a signalled leader stays negative.
    facts['leader_exit'] = process.returncode
    tree.observe()
    zombies = sorted(pid for pid in tree.zombies() if pid != pgid)
    facts['reaped_zombies'] = reap_owned_zombies(zombies)
    facts['group_zombies'] = [pid for pid in zombies if pid not in facts['reaped_zombies']]
    facts['group_unknown'] = sorted(pid for pid, state in tree.states.items() if state == 'unknown')
    facts['group_incomplete'] = sorted(tree.incomplete)
    if tree.live():
        facts['known_remaining'] = True
    elif facts['group_unknown'] or facts['group_incomplete'] or facts['group_zombies']:
        # An unreadable entry and a zombie nobody here may collect are residual, not released.
        facts['known_remaining'] = None
    else:
        facts['known_remaining'] = False
    # What this evidence actually covers: an empty remainder is a statement about these pids.
    facts['observed_pids'] = sorted(tree.states)
    return facts


def bounded_process(argv, env, stdout, stderr, seconds, pass_fds=(), gate=None, watchdog=None,
                    before_gate=None, verify=None, verify_timeout=15, case='pmp',
                    stop_grace=STOP_GRACE, stop_settle=STOP_SETTLE, stop=None, reserved=None):
    process, pidfd, verify_write_extra = None, None, verify and verify[3]
    try:
        process = subprocess.Popen(argv, cwd=ROOT, env=env, stdout=stdout, stderr=stderr,
                                   start_new_session=True, close_fds=True, pass_fds=pass_fds)
        if verify is not None:
            # The child owns the write end now; keeping a copy open would hide EOF forever. Our
            # copy is closed here and dropped from the record, so no later branch closes it twice.
            os.close(verify_write_extra)
            verify_write_extra = None
            verify = (verify[0], verify[1], verify[2], None)
        # A runtime child waits on gate until this ownership check succeeds. The pidfd is a
        # handle on that one child: it neither stops the pid number from being reused nor
        # authorizes a group signal, so the stop below never relies on it.
        pidfd = os.pidfd_open(process.pid)
        if gate is not None:
            if before_gate is not None:
                before_gate()
            os.write(gate, b'go\n')
            os.close(gate)
            gate = None
            if verify is not None:
                path, handle, ready, _ = verify
                # The child writes the ruleset and only then signals readiness. The wait itself
                # is watched, so an expired window cannot be spent here.
                wait_until = time.monotonic() + verify_timeout
                while True:
                    if watchdog is not None:
                        watchdog()
                    if select.select([ready], [], [], 0.05)[0]:
                        break
                    if time.monotonic() >= wait_until:
                        raise RuntimeError('nftables dump not signalled')
                require(os.read(ready, 6) == b'ready\n', 'nftables dump not signalled')
                os.close(ready)
                # Closed and no longer ours: a failing ruleset check must not re-close the number.
                verify = (path, handle, None, None)
                check_ruleset(path, case)
                # The reservation the namespace recorded must still read back as exactly one port
                # from the private leaf before the payload gets its final go: a missing, stale or
                # wrong leaf is a refusal, never a warning.
                if reserved is not None:
                    require(private_bytes(reserved) == (RESERVED_PORT + '\n').encode(),
                            'reserved ports not applied')
                # Re-check the window after verification, immediately before the payload starts.
                if before_gate is not None:
                    before_gate()
                os.write(handle, b'go\n')
                os.close(handle)
                verify = None
        deadline = time.monotonic() + seconds
        while True:
            if watchdog is not None:
                watchdog()
            left = deadline - time.monotonic()
            if left <= 0:
                raise subprocess.TimeoutExpired(argv, seconds)
            # Observe the exit without collecting it: an unreaped leader keeps the group id ours,
            # so the cleanup below can still address the group it started. Nothing in this loop
            # may reap; the one wait on the leader happens in stop_owned.
            info = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOWAIT | os.WNOHANG)
            if info is not None:
                # Same encoding wait() uses: the exit status, or the negated signal number.
                return info.si_status if info.si_code == os.CLD_EXITED else -info.si_status
            time.sleep(min(left, 0.1))
    finally:
        # Every descriptor this function opened is closed on both branches, and each exactly
        # once: the ownership moves into a local and the tracked name is cleared before the
        # close, so a close can never land on a number the kernel has already reused. The gate
        # and verify ends go first so a child blocked on them sees EOF.
        primary = sys.exc_info()[0]
        gate_end, gate = gate, None
        barrier, verify = (verify[1:] if verify is not None else ()), None
        close_if_open(gate_end, *barrier)
        facts = {} if stop is None else stop
        failure = None
        identity, pidfd = pidfd, None
        if process is not None:
            try:
                stop_owned(process, record=facts, grace=stop_grace, settle=stop_settle)
            except BaseException as error:
                failure = error
        # The object is stopped before its identity handle is dropped.
        close_if_open(identity)
        # An incomplete or unproven cleanup is a failure, not a success with a note: only an
        # explicit known_remaining=false, with the leader really reaped, can pass. That pass
        # covers the known process tree; an empty process group is not what it shows.
        unproven = process is not None and (not facts.get('reaped')
                                            or facts.get('known_remaining') is not False)
        if failure is None and unproven:
            failure = RuntimeError(f'process group cleanup incomplete: {facts}')
        if failure is not None:
            if stop is not None:
                stop['cleanup_error'] = f'{type(failure).__name__}: {failure}'
            if primary is None:
                raise failure
            print(f'process cleanup failed: {type(failure).__name__}: {failure}',
                  file=sys.stderr)


def sync_directory(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def consume_grant(directory, digest):
    require(bool(re.fullmatch('[0-9a-f]{64}', digest)), 'grant digest format')
    require(not directory.is_symlink() and directory.stat().st_uid == os.getuid()
            and stat.S_IMODE(directory.stat().st_mode) == 0o700, 'grant registry protection')
    fd = os.open(directory / digest, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                 | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        os.write(fd, b'consumed before build; never automatically remove\n')
        os.fsync(fd)
    finally:
        os.close(fd)
    sync_directory(directory)


def grant_registry():
    common = subprocess.check_output(['git', 'rev-parse', '--git-common-dir'], cwd=ROOT, text=True).strip()
    path = Path(common)
    if not path.is_absolute():
        path = ROOT / path
    directory = path.resolve() / 'native-mapping-consumed'
    directory.mkdir(mode=0o700, exist_ok=True)
    require(not directory.is_symlink() and directory.stat().st_uid == os.getuid()
            and stat.S_IMODE(directory.stat().st_mode) == 0o700, 'grant registry protection')
    # Always sync the parent, including when another process just created the registry.
    sync_directory(directory.parent)
    return directory


def expected_timeout(case, phase):
    """Whether an expired deadline belongs to the case that expects it.

    Only the payload phase of the timeout case has an expected deadline. The build, the clock guard
    and the verify barrier raise outside the payload launch, so no other expiry may pass as this
    case's outcome.
    """
    return case == 'dht-timeout' and phase == 'payload'


def check_lifecycle(facts, case):
    """The namespace supervisor's own facts, one assertion per claim.

    Everything here is read back from the process that really ran as namespace init: it is not
    inferred from the payload's stdout, and a missing or stale fact fails instead of passing.
    """
    require(case in SUPERVISED_CASES, 'lifecycle case dispatch')
    require(facts.get('supervisor') == 'lifecycle', 'lifecycle facts identity')
    require(facts.get('pid') == 1, 'namespace supervisor was not pid 1')
    require(facts.get('stop') == SUPERVISED_STOPS[case], 'lifecycle stop mode')
    require(facts.get('armed') is True, 'actor never armed')
    # The external stop is signalled only in the case that asks for it, and only to our own child.
    require(facts.get('signal_sent') is (case == 'dht-sigterm'), 'lifecycle signal delivery')
    require(type(facts.get('child_exit')) is int and facts['child_exit'] == 0,
            'payload child did not exit cleanly')
    # The payload is stopped by the group signal only in the deadline case.
    require(case != 'dht-timeout' or facts.get('term_seen') is True,
            'timeout stop never reached the namespace')
    # The supervisor proves it is namespace init and inside its own namespaces before it acts; the
    # anchors are the kernel's numbers, compared with the launch's measurements, never its own text.
    identity = facts.get('identity') or {}
    require(identity.get('pid') == 1 and identity.get('only_lo') is True
            and type(identity.get('own_user')) is int and type(identity.get('own_net')) is int
            and type(identity.get('host_user')) is int and type(identity.get('host_net')) is int
            and identity.get('own_user') not in (0, identity.get('host_user'))
            and identity.get('own_net') not in (0, identity.get('host_net'))
            and set(identity.get('caps') or {}) == {'CapInh', 'CapPrm', 'CapEff', 'CapBnd',
                                                   'CapAmb'}
            and identity.get('no_new_privs') in ('0', '1'),
            'supervisor identity')
    if case in RX_SOURCES:
        # The controller is proved by the record of what really ran: the one validated port, two
        # exact successful inserts, a successful read-back of each chain with the exact tuple at
        # its head, and one acknowledgement written only after both. A missing field is a red.
        rx = facts.get('rx') or {}
        port = rx.get('port')
        require(rx.get('protocol') == 'complete' and rx.get('timed_out') is False
                and rx.get('eof') is False and rx.get('ack') == '1 0\n'
                and type(port) is int and 1 <= port <= 65_535 and port != 47_817,
                'rx controller facts')
        commands = rx.get('commands') or []
        source = RX_SOURCES[case]
        require(len(commands) == 2
                and [command.get('chain') for command in commands] == list(RX_CHAINS)
                and all(command.get('argv') == rx_insert_argv(command.get('chain'), port, source)
                        for command in commands)
                and all(command.get('returncode') == 0 for command in commands)
                and all(command.get('readback_argv') == rx_readback_argv(command.get('chain'))
                        for command in commands)
                and all(command.get('readback_returncode') == 0 for command in commands)
                and all(command.get('head') is True for command in commands)
                and (case != 'upnp-default-rx-budget'
                     or all(rx_head_ok(command.get('readback') or '', port, source)
                            for command in commands)),
                'rx controller commands')
        expected = {address: True for address in PROBE_PORTS[case]}
        expected[f'11.0.0.1:{port}'] = True
        require(facts.get('probes') == expected, 'payload ports still bound after exit')
    else:
        expected = {address: True for address in PROBE_PORTS[case]}
        require(facts.get('probes') == expected, 'payload ports still bound after exit')
    if case == 'peer-flip':
        flip = facts.get('flip') or {}
        steps = flip.get('steps') or []
        require(flip.get('protocol') == 'complete' and flip.get('completed') == 4
                and flip.get('timed_out') is False and flip.get('eof') is False
                and len(steps) == 4
                and [step.get('step') for step in steps] == [1, 2, 3, 4]
                and all(step.get('returncode') == 0 for step in steps)
                and all(step.get('readback_returncode') == [0, 0] for step in steps)
                and all(step.get('link') and step.get('addr') for step in steps),
                'flip controller facts')
    else:
        require('flip' not in facts, 'flip facts on a case that never flips')
        # An rx record belongs only to the two cases that own that controller protocol.
        require(case in RX_SOURCES or 'rx' not in facts,
                'rx facts on a case that never runs the controller')


def payload_exit(facts):
    """The payload's own exit status, taken from the namespace supervisor's record.

    The group leader's raw wait encoding (the unshare process, `-15` or `0`) is archived in
    `process_stop` and never used here: only the supervised child proves the payload exited.
    """
    require(facts is not None, 'lifecycle facts missing')
    require(type(facts.get('child_exit')) is int, 'payload exit missing')
    return facts['child_exit']


def run_root(case):
    """The one legal run root of a case family: the kept raw-state tree, never `target`.

    `.artifacts` holds the original evidence, authorization state, scripts and review records of
    a run, so it is kept; only a specific, already archived run may be deleted, and only with a
    separate explicit approval. Only `target` may be deleted at any time, because it holds
    reproducible compiler output. There is no fallback to the old roots and no override.
    """
    return ROOT / ('.artifacts/native-dht-fixture-qa' if case in ISOLATED
                   else '.artifacts/native-mapping-fixture-qa')


def build_cache():
    """The one shared Cargo target directory of every Native case in this worktree.

    Only reproducible compiler output belongs here. Build logs, launch/result/lifecycle
    receipts, grants, manifests and scratch stay in the case's own private directory. The
    cache may be deleted at any time; losing it only costs a rebuild.
    """
    parent = ROOT / 'target'
    parent.mkdir(mode=0o700, exist_ok=True)
    require(not parent.is_symlink() and stat.S_ISDIR(parent.stat().st_mode)
            and parent.stat().st_uid == os.getuid()
            and parent.resolve().is_relative_to(ROOT), 'build cache parent protection')
    cache = parent / 'native-fixture-build'
    cache.mkdir(mode=0o700, exist_ok=True)
    # A red cache is refused as it is: never repaired, never widened, never removed.
    require(not cache.is_symlink() and stat.S_ISDIR(cache.stat().st_mode)
            and cache.stat().st_uid == os.getuid()
            and stat.S_IMODE(cache.stat().st_mode) == 0o700
            and cache.resolve().is_relative_to(ROOT), 'build cache protection')
    return cache


def run(args):
    os.umask(0o077)
    require(args.case in CASES, 'unknown case')
    directory = Path(args.directory).absolute()
    expected = run_root(args.case)
    require(directory.resolve().is_relative_to(expected.resolve()) and directory.name == 'private', 'run directory')
    require(directory.is_dir() and not directory.is_symlink()
            and directory.stat().st_uid == os.getuid()
            and stat.S_IMODE(directory.stat().st_mode) == 0o700, 'private directory protection')
    manifest_raw = private_bytes(directory / 'source-manifest.json')
    manifest = json.loads(manifest_raw)
    require(manifest.get('case') in (None, args.case), 'source manifest case')
    manifest.setdefault('case', args.case)
    source_check(manifest)
    grant_raw = private_bytes(directory / 'authorization.json')
    grant = json.loads(grant_raw)
    require(set(grant) == {'version', 'purpose', 'source_manifest_sha256', 'created_at', 'expires_at',
                           'cleanup_id', 'public_dht', 'discovery_peers', 'gateway_mapping',
                           'isolated_dht'}, 'grant schema')
    require(type(grant['version']) is int and type(grant['created_at']) is int
            and type(grant['expires_at']) is int and grant['version'] == 1
            and grant['purpose'] == 'isolated_kernel_fixture_authorization'
            and grant['source_manifest_sha256'] == sha(manifest_raw)
            and grant['expires_at'] - grant['created_at'] == 90
            and grant['public_dht'] is False
            # The revision-two DATA fixture requires its own explicit peer role; every original
            # case keeps its old allowed-role decision, including the Ticket-only negative.
            and peer_role_allowed(args.case, grant['discovery_peers'])
            and re.fullmatch('[0-9a-f]{32}', grant['cleanup_id']), 'grant identity')
    isolated = grant['isolated_dht']
    require(isinstance(isolated, list) and len(isolated) <= 3 and len(set(isolated)) == len(isolated)
            and all(re.fullmatch(r'11\.0\.0\.[1-3]:688[1-3]', address) for address in isolated),
            'isolated dht grant')
    if args.case in CHAIN_CASES:
        # One grant enables both roles: the mapping legs and the isolated DHT targets.
        # The chain needs both roles at once: the publisher maps, the peer dials a discovered
        # address. That combination is an explicit authorization decision, so it is spelled out.
        require({'11.0.0.2:6881', '11.0.0.3:6882'} <= set(isolated)
                and grant['gateway_mapping'] == {'gateway': '11.0.0.3',
                                                 'mesh': '11.0.0.1:47817',
                                                 'protocols': ['nat-pmp'],
                                                 'upnp_http_ports': []}
                and not grant['public_dht'], 'chain grant')
    elif args.case in PEER_CASES:
        # The narrowest role that can bind the fixture's 11.0.0.x interface addresses: the
        # dynamic-peer role alone. No mapping, no isolated DHT target and no public DHT.
        require(not isolated and grant['discovery_peers'] is True
                and grant['gateway_mapping'] is None and not grant['public_dht'],
                'peer grant')
    elif args.case in ISOLATED:
        require({'11.0.0.2:6881', '11.0.0.3:6882'} <= set(isolated)
                and grant['gateway_mapping'] is None
                and not grant['public_dht'] and not grant['discovery_peers'], 'isolated dht case')
    else:
        # Each wire case names exactly its protocol; the IGD cases also name the one HTTP port.
        # Both rx cases require byte-for-byte the same grant shape as `upnp`.
        require(not isolated and grant['gateway_mapping'] == mapping_grant(args.case),
                'mapping grant')
    clock = json.loads(private_bytes(directory / 'clock.json'))
    require(type(clock.get('wall')) in (int, float) and type(clock.get('monotonic')) in (int, float),
            'clock schema')
    require(0 < lead_seconds(grant, clock) <= 1800, 'clock anchor mismatch')
    review_path = Path(args.review)
    review_raw = review_path.read_bytes()
    require(sha(review_raw) == args.review_sha256, 'review digest')
    review = json.loads(review_raw)
    require(review['decision'] == 'ACCEPT' and review['case'] == args.case
            and review['source_sha256'] == sha(manifest_raw)
            and review['grant_sha256'] == sha(grant_raw), 'independent review binding')
    # Review must be written after minting and before the window opens. This ordering
    # is attested by the reviewer's receipt, not proven by the runner: the reviewer and
    # operator share one UID, so no same-host check can be cryptographic.
    require(clock['wall'] <= review_path.stat().st_mtime <= grant['created_at'],
            'grant review not completed before window')
    receipt = json.loads(private_bytes(directory / 'review-receipt.json'))
    receipt_order(review_path.stat().st_mtime, receipt)
    require(receipt['case'] == args.case and receipt['review_sha256'] == sha(review_raw)
            and receipt['grant_sha256'] == sha(grant_raw)
            and receipt['source_sha256'] == sha(manifest_raw), 'review receipt binding')
    receipt_timing(receipt, grant, clock)
    clock_check(grant, clock)
    consume_grant(grant_registry(), sha(grant_raw))
    build_dir = build_cache()
    scratch = directory / 'scratch'
    scratch.mkdir(mode=0o700)
    env = {k: v for k, v in os.environ.items() if not k.startswith('MESH_NATIVE_')}
    env['TMPDIR'] = str(scratch)
    env.update(CARGO_BUILD_JOBS='2', CARGO_INCREMENTAL='0', CARGO_PROFILE_DEV_DEBUG='0',
               CARGO_TARGET_DIR=str(build_dir), MESH_NATIVE_SOURCE_SHA256=sha(manifest_raw),
               MESH_NATIVE_REVIEW_SHA256=sha(review_raw), MESH_NATIVE_AUTHORIZATION_SHA256=sha(grant_raw),
               MESH_NATIVE_AUTHORIZATION_JSON=grant_raw.decode())
    # Dependencies come from the pre-warmed cache; --locked pins the lock file and Cargo still
    # checks the sums. Registry time inside this window spends the same 45 s deadline.
    argv = ['cargo', 'test', '-p', 'mesh-lab', '--lib', '--all-features', '--locked',
            '--no-run', '--message-format=json']
    remaining = min(grant['created_at'] + 45 - time.time(),
                    clock['monotonic'] + lead_seconds(grant, clock) + 45 - time.monotonic())
    require(remaining > 0, 'build deadline')
    def build_watchdog():
        clock_check(grant, clock)
        require(time.time() < grant['created_at'] + 45
                and time.monotonic() < clock['monotonic'] + lead_seconds(grant, clock) + 45,
                'build deadline')
    with (directory / 'build.jsonl').open('xb') as out, (directory / 'build.stderr').open('xb') as err:
        code = bounded_process(argv, env, out, err, remaining, watchdog=build_watchdog)
    require(code == 0, 'fixture build failed')
    clock_check(grant, clock, 40)
    source_check(manifest)
    artifacts = []
    for line in (directory / 'build.jsonl').read_text().splitlines():
        item = json.loads(line)
        if (item.get('reason') == 'compiler-artifact' and item.get('executable')
                and item.get('target', {}).get('name') == 'mesh_lab' and item.get('profile', {}).get('test')):
            artifacts.append(item)
    require(len(artifacts) == 1, 'fixture artifact ambiguity')
    binary = Path(artifacts[0]['executable'])
    require(binary.resolve().is_relative_to(build_dir.resolve()), 'artifact outside private target')
    executable, digest = sealed_binary(binary)
    anchors = []
    gate_read = gate_write = verify_read = verify_write = None
    ready_read = ready_write = ruleset = post = None
    # Bound before the try: the except path reads both, so an early failure (fstat, the --list probe)
    # reports its own error instead of an UnboundLocalError from the handler.
    stop = {}
    expected = None
    try:
        # The size the helper must bind to is measured on this very descriptor, i.e. the copy that
        # was just hashed and sealed; inside the existing try, so an fstat failure still unwinds
        # through the same descriptor cleanup. It is not a cap and nobody can configure it.
        artifact_size = os.fstat(executable).st_size
        listed = subprocess.check_output([f'/proc/self/fd/{executable}', '--list'], pass_fds=(executable,),
                                         timeout=5, env=env, close_fds=True)
        expected_case = CASES[args.case]
        require(f'{expected_case}: test' in listed.decode(), 'exact fixture case absent')
        (directory / 'test-list.txt').write_bytes(listed)
        clock_check(grant, clock, 40)
        source_check(manifest)
        anchors = [os.open('/proc/thread-self/ns/' + n, os.O_RDONLY | os.O_CLOEXEC) for n in ('user', 'net')]
        user, net = [os.fstat(fd).st_ino for fd in anchors]
        require(user > 0 and net > 0, 'namespace anchors')
        launch_env = {k: v for k, v in env.items() if not k.startswith('MESH_NATIVE_')}
        launch_env.update(BEE_NATIVE_HOST_USERNS=str(user), BEE_NATIVE_HOST_NETNS=str(net))
        gate_read, gate_write = os.pipe2(os.O_CLOEXEC)
        verify_read, verify_write = os.pipe2(os.O_CLOEXEC)
        ready_read, ready_write = os.pipe2(os.O_CLOEXEC)
        ruleset_path = directory / 'nftables.ruleset'
        ruleset = os.open(ruleset_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
        post_path = directory / 'nftables-after.ruleset'
        post = os.open(post_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
        # Written by the namespace supervisor alone, and only for the supervised lifecycles and
        # the rx case.
        facts_path = directory / 'lifecycle.json'
        # The IGD legs exist only for the cases that really serve an IGD; the rx case starts from
        # exactly this prototype and may only add its one head rule after the payload ran.
        upnp_output = upnp_input = ''
        if args.case == 'upnp' or args.case in RX_SOURCES:
            upnp_output = ''.join(f'nft add rule inet meshfixture output {rule}\n'
                                  for rule in UPNP_OUTPUT)
            upnp_input = ''.join(f'nft add rule inet meshfixture input {rule}\n'
                                 for rule in UPNP_INPUT)
        if args.case in SUPERVISED_CASES:
            # The supervisor replaces this shell as namespace init: it catches the group SIGTERM
            # and outlives the payload's bounded join, and it owns the post-run witness. For the
            # flip case it drives the four fixed controller steps inside this namespace; for the
            # rx case it drives the one bounded head-rule decision from the payload's arm line.
            extra = (' --flip' if args.case == 'peer-flip'
                     else ' --rx' if args.case == 'upnp-rx-budget'
                     else ' --rx-default' if args.case == 'upnp-default-rx-budget' else '')
            payload = (f'exec python3 {ROOT / "scripts/harness/lifecycle.py"}'
                       f' --case {expected_case} --probes {args.case}'
                       f' --stop {SUPERVISED_STOPS[args.case]}'
                       f' --executable {executable} --size {artifact_size} --post {post}'
                       f' --facts {facts_path}{extra}\n')
        else:
            payload = f'''set +e
setpriv --bounding-set=-all --inh-caps=-all --ambient-caps=-all --no-new-privs python3 -c 'import os,sys; os.execve(int(sys.argv[1]), ["native-mapping", "--ignored", "--exact", sys.argv[2], "--nocapture", "--test-threads=1", "--format=terse"], os.environ)' {executable} {expected_case}
payload_status=$?
nft list ruleset > /proc/self/fd/{post}
exit "$payload_status"
'''
        setup = f'''{setup_head(gate_read, directory / RESERVED_LEAF)}
ip addr add 11.0.0.1/32 dev lo
ip addr add 11.0.0.2/32 dev lo
ip addr add 11.0.0.3/32 dev lo
nft add table inet meshfixture
nft 'add chain inet meshfixture output {{ type filter hook output priority 0; policy drop; }}'
nft 'add chain inet meshfixture input {{ type filter hook input priority 0; policy drop; }}'
nft 'add chain inet meshfixture forward {{ type filter hook forward priority 0; policy drop; }}'
# DHT to DHT, Mesh to Mesh: both ends inside the same declared port set.
nft add rule inet meshfixture output ip saddr 11.0.0.1-11.0.0.3 udp sport {{ 6881, 6882, 6883 }} ip daddr 11.0.0.1-11.0.0.3 udp dport {{ 6881, 6882, 6883 }} counter accept
nft add rule inet meshfixture output ip saddr 11.0.0.1-11.0.0.3 udp sport {{ 47817, 47819, 47821, 47900-47915 }} ip daddr 11.0.0.1-11.0.0.3 udp dport {{ 47817, 47819, 47821, 47900-47915 }} counter accept
# The mapping client uses an ephemeral source port, so only the gateway leg is unconstrained there.
nft add rule inet meshfixture output ip saddr 11.0.0.1-11.0.0.3 ip daddr 11.0.0.3 udp dport 5351 counter accept
nft add rule inet meshfixture output ip saddr 11.0.0.3 udp sport 5351 ip daddr 11.0.0.1-11.0.0.3 counter accept
{upnp_output}nft add rule inet meshfixture output counter drop
nft add rule inet meshfixture input ip saddr 11.0.0.3 udp sport 5351 ip daddr 11.0.0.1-11.0.0.3 counter accept
nft add rule inet meshfixture input ip saddr 11.0.0.1-11.0.0.3 ip daddr 11.0.0.3 udp dport 5351 counter accept
nft add rule inet meshfixture input ip saddr 11.0.0.1-11.0.0.3 udp sport {{ 6881, 6882, 6883 }} ip daddr 11.0.0.1-11.0.0.3 udp dport {{ 6881, 6882, 6883 }} counter accept
nft add rule inet meshfixture input ip saddr 11.0.0.1-11.0.0.3 udp sport {{ 47817, 47819, 47821, 47900-47915 }} ip daddr 11.0.0.1-11.0.0.3 udp dport {{ 47817, 47819, 47821, 47900-47915 }} counter accept
{upnp_input}nft add rule inet meshfixture input counter drop
test -z "$(ip route show default)" || exit 91
test -z "$(ip -6 route show default)" || exit 92
nft list ruleset > /proc/self/fd/{ruleset}
printf 'ready\n' >&{ready_write}
read -r rules_ok <&{verify_read}
test "$rules_ok" = go
# libtest's default pretty format prints "test <name> ... " before the body runs, so the case's
# own summary line arrives prefixed and the anchored launcher regexes miss it. Terse prints no
# per-test prefix; this is a display format only, the protocol and the printed line are unchanged.
{payload}'''
        command = ['unshare', '--user', '--map-root-user', '--net', '--mount', '--pid', '--fork',
                   '--mount-proc', '--kill-child=KILL', 'bash', '-c', setup]
        write_json(directory / 'launch.json', {'case': args.case, 'source_sha256': sha(manifest_raw),
                   'grant_sha256': sha(grant_raw), 'review_sha256': sha(review_raw), 'artifact_sha256': digest,
                   'artifact_size': artifact_size,
                   'userns_anchor': user, 'netns_anchor': net, 'remaining': clock_check(grant, clock, 40),
                   'execution_launch_wall': time.time(),
                   'execution_launch_monotonic': time.monotonic(),
                   'receipt_kind': 'operator machine launch checks, not independent security review',
                   'artifact_kind': 'same sealed memfd checked and executed'})
        supervised = args.case in SUPERVISED_CASES
        # The two rx cases only borrow the supervisor and keep the original 35 s payload and
        # stop timing; they never inherit the larger B-10 stop windows.
        if supervised and args.case not in RX_SOURCES:
            graceful, settle, payload_seconds = LIFECYCLE_GRACE, LIFECYCLE_SETTLE, LIFECYCLE_PAYLOAD
        else:
            graceful, settle, payload_seconds = STOP_GRACE, STOP_SETTLE, 35
        try:
            with (directory / 'run.stdout').open('xb') as out, (directory / 'run.stderr').open('xb') as err:
                # A deadline hit spends the stop grace on top of the payload window, so the stop
                # budget is taken out here instead of overrunning the authorization span.
                allowance = min(payload_seconds,
                                clock_check(grant, clock) - 5 - graceful - settle)
                require(allowance > 0, 'launch deadline')
                # Hand the pipe ends over to bounded_process, which closes them on both branches.
                owned_gate, gate_write = gate_write, None
                owned_verify = (ruleset_path, verify_write, ready_read, ready_write)
                verify_write = ready_read = ready_write = None
                try:
                    code = bounded_process(command, launch_env, out, err, allowance,
                                           pass_fds=(executable, gate_read, ruleset, post,
                                                     verify_read, owned_verify[3]),
                                           gate=owned_gate,
                                           watchdog=lambda: clock_check(grant, clock, 5),
                                           before_gate=lambda: clock_check(grant, clock, 40),
                                           verify=owned_verify,
                                           case=args.case, stop=stop, stop_grace=graceful,
                                           stop_settle=settle,
                                           reserved=directory / RESERVED_LEAF)
                except subprocess.TimeoutExpired as error:
                    # Only a payload-phase deadline of the timeout case may be read as expected;
                    # every other expiry is raised outside this block and stays a failure.
                    require(expected_timeout(args.case, 'payload'),
                            'payload deadline outside the timeout case')
                    expected = type(error).__name__
            clock_check(grant, clock, 5)
            check_ruleset(directory / 'nftables.ruleset', args.case)
            facts, rx_port = None, None
            if args.case in SUPERVISED_CASES:
                facts = json.loads(private_bytes(facts_path))
                # The supervisor's own record, then the payload's exit from it; the listener's
                # leader encoding stays only in process_stop.
                check_lifecycle(facts, args.case)
                code = payload_exit(facts)
                require(stop.get('escalated') is False, 'lifecycle stop escalated')
                require(args.case != 'dht-timeout' or expected == 'TimeoutExpired',
                        'timeout case did not end on the payload deadline')
                if args.case in RX_SOURCES:
                    # The one port the post check is allowed to see comes from the supervisor's
                    # own record, never from the summary or from a constant here.
                    rx_port = facts['rx']['port']
            else:
                require(code is not None, 'stopped payload left no status')
            # Counters come from this namespace after the payload, not from its success line.
            counters = [line.strip() for line in post_path.read_text().splitlines()
                        if 'counter' in line and ' drop' in line]
            dropped = {chain: drop_packets(post_path, chain) for chain in ("output", "input")}
            drop_delta = {chain: dropped[chain] - drop_packets(ruleset_path, chain)
                          for chain in ("output", "input")} if args.case in RX_SOURCES else None
            if args.case in ISOLATED:
                # The fixture sends one datagram the rules must drop; a zero here means the
                # OS-level evidence is missing, so the run cannot claim B-08.
                require(dropped["output"] >= 1, "nftables output did not drop the probe")
            output = ((directory / 'run.stdout').read_text(errors='replace') + '\n'
                      + (directory / 'run.stderr').read_text(errors='replace'))
            summary = SUMMARIES.get(args.case, DEFAULT_SUMMARY)
            exit_kind = 'exited' if code >= 0 else 'signalled'
            found = summary.search(output) if code == 0 else None
            observed = found is not None
            require(observed, 'case success summary missing')
            rx_packets = 1
            if args.case in RX_SOURCES:
                # Summary, arm line, exact-source head counters and default-drop delta must all
                # describe the same run. A default drop is never a Native budget refusal.
                rx_packets = check_rx_evidence(args.case, found, rx_port, drop_delta)
            check_ruleset(post_path, args.case,
                          head=rx_rule(rx_port, RX_SOURCES[args.case]) if rx_port else None,
                          rx_packets=rx_packets)
            record = {'case': args.case, 'exit_code': code,
                      'exit_kind': exit_kind, 'expected_error': expected,
                      'nftables_ruleset_sha256': sha((directory / 'nftables.ruleset').read_bytes()),
                      'nftables_after_sha256': sha(post_path.read_bytes()),
                      'nftables_drop_counters': counters,
                      'nftables_dropped': dropped,
                      # What the namespace itself recorded, read back here, never a constant.
                      'reserved_ports': private_bytes(directory / RESERVED_LEAF).decode(),
                      'source_sha256': sha(manifest_raw), 'artifact_sha256': digest,
                      'fixture_launch_attempted': True, 'case_success_summary_observed': observed,
                      'remote_nat_delete_proven': False,
                      'process_stop': stop,
                      'private_scratch_retained': any(scratch.iterdir()),
                      'execution_result_wall': time.time(),
                      'execution_result_monotonic': time.monotonic()}
            if args.case in RX_SOURCES:
                # Include only the exact dynamic head rules, not the default case's ordinary
                # gateway reply leg, which has the same source but no control-port predicate.
                prefix = (f'ip saddr 11.0.0.{RX_SOURCES[args.case]} udp sport 1900 '
                          f'udp dport {rx_port} ')
                record.update(
                    rx_port=rx_port,
                    rx_summary_port=int(found.group(1)),
                    rx_accept_counters=[
                        line.strip() for line in post_path.read_text().splitlines()
                        if line.strip().startswith(prefix)],
                    nftables_drop_delta=drop_delta)
            write_json(directory / 'result.json', record)
            return code
        except BaseException as error:
            # The stop facts are the evidence a failed run is missing otherwise; the exit status
            # keeps its raw encoding, so a signalled leader is never read as a clean exit.
            if stop:
                write_json(directory / 'failure.json', {
                    'status': 'NOT_COMPLETE', 'failure_type': type(error).__name__,
                    'expected_error': expected, 'process_stop': stop,
                    'native_io_result': 'not inferred',
                    'private_scratch_retained': any(scratch.iterdir())})
            raise
    finally:
        # The parent's copies of every pipe end and file go here, on both branches.
        close_if_open(*anchors, ruleset, post, gate_read, gate_write, verify_read, verify_write,
                      ready_read, ready_write, executable)


def selfcheck():
    from unittest.mock import patch

    require(set(CASES) - {'chain-ticket-data', 'upnp-default-rx-budget', 'chain-mapping-denied',
                          'chain-dht-denied'}
            == {'pmp', 'pcp', 'upnp', 'dht', 'dht-empty', 'dht-sigterm', 'dht-cancel',
                'dht-timeout', 'chain', 'chain-degraded', 'chain-expiry',
                'chain-change', 'chain-recovery', 'chain-removed', 'chain-expired',
                'chain-replay', 'chain-foreign', 'chain-revoke', 'chain-ticket',
                'peer-version', 'peer-restart', 'peer-perf', 'peer-flip', 'upnp-rx-budget'},
            'original cases')
    require(len(CASES) == 28 and {'chain-ticket-data', 'upnp-default-rx-budget',
                                 'chain-mapping-denied', 'chain-dht-denied'} <= CASES.keys(),
            'cases')
    # The three lifecycle cases share the isolated grant, the isolated source subset and the
    # isolated run directory, and each may only ever match its own summary.
    require(LIFECYCLE <= ISOLATED and set(LIFECYCLE_STOPS) == LIFECYCLE
            and LIFECYCLE <= set(SUMMARIES), 'lifecycle case dispatch')
    # This offline check covers only the metadata: the new case dispatches to one exact Native test,
    # it never joins the mapping or chain grant families, and its summary must match its own values.
    require('peer-version' in PEER_CASES and 'peer-version' not in ISOLATED
            and 'peer-version' not in CHAIN_CASES, 'peer version dispatch')
    # Every non-DATA case accepts false, and only the original peer-owning cases accept true.
    # The revision-two DATA case alone requires true; no copied grant widens another case.
    for case in sorted(CASES.keys() - {'chain-ticket-data'}):
        require(peer_role_allowed(case, False) is True, f'peer role false changed {case}')
        require(peer_role_allowed(case, True) is (case == 'chain' or case in PEER_CASES),
                f'peer role true widened {case}')
    for case in ('chain', 'chain-revoke', 'chain-degraded', 'dht', 'pmp', 'peer-version',
                 'peer-perf', 'peer-flip', 'chain-ticket-data', 'upnp-default-rx-budget'):
        for value in (0, 1, None, 'true', 'false', [], {}):
            require(peer_role_allowed(case, value) is False,
                    f'peer role accepted a non-bool for {case}')
    require(CASES['peer-version'] == ('connectivity::join_tests::native_peer_tests::'
                                      'owned_native_peer_control_version_is_exact'),
            'peer version exact case')
    require('crates/bee-node/src/connectivity/native_peer_tests.rs' in PEER_SOURCES
            and {'crates/bee-wire/src/control.rs', 'crates/bee-wire/src/envelope.rs'}
            <= PEER_SOURCES, 'peer version source manifest')
    version_summary = SUMMARIES['peer-version']
    accepted = ('native_peer_version legal=v1 drop=UNSOLICITED_SESSION_READY unsolicited=1 '
                'data=v2 code=BAD_CONTROL_PAYLOAD control=v2 code=BAD_CONTROL_PAYLOAD bad_control=2 '
                'sent_frames=3 signature_checks=3 delivered=0 sessions=0 paths=0 '
                'head_before=7 head_after=7 rebound=true\n')
    require(version_summary.search(accepted) is not None, 'peer version summary shape')
    # A wider refusal, a moved head, or delivery/noise behind the decoder is not this case.
    for refused in (accepted.replace('bad_control=2', 'bad_control=1'),
                    accepted.replace('head_after=7', 'head_after=8'),
                    accepted.replace('delivered=0', 'delivered=1'),
                    accepted.replace('sent_frames=3', 'sent_frames=0')):
        require(version_summary.search(refused) is None, 'peer version summary accepted a mismatch')
    # The restart case is the same two permitted peers, so it needs no new grant shape, but its
    # manifest must also cover every durable file the restarted peer writes. The list is checked
    # against the real tree, so a renamed or missing file fails here instead of at a real window.
    require('peer-restart' in PEER_CASES and 'peer-restart' in RESTART_CASES
            and 'peer-restart' not in ISOLATED and 'peer-restart' not in CHAIN_CASES,
            'peer restart dispatch')
    require(CASES['peer-restart'] == ('connectivity::join_tests::native_peer_tests::'
                                      'owned_native_peer_asymmetric_restart_exact'),
            'peer restart exact case')
    require(RESTART_SOURCES.isdisjoint(PEER_SOURCES) and len(RESTART_SOURCES) == 9
            and all((ROOT / name).is_file() for name in RESTART_SOURCES),
            'peer restart source manifest')
    restart_summary = SUMMARIES['peer-restart']
    accepted = ('native_peer_restart identity=loaded loaded_bytes=132 same_file=true '
                'head_before=7 head_after=7 journal_next=131073 op=resubmitted '
                'code=MANAGEMENT_OP_RESUBMITTED state_bytes_unchanged=true payload=23 ipv4=43 wire=87 '
                'old_label=4660 labels_cleared=true invalid_label=1 replay_delivered=0 '
                'redelivered=true sessions_after_restart=0 paths_after_restart=0 '
                'same_fd=code_object_only a_still_bound=true released=true store_intact=true '
                'reset=false\n')
    require(restart_summary.search(accepted) is not None, 'peer restart summary shape')
    # A moved head, a different identity file, a second label refusal, a resubmission that was
    # accepted, and a delivery that never happened are all not this case.
    for refused in (accepted.replace('head_after=7', 'head_after=8'),
                    accepted.replace('same_file=true', 'same_file=false'),
                    accepted.replace('invalid_label=1', 'invalid_label=2'),
                    accepted.replace('code=MANAGEMENT_OP_RESUBMITTED', 'code=MANAGEMENT_REVOKED_CAPABILITY'),
                    accepted.replace('redelivered=true', 'redelivered=false')):
        require(restart_summary.search(refused) is None,
                'peer restart summary accepted a mismatch')
    # The rate ladder runs the same two permitted peers and the same narrow grant shape; only its
    # own summary may pass it, and a different segment count, a send error, a zero delivery, a
    # different payload size or a claimed RSS all stay red.
    require('peer-perf' in PEER_CASES and 'peer-perf' not in ISOLATED
            and 'peer-perf' not in CHAIN_CASES and 'peer-perf' not in RESTART_CASES,
            'peer perf dispatch')
    require(CASES['peer-perf'] == ('connectivity::join_tests::native_peer_tests::'
                                   'owned_native_peer_rate_ladder_exact'),
            'peer perf exact case')
    ladder_summary = SUMMARIES['peer-perf']
    accepted = ('native_peer_perf_summary segments=6 arms=A,B,B,A,A,B '
                'rates=512,4096,4096,512,512,4096 send_errors=0 output_limited=0 '
                'attempted=5000 sent_ok=5000 received=4000 in_flight_or_loss=1000 '
                'missed_slots=12 payload_bytes=23 inner_ip_bytes=43 wire_bytes=87 '
                'delivered_wire_bytes=348000 measured_ms=6000 rss_bytes=null '
                'rss=not_measured warmup_late=0\n')
    require(ladder_summary.search(accepted) is not None, 'peer perf summary shape')
    for refused in (accepted.replace('segments=6', 'segments=5'),
                    accepted.replace('send_errors=0', 'send_errors=1'),
                    accepted.replace('received=4000', 'received=0'),
                    accepted.replace('wire_bytes=87', 'wire_bytes=86'),
                    accepted.replace('rss_bytes=null', 'rss_bytes=0'),
                    accepted.replace('payload_bytes=23', 'payload_bytes=1136')):
        require(ladder_summary.search(refused) is None,
                'peer perf summary accepted a mismatch')
    # The interface flip reuses the same peer grant shape and the supervisor, so it needs no new
    # role: it never joins the isolated DHT family and never becomes one of the three B-10 cases.
    require('peer-flip' in PEER_CASES and 'peer-flip' in SUPERVISED_CASES
            and 'peer-flip' not in ISOLATED and 'peer-flip' not in CHAIN_CASES
            and 'peer-flip' not in LIFECYCLE, 'peer flip dispatch')
    require(SUPERVISED_STOPS['peer-flip'] == 'none'
            and all(SUPERVISED_STOPS[case] != 'none' for case in LIFECYCLE),
            'flip stop mode')
    require(CASES['peer-flip'] == ('connectivity::join_tests::native_peer_tests::'
                                   'owned_native_peer_interface_flip'),
            'peer flip exact case')
    # The source extras are case-specific and checked against the real tree: the ladder and the flip
    # both read `experiment`, and neither widens an old case's required set.
    require(CASE_SOURCES.keys() - {'chain-ticket-data', 'upnp-default-rx-budget'}
            == {'peer-perf', 'peer-flip', 'upnp-rx-budget', 'chain-ticket'}
            and CASE_SOURCES['peer-perf'] == {'crates/bee-node/src/experiment.rs'}
            and CASE_SOURCES['peer-flip'] == {'crates/bee-node/src/experiment.rs'}
            and all((ROOT / path).is_file()
                    for paths in CASE_SOURCES.values() for path in paths),
            'case source extras')
    flip_summary = SUMMARIES['peer-flip']
    accepted = ('native_peer_flip baseline=1 down=ENETUNREACH errno=101 permit_after_send=valid '
                'up=recovered wire=87 counter_advanced=true '
                'alias=NATIVE_FIXTURE_INTERFACE closed=NATIVE_CLOSED revived=false '
                'head_before=9 head_after=9 rebind_candidates=0 noise_unchanged=true '
                'payload_caps=zero nnp=1\n')
    require(flip_summary.search(accepted) is not None, 'peer flip summary shape')
    for refused in (accepted.replace('wire=87', 'wire=86'),
                    accepted.replace('down=ENETUNREACH', 'down=EACCES'),
                    accepted.replace('revived=false', 'revived=true'),
                    accepted.replace('head_after=9', 'head_after=10'),
                    accepted.replace('noise_unchanged=true', 'noise_unchanged=false'),
                    accepted.replace('payload_caps=zero', 'payload_caps=full')):
        require(flip_summary.search(refused) is None,
                'peer flip summary accepted a mismatch')
    # The original Ticket-only negative keeps its mapping/DHT grant, never the dynamic-peer role.
    require('chain-ticket' in CHAIN_CASES and 'chain-ticket' in ISOLATED
            and 'chain-ticket' not in PEER_CASES and not peer_role_allowed('chain-ticket', True)
            and CASES['chain-ticket'] == ('connectivity::join_tests::native_isolated_dht_tests::'
                                          'owned_native_chain_ticket_revision'),
            'ticket revision exact case and roles')
    require(CASE_SOURCES['chain-ticket'] == {
        'crates/bee-node/src/enrollment.rs', 'crates/bee-node/src/authorization.rs',
        'crates/bee-node/src/native/member.rs', 'crates/bee-node/src/identity.rs',
        'crates/bee-node/src/journal.rs', 'crates/bee-node/src/management/store.rs',
        'crates/bee-node/src/management/mode.rs', 'crates/bee-core/src/membership.rs',
        'crates/bee-core/src/identity.rs', 'vendor/portmapper/src/task.rs',
        'vendor/portmapper/src/network.rs', 'vendor/portmapper/src/binding.rs'},
        'ticket revision source extras')
    ticket_summary = SUMMARIES['chain-ticket']
    accepted = ('native_isolated_ticket_revision revision_before=1 revision_after=2 '
                'code=STALE_REVISION mapping_withdrawn=true owner_current=false '
                'approval_gone=true generation_advanced=true head_before=9 head_after=9 '
                'cycle=not_attempted inflight_announces=3 rebound=true source=11.0.0.1:6883\n')
    require(ticket_summary.search(accepted) is not None, 'ticket revision summary shape')
    require(ticket_summary.search(accepted.replace('inflight_announces=3',
                                                   'inflight_announces=0')) is not None,
            'ticket revision must not require in-flight traffic')
    for old, new in (('revision_after=2', 'revision_after=1'),
                     ('code=STALE_REVISION', 'code=NOT_AUTHORIZED'),
                     ('mapping_withdrawn=true', 'mapping_withdrawn=false'),
                     ('owner_current=false', 'owner_current=true'),
                     ('approval_gone=true', 'approval_gone=false'),
                     ('generation_advanced=true', 'generation_advanced=false'),
                     ('head_after=9', 'head_after=10'),
                     ('cycle=not_attempted', 'cycle=stale'),
                     ('rebound=true', 'rebound=false'),
                     ('inflight_announces=3', 'inflight_announces=-1')):
        require(ticket_summary.search(accepted.replace(old, new)) is None,
                f'ticket revision summary accepted {new}')
    require(SUMMARIES['chain'].search(accepted) is None,
            'ticket revision summary became full DATA proof')
    # New metadata only: the same gateway/DHT/ruleset and revision sources, but a required peer
    # role and an isolated summary that demands the accepted revision-two seed and actual DATA.
    require('chain-ticket-data' in CHAIN_CASES and 'chain-ticket-data' in ISOLATED
            and 'chain-ticket-data' not in PEER_CASES
            and 'chain-ticket-data' not in SUPERVISED_CASES
            and 'chain-ticket-data' not in RESTART_CASES
            and CASES['chain-ticket-data']
            == ('connectivity::join_tests::native_isolated_dht_tests::'
                'owned_native_chain_ticket_data'), 'ticket DATA exact case and dispatch')
    require(peer_role_allowed('chain-ticket-data', True) is True
            and peer_role_allowed('chain-ticket-data', False) is False
            and peer_role_allowed('chain-ticket', True) is False,
            'ticket DATA explicit peer role')
    require(CASE_SOURCES['chain-ticket-data'] == CASE_SOURCES['chain-ticket'] | {
                'crates/bee-node/src/connectivity/candidate.rs'}
            and run_root('chain-ticket-data') == run_root('chain')
            and expected_rules('chain-ticket-data') == expected_rules('chain'),
            'ticket DATA sources and fixture scope')
    ticket_data_summary = SUMMARIES['chain-ticket-data']
    require(ticket_data_summary.search(accepted) is None,
            'ticket-only withdrawal became ticket DATA proof')
    accepted = ('native_isolated_ticket_data revision_before=1 revision_after=2 '
                'code=STALE_REVISION mapping_withdrawn=true owner_current=false '
                'approval_gone=true generation_advanced=true head_before=9 head_after=9 '
                'cycle=not_attempted inflight_announces=3 '
                'seed_revision=2 peer_revision=2 own_revision=2 stranger_code=NOT_AUTHORIZED '
                'noise=true session=true path=true data=true data_reverse=true rebound=true '
                'source=11.0.0.1:6883\n')
    require(ticket_data_summary.search(accepted) is not None, 'ticket DATA summary shape')
    require(ticket_data_summary.search(accepted.replace('inflight_announces=3',
                                                        'inflight_announces=0')) is not None,
            'ticket DATA must not require in-flight traffic')
    for old, new in (('revision_before=1', 'revision_before=2'),
                     ('revision_after=2', 'revision_after=1'),
                     ('code=STALE_REVISION', 'code=NOT_AUTHORIZED'),
                     ('mapping_withdrawn=true', 'mapping_withdrawn=false'),
                     ('owner_current=false', 'owner_current=true'),
                     ('approval_gone=true', 'approval_gone=false'),
                     ('generation_advanced=true', 'generation_advanced=false'),
                     ('head_after=9', 'head_after=10'),
                     ('cycle=not_attempted', 'cycle=stale'),
                     ('inflight_announces=3', 'inflight_announces=-1'),
                     ('seed_revision=2', 'seed_revision=1'),
                     ('peer_revision=2', 'peer_revision=1'),
                     ('own_revision=2', 'own_revision=1'),
                     ('stranger_code=NOT_AUTHORIZED', 'stranger_code=NATIVE_ENDPOINT_DENIED'),
                     ('noise=true', 'noise=false'),
                     ('session=true', 'session=false'),
                     ('path=true', 'path=false'),
                     ('data=true', 'data=false'),
                     ('data_reverse=true', 'data_reverse=false'),
                     ('rebound=true', 'rebound=false')):
        require(ticket_data_summary.search(accepted.replace(old, new)) is None,
                f'ticket DATA summary accepted {new}')
    require(ticket_summary.search(accepted) is None and SUMMARIES['chain'].search(accepted) is None,
            'ticket DATA summary matched an original case')
    require(ticket_data_summary.search(
        'native_isolated_chain put=true endpoint_from_observation=true announced=11.0.0.1:47900 '
        'noise=true data=true rebound=true source=11.0.0.1:6883\n') is None,
        'revision-one Full summary became ticket DATA proof')
    # This offline check covers only the metadata: the revocation case reuses the chain grant, the
    # chain source subset and the isolated directory, and it may only ever match its own summary.
    require('chain-revoke' in ISOLATED and 'chain-revoke' in CHAIN_CASES
            and 'chain-revoke' in SUMMARIES, 'revocation case dispatch')
    revoke_summary = SUMMARIES['chain-revoke']
    accepted = ('native_isolated_chain_negative capability=revoked code=MANAGEMENT_REVOKED_CAPABILITY '
                'granted=true accepted=true head_before=12 head_after=12 rebound=true '
                'source=11.0.0.1:6883\n')
    require(revoke_summary.search(accepted) is not None, 'revocation summary shape')
    # Replaying the committed op is the other negative case; a moved head is not a revocation.
    for refused in (accepted.replace('MANAGEMENT_REVOKED_CAPABILITY', 'MANAGEMENT_OP_RESUBMITTED'),
                    accepted.replace('head_after=12', 'head_after=13')):
        require(revoke_summary.search(refused) is None, 'revocation summary accepted a mismatch')
    # Each lifecycle summary names its own stop, and every downstream fact is required, so a run
    # that stops differently or skips the join, the cleanup, the slot or a port stays red.
    for case, stopped_as in LIFECYCLE_STOPS.items():
        line = (f'native_isolated_dht_lifecycle stop={stopped_as} inflight=true '
                'get_peers_hits=2 responder_hits=9 results_before_stop=0 joined=true '
                'join_ms=251 cleanup_cleared=true '
                'quota_held=7 quota_before=denied quota_after=true source_rebound=true '
                'mesh_rebound=true probe=1 probe_from=11.0.0.1 probe_errno=1\n')
        summary = SUMMARIES[case]
        require(summary.search(line) is not None, f'{case} summary shape')
        # A positive total hit count with no measured get_peers is not an in-flight lookup.
        require(summary.search(line.replace('get_peers_hits=2', 'get_peers_hits=0')) is None,
                f'{case} summary accepted a total-only hit count')
        for other, other_stop in LIFECYCLE_STOPS.items():
            if other != case:
                require(summary.search(line.replace(f'stop={stopped_as}',
                                                    f'stop={other_stop}')) is None,
                        f'{case} summary accepted another stop')
        for required in ('inflight=true', 'get_peers_hits=2', 'joined=true', 'join_ms=251',
                         'cleanup_cleared=true', 'quota_after=true', 'source_rebound=true',
                         'mesh_rebound=true', 'probe=1'):
            require(summary.search(line.replace(required, 'absent')) is None,
                    f'{case} summary accepted a run without {required}')
    # The namespace supervisor: a fake child object only, so no namespace, no signal and no socket
    # is involved. It may only ever signal the child it created, and only while that child is
    # unreaped and armed.
    module_spec = importlib.util.spec_from_file_location(
        'lifecycle', ROOT / 'scripts/harness/lifecycle.py')
    supervisor = importlib.util.module_from_spec(module_spec)
    module_spec.loader.exec_module(supervisor)

    class FakeChild:
        pid = 4242

        def __init__(self, returncode=None):
            self.returncode = returncode

    sent = []

    def send(pid, number):
        sent.append((pid, number))

    # The handler holds the wait: it records one flag and returns, so namespace init never leaves
    # the child it is waiting for just because the group was stopped.
    supervisor.TERM_SEEN = False
    require(supervisor.note_term(signal.SIGTERM, None) is None and supervisor.TERM_SEEN is True,
            'supervisor signal handler did not only record the flag')
    require(supervisor.signal_owner(FakeChild(), True, 'sigterm', send) is True
            and sent == [(4242, signal.SIGTERM)], 'armed supervisor did not signal its child')
    for armed, stop, returncode in ((False, 'sigterm', None), (True, 'cancel', None),
                                    (True, 'timeout', None), (True, 'none', None),
                                    (True, 'sigterm', 0)):
        sent.clear()
        require(supervisor.signal_owner(FakeChild(returncode), armed, stop, send) is False
                and not sent, 'supervisor signalled without an armed, live child')

    # A child that is already gone leaves the group unproven; the supervisor must record that
    # instead of guessing it, and it must never signal afterwards.
    def missing_child(_pid):
        raise ProcessLookupError(3, 'no such process')

    require(supervisor.group_membership(os.getpgid, os.getpid(), os.getpgid(0)) is True,
            'supervisor could not read its own group')
    require(supervisor.group_membership(missing_child, 4242, 1) is None,
            'instant exit was reported as a proven group')
    sent.clear()
    require(supervisor.signal_owner(FakeChild(0), True, 'sigterm', send) is False and not sent,
            'reaped child was signalled')

    class InitChild(FakeChild):
        pid = 1

    sent.clear()
    require(supervisor.signal_owner(InitChild(), True, 'sigterm', send) is False and not sent,
            'namespace init pid was signalled')
    # The payload's status comes from the supervisor, never from the leader's raw encoding.
    require(payload_exit({'child_exit': 0, 'leader_exit': -15}) == 0,
            'leader encoding replaced the payload exit')
    require(payload_exit({'child_exit': -15}) == -15, 'payload signal status was clamped')
    for missing in ({}, {'child_exit': None}, {'child_exit': '0'}):
        try:
            payload_exit(missing)
        except RuntimeError:
            pass
        else:
            raise AssertionError(f'payload exit accepted: {missing}')
    # The deadline may never be read as expected outside its own phase; the facts checker refuses
    # every claim the supervisor did not really produce.
    require(expected_timeout('dht-timeout', 'payload')
            and not expected_timeout('dht-timeout', 'build')
            and not expected_timeout('dht-timeout', 'guard')
            and not expected_timeout('dht-sigterm', 'payload')
            and not expected_timeout('dht-cancel', 'payload'), 'expected timeout dispatch')
    # The supervisor's kernel identity is part of every supervised fact file, so the B-10
    # expectations below carry one too; no capability is required to be zero here, because this is
    # the process that still holds the namespace's capabilities.
    supervised_identity = {'pid': 1, 'own_user': 7, 'own_net': 9, 'host_user': 3, 'host_net': 5,
                           'caps': {key: '0000000000000000' for key in supervisor.CAP_KEYS},
                           'no_new_privs': '1', 'only_lo': True}
    facts = {'supervisor': 'lifecycle', 'pid': 1, 'stop': 'timeout', 'armed': True,
             'term_seen': True, 'signal_sent': False, 'child_exit': 0,
             'identity': supervised_identity,
             'probes': {'11.0.0.1:6883': True, '11.0.0.1:47817': True}}
    check_lifecycle(facts, 'dht-timeout')
    check_lifecycle({**facts, 'stop': 'sigterm', 'term_seen': False, 'signal_sent': True},
                    'dht-sigterm')
    # Each negative names its own case, and every row but the stop-mode one must already agree with
    # that case's stop mode. Without that, an unrelated stop override could be the field that fails
    # first and the row would no longer test the message it claims.
    for broken, case, message in (
            ({**facts, 'pid': 2}, 'dht-timeout', 'namespace supervisor was not pid 1'),
            # A stop delivered before the fixture armed is only an arming failure: the case's own
            # stop mode stays valid, so this row reaches the armed check it is meant to test.
            ({**facts, 'armed': False, 'signal_sent': False}, 'dht-timeout',
             'actor never armed'),
            ({**facts, 'probes': {}}, 'dht-timeout', 'payload ports still bound after exit'),
            ({**facts, 'signal_sent': True}, 'dht-timeout', 'lifecycle signal delivery'),
            ({**facts, 'child_exit': -9}, 'dht-timeout',
             'payload child did not exit cleanly'),
            ({**facts, 'probes': {'11.0.0.1:6883': False, '11.0.0.1:47817': True}},
             'dht-timeout', 'payload ports still bound after exit'),
            ({**facts, 'term_seen': False}, 'dht-timeout',
             'timeout stop never reached the namespace'),
            ({**facts, 'stop': 'sigterm'}, 'dht-timeout', 'lifecycle stop mode')):
        if message != 'lifecycle stop mode':
            require(broken['stop'] == LIFECYCLE_STOPS[case],
                    f'{case} row for {message} also breaks the stop mode')
        try:
            check_lifecycle(broken, case)
        except RuntimeError as error:
            require(str(error) == message, f'lifecycle fact error changed: {message}')
        else:
            raise AssertionError(f'lifecycle fact accepted: {message}')
    # The flip case's own facts: four acknowledged steps with their read-backs, and nothing else.
    flip_steps = [{'step': number, 'argv': list(argv), 'returncode': 0,
                   'readback_returncode': [0, 0],
                   'link': '1: lo: <LOOPBACK> mtu 65536\n',
                   'addr': '1: lo    inet 11.0.0.1/32 scope global lo\n'}
                  for number, argv in enumerate(supervisor.FLIP_STEPS, start=1)]
    flip_facts = {**facts, 'stop': 'none', 'term_seen': False,
                  'probes': {'11.0.0.1:47817': True, '11.0.0.2:47819': True},
                  'flip': {'steps': flip_steps, 'completed': 4, 'protocol': 'complete',
                           'timed_out': False, 'eof': False}}
    check_lifecycle(flip_facts, 'peer-flip')
    for broken, case, message in (
            ({**flip_facts, 'flip': {**flip_facts['flip'], 'completed': 3}},
             'peer-flip', 'flip controller facts'),
            ({**flip_facts, 'flip': {**flip_facts['flip'], 'protocol': 'eof'}},
             'peer-flip', 'flip controller facts'),
            ({**flip_facts, 'flip': {**flip_facts['flip'], 'steps': flip_steps[:3]}},
             'peer-flip', 'flip controller facts'),
            ({**flip_facts, 'flip': {**flip_facts['flip'],
                                     'steps': [{**flip_steps[0], 'returncode': 1},
                                               *flip_steps[1:]]}},
             'peer-flip', 'flip controller facts'),
            ({**flip_facts, 'flip': {**flip_facts['flip'],
                                     'steps': [{**flip_steps[0], 'readback_returncode': [0, 1]},
                                               *flip_steps[1:]]}},
             'peer-flip', 'flip controller facts'),
            ({**facts, 'flip': {'completed': 4}}, 'dht-timeout',
             'flip facts on a case that never flips'),
            ({**flip_facts, 'stop': 'timeout'}, 'peer-flip', 'lifecycle stop mode')):
        try:
            check_lifecycle(broken, case)
        except RuntimeError as error:
            require(str(error) == message, f'flip fact error changed: {message}')
        else:
            raise AssertionError(f'flip fact accepted: {message}')
    # The controller, offline: one fixed table, four round trips inside one phase budget, and a
    # first red that stops without running any later step or acknowledging anything. Only injected
    # reader/ready/writer callables and a fixed clock are used; no `ip`, no socket, no namespace.
    require([list(argv) for argv in supervisor.FLIP_STEPS] == [
        ['ip', 'link', 'set', 'dev', 'lo', 'down'],
        ['ip', 'link', 'set', 'dev', 'lo', 'up'],
        ['ip', 'addr', 'del', '11.0.0.2/32', 'dev', 'lo'],
        ['ip', 'addr', 'add', '11.0.0.2/32', 'dev', 'lo']], 'flip command list')
    require(set(supervisor.SUPERVISED) == {CASES[case] for case in SUPERVISED_CASES}
            and all(supervisor.SUPERVISED[CASES[case]]
                    == (case, SUPERVISED_STOPS[case], CONTROLLERS.get(case, 'none'))
                    for case in SUPERVISED_CASES), 'supervised case table')
    for case, ports in PROBE_PORTS.items():
        require(tuple(ports) == supervisor.PROBES_BY_CASE[case],
                f'{case} probe list changed')
    require(set(supervisor.PROBES_BY_CASE) == SUPERVISED_CASES, 'supervised probe set')
    # Wrong selector/probes/stop/controller combinations must fail before identity or any action.
    with (patch.object(supervisor.os, 'getpid', return_value=1),
          patch.object(supervisor, 'identity',
                       side_effect=AssertionError('bad binding reached namespace identity'))):
        for case in SUPERVISED_CASES:
            controller = CONTROLLERS.get(case, 'none')
            stop = SUPERVISED_STOPS[case]
            other_probe = ('upnp-rx-budget' if case == 'upnp-default-rx-budget'
                           else 'upnp-default-rx-budget')
            other_controller = 'rx' if controller == 'rx-default' else 'rx-default'
            for selector, probes, stopped_as, driven_by in (
                    (CASES[case], other_probe, stop, controller),
                    (CASES[case], case, 'timeout' if stop == 'none' else 'none', controller),
                    (CASES[case], case, stop, other_controller),
                    (CASES['upnp'], case, stop, controller)):
                try:
                    supervisor.supervise(selector, stopped_as, 0, 0, '.tmp/not-written', 1,
                                         probes, driven_by)
                except RuntimeError as error:
                    require(str(error) == 'supervised case combination',
                            'supervisor binding refusal changed')
                else:
                    raise AssertionError('supervisor accepted a mismatched case binding')
    # Exercise the real parser without launching anything. No source/port option is introduced;
    # each RX flag dispatches only its own controller, and all three flags are mutually exclusive.
    with patch.object(supervisor.os, 'umask'):
        for case, flag in (('upnp-rx-budget', '--rx'),
                           ('upnp-default-rx-budget', '--rx-default')):
            argv = ['lifecycle.py', '--case', CASES[case], '--probes', case, '--stop', 'none',
                    '--executable', '7', '--size', '4096', '--post', '8',
                    '--facts', '.tmp/not-written']
            for protocol in ('complete', 'head', 'command', 'timeout', 'eof', 'incomplete'):
                with (patch.object(sys, 'argv', [*argv, flag]),
                      patch.object(supervisor, 'supervise', return_value={
                          'child_exit': 0, 'rx': {'protocol': protocol}}) as dispatch):
                    require(supervisor.main() == (0 if protocol == 'complete' else 1),
                            'rx CLI accepted an incomplete controller')
                    dispatch.assert_called_once_with(CASES[case], 'none', 7, 8,
                                                     '.tmp/not-written', 4096, case,
                                                     CONTROLLERS[case])
            with (patch.object(sys, 'argv', [*argv, flag]),
                  patch.object(supervisor, 'supervise', return_value={
                      'child_exit': 1, 'rx': {'protocol': 'complete'}})):
                require(supervisor.main() == 1, 'rx CLI accepted a failed payload')
        for flags in (('--flip', '--rx'), ('--flip', '--rx-default'),
                      ('--rx', '--rx-default')):
            with (patch.object(sys, 'argv', [*argv, *flags]),
                  patch.object(supervisor, 'supervise') as dispatch,
                  patch.object(argparse.ArgumentParser, 'error',
                               side_effect=RuntimeError('mutually exclusive controller'))):
                try:
                    supervisor.main()
                except RuntimeError as error:
                    require(str(error) == 'mutually exclusive controller',
                            'controller flag refusal changed')
                else:
                    raise AssertionError('supervisor accepted multiple controller flags')
                dispatch.assert_not_called()

    class FakeRun:
        def __init__(self, returncode, stdout=b'1: lo: <LOOPBACK,UP> mtu 65536\n'):
            self.returncode = returncode
            self.stdout = stdout
            self.stderr = b''

    def flip_offline(requests, fail=(), expire=()):
        """One controller run with no namespace: the ack bytes and recorded argv are the evidence."""
        pending = list(requests)
        calls = []
        acks = []

        def read(_fd, _size):
            return pending.pop(0) if pending else b''

        def ready(_read, _write, _error, _timeout):
            return (True, [], []) if pending else ([], [], [])

        def run(argv, capture_output=True, timeout=None):
            require(capture_output and isinstance(timeout, float), 'flip runner lost its bounds')
            calls.append(list(argv))
            if argv in [list(step) for step in expire]:
                raise subprocess.TimeoutExpired(list(argv), timeout)
            return FakeRun(1 if argv in [list(step) for step in fail] else 0)

        def write(_fd, data):
            acks.append(data)

        record = {}
        supervisor.flip(0, 1, record, read=read, ready=ready, run=run, write=write,
                        clock=lambda: 0.0)
        return record['flip'], calls, acks

    state, calls, acks = flip_offline([b'1\n', b'2\n', b'3\n', b'4\n'])
    require(state['completed'] == 4 and state['protocol'] == 'complete'
            and acks == [b'1 0\n', b'2 0\n', b'3 0\n', b'4 0\n'],
            'flip complete round trips')
    require(calls == [list(supervisor.FLIP_STEPS[0]), list(supervisor.FLIP_LINK),
                      list(supervisor.FLIP_ADDR), list(supervisor.FLIP_STEPS[1]),
                      list(supervisor.FLIP_LINK), list(supervisor.FLIP_ADDR),
                      list(supervisor.FLIP_STEPS[2]), list(supervisor.FLIP_LINK),
                      list(supervisor.FLIP_ADDR), list(supervisor.FLIP_STEPS[3]),
                      list(supervisor.FLIP_LINK), list(supervisor.FLIP_ADDR)],
            'flip command order')
    # A failed action runs no read-back at all and writes no acknowledgement.
    state, calls, acks = flip_offline([b'1\n', b'2\n', b'3\n', b'4\n'],
                                      fail=[supervisor.FLIP_STEPS[1]])
    require(state['protocol'] == 'command' and state['completed'] == 1
            and acks == [b'1 0\n']
            and calls[3:] == [list(supervisor.FLIP_STEPS[1])]
            and list(supervisor.FLIP_STEPS[2]) not in calls
            and list(supervisor.FLIP_STEPS[3]) not in calls,
            'flip queried after a failed action')
    # A failed link read-back runs no address query and acknowledges nothing.
    state, calls, acks = flip_offline([b'1\n', b'2\n'], fail=[supervisor.FLIP_LINK])
    require(state['protocol'] == 'command' and not acks and state['completed'] == 0
            and list(supervisor.FLIP_ADDR) not in calls,
            'flip addressed after a failed link query')
    # A failed address read-back is never acknowledged.
    state, calls, acks = flip_offline([b'1\n', b'2\n'], fail=[supervisor.FLIP_ADDR])
    require(state['protocol'] == 'command' and not acks
            and list(supervisor.FLIP_STEPS[1]) not in calls,
            'flip acknowledged a failed address query')
    # A half line with nothing more to read ends on the phase deadline, never on a blocking read.
    state, calls, acks = flip_offline([b'1'])
    require(state['protocol'] == 'timeout' and state['timed_out'] is True
            and not calls and not acks, 'flip half line did not end on its phase deadline')
    # An expiring command stops the sequence where it is.
    state, calls, acks = flip_offline([b'1\n', b'2\n'], expire=[supervisor.FLIP_STEPS[0]])
    require(state['protocol'] == 'timeout' and state['timed_out'] is True and not acks
            and list(supervisor.FLIP_STEPS[1]) not in calls,
            'flip ran past an expired command')
    state, calls, acks = flip_offline([b'1\n', b''])
    require(state['protocol'] == 'eof' and state['eof'] is True and state['completed'] == 1
            and list(supervisor.FLIP_STEPS[1]) not in calls, 'flip ran past an EOF')
    state, calls, acks = flip_offline([])
    require(state['protocol'] == 'timeout' and state['timed_out'] is True
            and not calls and not acks, 'flip timeout ran a step')
    state, calls, acks = flip_offline([b'2\n'])
    require(state['protocol'] == 'protocol' and not calls and not acks,
            'flip accepted a wrong step number')
    # The rx budget case, offline: its exact dispatch, grant and source extras, its arm-line
    # grammar, its controller and the strict post-run ruleset. Nothing here runs `nft`, opens a
    # socket or enters a namespace.
    require(CASES['upnp-rx-budget'] == ('connectivity::join_tests::native_mapping_tests::'
                                        'owned_native_upnp_rx_budget'), 'rx budget exact case')
    require(CASES['pmp'] == ('connectivity::join_tests::native_mapping_tests::'
                             'owned_native_pmp_mapping_lifecycle')
            and CASES['pcp'] == ('connectivity::join_tests::native_mapping_tests::'
                                 'owned_native_pcp_mapping_lifecycle')
            and CASES['upnp'] == ('connectivity::join_tests::native_mapping_tests::'
                                  'owned_native_upnp_mapping_lifecycle'),
            'original mapping selectors changed')
    require('upnp-rx-budget' in SUPERVISED_CASES and 'upnp-rx-budget' not in ISOLATED
            and 'upnp-rx-budget' not in CHAIN_CASES and 'upnp-rx-budget' not in PEER_CASES
            and 'upnp-rx-budget' not in LIFECYCLE and 'upnp-rx-budget' not in RESTART_CASES,
            'rx budget dispatch')
    require(SUPERVISED_STOPS['upnp-rx-budget'] == 'none'
            and CONTROLLERS['upnp-rx-budget'] == 'rx' and CONTROLLERS['peer-flip'] == 'flip',
            'rx budget stop and controller')
    # The grant is bit-for-bit the Upnp shape: one protocol, the one HTTP port, no isolated DHT and
    # no dynamic-peer role. A copied pmp/pcp grant or a widened one is not this case.
    require(mapping_grant('upnp-rx-budget') == {
        'gateway': '11.0.0.3', 'mesh': '11.0.0.1:47817', 'protocols': ['upnp'],
        'upnp_http_ports': [49_152]}, 'rx budget grant')
    require(mapping_grant('upnp-rx-budget') == mapping_grant('upnp')
            and mapping_grant('pmp') == {'gateway': '11.0.0.3', 'mesh': '11.0.0.1:47817',
                                         'protocols': ['nat-pmp'], 'upnp_http_ports': []}
            and mapping_grant('pcp') == {'gateway': '11.0.0.3', 'mesh': '11.0.0.1:47817',
                                         'protocols': ['pcp'], 'upnp_http_ports': []},
            'original mapping grants changed')
    # The prototype before the payload is the old Upnp ruleset, unchanged; the forward chain stays
    # empty in both.
    require(expected_rules('upnp-rx-budget') == expected_rules('upnp')
            and expected_rules('upnp-rx-budget')['forward'] == [],
            'rx budget pre-run ruleset')
    # Its source extras are case-specific, every one is a real file, and the supervisor file is
    # required for every supervised case, so no old mapping case's required set is widened.
    require(set(CASE_SOURCES) - {'chain-ticket-data', 'upnp-default-rx-budget'}
            == {'peer-perf', 'peer-flip', 'upnp-rx-budget', 'chain-ticket'}
            and 'crates/bee-node/src/connectivity/native_mapping_tests.rs'
            not in CASE_SOURCES['upnp-rx-budget']
            and all((ROOT / path).is_file() for path in CASE_SOURCES['upnp-rx-budget']),
            'rx budget source extras')
    # The summary line: one port, the one 32768-byte attack, the exact refusal code, and the facts
    # that separate a retired datagram from a revoked shared permit.
    rx_summary = SUMMARIES['upnp-rx-budget']
    accepted = ('native_upnp_rx port=47819 armed=true attack_bytes=32768 sent=1 refused=true '
                'code=NATIVE_RATE_LIMIT http=1 permit_after_attack=valid retired=true '
                'connection_limit=true revoked=true\n')
    require(rx_summary.search(accepted) is not None, 'rx budget summary shape')
    for refused in (accepted.replace('port=47819', 'port=047819'),
                    accepted.replace('port=47819', 'port=0'),
                    accepted.replace('attack_bytes=32768', 'attack_bytes=16384'),
                    accepted.replace('sent=1', 'sent=2'),
                    accepted.replace('refused=true', 'refused=false'),
                    accepted.replace('code=NATIVE_RATE_LIMIT', 'code=NATIVE_ENDPOINT_DENIED'),
                    accepted.replace('http=1', 'http=0'),
                    accepted.replace('permit_after_attack=valid', 'permit_after_attack=invalid'),
                    accepted.replace('retired=true', 'retired=false'),
                    accepted.replace('connection_limit=true', 'connection_limit=false'),
                    accepted.replace('revoked=true', 'revoked=false')):
        require(rx_summary.search(refused) is None,
                'rx budget summary accepted a mismatch')
    # The default-profile case adds no role or endpoint to the old Upnp grant and no sources to
    # an older manifest. Only its selector, controller, fixed source and measured summary differ.
    default_case = 'upnp-default-rx-budget'
    require(CASES[default_case] == ('connectivity::join_tests::native_mapping_tests::'
                                   'owned_native_upnp_default_rx_budget')
            and default_case in SUPERVISED_CASES
            and default_case not in ISOLATED | CHAIN_CASES | PEER_CASES | LIFECYCLE | RESTART_CASES
            and SUPERVISED_STOPS[default_case] == 'none'
            and CONTROLLERS[default_case] == 'rx-default'
            and RX_SOURCES == {'upnp-rx-budget': 2, default_case: 3}
            and PROBE_PORTS[default_case] == ('11.0.0.3:1900', '11.0.0.1:47817')
            and PROBE_PORTS['upnp-rx-budget'] == ('11.0.0.2:1900', '11.0.0.1:47817'),
            'default rx exact dispatch and source isolation')
    require(peer_role_allowed(default_case, False) and not peer_role_allowed(default_case, True)
            and mapping_grant(default_case) == mapping_grant('upnp')
            and expected_rules(default_case) == expected_rules('upnp')
            and CASE_SOURCES[default_case] == CASE_SOURCES['upnp-rx-budget']
            and run_root(default_case) == run_root('upnp'),
            'default rx unchanged roles, grant, sources and base rules')
    default_summary = SUMMARIES[default_case]
    require(default_summary.search(accepted) is None,
            'narrow rx summary became default profile evidence')
    default_line = ('native_upnp_default_rx port=47819 armed=true profile=fixture-default '
                    'max_connections=8 bytes_per_second=1048576 control_per_second=32 '
                    'source=11.0.0.3:1900 packet_bytes=65507 large_received=17 '
                    'large_accepted_bytes=1048112 budget_rejected=1 burst_us=1000 '
                    'code=NATIVE_RATE_LIMIT scope_retired=true permit_alive=true sibling_http=1 '
                    'connection_limit=true connection_recovered=true revoked=true '
                    'resources_rebound=true\n')
    require(rx_summary.search(default_line) is None, 'default rx summary matched narrow case')
    for received, burst in ((2, 0), (17, 1000), (24, 399_999)):
        line = default_line.replace('large_received=17', f'large_received={received}').replace(
            'large_accepted_bytes=1048112', f'large_accepted_bytes={(received - 1) * 65_507}'
        ).replace('burst_us=1000', f'burst_us={burst}')
        require(check_rx_evidence(default_case, default_summary.search(line), 47_819,
                                  {'output': 0, 'input': 0}) == received,
                'default rx summary and numeric bounds')
    for old, new in (('port=47819', 'port=047819'), ('port=47819', 'port=0'),
                     ('armed=true', 'armed=false'), ('profile=fixture-default', 'profile=narrow'),
                     ('max_connections=8', 'max_connections=64'),
                     ('bytes_per_second=1048576', 'bytes_per_second=16384'),
                     ('control_per_second=32', 'control_per_second=31'),
                     ('source=11.0.0.3:1900', 'source=11.0.0.2:1900'),
                     ('source=11.0.0.3:1900', 'source=11.0.0.3:1901'),
                     ('packet_bytes=65507', 'packet_bytes=32768'),
                     ('budget_rejected=1', 'budget_rejected=0'),
                     ('code=NATIVE_RATE_LIMIT', 'code=NATIVE_ENDPOINT_DENIED'),
                     ('scope_retired=true', 'scope_retired=false'),
                     ('permit_alive=true', 'permit_alive=false'), ('sibling_http=1', 'sibling_http=0'),
                     ('connection_limit=true', 'connection_limit=false'),
                     ('connection_recovered=true', 'connection_recovered=false'),
                     ('revoked=true', 'revoked=false'),
                     ('resources_rebound=true', 'resources_rebound=false'),
                     ('resources_rebound=true', 'resources_rebound=true-extra')):
        require(default_summary.search(default_line.replace(old, new)) is None,
                f'default rx summary accepted {new}')
    # Each row names the exact refusal, so a row that fails for another reason is not a pass.
    for line, port, delta, message in (
            (default_line.replace('large_received=17', 'large_received=0'), 47_819,
             {'output': 0, 'input': 0}, 'rx summary port disagreement'),
            (default_line.replace('large_received=17', 'large_received=1').replace(
                'large_accepted_bytes=1048112', 'large_accepted_bytes=0'), 47_819,
             {'output': 0, 'input': 0}, 'default rx byte accounting'),
            (default_line.replace('large_received=17', 'large_received=25').replace(
                'large_accepted_bytes=1048112', f'large_accepted_bytes={24 * 65_507}'), 47_819,
             {'output': 0, 'input': 0}, 'default rx byte accounting'),
            (default_line.replace('large_accepted_bytes=1048112', 'large_accepted_bytes=1048113'),
             47_819, {'output': 0, 'input': 0}, 'default rx byte accounting'),
            (default_line.replace('large_accepted_bytes=1048112', 'large_accepted_bytes=0'),
             47_819, {'output': 0, 'input': 0}, 'default rx byte accounting'),
            (default_line.replace('burst_us=1000', 'burst_us=400000'), 47_819,
             {'output': 0, 'input': 0}, 'default rx burst deadline'),
            (default_line, 47_820, {'output': 0, 'input': 0}, 'rx summary port disagreement'),
            (default_line, 47_819, {'output': 0, 'input': 1},
             'default rx inbound drop delta'),
            (default_line, 47_819, {'output': -1, 'input': 0},
             'default rx inbound drop delta'),
            (default_line, 47_819, {'output': 0, 'input': -1},
             'default rx inbound drop delta'),
            (default_line, 47_819, {}, 'default rx inbound drop delta')):
        try:
            check_rx_evidence(default_case, default_summary.search(line), port, delta)
        except RuntimeError as error:
            require(str(error) == message,
                    f'default rx refusal changed for {message}: {error}')
        else:
            raise AssertionError('default rx accepted bad byte/timing/port/drop evidence')
    # The arm line is the only port input: strict decimal, no leading zero, the whole range, and
    # never the mesh port. Everything else is refused, and a refusal runs no command and writes no
    # acknowledgement.
    for line, port in ((b'armed 47819\n', 47_819), (b'armed 1\n', 1),
                       (b'armed 65535\n', 65_535), (b'armed 49152\n', 49_152)):
        require(supervisor.parse_armed(line) == port, f'arm line rejected: {line!r}')
    for line in (b'armed\n', b'armed \n', b'armed 0\n', b'armed 047819\n', b'armed 65536\n',
                 b'armed 47817\n', b'armed 47819', b'armed  47819\n', b'armed +47819\n',
                 b'armed 47819\r\n', b'ARMED 47819\n', b'armed 4.7819\n', b'',
                 b'armed 47819\n0\n'):
        require(supervisor.parse_armed(line) is None, f'arm line accepted: {line!r}')

    def arm_read(chunks, ready=True):
        pending = list(chunks)

        def read(_fd, _size):
            return pending.pop(0) if pending else b''

        def readable(_read, _write, _error, _timeout):
            return (True, [], []) if ready else ([], [], [])

        return supervisor.armed_port_line(0, 15.0, read=read, ready=readable,
                                          clock=lambda: 0.0)

    require(arm_read([b'armed 47819\n']) == b'armed 47819\n', 'arm reader lost a whole line')
    require(arm_read([b'armed ', b'47819\n']) == b'armed 47819\n', 'arm reader split a line')
    require(arm_read([b'armed 478']) is None, 'arm reader accepted a partial line')
    require(arm_read([b'armed 478', b'']) is None, 'arm reader accepted EOF')
    require(arm_read([b'armed 478'], ready=False) is None, 'arm reader blocked past its window')
    require(arm_read([b'x' * 64]) is None, 'arm reader buffered an oversized line')
    arm_ticks = iter((0.0, 0.0, 3.0))
    arm_waits = []
    arm_reads = []

    def partial_ready(readers, _write, _error, timeout):
        arm_waits.append(timeout)
        return (readers, [], []) if len(arm_waits) == 1 else ([], [], [])

    def partial_read(_fd, _size):
        arm_reads.append(True)
        return b'armed 478'

    require(supervisor.armed_port_line(0, 15.0, read=partial_read, ready=partial_ready,
                                       clock=lambda: next(arm_ticks)) is None
            and arm_waits == [15.0, 12.0] and len(arm_reads) == 1,
            'arm reader did not bound a still-open partial line by remaining time')

    # The rx controller, offline: exactly two inserts and two read-backs inside one phase, an
    # acknowledgement only after both chains proved the head tuple, and no later action after a
    # first red. Only injected callables and a fixed clock are used; no `nft`, no namespace.
    def rx_chain_dump(chain, port, head=True, source=2):
        rules = []
        if head:
            rules.append(rx_rule(port, source).replace(
                'counter accept', 'counter packets 1 bytes 32796 accept'))
        rules += expected_rules('upnp')[chain]
        body = ''.join(f'\t\t{rule}\n' for rule in rules)
        return (f'table inet meshfixture {{\n\tchain {chain} {{\n'
                f'\t\ttype filter hook {chain} priority filter; policy drop;\n'
                f'{body}\t}}\n}}\n').encode()

    def rx_offline(head=True, fail=(), expire=(), finish_late=False, source=2,
                   readback_source=None, readback_port=47_819, ack_eof=False):
        calls = []
        acks = []
        now = [0.0]

        def run(argv, capture_output=True, timeout=None):
            require(capture_output and isinstance(timeout, float) and timeout > 0,
                    'rx runner lost its bounds')
            calls.append(list(argv))
            if argv in [list(step) for step in expire]:
                raise subprocess.TimeoutExpired(list(argv), timeout)
            if argv in [list(step) for step in fail]:
                return FakeRun(1)
            if argv[:4] == ['nft', 'list', 'chain', 'inet']:
                if finish_late and argv == rx_readback_argv('input'):
                    now[0] = supervisor.RX_PHASE_TIMEOUT
                return FakeRun(0, stdout=rx_chain_dump(
                    argv[-1], readback_port, head=head,
                    source=source if readback_source is None else readback_source))
            return FakeRun(0)

        def write(_fd, data):
            if ack_eof:
                raise BrokenPipeError('offline closed acknowledgement reader')
            acks.append(data)

        state = {'port': 47_819, 'commands': [], 'protocol': 'incomplete',
                 'timed_out': False, 'eof': False, 'ack': None}
        try:
            supervisor.rx(0, state, run=run, write=write, clock=lambda: now[0], source=source)
        except BrokenPipeError:
            require(ack_eof, 'unexpected rx acknowledgement EOF')
        return state, calls, acks

    for source in (2, 3):
        state, calls, acks = rx_offline(source=source)
        require(state['protocol'] == 'complete' and state['ack'] == '1 0\n'
                and acks == [b'1 0\n'], 'rx controller acknowledgement')
        require(calls == [rx_insert_argv('output', 47_819, source), rx_readback_argv('output'),
                          rx_insert_argv('input', 47_819, source), rx_readback_argv('input')],
                'rx controller command order')
        for chain in RX_CHAINS:
            require(list(supervisor.rx_insert(chain, 47_819, source))
                    == rx_insert_argv(chain, 47_819, source)
                    and list(supervisor.rx_readback(chain)) == rx_readback_argv(chain),
                    f'rx command builders drifted for {chain}')
        require(supervisor.rx_rule(47_819, source) == rx_rule(47_819, source),
                'rx rule builders drifted')
        # Failed inserts/read-backs, a wrong source/port, a moved head and a deadline never ack.
        insert = rx_insert_argv('output', 47_819, source)
        other = rx_insert_argv('input', 47_819, source)
        state, calls, acks = rx_offline(source=source, fail=(insert,))
        require(state['protocol'] == 'command' and not acks and len(state['commands']) == 1
                and rx_readback_argv('output') not in calls and other not in calls,
                'rx continued after a failed insert')
        state, calls, acks = rx_offline(source=source, fail=(rx_readback_argv('output'),))
        require(state['protocol'] == 'command' and not acks and other not in calls,
                'rx continued after a failed read-back')
        for mismatch in ({'head': False}, {'readback_source': 5 - source},
                         {'readback_port': 47_820}):
            state, calls, acks = rx_offline(source=source, **mismatch)
            require(state['protocol'] == 'head' and not acks and other not in calls,
                    'rx accepted a moved, wrong-source or wrong-port head')
        state, calls, acks = rx_offline(source=source, expire=(other,))
        require(state['protocol'] == 'timeout' and state['timed_out'] is True and not acks
                and rx_readback_argv('input') not in calls,
                'rx ran past an expired phase')
        state, calls, acks = rx_offline(source=source, finish_late=True)
        require(state['protocol'] == 'timeout' and state['timed_out'] is True and not acks
                and len(calls) == 4,
                'rx acknowledged after its last read-back crossed the deadline')
        state, calls, acks = rx_offline(source=source, ack_eof=True)
        require(state['protocol'] != 'complete' and state['ack'] is None and not acks
                and len(calls) == 4, 'rx accepted an acknowledgement EOF')
        text = rx_chain_dump('output', 47_819, source=source).decode()
        require(supervisor.rx_head_ok(text, 47_819, source)
                and rx_head_ok(text, 47_819, source)
                and not supervisor.rx_head_ok(text, 47_819, 5 - source)
                and not rx_head_ok(text, 47_819, 5 - source), 'rx head source isolation')
    for source in (0, 1, 4, '3', True, None, '11.0.0.3'):
        for build in (lambda: rx_rule(47_819, source),
                      lambda: rx_insert_argv('output', 47_819, source),
                      lambda: supervisor.rx_rule(47_819, source),
                      lambda: supervisor.rx_insert('output', 47_819, source),
                      lambda: rx_offline(source=source)):
            try:
                build()
            except RuntimeError as error:
                require(str(error) == 'rx source', 'rx source refusal changed')
            else:
                raise AssertionError('rx accepted an undeclared source')
    # Literal shape from the first real kernel read-back: nft groups the two UDP predicates.
    observed_head = ('table inet meshfixture {\n\tchain output {\n'
                     '\t\ttype filter hook output priority filter; policy drop;\n'
                     '\t\tip saddr 11.0.0.2 udp sport 1900 udp dport 39478 '
                     'ip daddr 11.0.0.1 counter packets 0 bytes 0 accept\n'
                     '\t\tcounter packets 2 bytes 80 drop\n\t}\n}\n')
    require(supervisor.rx_head_ok(observed_head, 39_478)
            and rx_head_ok(observed_head, 39_478),
            'rx rejected the observed nft predicate order')

    # Both RX facts families use the same checker; each keeps its own source and release probes.
    for case, source in RX_SOURCES.items():
        rx_steps = [{'chain': chain, 'argv': rx_insert_argv(chain, 47_819, source), 'returncode': 0,
                     'stdout': '', 'stderr': '',
                     'readback_argv': rx_readback_argv(chain), 'readback_returncode': 0,
                     'readback': rx_chain_dump(chain, 47_819, source=source).decode(), 'head': True}
                    for chain in RX_CHAINS]
        probes = {address: True for address in (*PROBE_PORTS[case], '11.0.0.1:47819')}
        rx_facts = {**facts, 'stop': 'none', 'term_seen': False, 'armed': True, 'signal_sent': False,
                    'child_exit': 0, 'probes': probes,
                    'rx': {'port': 47_819, 'commands': rx_steps, 'protocol': 'complete',
                           'timed_out': False, 'eof': False, 'ack': '1 0\n'}}
        check_lifecycle(rx_facts, case)
        for broken, message in (
                ({**rx_facts, 'armed': False}, 'actor never armed'),
                ({**rx_facts, 'child_exit': 1}, 'payload child did not exit cleanly'),
                ({**rx_facts, 'rx': {**rx_facts['rx'], 'protocol': 'eof', 'eof': True}},
                 'rx controller facts'),
                ({**rx_facts, 'rx': {**rx_facts['rx'], 'timed_out': True}},
                 'rx controller facts'),
                ({**rx_facts, 'rx': {**rx_facts['rx'], 'ack': None}}, 'rx controller facts'),
                ({**rx_facts, 'rx': {**rx_facts['rx'], 'port': 47_817}}, 'rx controller facts'),
                ({**rx_facts, 'rx': {**rx_facts['rx'], 'port': 47_820}}, 'rx controller commands'),
                ({**rx_facts, 'rx': {**rx_facts['rx'], 'commands': rx_steps[:1]}},
                 'rx controller commands'),
                ({**rx_facts, 'rx': {**rx_facts['rx'], 'commands': [
                    {**rx_steps[0], 'returncode': 1}, rx_steps[1]]}}, 'rx controller commands'),
                ({**rx_facts, 'rx': {**rx_facts['rx'], 'commands': [
                    rx_steps[0], {**rx_steps[1], 'readback_returncode': 1}]}},
                 'rx controller commands'),
                ({**rx_facts, 'rx': {**rx_facts['rx'], 'commands': [
                    rx_steps[0], {**rx_steps[1], 'head': False}]}}, 'rx controller commands'),
                ({**rx_facts, 'rx': {**rx_facts['rx'], 'commands': [
                    {**rx_steps[0], 'argv': rx_insert_argv('input', 47_819, source)}, rx_steps[1]]}},
                 'rx controller commands'),
                ({**rx_facts, 'rx': {**rx_facts['rx'], 'commands': [
                    {**rx_steps[0], 'argv': rx_insert_argv('output', 47_819, 5 - source)},
                    rx_steps[1]]}}, 'rx controller commands'),
                ({**rx_facts, 'probes': {address: True for address in PROBE_PORTS[case]}},
                 'payload ports still bound after exit'),
                ({**rx_facts, 'probes': {**probes, '11.0.0.1:47819': False}},
                 'payload ports still bound after exit'),
                ({**rx_facts, 'probes': {f'11.0.0.{5 - source}:1900': True,
                                       '11.0.0.1:47817': True, '11.0.0.1:47819': True}},
                 'payload ports still bound after exit')):
            try:
                check_lifecycle(broken, case)
            except RuntimeError as error:
                require(str(error) == message, f'rx fact error changed: {message}')
            else:
                raise AssertionError(f'rx fact accepted: {message}')
        if case == default_case:
            for readback in (rx_chain_dump('output', 47_819, source=2).decode(),
                             rx_chain_dump('output', 47_820, source=3).decode(),
                             rx_chain_dump('output', 47_819, head=False).decode(), ''):
                broken = {**rx_facts, 'rx': {**rx_facts['rx'], 'commands': [
                    {**rx_steps[0], 'readback': readback}, rx_steps[1]]}}
                try:
                    check_lifecycle(broken, case)
                except RuntimeError as error:
                    require(str(error) == 'rx controller commands',
                            'default rx read-back error changed')
                else:
                    raise AssertionError('default rx trusted a head flag without its exact tuple')
    try:
        check_lifecycle({**facts, 'rx': rx_facts['rx']}, 'dht-timeout')
    except RuntimeError as error:
        require(str(error) == 'rx facts on a case that never runs the controller',
                'rx context refusal changed')
    else:
        raise AssertionError('a non-rx case accepted rx facts')

    # The post-run ruleset: strictly the original prototype plus one exact head rule per filter
    # chain, with its own accept counter. Appended, missing, widened, wrong-port, extra, zero-packet
    # and too-small counters are all reds, the old Upnp case refuses the attack rule outright, and a
    # default drop that consumed the datagram cannot stand in for an accepted one.
    with tempfile.TemporaryDirectory() as own:
        base = Path(own)
        written = []

        def post_text(head_chains=('output', 'input'), where='head', port=47_819, packets=1,
                      attack_bytes=32_796, extra=None, wildcard=False, drop_packets=0,
                      drop_chain='output', source=2, source_port=1900):
            rule = (f'ip saddr 11.0.0.{source} udp sport {source_port} udp dport {port} ip daddr '
                    f'{"11.0.0.1-11.0.0.3" if wildcard else "11.0.0.1"} '
                    f'counter packets {packets} bytes {attack_bytes} accept')
            text = 'table inet meshfixture {\n'
            for chain in ('output', 'input', 'forward'):
                rules = list(expected_rules('upnp')[chain])
                if chain in head_chains:
                    if where == 'head':
                        rules.insert(0, rule)
                    else:
                        rules.append(rule)
                if chain == drop_chain and drop_packets:
                    rules[-1] = f'counter packets {drop_packets} bytes 32796 drop'
                if extra is not None and chain == 'output':
                    rules.insert(1, extra)
                text += f'\tchain {chain} {{\n'
                text += f'\t\ttype filter hook {chain} priority filter; policy drop;\n'
                text += ''.join(f'\t\t{line}\n' for line in rules)
                text += '\t}\n'
            return (text + '}\n').encode()

        def ruleset(text, case='upnp-rx-budget', head=rx_rule(47_819), rx_packets=1):
            path = base / f'post-{len(written)}.ruleset'
            written.append(path)
            path.write_bytes(text)
            check_ruleset(path, case, head, rx_packets)
            return path

        # The strict positive: exactly the prototype plus the one rule at each head, one packet of
        # the attack size on each counter.
        ruleset(post_text())
        # One rule appended behind the default drop would never see the datagram.
        for text in (post_text(where='append'),
                     # The wrong port is not this run's rule.
                     post_text(port=47_820),
                     # A wildcard destination is not the exact tuple.
                     post_text(wildcard=True),
                     # Any additional rule is a widened ruleset.
                     post_text(extra='ip saddr 11.0.0.1 ip daddr 11.0.0.1 udp dport 1 '
                                     'counter accept'),
                     # Both chains need the rule.
                     post_text(head_chains=('output',)),
                     # A missing head rule, even with a drop counter that moved, is a red: the
                     # default drop must never be read as the budget rejection.
                     post_text(head_chains=(), drop_packets=1)):
            try:
                ruleset(text)
            except RuntimeError as error:
                require(str(error) in ('nftables output rules', 'nftables input rules'),
                        f'rx post-ruleset error changed: {error}')
            else:
                raise AssertionError('rx post ruleset accepted a widened or moved rule')
        # A head rule that is present but never matched is not evidence the datagram was accepted.
        for text in (post_text(packets=0), post_text(attack_bytes=32_767)):
            try:
                ruleset(text)
            except RuntimeError as error:
                require(str(error) == 'rx accept counter', 'rx counter error changed')
            else:
                raise AssertionError('rx post ruleset accepted a counter that proves nothing')
        # The original Upnp case keeps exactly its old ruleset and refuses the attack rule.
        attack_path = base / 'upnp-attack.ruleset'
        attack_path.write_bytes(post_text())
        try:
            check_ruleset(attack_path, 'upnp')
        except RuntimeError as error:
            require(str(error) == 'nftables output rules', 'upnp attack rule error changed')
        else:
            raise AssertionError('the old Upnp case accepted the attack rule')
        # Reuse the same ruleset builder for default-profile counts: every packet, including the
        # rejected one, must have crossed both exact gateway-source heads, never the base rule.
        default_head = rx_rule(47_819, 3)
        for received in (2, 17, 24):
            ruleset(post_text(source=3, packets=received, attack_bytes=received * 65_535),
                    default_case, default_head, received)
        for change, message in (
                ({'source': 2}, 'nftables output rules'),
                ({'source': 4}, 'nftables output rules'),
                ({'source_port': 1901}, 'nftables output rules'),
                ({'port': 47_820}, 'nftables output rules'),
                ({'wildcard': True}, 'nftables output rules'),
                ({'where': 'append'}, 'nftables output rules'),
                ({'head_chains': ('output',)}, 'nftables input rules'),
                ({'head_chains': (), 'drop_packets': 1}, 'nftables output rules'),
                ({'extra': rx_rule(47_819, 2)}, 'nftables output rules'),
                ({'packets': 0}, 'rx accept counter'),
                ({'packets': 16}, 'rx accept counter'),
                ({'packets': 18}, 'rx accept counter'),
                ({'attack_bytes': 17 * 65_507 - 1}, 'rx accept counter')):
            settings = {'source': 3, 'packets': 17, 'attack_bytes': 17 * 65_535, **change}
            try:
                ruleset(post_text(**settings), default_case, default_head, 17)
            except RuntimeError as error:
                require(str(error) == message, f'default rx ruleset refusal changed: {error}')
            else:
                raise AssertionError('default rx accepted a wrong tuple or packet counter')
        for case in CASES.keys() - RX_SOURCES.keys():
            try:
                ruleset(post_text(source=3), case, default_head)
            except RuntimeError as error:
                require(str(error) == 'rx head outside controlled case',
                        'rx rule context refusal changed')
            else:
                raise AssertionError('a non-rx case accepted a head rule')
        for case, head in (('upnp-rx-budget', default_head),
                           (default_case, rx_rule(47_819)),
                           *((default_case, rx_rule(port, 3))
                             for port in (0, 47_817, 65_536, '047819'))):
            try:
                ruleset(post_text(source=3), case, head)
            except RuntimeError as error:
                require(str(error) == 'rx head tuple', 'rx fixed tuple refusal changed')
            else:
                raise AssertionError('rx accepted another source or invalid control port')
        baseline = ruleset(post_text(head_chains=()), default_case, head=None)
        evidence = default_summary.search(default_line)
        # A stray output drop is fixture-side traffic: both head counters must equal the consumed
        # count, and they match that tuple before the default drop.
        stray_path = ruleset(post_text(source=3, packets=17, attack_bytes=17 * 65_535,
                                       drop_packets=1), default_case, default_head, 17)
        stray = {chain: drop_packets(stray_path, chain) - drop_packets(baseline, chain)
                 for chain in RX_CHAINS}
        require(stray == {'output': 1, 'input': 0}
                and check_rx_evidence(default_case, evidence, 47_819, stray) == 17,
                'default rx output stray drop')
        # An inbound default drop is the confusion this case forbids: there the kernel, not the
        # product, consumed the datagram.
        inbound_path = ruleset(post_text(source=3, packets=17, attack_bytes=17 * 65_535,
                                         drop_packets=1, drop_chain='input'),
                               default_case, default_head, 17)
        inbound = {chain: drop_packets(inbound_path, chain) - drop_packets(baseline, chain)
                   for chain in RX_CHAINS}
        try:
            check_rx_evidence(default_case, evidence, 47_819, inbound)
        except RuntimeError as error:
            require(str(error) == 'default rx inbound drop delta',
                    'default rx inbound drop evidence refusal changed')
        else:
            raise AssertionError('default rx treated an inbound default drop as Native rejection')
    # Run receipts and facts are created once with 0600 and never chmod'ed afterwards; both refuse
    # to overwrite an existing file. Own temporary directory only.
    with tempfile.TemporaryDirectory() as own:
        base = Path(own)
        receipt = base / 'receipt.json'
        write_json(receipt, {'case': 'selfcheck'})
        require(stat.S_IMODE(receipt.stat().st_mode) == 0o600, 'write_json mode')
        try:
            write_json(receipt, {'case': 'selfcheck'})
        except FileExistsError:
            pass
        else:
            raise AssertionError('write_json overwrote an existing receipt')
        fact_file = base / 'facts.json'
        supervisor.write_facts(fact_file, {'flip': {'completed': 0}})
        require(stat.S_IMODE(fact_file.stat().st_mode) == 0o600, 'write_facts mode')
        try:
            supervisor.write_facts(fact_file, {})
        except FileExistsError:
            pass
        else:
            raise AssertionError('write_facts overwrote an existing fact file')
    fd = os.memfd_create('seal-selfcheck', os.MFD_ALLOW_SEALING)
    try:
        os.write(fd, b'not an authorization')
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, SEALS)
        try:
            os.write(fd, b'forbidden')
        except PermissionError:
            pass
        else:
            raise AssertionError('sealed inode remained writable')
    finally:
        os.close(fd)
    # The B-10 payload descriptor binds to the exact size the harness measured on this very
    # descriptor: 5 MiB is legal, a wrong size is not. Real memfd/fstat/fcntl metadata only; this
    # passes no ELF, executes nothing, starts no child and needs no namespace.
    real_uid = os.geteuid()
    payload_fd = os.memfd_create('payload-selfcheck', os.MFD_ALLOW_SEALING)
    weak_fd = os.memfd_create('payload-seal-selfcheck', os.MFD_ALLOW_SEALING)
    mode_fd = os.memfd_create('payload-mode-selfcheck', os.MFD_ALLOW_SEALING)
    try:
        view = memoryview(b'\0' * (5 * 1024 * 1024))
        while view:
            written = os.write(payload_fd, view)
            require(written > 0, 'payload selfcheck write')
            view = view[written:]
        os.fchmod(payload_fd, 0o700)
        fcntl.fcntl(payload_fd, fcntl.F_ADD_SEALS, SEALS)
        measured = os.fstat(payload_fd).st_size
        require(measured == 5 * 1024 * 1024
                and supervisor.executable(payload_fd, measured) == payload_fd,
                'measured descriptor size was rejected')
        for rejected in (measured + 1, 0, -measured):
            try:
                supervisor.executable(payload_fd, rejected)
            except RuntimeError as error:
                require(str(error) == 'payload descriptor size', 'descriptor size error changed')
            else:
                raise AssertionError(f'payload descriptor accepted size {rejected}')
        # The same shape with three seals instead of four may only fail the seal gate.
        os.write(weak_fd, b'\0' * 4096)
        os.fchmod(weak_fd, 0o700)
        fcntl.fcntl(weak_fd, fcntl.F_ADD_SEALS, SEALS & ~fcntl.F_SEAL_SEAL)
        weak_size = os.fstat(weak_fd).st_size
        try:
            supervisor.executable(weak_fd, weak_size)
        except RuntimeError as error:
            require(str(error) == 'payload descriptor not sealed', 'seal error changed')
        else:
            raise AssertionError('descriptor with a missing seal was accepted')
        # A missing execute bit and a foreign owner stay the refusals they always were.
        os.write(mode_fd, b'\0' * 4096)
        os.fchmod(mode_fd, 0o600)
        try:
            supervisor.executable(mode_fd, os.fstat(mode_fd).st_size)
        except RuntimeError as error:
            require(str(error) == 'payload descriptor identity', 'missing execute bit changed')
        else:
            raise AssertionError('descriptor without the execute bit was accepted')
        with patch('os.geteuid', return_value=real_uid + 1):
            try:
                supervisor.executable(payload_fd, measured)
            except RuntimeError as error:
                require(str(error) == 'payload descriptor identity', 'foreign owner error changed')
            else:
                raise AssertionError('descriptor with a foreign owner was accepted')
    finally:
        close_if_open(payload_fd, weak_fd, mode_fd)
    require(os.geteuid() == real_uid, 'selfcheck uid mock outlived its block')
    now, steady = time.time(), time.monotonic()
    require(clock_check({'created_at': now, 'expires_at': now + 90},
                        {'wall': now, 'monotonic': steady}, 40) > 40, 'valid clock window rejected')
    try:
        clock_check({'created_at': now, 'expires_at': now + 90},
                    {'wall': now, 'monotonic': steady, 'last_wall': now + 10})
    except RuntimeError:
        pass
    else:
        raise AssertionError('wall rollback accepted')
    for observed in (188, 185):
        try:
            sampled_clock_check({'created_at': 100, 'expires_at': 190},
                                {'wall': 100, 'monotonic': 50}, observed, 70, 5)
        except RuntimeError:
            pass
        else:
            raise AssertionError('forward jump/completion boundary accepted')
    # A pre-approved future window must refuse to build before it opens, and the
    # lead may never outlive the same 90 second authorization span.
    try:
        sampled_clock_check({'created_at': 160, 'expires_at': 250},
                            {'wall': 100, 'monotonic': 50}, 130, 60)
    except RuntimeError as error:
        require(str(error) == 'authorization not yet effective', 'early window error')
    else:
        raise AssertionError('authorization used before its window')
    # A lagging wall clock must not open the window on monotonic time alone.
    try:
        sampled_clock_check({'created_at': 160, 'expires_at': 250},
                            {'wall': 100, 'monotonic': 50}, 130, 180)
    except RuntimeError as error:
        require(str(error) == 'authorization not yet effective', 'lagging wall error')
    else:
        raise AssertionError('window opened on a lagging wall clock')
    grant_window = {'created_at': 200, 'expires_at': 290}
    mint = {'wall': 100, 'monotonic': 50}
    binding = {'case': 'pmp', 'review_sha256': 'a' * 64, 'grant_sha256': 'b' * 64,
               'source_sha256': 'c' * 64}
    receipt_timing({**binding, 'wall': 150, 'monotonic': 120}, grant_window, mint)
    for late in ({'wall': 200, 'monotonic': 150}, {'wall': 150, 'monotonic': 150},
                 {'wall': 99, 'monotonic': 120}):
        try:
            receipt_timing({**binding, **late}, grant_window, mint)
        except RuntimeError as error:
            require(str(error) == 'review receipt timing', 'receipt timing error')
        else:
            raise AssertionError('review receipt accepted outside its window')
    receipt_order(150, {**binding, 'wall': 150})
    try:
        receipt_order(190, {**binding, 'wall': 150})
    except RuntimeError as error:
        require(str(error) == 'review receipt predates report', 'receipt order error')
    else:
        raise AssertionError('report later than its receipt was accepted')
    try:
        receipt_timing({**binding, 'wall': 150}, grant_window, mint)
    except RuntimeError as error:
        require(str(error) == 'review receipt schema', 'receipt schema error')
    else:
        raise AssertionError('incomplete review receipt accepted')
    require(abs(lead_seconds({'created_at': 220, 'expires_at': 310},
                             {'wall': 100, 'monotonic': 50}) - 120) < 1e-6, 'lead arithmetic')
    require(abs(sampled_clock_check({'created_at': 220, 'expires_at': 310},
                                    {'wall': 100, 'monotonic': 50}, 221, 171) - 89) < 1e-6,
            'future window bound')
    with tempfile.TemporaryDirectory() as folder:
        base = Path(folder)
        digest = sha(b'non-authorizing selfcheck fixture')
        consume_grant(base, digest)
        try:
            consume_grant(base, digest)
        except FileExistsError:
            pass
        else:
            raise AssertionError('copied-directory grant replay was accepted')
        def competing_claim(_):
            try:
                consume_grant(base, sha(b'concurrent non-authorizing check'))
                return True
            except FileExistsError:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            require(sorted(pool.map(competing_claim, range(2))) == [False, True], 'concurrent replay')
        failed_digest = sha(b'non-authorizing directory sync failure')
        with patch(__name__ + '.sync_directory', side_effect=OSError('injected directory sync failure')):
            try:
                consume_grant(base, failed_digest)
            except OSError:
                pass
            else:
                raise AssertionError('directory sync failure ignored')
        require((base / failed_digest).is_file(), 'failed sync marker discarded')
        try:
            consume_grant(base, failed_digest)
        except FileExistsError:
            pass
        else:
            raise AssertionError('failed sync grant reused')
        scratch = base / 'scratch'
        scratch.mkdir(mode=0o700)
        marker = scratch / 'retained'
        def synthetic_wall_jump():
            if marker.exists():
                raise RuntimeError('selfcheck clock jump')
        clean_env = {k: v for k, v in os.environ.items() if not k.startswith('MESH_NATIVE_')}
        # The namespace's own reserved-port guard: the same shell text the fixture setup runs, here
        # against a temporary file and synthetic host anchors. This is our own metadata plus owned
        # bash children only - no unshare, no host sysctl, no socket, no network - and it proves
        # nothing about a private namespace: the anchor values below are made up on purpose.
        own_user = os.stat('/proc/self/ns/user').st_ino
        own_net = os.stat('/proc/self/ns/net').st_ino

        def guard_run(proc, leaf, host_user, host_net):
            shell_env = dict(clean_env)
            shell_env.update(BEE_NATIVE_HOST_USERNS=str(host_user),
                             BEE_NATIVE_HOST_NETNS=str(host_net))
            return subprocess.run(['bash', '-c', reserved_guard(proc, leaf)], env=shell_env,
                                  stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL).returncode

        def guard_case(name, baseline, host_user=None, host_net=None, existing=None):
            proc, leaf = base / f'{name}.proc', base / f'{name}.leaf'
            proc.write_bytes(baseline)
            if existing is not None:
                leaf.write_bytes(existing)
            code = guard_run(proc, leaf, own_user + 1 if host_user is None else host_user,
                             own_net + 1 if host_net is None else host_net)
            return code, proc, leaf

        # An empty baseline is written, read back, and recorded as the exact bytes read.
        code, proc, leaf = guard_case('guard-empty', b'')
        require(code == 0 and proc.read_bytes() == b'47818\n' and leaf.read_bytes() == b'47818\n'
                and stat.S_IMODE(leaf.stat().st_mode) == 0o600,
                f'reserved guard refused an empty baseline: {code}')
        # A namespace that already carries the reservation is idempotent, not an error.
        code, proc, leaf = guard_case('guard-idempotent', b'47818\n')
        require(code == 0 and proc.read_bytes() == b'47818\n' and leaf.read_bytes() == b'47818\n',
                f'reserved guard was not idempotent: {code}')
        # Any other baseline is refused on purpose: no parser, no union with someone else's set.
        code, proc, leaf = guard_case('guard-foreign', b'47600\n')
        require(code == GUARD_BASELINE and proc.read_bytes() == b'47600\n' and not leaf.exists(),
                f'reserved guard accepted a foreign baseline: {code}')
        # A leaf that already exists is never overwritten, so a stale artifact cannot pass.
        code, proc, leaf = guard_case('guard-stale', b'', existing=b'47817\n')
        require(code == GUARD_LEAF and leaf.read_bytes() == b'47817\n',
                f'reserved guard overwrote an existing leaf: {code}')
        # Our own namespace ids look exactly like host anchors here: refused, and nothing is written.
        code, proc, leaf = guard_case('guard-same-host', b'', host_user=own_user)
        require(code == GUARD_NO_ANCHOR and proc.read_bytes() == b'' and not leaf.exists(),
                f'reserved guard ran with host anchors: {code}')
        # The order is asserted on the text the launch uses: permission, then the one sysctl, then
        # loopback. The paths here are placeholders and nothing is executed.
        head = setup_head(7, Path('/tmp/selfcheck/reserved-ports.txt'))
        require(head.index('test "$permission" = go') < head.index(RESERVED_PROC)
                and head.rindex(RESERVED_PROC) < head.index('ip link set lo up')
                and head.endswith('ip link set lo up\n')
                and set(re.findall(r'/proc/sys/[a-z0-9_/]+', head)) == {RESERVED_PROC},
                'the reserved guard is not the first thing after the gate')
        # Four offline paths of the verify barrier: release, silent exit, silent timeout, and a
        # ruleset that reads back wrong. No authorization and no network are involved.
        sample = 'table inet meshfixture {\n\tchain output {\n\t\ttype filter hook output priority 0; '
        rules = expected_rules('selfcheck')
        sample += 'policy drop;\n\t\t' + '\n\t\t'.join(rules['output'])
        sample += '\n\t}\n\tchain input {\n\t\ttype filter hook input priority 0; policy drop;\n\t\t'
        sample += '\n\t\t'.join(rules['input'])
        sample += '\n\t}\n\tchain forward {\n\t\ttype filter hook forward priority filter; policy drop;\n\t}\n}\n'
        child = ('import os,sys,time;mode=sys.argv[6];os.read(int(sys.argv[5]),3)\n'
                 'if mode=="missing": sys.exit(0)\n'
                 'if mode=="timeout": time.sleep(3)\n'
                 'if mode=="short": os.write(int(sys.argv[3]),b"ready");sys.exit(0)\n'
                 'if mode=="early-exit": sys.stderr.write("early-exit-marker");'
                 'sys.stderr.flush();sys.exit(3)\n'
                 'data=open(sys.argv[2],"rb").read()\n'
                 'if mode=="invalid": data=b"not a ruleset"\n'
                 'if mode=="foreign": data=b"table inet other { " + data\n'
                 'if mode=="wider": data=data.replace(b"counter drop", '
                 'b"counter accept\\nip saddr 11.0.0.1 ip daddr 8.8.8.8 counter accept\\n'
                 'counter drop", 1)\n'
                 'os.write(int(sys.argv[1]),data);os.write(int(sys.argv[3]),b"ready\\n")\n'
                 'if os.read(int(sys.argv[4]),3): open(sys.argv[7],"ab").write(b"go")')
        # The `-c` program above is assembled from adjacent literals, so it is compiled here as
        # well: a malformed join then fails the selfcheck before any child is spawned.
        compile(child, '<selfcheck-child>', 'exec')
        traces = {}
        for mode, expected in (('ok', None), ('missing', 'nftables dump not signalled'),
                               ('timeout', 'nftables dump not signalled'),
                               ('short', 'nftables dump not signalled'),
                               ('early-exit', 'nftables dump not signalled'),
                               ('invalid', 'nftables table set'),
                               ('foreign', 'nftables table set'),
                               ('wider', 'nftables output rules')):
            ruleset = base / f'{mode}.ruleset'
            ruleset_fd = os.open(ruleset, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
            sandbox = base / f'{mode}.txt'
            sandbox.write_text(sample)
            ready_read, ready_write = os.pipe2(os.O_CLOEXEC)
            gate_read, gate_write = os.pipe2(os.O_CLOEXEC)
            verify_read, verify_write = os.pipe2(os.O_CLOEXEC)
            try:
                with open(os.devnull, 'wb') as output, tempfile.TemporaryFile() as errors:
                    try:
                        code = bounded_process(
                            [sys.executable, '-c', child, str(ruleset_fd), str(sandbox),
                             str(ready_write), str(verify_read), str(gate_read), mode,
                             str(base / f'{mode}.go')],
                            clean_env, output, errors, 10,
                            pass_fds=(ruleset_fd, ready_write, verify_read, gate_read),
                            gate=gate_write,
                            verify=(ruleset, verify_write, ready_read, ready_write),
                            verify_timeout=0.3 if mode == 'timeout' else 15)
                    except RuntimeError as error:
                        traces[mode] = child_stderr(errors)
                        if str(error) != expected:
                            print(f'barrier {mode} child stderr:\n{traces[mode]}', file=sys.stderr)
                        require(expected is not None and str(error) == expected,
                                f'barrier {mode} rejected unexpectedly: {error}')
                    else:
                        traces[mode] = child_stderr(errors)
                        require(expected is None and code == 0, f'barrier {mode} was accepted')
                # Neither the gate, nor the verify write end, nor the release reader may survive
                # the launch: a late payload would block on a writer that is already gone.
                for name, fd in (('gate', gate_write), ('verify', verify_write),
                                 ('ready', ready_read)):
                    try:
                        os.fstat(fd)
                    except OSError:
                        continue
                    raise AssertionError(f'barrier {mode} kept the {name} descriptor open')
                # Only the released path reaches the final go; every refusal above closes the
                # barrier and the payload sees EOF instead.
                require((base / f'{mode}.go').exists() is (mode == 'ok'),
                        f'barrier {mode} handed the payload its go')
            finally:
                close_if_open(ruleset_fd, ready_write, gate_read, verify_read)

        # The synthetic child's own stderr is captured, not discarded: the early exit leaves its
        # marker while the two silent refusals leave nothing, so a chatty crash can never pass for
        # a silent one and a real failure keeps the evidence it needs.
        require(traces['early-exit'].strip() == 'early-exit-marker'
                and not traces['missing'] and not traces['short'],
                f'barrier child stderr evidence changed: {traces}')

        # The backend leaf gates the payload: the harness reads back what the namespace recorded,
        # and a wrong byte or a wrong mode is a refusal before the final go. Same sentinel child as
        # above, so nothing here needs a namespace, a sysctl or a socket.
        for name, content, leaf_mode, expected in (
                ('reserved-ok', b'47818\n', 0o600, None),
                ('reserved-value', b'47819\n', 0o600, 'reserved ports not applied'),
                ('reserved-mode', b'47818\n', 0o644, 'private file protection')):
            leaf = base / f'{name}.leaf'
            leaf.write_bytes(content)
            leaf.chmod(leaf_mode)
            ruleset = base / f'{name}.ruleset'
            ruleset_fd = os.open(ruleset, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
            sandbox = base / f'{name}.sample'
            sandbox.write_text(sample)
            delivered = base / f'{name}.go'
            ready_read, ready_write = os.pipe2(os.O_CLOEXEC)
            gate_read, gate_write = os.pipe2(os.O_CLOEXEC)
            verify_read, verify_write = os.pipe2(os.O_CLOEXEC)
            try:
                with open(os.devnull, 'wb') as output, tempfile.TemporaryFile() as errors:
                    try:
                        code = bounded_process(
                            [sys.executable, '-c', child, str(ruleset_fd), str(sandbox),
                             str(ready_write), str(verify_read), str(gate_read), 'ok',
                             str(delivered)],
                            clean_env, output, errors, 10,
                            pass_fds=(ruleset_fd, ready_write, verify_read, gate_read),
                            gate=gate_write,
                            verify=(ruleset, verify_write, ready_read, ready_write),
                            reserved=leaf)
                    except RuntimeError as error:
                        details = child_stderr(errors)
                        if str(error) != expected:
                            print(f'{name} child stderr:\n{details}', file=sys.stderr)
                        require(expected is not None and str(error) == expected,
                                f'{name} was not refused before the payload: {error}')
                    else:
                        require(expected is None and code == 0, f'{name} was accepted')
                require(delivered.exists() is (expected is None),
                        f'{name} handed the payload its go')
            finally:
                close_if_open(ruleset_fd, ready_write, gate_read, verify_read)

        child = 'import pathlib,sys,time;pathlib.Path(sys.argv[1]).write_text("selfcheck");time.sleep(5)'
        clean_env['TMPDIR'] = str(scratch)
        with open(os.devnull, 'wb') as output:
            try:
                bounded_process([sys.executable, '-c', child, str(marker)], clean_env,
                                output, output, 2, watchdog=synthetic_wall_jump)
            except RuntimeError as error:
                require(str(error) == 'selfcheck clock jump', 'unexpected watchdog failure')
            else:
                raise AssertionError('runtime watchdog ignored')
        require(marker.is_file(), 'owned private scratch evidence missing')
        real_stop = stop_owned
        # The settle a launch asks for must reach stop_owned, and an old path must keep the default:
        # the two windows are budgeted differently, so a silently dropped value would shorten or
        # lengthen the wrong one. Only the recording is mocked: every case spawns its own owned
        # `python -c pass` child and the real stop still reaps it (known_remaining must be False).
        recorded = []

        def recording_stop(process, record=None, **kwargs):
            recorded.append(kwargs.get('settle'))
            real_stop(process, record=record, **kwargs)

        require(STOP_SETTLE == 1.0 and LIFECYCLE_SETTLE == 5.0, 'settle constants changed')
        for requested in (None, 5.0, LIFECYCLE_SETTLE):
            with patch(__name__ + '.stop_owned', recording_stop):
                with open(os.devnull, 'wb') as output:
                    if requested is None:
                        bounded_process([sys.executable, '-c', 'pass'], clean_env, output,
                                        output, 5, stop_grace=0.2)
                    else:
                        bounded_process([sys.executable, '-c', 'pass'], clean_env, output,
                                        output, 5, stop_grace=0.2, stop_settle=requested)
        require(recorded == [1.0, 5.0, 5.0], f'settle forwarding changed: {recorded}')
        require(stop_owned is real_stop, 'settle recording left stop_owned patched')

        # The stop protocol, offline and bounded: pipes, markers and synthetic children only.
        # Every mode asserts the facts the stop reports, so a silent fallback to SIGKILL fails.
        def start_child(code):
            ready_read, ready_write = os.pipe2(os.O_CLOEXEC)
            process = subprocess.Popen([sys.executable, '-c', code, str(ready_write)], env=clean_env,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                       close_fds=True, pass_fds=(ready_write,),
                                       start_new_session=True)
            close_if_open(ready_write)
            try:
                if not select.select([ready_read], [], [], 5)[0]:
                    stop_owned(process, grace=0.2, settle=1)
                    raise AssertionError('stop selfcheck child not ready')
                return process, os.read(ready_read, 64)
            finally:
                close_if_open(ready_read)

        term_marker = base / 'term-marker'
        process, ready = start_child(
            'import os,signal,sys,time\n'
            'def stop(*_):\n'
            f' fd = os.open({str(term_marker)!r}, os.O_WRONLY | os.O_CREAT)\n'
            ' os.write(fd, b"term")\n'
            ' os._exit(143)\n'
            'signal.signal(signal.SIGTERM, stop)\n'
            'os.write(int(sys.argv[1]), b"ready")\n'
            'time.sleep(30)\n')
        require(ready == b'ready', 'TERM selfcheck child not ready')
        facts, started = {}, time.monotonic()
        stop_owned(process, record=facts)
        require(facts['signals'] == ['SIGTERM'] and facts['escalated'] is False,
                f'answerable SIGTERM was escalated: {facts}')
        require(facts['reaped'] is True and facts['known_remaining'] is False,
                f'answerable child was not reaped: {facts}')
        require(facts['leader_state_at_entry'] == 'live' and facts['observed_pids'] == [process.pid]
                and facts['observation_scope'] == 'known_process_tree'
                and facts['descendant_coverage'] == 'not_proven',
                f'cleanup evidence scope was overstated: {facts}')
        require(term_marker.is_file(), 'SIGTERM handler never ran')
        require(time.monotonic() - started < STOP_GRACE, 'answerable stop was not prompt')

        process, ready = start_child(
            'import os,signal,sys,time\n'
            'signal.signal(signal.SIGTERM, signal.SIG_IGN)\n'
            'os.write(int(sys.argv[1]), b"ready")\n'
            'time.sleep(30)\n')
        require(ready == b'ready', 'ignoring selfcheck child not ready')
        facts, started = {}, time.monotonic()
        stop_owned(process, record=facts, grace=0.3, settle=3)
        elapsed = time.monotonic() - started
        require(facts['signals'] == ['SIGTERM', 'SIGKILL'] and facts['escalated'] is True,
                f'ignored SIGTERM was not escalated: {facts}')
        require(facts['reaped'] is True and facts['known_remaining'] is False,
                f'ignoring child outlived the stop: {facts}')
        require(0.3 <= elapsed < 5, f'ignoring stop was not bounded: {elapsed}')

        # The leader exits on SIGTERM while a same-group descendant ignores it; the descendant
        # must still be stopped, and the stop must say it escalated. The grandchild installs its
        # handler and answers over a pipe before the leader reports ready, so no signal can race
        # the handler. This check process is briefly the subreaper for that orphan, so its zombie
        # is collected by waitpid on the pid we already know instead of waiting for init.
        previous_subreaper = child_subreaper()
        child_subreaper(True)
        try:
            process, ready = start_child(
                'import os,signal,sys,time\n'
                'inner_read, inner_write = os.pipe()\n'
                'grandchild = os.fork()\n'
                'if grandchild == 0:\n'
                ' os.close(inner_read)\n'
                ' os.close(int(sys.argv[1]))\n'
                ' signal.signal(signal.SIGTERM, signal.SIG_IGN)\n'
                ' os.write(inner_write, b"armed")\n'
                ' os.close(inner_write)\n'
                ' time.sleep(30)\n'
                ' os._exit(0)\n'
                'os.close(inner_write)\n'
                'os.read(inner_read, 5)\n'
                'os.write(int(sys.argv[1]), str(grandchild).encode())\n'
                'time.sleep(30)\n')
            grandchild = int(ready)
            facts = {}
            stop_owned(process, record=facts, grace=0.3, settle=3)
        finally:
            child_subreaper(previous_subreaper)
        require(facts['reaped'] is True, f'selfcheck leader was not reaped: {facts}')
        require(facts['escalated'] is True and facts['signals'] == ['SIGTERM', 'SIGKILL'],
                f'same-group descendant was not stopped: {facts}')
        require(facts['known_remaining'] is False, f'same-group descendant survived: {facts}')
        require(facts['reaped_zombies'] == [grandchild],
                f'orphan descendant was not collected by its owner: {facts}')
        try:
            os.kill(grandchild, 0)
        except ProcessLookupError:
            pass
        else:
            raise AssertionError('descendant survived the group SIGKILL')

        # The owned tree is read one known entry at a time: a live child is live, a pid the
        # kernel does not have is gone, and a pid it will not show is unknown rather than gone.
        probe = subprocess.Popen([sys.executable, '-c', 'import time;time.sleep(30)'],
                                 env=clean_env, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, start_new_session=True)
        try:
            tree = OwnedProcesses(probe.pid)
            require(tree.observe()[probe.pid] == 'live' and tree.live() == {probe.pid},
                    'live child not observed')
            require(not tree.incomplete, 'live child reported no children field')
            absent = 1 << 30  # beyond PID_MAX_LIMIT, so this kernel cannot have it
            tree.pids.add(absent)
            require(tree.observe()[absent] == 'gone', 'absent pid was not reported as gone')
            real_open = open

            def unreadable(path, *args, **kwargs):
                if str(path).startswith(f'/proc/{probe.pid}/'):
                    raise PermissionError(13, 'injected denial')
                return real_open(path, *args, **kwargs)
            with patch(__name__ + '.open', unreadable, create=True):
                require(tree.observe()[probe.pid] == 'unknown',
                        'unreadable pid was reported as gone')

            def children_denied(path, *args, **kwargs):
                if str(path).endswith('/children'):
                    raise PermissionError(13, 'injected denial')
                return real_open(path, *args, **kwargs)
            with patch(__name__ + '.open', children_denied, create=True):
                tree.observe()
                require(tree.states[probe.pid] == 'live' and tree.incomplete == {probe.pid},
                        'unreadable children field was treated as childless')
            # A stale mark must not outlive the condition that caused it.
            tree.observe()
            require(not tree.incomplete, 'readable children field left a stale incomplete mark')
            # A member that exits between its stat read and its children read is proven gone by
            # re-reading its own entry, so it leaves no permanent incomplete mark.
            require(tree._children(absent) == set() and not tree.incomplete,
                    'children race on an absent pid was recorded as unproven')
        finally:
            stop_owned(probe, grace=0.3, settle=2)

        # After the leader is reaped its group id may be recycled, so the stop may only observe:
        # an already reaped leader produces no signal at all.
        process, ready = start_child('import os,sys;os.write(int(sys.argv[1]), b"ready")')
        require(ready == b'ready', 'exiting selfcheck child not ready')
        process.wait()
        facts = {}
        stop_owned(process, record=facts, grace=0.2, settle=1)
        require(facts['signals'] == [] and facts['escalated'] is False
                and facts['known_remaining'] is False and facts['leader_exit'] == 0,
                f'reaped leader was signalled: {facts}')
        # A pass only ever covers the pids it observed: a reaped leader leaves one pid of
        # evidence, so this false says nothing about the rest of the group.
        require(facts['leader_state_at_entry'] == 'gone' and facts['observed_pids'] == [process.pid]
                and facts['descendant_coverage'] == 'not_proven',
                f'reaped-leader evidence scope was overstated: {facts}')

        # A payload deadline keeps its own exception even when the stop had to escalate.
        facts = {}
        with open(os.devnull, 'wb') as output:
            started = time.monotonic()
            try:
                bounded_process([sys.executable, '-c', 'import signal,time;'
                                 'signal.signal(signal.SIGTERM, signal.SIG_IGN);time.sleep(30)'],
                                clean_env, output, output, 0.3, stop_grace=0.3, stop=facts)
            except subprocess.TimeoutExpired:
                pass
            else:
                raise AssertionError('expiry was not reported')
            require(time.monotonic() - started < 5, 'expiry stop was not bounded')
        require(facts['escalated'] is True and facts['reaped'] is True,
                f'expiry stop facts: {facts}')
        require(facts['known_remaining'] is False, f'expiry left the group behind: {facts}')
        # The raw wait encoding is kept: an escalated stop leaves a negative status.
        require(type(facts['leader_exit']) is int and facts['leader_exit'] < 0,
                f'expiry lost the signal status: {facts}')

        # A child that only waits for EOF must get it: the harness may not keep a copy of the
        # write end, or a wedged payload would leave the verify barrier blocked forever.
        read_end, write_end = os.pipe2(os.O_CLOEXEC)
        ready_read, ready_write = os.pipe2(os.O_CLOEXEC)
        verify_read, verify_write = os.pipe2(os.O_CLOEXEC)
        with open(os.devnull, 'wb') as output:
            started = time.monotonic()
            code = bounded_process(
                [sys.executable, '-c', 'import os,sys;os.read(int(sys.argv[1]),1)', str(read_end)],
                clean_env, output, output, 5, pass_fds=(read_end,),
                verify=(base / 'eof.ruleset', verify_write, ready_read, write_end))
            require(code == 0, 'EOF selfcheck child did not finish')
            require(time.monotonic() - started < 2, 'harness held the verify write end open')
        close_if_open(read_end, ready_write, verify_read)

        # An incomplete cleanup must fail closed instead of returning success, and it must not
        # replace the primary exception that is already in flight. Only an explicit false may
        # pass: an unproven cleanup (None) is not a success either.
        def stop_reporting(remaining):
            def injected(process, record=None, **kwargs):
                real_stop(process, record=record, **kwargs)
                if record is not None:
                    record['known_remaining'] = remaining
            return injected

        for remaining in (True, None):
            with patch(__name__ + '.stop_owned', stop_reporting(remaining)):
                facts = {}
                with open(os.devnull, 'wb') as output:
                    try:
                        bounded_process([sys.executable, '-c', 'pass'], clean_env, output,
                                        output, 5, stop_grace=0.2, stop=facts)
                    except RuntimeError as error:
                        require(str(error).startswith('process group cleanup incomplete'),
                                'incomplete cleanup was rewritten')
                    else:
                        raise AssertionError('incomplete cleanup was reported as success')
                require(facts.get('cleanup_error', '').startswith('RuntimeError'),
                        'incomplete cleanup left no diagnostic')
                facts = {}
                with open(os.devnull, 'wb') as output:
                    try:
                        bounded_process([sys.executable, '-c', 'import signal,time;'
                                         'signal.signal(signal.SIGTERM, signal.SIG_IGN);'
                                         'time.sleep(30)'], clean_env, output, output, 0.2,
                                        stop_grace=0.2, stop=facts)
                    except subprocess.TimeoutExpired:
                        pass
                    except Exception as error:
                        raise AssertionError(
                            f'incomplete cleanup replaced the expiry: {error!r}') from None
                    else:
                        raise AssertionError('expiry was swallowed by an incomplete cleanup')
                require(facts.get('cleanup_error', '').startswith('RuntimeError'),
                        'incomplete cleanup left no diagnostic on the timeout path')

        # A failing stop keeps the outcome in flight and leaves its own trace; on a successful
        # run the same failure may not be reported as success.
        def failing_stop(process, record=None, **kwargs):
            real_stop(process, record=record, **kwargs)
            raise OSError('injected stop failure')

        with patch(__name__ + '.stop_owned', failing_stop):
            facts = {}
            with open(os.devnull, 'wb') as output:
                try:
                    bounded_process([sys.executable, '-c', 'import time;time.sleep(30)'], clean_env,
                                    output, output, 0.2, stop_grace=0.2, stop=facts)
                except subprocess.TimeoutExpired:
                    pass
                except Exception as error:
                    raise AssertionError(f'stop failure replaced the expiry: {error!r}') from None
                else:
                    raise AssertionError('expiry was swallowed by a failed stop')
            require(facts.get('cleanup_error', '').startswith('OSError'),
                    'failed stop left no diagnostic')
            with open(os.devnull, 'wb') as output:
                try:
                    bounded_process([sys.executable, '-c', 'pass'], clean_env, output, output, 5,
                                    stop_grace=0.2)
                except OSError as error:
                    require(str(error) == 'injected stop failure', 'stop failure was rewritten')
                else:
                    raise AssertionError('failed stop was reported as success')

    # Storage layout, offline and owned: two run roots in the kept raw-state tree (original
    # evidence, authorization state, scripts, review records), one shared rebuildable compile
    # cache. Pure paths plus one temporary directory of our own; no grant, no fixture, no
    # network, no namespace, and the cache checks below only ever touch the directory tree this
    # block created.
    require(run_root('pmp') == ROOT / '.artifacts/native-mapping-fixture-qa'
            and run_root('upnp') == run_root('pmp')
            and run_root('dht') == ROOT / '.artifacts/native-dht-fixture-qa'
            and run_root('chain') == run_root('dht'), 'run root families')
    for case in ('pmp', 'dht'):
        root = run_root(case)
        require(root.is_relative_to(ROOT / '.artifacts')
                and not root.is_relative_to(ROOT / 'target')
                and root.name.endswith('-fixture-qa'), f'{case} run root left .artifacts')
        # The containment run() applies: the old target/<fixture-qa> directory no longer
        # resolves into a legal root, so it is refused without any compatibility path.
        old = ROOT / 'target' / ('native-dht-fixture-qa' if case == 'dht'
                                 else 'native-mapping-fixture-qa') / 'legacy/private'
        require(not old.resolve().is_relative_to(root.resolve()),
                'old target run directory was still accepted')
    with tempfile.TemporaryDirectory() as layout:
        holder = Path(layout)
        repo = holder / 'repo'
        repo.mkdir()
        with patch.dict(globals(), {'ROOT': repo}):
            cache = build_cache()
            require(cache == repo / 'target/native-fixture-build'
                    and stat.S_IMODE(cache.stat().st_mode) == 0o700
                    and stat.S_IMODE((repo / 'target').stat().st_mode) == 0o700,
                    'build cache layout')
            # One worktree keeps one compile cache: a second call returns the same directory.
            # The identity is bound right after the first call, so a helper that recreated the
            # directory on every call could not compare two fresh stats of itself.
            first = cache.stat()
            again = build_cache()
            require(again == cache and (again.stat().st_dev, again.stat().st_ino)
                    == (first.st_dev, first.st_ino), 'build cache not reused')
            # An existing target/ keeps its own mode; only a newly created one is 0700.
            (repo / 'target').chmod(0o755)
            require(build_cache() == cache
                    and stat.S_IMODE((repo / 'target').stat().st_mode) == 0o755,
                    'build cache rewrote the existing target mode')
            cache.chmod(0o755)
            try:
                build_cache()
            except RuntimeError as error:
                require(str(error) == 'build cache protection', 'build cache mode error changed')
            else:
                raise AssertionError('wide build cache mode was accepted')
            require(cache.is_dir() and stat.S_IMODE(cache.stat().st_mode) == 0o755,
                    'refused build cache was repaired or removed')
            cache.chmod(0o700)
            elsewhere = holder / 'elsewhere'
            elsewhere.mkdir()
            # A symlinked leaf is refused and nothing is created through it.
            cache.rmdir()
            cache.symlink_to(elsewhere)
            try:
                build_cache()
            except RuntimeError as error:
                require(str(error) == 'build cache protection', 'symlinked cache error changed')
            else:
                raise AssertionError('symlinked build cache was accepted')
            require(not any(elsewhere.iterdir()), 'build cache followed a symlinked leaf')
            cache.unlink()
            # The same for the parent: refused before the leaf is created, never followed.
            (repo / 'target').rmdir()
            (repo / 'target').symlink_to(elsewhere)
            try:
                build_cache()
            except RuntimeError as error:
                require(str(error) == 'build cache parent protection',
                        'symlinked cache parent error changed')
            else:
                raise AssertionError('symlinked build cache parent was accepted')
            require(not any(elsewhere.iterdir()), 'build cache followed a symlinked parent')
            (repo / 'target').unlink()
            (repo / 'target').mkdir()
            # A foreign owner is the other first red of the same check.
            own_uid = os.getuid()
            with patch(__name__ + '.os.getuid', return_value=own_uid + 1):
                try:
                    build_cache()
                except RuntimeError as error:
                    require(str(error) == 'build cache parent protection',
                            'cache owner error changed')
                else:
                    raise AssertionError('build cache with a foreign owner was accepted')
                require(not (repo / 'target/native-fixture-build').exists(),
                        'refused build cache left a leaf behind')
            require(os.getuid() == own_uid, 'selfcheck uid mock outlived its block')
    print('selfcheck passed; no grant minted, no fixture or network executed')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--selfcheck', action='store_true')
    parser.add_argument('--case', choices=sorted(CASES))
    parser.add_argument('--directory')
    parser.add_argument('--review')
    parser.add_argument('--review-sha256')
    args = parser.parse_args()
    if args.selfcheck:
        selfcheck()
        return 0
    require(all((args.case, args.directory, args.review, args.review_sha256)), 'explicit grant review required')
    return run(args)


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as error:
        # Never print authorization payloads or arbitrary JSON/parser exceptions.
        print(f'fixture runner failed closed: {type(error).__name__}', file=sys.stderr)
        # Private diagnostics never turn an unsuccessful launch into an I/O result.
        try:
            if '--directory' in sys.argv:
                path = Path(sys.argv[sys.argv.index('--directory') + 1]).absolute()
                # One case per family: the two run roots are the only ones that exist.
                roots = [run_root('pmp'), run_root('dht')]
                if (any(path.resolve().is_relative_to(r.resolve()) for r in roots)
                        and path.name == 'private' and not path.is_symlink()
                        and path.stat().st_uid == os.getuid()
                        and stat.S_IMODE(path.stat().st_mode) == 0o700
                        # A launch failure already archived the stop facts; keep that record.
                        and not (path / 'failure.json').exists()):
                    write_json(path / 'failure.json', {'status': 'NOT_COMPLETE',
                        'failure_type': type(error).__name__, 'native_io_result': 'not inferred',
                        'private_scratch_retained': (path / 'scratch').exists()})
        except Exception:
            pass
        sys.exit(125)

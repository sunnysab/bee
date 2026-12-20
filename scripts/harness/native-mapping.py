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
    'crates/bee-local-config/src/journal.rs',
    'crates/bee-local-config/src/authorization.rs',
    'crates/bee-local-config/src/management_store.rs',
    'crates/bee-local-config/src/ipam_store.rs',
    'crates/bee-core/src/management/state.rs',
    'crates/bee-core/src/management/state/checkpoint.rs',
    'crates/bee-node/src/experiment.rs', 'crates/bee-node/src/connectivity.rs'})
PEER_SOURCES = frozenset({
    'crates/bee-node/src/connectivity/native_peer_tests.rs',
    'crates/bee-node/src/enrollment.rs', 'crates/bee-local-config/src/identity.rs',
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
                    'crates/bee-local-config/src/identity.rs', 'crates/bee-node/src/lib.rs',
                    'crates/bee-node/src/management.rs', 'crates/bee-node/src/native.rs',
                    'crates/bee-node/src/native/member.rs',
                    'crates/bee-core/src/identity.rs'}),
                'chain-ticket': frozenset({
                    'crates/bee-node/src/enrollment.rs',
                    'crates/bee-local-config/src/authorization.rs',
                    'crates/bee-node/src/native/member.rs',
                    'crates/bee-local-config/src/identity.rs',
                    'crates/bee-local-config/src/journal.rs',
                    'crates/bee-local-config/src/management_store.rs',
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
    # The sibling self-test is loaded only by --selfcheck, not by reviewed runs.
    common = {'Cargo.toml', 'Cargo.lock', 'crates/bee-node/Cargo.toml',
              'crates/bee-node/src/lib.rs', 'crates/bee-node/src/permit.rs',
              'crates/bee-node/src/permit/fixture.rs', 'crates/bee-node/src/connectivity.rs',
              'crates/bee-node/src/connectivity/join_tests.rs',
              'crates/bee-node/src/connectivity/test_support.rs',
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


FIXTURE_AUTH_ENV = 'BEE_FIXTURE_AUTHORIZATION_JSON'
FIXTURE_BUILD = ['cargo', 'test', '-p', 'bee-node', '--lib', '--all-features', '--locked',
                 '--no-run', '--message-format=json']


def clean_fixture_env(environ):
    return {key: value for key, value in environ.items()
            if not key.startswith(('MESH_NATIVE_', 'BEE_NATIVE_')) and key != FIXTURE_AUTH_ENV}


def fixture_build_env(environ, scratch, build_dir, grant_raw):
    env = clean_fixture_env(environ)
    env.update(TMPDIR=str(scratch), CARGO_BUILD_JOBS='2', CARGO_INCREMENTAL='0',
               CARGO_PROFILE_DEV_DEBUG='0', CARGO_TARGET_DIR=str(build_dir))
    env[FIXTURE_AUTH_ENV] = grant_raw.decode()
    return env


def fixture_artifact(item):
    return (item.get('reason') == 'compiler-artifact' and item.get('executable')
            and item.get('target', {}).get('name') == 'bee_node'
            and item.get('profile', {}).get('test'))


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
    env = fixture_build_env(os.environ, scratch, build_dir, grant_raw)
    # Dependencies come from the pre-warmed cache; --locked pins the lock file and Cargo still
    # checks the sums. Registry time inside this window spends the same 45 s deadline.
    argv = FIXTURE_BUILD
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
        if fixture_artifact(item):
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
        launch_env = clean_fixture_env(env)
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


SELFTEST_PATH = ROOT / 'scripts/harness/native-mapping-selftest.py'


def load_selftest():
    """Load the sibling offline selfcheck module by path; nothing is searched for."""
    spec = importlib.util.spec_from_file_location('native_mapping_selftest', SELFTEST_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f'cannot load {SELFTEST_PATH}')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    owner = sys.modules.get(__name__)
    if owner is None:
        # A direct load_module() caller may never register this script; keep the
        # same callable contract by binding to the live globals through a proxy.
        class Bound:
            pass
        owner = Bound()
        owner.__dict__ = globals()
    module.install(owner)
    return module


def selfcheck():
    """Run the offline selfcheck that lives in the sibling module."""
    return load_selftest().selfcheck()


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

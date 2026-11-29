#!/usr/bin/env python3
"""Freeze one build recipe and prove the binary came from the declared source.

`record` builds the crate twice inside one fixed target directory, cleaning only this
crate's artifacts in between, and refuses to report success unless both links produce
byte-identical output. Reproducibility is scoped to that directory: absolute paths are
embedded in the artifact, so a build elsewhere legitimately differs. What the check
proves is that the recorded source really produces the recorded bytes.

`verify` is the gate the isolated-fallback harness was missing: it re-hashes the
binary about to be executed and fails loudly when it is not the recorded one.
"""
import argparse
import hashlib
import json
import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# Only files that can change compiled output; docs and evidence are not build inputs.
INPUTS = ('Cargo.toml', 'Cargo.lock',
          'crates/bee-cli/Cargo.toml', 'crates/bee-cli/build.rs')
INPUT_DIRS = ('crates',)
# The production recipe: the shipping binary carries connectivity, DHT and port mapping, so a
# build identity recorded without features does not describe what an operator installs.
PRODUCTION_FEATURES = 'connectivity,connectivity-dht,connectivity-mapping'


def fail(code):
    print(json.dumps({'status': 'FAIL', 'reason': code}))
    raise SystemExit(1)


def require(ok, code):
    if not ok:
        fail(code)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def manifest():
    """Every tracked build input, as path -> sha256."""
    files = subprocess.run(['git', 'ls-files', *INPUTS, *INPUT_DIRS],
                           cwd=ROOT, capture_output=True, text=True, check=True)
    entries = {}
    for line in files.stdout.splitlines():
        if not line.endswith(('.rs', '.toml', '.lock')):
            continue
        entries[line] = sha(ROOT / line)
    require(bool(entries), 'NO_INPUTS')
    encoded = json.dumps(entries, sort_keys=True, separators=(',', ':')).encode()
    return entries, hashlib.sha256(encoded).hexdigest()


def toolchain():
    def version(argv):
        return subprocess.run(argv, capture_output=True, text=True,
                              check=True).stdout.strip()
    return {'rustc': version(['rustc', '-V']), 'cargo': version(['cargo', '-V'])}


def build(target, features, pins):
    """One sandboxed build with every ambient knob either fixed or cleared."""
    env = {k: os.environ[k] for k in ('HOME', 'PATH') if k in os.environ}
    env.update({
        'CARGO_TARGET_DIR': str(target),
        'TMPDIR': str(target / 'tmp'),
        'LANG': 'C', 'LC_ALL': 'C',
        # An inherited wrapper or RUSTFLAGS silently changes the artifact.
        'RUSTC_WRAPPER': '', 'RUSTC_WORKSPACE_WRAPPER': '',
        'RUSTFLAGS': '', 'CARGO_ENCODED_RUSTFLAGS': '',
    })
    (target / 'tmp').mkdir(parents=True, exist_ok=True)
    argv = ['cargo', 'build', '--release', '-p', 'bee-cli', '--offline',
            '--locked']
    if features:
        argv += ['--features', features]
    env.update(pins)
    log = subprocess.run(argv, cwd=ROOT, env=env, capture_output=True, text=True)
    require(log.returncode == 0, 'BUILD_FAILED')
    binary = target / 'release/bee'
    require(binary.exists(), 'NO_BINARY')
    return binary


def pins_from(path):
    """Environment entries one pin document asks the build to embed.

    Pins are optional by design: the production recipe embeds none, and a deployment that wants
    provenance pins supplies a complete document. A partial document is refused rather than
    silently compiled into a binary that advertises half a provenance record.
    """
    if not path:
        return {}
    document = json.loads(Path(path).read_text())
    required = ('source_manifest_sha256', 'review_sha256', 'authorization_sha256', 'authorization')
    missing = [name for name in required if name not in document]
    require(not missing, 'PIN_DOCUMENT_INCOMPLETE')
    return {
        'MESH_NATIVE_SOURCE_SHA256': document['source_manifest_sha256'],
        'MESH_NATIVE_REVIEW_SHA256': document['review_sha256'],
        'MESH_NATIVE_AUTHORIZATION_SHA256': document['authorization_sha256'],
        'MESH_NATIVE_AUTHORIZATION_JSON': json.dumps(
            document['authorization'], sort_keys=True, separators=(',', ':')),
    }


def record(args):
    entries, digest = manifest()
    pins = pins_from(args.pins)
    versions = toolchain()
    features = PRODUCTION_FEATURES if args.production else args.features
    target = ROOT / 'target-build-identity'
    first = build(target, features, pins)
    first_sha = sha(first)
    # Drop only our own crate; every dependency artifact and its paths stay identical.
    subprocess.run(['cargo', 'clean', '-p', 'bee-cli'], cwd=ROOT,
                   capture_output=True, check=True,
                   env={**os.environ, 'CARGO_TARGET_DIR': str(target)})
    second = build(target, features, pins)
    second_sha = sha(second)
    require(first_sha == second_sha, 'NOT_REPRODUCIBLE')
    built = first_sha
    # Reproducible bytes are only half the claim: the pins must be embedded.
    data = first.read_bytes()
    for value in pins.values():
        require(value.encode() in data, 'PIN_NOT_EMBEDDED')
    head = subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=ROOT,
                          capture_output=True, text=True, check=True).stdout.strip()
    result = {
        'status': 'PASS',
        'head_commit': head,
        'dirty_tracked': subprocess.run(
            ['git', 'status', '--porcelain', '--untracked-files=no'], cwd=ROOT,
            capture_output=True, text=True, check=True).stdout.strip(),
        'features': features,
        'production': bool(args.production),
        'cargo_argv': ['cargo', 'build', '--release', '-p', 'bee-cli',
                       '--offline', '--locked'] +
                      (['--features', features] if features else []),
        'toolchain': versions,
        'cleared_environment': ['RUSTC_WRAPPER', 'RUSTC_WORKSPACE_WRAPPER',
                                'RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS'],
        'pins': {k: v for k, v in pins.items()
                 if k != 'MESH_NATIVE_AUTHORIZATION_JSON'},
        'pins_source': args.pins,
        'input_count': len(entries),
        'source_manifest_sha256': digest,
        'binary_sha256': built,
        'build_root': str(target),
        'reproducible_within_build_root': first_sha == second_sha,
        'independent_builds': [first_sha, second_sha],
    }
    Path(args.output).write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, indent=2))


def verify(args):
    """Refuse to bless a binary that is not the recorded one."""
    document = json.loads(Path(args.record).read_text())
    actual = sha(args.binary)
    entries, digest = manifest()
    problems = []
    if actual != document['binary_sha256']:
        problems.append({'binary_sha256': {'expected': document['binary_sha256'],
                                          'actual': actual}})
    if digest != document['source_manifest_sha256']:
        problems.append({'source_manifest_sha256': {
            'expected': document['source_manifest_sha256'], 'actual': digest}})
    if document.get('dirty_tracked'):
        problems.append({'dirty_tracked_at_build': document['dirty_tracked']})
    status = 'PASS' if not problems else 'FAIL'
    print(json.dumps({'status': status, 'binary': args.binary,
                      'binary_sha256': actual, 'input_count': len(entries),
                      'problems': problems}, indent=2))
    if problems:
        raise SystemExit(1)


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest='mode', required=True)
    for name in ('record', 'verify'):
        command = sub.add_parser(name)
        command.add_argument('--features', default='')
        command.add_argument('--production', action='store_true')
        command.add_argument('--pins', default='')
        command.add_argument('--output', default='')
        command.add_argument('--record', default='')
        command.add_argument('--binary', default='')
    args = parser.parse_args()
    if args.mode == 'record':
        require(bool(args.output), 'OUTPUT_REQUIRED')
        record(args)
    else:
        require(bool(args.record and args.binary), 'RECORD_AND_BINARY_REQUIRED')
        verify(args)


if __name__ == '__main__':
    main()

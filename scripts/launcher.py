"""Portable localhost launcher; only terminate PIDs whose creation tokens we own."""
import argparse
import importlib.metadata
import json
import os
import shutil
import socket
import subprocess
import sys
import time
import uuid
from pathlib import Path
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from dashboard import controller as ctl

RUNTIME = ROOT / 'artifacts/launcher'
STATE = RUNTIME / 'server.json'


def server_state():
    try:
        state = ctl.read_json(STATE)
        if state['root'] == str(ROOT) and state.get('process_token') and ctl.process_identity(state['pid']) == state['process_token']:
            return state
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return None


def port_available():
    try:
        with socket.socket() as probe:
            if os.name == 'nt':
                probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            probe.bind(('127.0.0.1', 8501))
        return True
    except OSError:
        return False


def preflight():
    checks = []
    def record(name, status, detail):
        checks.append(dict(check=name, status=status, detail=detail))
    record('Python', 'READY' if sys.version_info[:2] == (3, 11) else 'WARNING', sys.version.split()[0])
    for package in ('streamlit', 'pandas', 'plotly'):
        try:
            record(package, 'READY', importlib.metadata.version(package))
        except importlib.metadata.PackageNotFoundError:
            record(package, 'BLOCKED', 'Install requirements-dashboard.lock.txt into .venv-dashboard')
    required = ['compose.yaml', 'dashboard/app.py', 'evaluation/protocol.json', '.streamlit/config.toml',
                'snort/snort.lua', 'snort/profiles/baseline.rules', 'snort/profiles/tuned.rules', 'scripts/live.py', 'dashboard/assets/study_snippets.json']
    missing = [name for name in required if not (ROOT / name).is_file()]
    record('Repository', 'BLOCKED' if missing else 'READY', missing or 'Required files present')
    try:
        import tomllib
        config = tomllib.loads((ROOT / '.streamlit/config.toml').read_text(encoding='utf-8'))
        if config['server']['address'] != '127.0.0.1':
            raise ValueError('server.address must be 127.0.0.1')
        compose = (ROOT / 'compose.yaml').read_text(encoding='utf-8')
        if 'internal: true' not in compose or 'cap_drop: [ALL]' not in compose or 'privileged: true' in compose:
            raise ValueError('Lab isolation configuration differs')
        record('Critical configuration', 'READY', 'Loopback dashboard, internal lab, capabilities restricted')
    except (OSError, ValueError, KeyError) as error:
        record('Critical configuration', 'BLOCKED', str(error))
    try:
        space = shutil.disk_usage(ROOT).free
        record('Disk', 'READY' if space >= 1024 ** 3 else 'WARNING', f'{space // (1024 ** 2)} MiB free')
        artifacts = ROOT / 'artifacts'
        artifacts.mkdir(exist_ok=True)
        record('Evidence directory', 'READY' if os.access(artifacts, os.W_OK) else 'BLOCKED', str(artifacts))
    except OSError as error:
        record('Evidence directory', 'BLOCKED', str(error))
    owned = server_state()
    record('Port 8501', 'READY' if owned or port_available() else 'BLOCKED',
           'Project server already running' if owned else 'Available' if port_available() else 'Occupied by another process; no process will be killed')
    if not shutil.which('docker'):
        record('Docker', 'WARNING', 'CLI missing; analytics still available, lab unavailable')
    else:
        try:
            record('Docker Engine', 'READY', ctl.docker(['info', '--format', '{{.ServerVersion}} {{.OSType}}']).strip())
            record('Docker Compose', 'READY', ctl.docker(['compose', 'version']).strip())
            for image in ('snort3-ids-lab:sensor', 'snort3-ids-lab:traffic',
                          'python@sha256:ca2726dd4885e40d7c5eb66c255e5ffa699e5f581c760d2fa1187db12fdd47f3'):
                try:
                    record(image, 'READY', ctl.docker(['image', 'inspect', image, '--format', '{{.Id}}']).strip())
                except RuntimeError:
                    record(image, 'WARNING', 'Missing; build/import images before live demo')
        except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
            record('Docker Engine', 'WARNING', 'Analytics works without Docker. Lab unavailable: ' + str(error))
    status = 'BLOCKED' if any(c['status'] == 'BLOCKED' for c in checks) else 'WARNING' if any(c['status'] == 'WARNING' for c in checks) else 'READY'
    return dict(status=status, root=str(ROOT), checked_at=ctl.now(), checks=checks)


def start():
    # Share the OS reservation only for server launch, not for its lifetime.
    with ctl.reservation():
        existing = server_state()
        if existing:
            try:
                with urlopen('http://127.0.0.1:8501/_stcore/health', timeout=2) as response:
                    if response.read() != b'ok':
                        raise OSError('Health response not ready')
            except OSError as error:
                raise RuntimeError('Owned server exists but is not ready; inspect launcher logs or stop_demo.ps1') from error
            return dict(status='ALREADY_RUNNING', url='http://127.0.0.1:8501', pid=existing['pid'])
        result = preflight()
        if result['status'] == 'BLOCKED':
            raise RuntimeError(json.dumps(result, ensure_ascii=False))
        if not port_available():
            raise RuntimeError('Port 8501 occupied; refusing to stop an unowned process')
        RUNTIME.mkdir(parents=True, exist_ok=True)
        token = uuid.uuid4().hex
        log = RUNTIME / (token + '-stdout.log')
        error_log = RUNTIME / (token + '-stderr.log')
        env = dict(os.environ, PYTHONIOENCODING='utf-8', PYTHONUNBUFFERED='1')
        with log.open('w', encoding='utf-8') as out, error_log.open('w', encoding='utf-8') as err:
            child = subprocess.Popen([sys.executable, str(ROOT / 'scripts/server_entry.py'), token], cwd=ROOT,
                stdin=subprocess.DEVNULL, stdout=out, stderr=err, env=env,
                creationflags=subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP if os.name == 'nt' else 0,
                start_new_session=os.name != 'nt')
        deadline = time.monotonic() + 25
        while time.monotonic() < deadline:
            state = server_state()
            if state and state.get('launch_token') == token:
                try:
                    with urlopen('http://127.0.0.1:8501/_stcore/health', timeout=1) as response:
                        if response.read() == b'ok':
                            state.update(status='READY', ready_at=ctl.now())
                            ctl.atomic(STATE, state)
                            return dict(status='READY', url='http://127.0.0.1:8501', pid=state['pid'], logs=[str(log), str(error_log)])
                except OSError:
                    pass
            if child.poll() is not None:
                break
            time.sleep(.2)
        raise RuntimeError('Streamlit readiness failed; see ' + str(error_log) + '. Use stop_demo.ps1 to recover owned process.')


def stop(lab=False):
    if lab:
        jobs = ctl.reconcile()
        active = next((j for j in jobs if j['state'] in ctl.ACTIVE), None)
        if active:
            ctl.atomic(ctl.job_path(active['job_id']) / 'stop-lab.json', dict(at=ctl.now()))
            ctl.cancel(active['job_id'])
            jid = active['job_id']
        else:
            jid = ctl.submit('stop')
        deadline = time.monotonic() + 330
        while time.monotonic() < deadline:
            job = next(j for j in ctl.reconcile() if j['job_id'] == jid)
            if job['state'] in ctl.TERMINAL:
                break
            time.sleep(.5)
        if job['state'] not in {'COMPLETED', 'CANCELLED'} or (active and not job.get('lab_stopped')):
            raise RuntimeError('Lab cleanup incomplete; preserve evidence and inspect ' + str(ctl.job_path(jid)))
    with ctl.reservation():
        state = server_state()
        if state:
            for pid_key, token_key in [('pid', 'process_token'), ('wrapper_pid', 'wrapper_token')]:
                pid = state.get(pid_key)
                if pid and pid != os.getpid() and ctl.process_identity(pid) == state.get(token_key):
                    # Both identities were recorded by our entrypoint, never selected by name.
                    import signal
                    os.kill(pid, signal.SIGTERM)
            state.update(status='STOPPED', stopped_at=ctl.now())
            ctl.atomic(STATE, state)
    return dict(status='STOPPED', lab_requested=lab,
                active_jobs_continue=not lab and any(j['state'] in ctl.ACTIVE for j in ctl.reconcile()))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=['preflight', 'start', 'stop'])
    parser.add_argument('--lab', action='store_true')
    args = parser.parse_args()
    try:
        result = preflight() if args.action == 'preflight' else start() if args.action == 'start' else stop(args.lab)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 2 if result['status'] == 'BLOCKED' else 0
    except (OSError, RuntimeError, ValueError, KeyError) as error:
        print(json.dumps(dict(status='BLOCKED', error=str(error)), ensure_ascii=False, indent=2))
        return 2


if __name__ == '__main__':
    raise SystemExit(main())

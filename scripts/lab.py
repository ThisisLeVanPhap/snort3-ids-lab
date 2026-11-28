"""Windows host workflow. All Docker operations target this Compose project."""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
if __package__:
    from .runtime_checks import check_snort_files
else:
    from runtime_checks import check_snort_files

ROOT = Path(__file__).resolve().parents[1]
DOCKER = ['docker', '--context', 'desktop-linux']
COMPOSE = DOCKER + ['compose', '-f', str(ROOT / 'compose.yaml')]
SNORT = '/home/snorty/snort3/bin/snort'
CONTROL_CHECK = None
COMMAND_AUDIT = None


@contextmanager
def mutation_lock():
    path = ROOT / 'artifacts' / '.lab.lock'
    path.parent.mkdir(exist_ok=True)
    with path.open('a+b') as handle:
        if path.stat().st_size == 0:
            handle.write(b'0')
            handle.flush()
        handle.seek(0)
        if os.name == 'nt':
            import msvcrt
            try:
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError as error:
                raise RuntimeError('Another lab command is running; wait or use Ctrl+C there') from error
        else:
            import fcntl
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            yield
        finally:
            handle.seek(0)
            if os.name == 'nt':
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(handle, fcntl.LOCK_UN)


def run(args, folder=None, label='command'):
    if CONTROL_CHECK:
        CONTROL_CHECK()
    if COMMAND_AUDIT:
        COMMAND_AUDIT(args, 'START', None)
    try:
        result = _run(args, folder, label)
    except BaseException as error:
        if COMMAND_AUDIT:
            COMMAND_AUDIT(args, 'ERROR', str(error))
        raise
    if COMMAND_AUDIT:
        COMMAND_AUDIT(args, 'END', result)
    return result


def _run(args, folder=None, label='command'):
    try:
        result = subprocess.run(args, cwd=ROOT, capture_output=True, text=True,
                                encoding='utf-8', errors='replace', timeout=120)
    except subprocess.TimeoutExpired as error:
        if folder:
            (folder / (label + '_timeout.log')).write_text(str(error), encoding='utf-8')
        raise
    if folder:
        (folder / (label + '_stdout.log')).write_text(result.stdout, encoding='utf-8')
        (folder / (label + '_stderr.log')).write_text(result.stderr, encoding='utf-8')
        (folder / (label + '_exit.json')).write_text(str(result.returncode))
    if result.returncode:
        raise RuntimeError(f'{args}: exit {result.returncode}\n{result.stderr}')
    return result.stdout.strip()


def compose(*args, **kwargs):
    return run(COMPOSE + list(args), **kwargs)


def check():
    run(DOCKER + ['version'])
    if run(DOCKER + ['info', '--format', '{{.OSType}}']) != 'linux':
        raise RuntimeError('Gate A requires Linux Engine')
    compose('version')
    if shutil.disk_usage(ROOT).free < 1024 ** 3:
        raise RuntimeError('Less than 1 GiB free on evidence drive')


def start_lab(folder=None):
    """Reuse prepared images for reliable/offline demos; build only when missing."""
    check()
    missing = False
    for image in ('snort3-ids-lab:sensor', 'snort3-ids-lab:traffic'):
        try:
            run(DOCKER + ['image', 'inspect', image])
        except RuntimeError:
            missing = True
    compose('up', '-d', *(['--build'] if missing else []), folder=folder, label='start')
    ensure_sensor_namespace(folder)


def ensure_sensor_namespace(folder=None):
    """Repair a stale service:web namespace once, before starting capture/traffic."""
    def owned(service):
        identifier=compose('ps','-q',service)
        if not identifier:
            raise RuntimeError('Missing project service: '+service)
        info=json.loads(run(DOCKER+['inspect',identifier]))[0]
        labels=info['Config'].get('Labels') or {}
        if (labels.get('com.docker.compose.project')!='snort3-ids-lab' or
                labels.get('com.docker.compose.service')!=service):
            raise RuntimeError('Service ownership mismatch: '+service)
        return identifier
    owned('web');owned('sensor')
    web=compose('exec','-T','web','readlink','/proc/self/ns/net')
    sensor=compose('exec','-T','sensor','readlink','/proc/self/ns/net')
    before=sensor
    if sensor!=web:
        compose('up','-d','--no-deps','--force-recreate','sensor',folder=folder,label='sensor_namespace_repair')
        owned('sensor')
        sensor=compose('exec','-T','sensor','readlink','/proc/self/ns/net')
        if sensor!=web:
            raise RuntimeError('Sensor network namespace mismatch after bounded repair')
    if folder is not None:
        write_json(folder/'sensor_namespace.json',dict(web=web,sensor_before=before,sensor_after=sensor,repaired=before!=web))
    return before!=web


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False), encoding='utf-8')


def analyze(pcap, folder, prepared=False):
    if not pcap.is_file() or pcap.stat().st_size <= 24:
        raise ValueError('PCAP missing or empty')
    if not prepared:
        for name in ('snort.lua', 'local.rules'):
            shutil.copy2(ROOT / 'snort' / name, folder / name)
    image = json.loads(run(DOCKER + ['image', 'inspect', 'snort3-ids-lab:sensor']))[0]
    prefix = DOCKER + ['run', '--rm', '--network', 'none', '--cap-drop', 'ALL',
                       '--security-opt', 'no-new-privileges:true',
                       '-v', f'{folder}:/out', '-v', f'{pcap}:/input.pcap:ro',
                       image['Id'], SNORT]
    config = ['-c', '/out/snort.lua', '-R', '/out/local.rules']
    run(prefix + ['-T'] + config, folder, 'config')
    check_snort_files(folder, 'config')
    command = prefix + config + ['--daq', 'pcap', '-r', '/input.pcap',
                                '-A', 'alert_json', '-l', '/out', '-k', 'none']
    write_json(folder / 'snort_command.json', command)
    run(command, folder, 'snort')
    check_snort_files(folder)
    alert_path = folder / 'alert_json.txt'
    if not alert_path.exists():
        raise RuntimeError('Snort JSON logger did not create alert_json.txt')
    alerts = [json.loads(line) for line in alert_path.read_text().splitlines() if line.strip()]
    stdout = (folder / 'snort_stdout.log').read_text()
    analyzed = re.search(r'analyzed:\s+(\d+)', stdout)
    if not analyzed or int(analyzed[1]) == 0:
        raise RuntimeError('Snort did not analyze any packets')
    return alerts, image['Id']


def experiment(scenario=None, existing=None):
    check()
    folder = ROOT / 'artifacts' / 'runs' / (
        datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:8])
    folder.mkdir(parents=True)
    manifest = dict(run_id=folder.name, scenario_id=scenario or 'OFFLINE',
                    timestamp=datetime.now(timezone.utc).isoformat(), status='FAIL',
                    rule='1:1000001:1')
    try:
        pcap = folder / 'capture.pcap'
        if existing:
            shutil.copy2(existing, pcap)
        else:
            compose('up', '-d', 'web', 'traffic', 'sensor', folder=folder, label='start')
            network = json.loads(run(DOCKER + ['network', 'inspect', 'snort3-ids-lab_lab']))[0]
            if not network['Internal']:
                raise RuntimeError('Lab network is not internal')
            identities = {}
            for service in ('web', 'traffic', 'sensor'):
                cid = compose('ps', '-q', service)
                identities[service] = json.loads(run(DOCKER + ['inspect', cid]))[0]
                if identities[service]['HostConfig']['PortBindings']:
                    raise RuntimeError('Unexpected published port')
            src = next(iter(identities['traffic']['NetworkSettings']['Networks'].values()))['IPAddress']
            dst = next(iter(identities['web']['NetworkSettings']['Networks'].values()))['IPAddress']
            ns = {}
            for service in ('web', 'sensor'):
                ns[service] = compose('exec', '-T', service, 'readlink', '/proc/self/ns/net')
            if ns['web'] != ns['sensor']:
                raise RuntimeError('Network namespaces differ')
            route = json.loads(compose('exec', '-T', 'sensor', 'ip', '-j', 'route', 'get', src))[0]
            interface = route['dev']
            manifest.update(source=src, destination=dst, port=8080, interface=interface,
                            namespaces=ns, containers={k: v['Id'] for k, v in identities.items()})
            write_json(folder / 'network.json', network)
            (folder / 'compose.yaml').write_text(compose('config'), encoding='utf-8')
            path = '/health' if scenario == 'CORE-001' else '/admin'
            manifest['request'] = 'GET ' + path
            remote = '/evidence/runs/' + folder.name
            capture = f'tcpdump -Z root -p -U -i {interface} -s 0 -w {remote}/capture.pcap "tcp and host {src} and host {dst} and port 8080" >{remote}/capture_stdout.log 2>{remote}/capture_stderr.log & echo $! >{remote}/capture.pid'
            compose('exec', '-T', 'sensor', 'sh', '-c', capture)
            try:
                for _ in range(100):
                    log = folder / 'capture_stderr.log'
                    if log.exists() and 'listening on' in log.read_text():
                        break
                    time.sleep(.1)
                else:
                    raise RuntimeError('Capture did not become ready')
                client = f"import urllib.request; r=urllib.request.urlopen('http://{dst}:8080{path}',timeout=5); print(r.status); print(r.read().decode()); assert r.status==200"
                compose('exec', '-T', 'traffic', 'python', '-c', client,
                        folder=folder, label='http')
                time.sleep(.5)
            finally:
                compose('exec', '-T', 'sensor', 'sh', '-c',
                        f'kill -INT $(cat {remote}/capture.pid)')
            for _ in range(100):
                if 'packets captured' in (folder / 'capture_stderr.log').read_text():
                    break
                time.sleep(.1)
            else:
                raise RuntimeError('Capture did not close cleanly')
            packets = compose('exec', '-T', 'sensor', 'tcpdump', '-Z', 'root', '-nn', '-A', '-r',
                              remote + '/capture.pcap', folder=folder, label='packets')
            for token in (f'{src}.', f'{dst}.8080 > {src}.', 'Flags [S]', 'Flags [S.]',
                          'GET ' + path, 'HTTP/1.1 200'):
                if token not in packets:
                    raise RuntimeError('Missing capture evidence: ' + token)
            compose('logs', '--no-color', 'web', folder=folder, label='web')
        alerts, image = analyze(pcap, folder)
        manifest['snort_version'] = run(DOCKER + ['run', '--rm', '--network', 'none',
            '--cap-drop', 'ALL', image, SNORT, '-V'], folder=folder, label='version')
        manifest['image_reference'] = image
        manifest['upstream_image'] = 'ciscotalos/snort3@sha256:f15f714fd61ade114b1039687dd43352cae26cd6401b89f2b03404e0d21e322f'
        manifest['configuration'] = ['snort.lua', 'local.rules']
        matching = [a for a in alerts if a.get('rule') == '1:1000001:1']
        if scenario:
            expected = 0 if scenario == 'CORE-001' else '>=1'
            if (scenario == 'CORE-001' and matching) or (scenario == 'CORE-002' and not matching):
                raise RuntimeError('Custom rule alert count violates scenario expectation')
            for alert in matching:
                if not alert['src_ap'].startswith(manifest['source'] + ':') or alert['dst_ap'] != manifest['destination'] + ':8080':
                    raise RuntimeError('Alert endpoints do not match captured traffic')
        else:
            expected = None
        manifest.update(status='PASS', image_id=image, snort_exit_code=0)
        write_json(folder / 'validation.json', dict(status='PASS', expected_alerts=expected,
                   observed_custom_alerts=len(matching), total_alerts=len(alerts)))
    except Exception as error:
        manifest['error'] = str(error)
        write_json(folder / 'validation.json', dict(status='FAIL', error=str(error)))
        raise
    finally:
        manifest['sha256'] = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                              for p in folder.iterdir() if p.is_file() and p.name != 'manifest.json'}
        write_json(folder / 'manifest.json', manifest)
        print(folder)


def main():
    def interrupt(signum, frame):
        raise KeyboardInterrupt()

    signal.signal(signal.SIGINT, interrupt)
    if hasattr(signal, 'SIGBREAK'):
        signal.signal(signal.SIGBREAK, interrupt)
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=['check', 'start', 'stop', 'demo', 'analyze', 'validate',
                                         'live-demo', 'live-status', 'live-alerts', 'scenarios', 'scenario'])
    parser.add_argument('--pcap', type=Path)
    parser.add_argument('--run', type=Path)
    parser.add_argument('--scenario', default='LIVE-002')
    parser.add_argument('--profile', choices=['baseline', 'tuned'])
    parser.add_argument('--mode', choices=['offline', 'live'], default='live')
    args = parser.parse_args()
    if args.action in ('check', 'validate', 'live-status', 'live-alerts', 'scenarios'):
        execute(args, parser)
    else:
        with mutation_lock():
            execute(args, parser)


def execute(args, parser):
    if args.action in ('demo', 'live-demo', 'analyze') and args.profile not in (None, 'baseline'):
        parser.error('Legacy workflows use baseline; use scenario for tuned profiles')
    if args.action == 'scenarios':
        from scenarios import SCENARIOS, specification
        print(json.dumps([specification(s, args.profile or 'tuned', args.mode) for s in SCENARIOS], indent=2))
    elif args.action == 'scenario':
        from scenarios import execute as execute_scenario
        execute_scenario(args.scenario, args.profile or 'tuned', args.mode, args.pcap.resolve() if args.pcap else None)
    elif args.action == 'live-demo':
        if args.scenario not in ('LIVE-001', 'LIVE-002'):
            parser.error('live-demo requires LIVE-001 or LIVE-002')
        from live import live_demo
        live_demo(args.scenario)
    elif args.action in ('live-status', 'live-alerts'):
        from live import show
        if not args.run:
            parser.error('--run is required')
        show(args.run.resolve(), alerts_only=args.action == 'live-alerts')
    elif args.action == 'check':
        check()
    elif args.action == 'start':
        start_lab()
    elif args.action == 'stop':
        from live import stop_owned
        stop_owned()
        compose('down')
    elif args.action == 'demo':
        experiment('CORE-001')
        experiment('CORE-002')
    elif args.action == 'validate':
        if not args.run:
            parser.error('--run is required')
        manifest = json.loads((args.run / 'manifest.json').read_text(encoding='utf-8'))
        for name, expected in manifest['sha256'].items():
            if hashlib.sha256((args.run / name).read_bytes()).hexdigest() != expected:
                raise RuntimeError('Evidence hash mismatch: ' + name)
        if manifest['status'] != 'PASS':
            raise RuntimeError('Run did not pass')
        validation = json.loads((args.run / 'validation.json').read_text(encoding='utf-8'))
        print(json.dumps(validation, indent=2))
    else:
        if not args.pcap or not args.pcap.is_file():
            parser.error('--pcap must reference an existing file')
        experiment(existing=args.pcap.resolve())


if __name__ == '__main__':
    main()

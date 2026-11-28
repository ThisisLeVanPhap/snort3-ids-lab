"""Bounded live sessions sharing the protected web network namespace."""
import hashlib
import json
import re
import shutil
import subprocess
import time
import uuid
from datetime import datetime, timezone
if __package__:
    from .runtime_checks import check_snort_diagnostics, check_snort_files, check_capture_counters
else:
    from runtime_checks import check_snort_diagnostics, check_snort_files, check_capture_counters

from lab import ROOT, DOCKER, SNORT, check, compose, run, write_json, ensure_sensor_namespace


def now():
    return datetime.now(timezone.utc).isoformat()


def inspect(container):
    return json.loads(run(DOCKER + ['inspect', container]))[0]


def records(folder):
    path = folder / 'alert_json.txt'
    if not path.is_file():
        raise RuntimeError('Snort has not created the JSON alert file')
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def logs(container, folder, label):
    result = subprocess.run(DOCKER + ['logs', container], capture_output=True,
                            text=True, encoding='utf-8', errors='replace', timeout=15)
    (folder / (label + '_stdout.log')).write_text(result.stdout, encoding='utf-8')
    (folder / (label + '_stderr.log')).write_text(result.stderr, encoding='utf-8')
    if result.returncode:
        raise RuntimeError('Cannot collect logs for ' + container)
    return result.stdout + result.stderr


def ready(container, folder, label, marker):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        text = logs(container, folder, label)
        if label == 'snort':
            check_snort_diagnostics(text)
        if not inspect(container)['State']['Running']:
            raise RuntimeError(label + ' exited before readiness: ' + text)
        if marker in text:
            return
        time.sleep(.2)
    raise TimeoutError(label + ' readiness timeout')


def finish(container, folder, label, require_success=True):
    state = inspect(container)['State']
    forced = False
    if state['Running']:
        run(DOCKER + ['kill', '--signal', 'SIGINT', container])
        deadline = time.monotonic() + 15
        while inspect(container)['State']['Running'] and time.monotonic() < deadline:
            time.sleep(.2)
        if inspect(container)['State']['Running']:
            forced = True
            run(DOCKER + ['kill', container])
    state = inspect(container)['State']
    text = logs(container, folder, label)
    write_json(folder / (label + '_state.json'), state)
    if label == 'snort' and require_success:
        check_snort_diagnostics(text)
    if forced or (require_success and state['ExitCode'] != 0):
        raise RuntimeError(label + ' did not exit cleanly: ' + str(state))


def cleanup_owned(owned, folder):
    """Clean confirmed launches strictly; resolve uncertain launch reservations.

    A control checkpoint can cancel before `docker run` starts. Conversely an
    interrupt can arrive after creation but before its result is returned. Only
    unconfirmed reservations need this exact-name + ownership-label probe.
    """
    errors = []
    for container, label, confirmed in reversed(owned):
        if not confirmed:
            try:
                present = run(DOCKER + ['ps', '-aq', '--filter', 'name=^/' + re.escape(container) + '$',
                    '--filter', 'label=it4015.live.run=' + folder.name,
                    '--filter', 'label=it4015.live.process=' + label,
                    '--filter', 'label=it4015.live.project=snort3-ids-lab'])
            except Exception as error:
                errors.append(str(error))
                continue
            if not present:
                continue
        try:
            finish(container, folder, label, require_success=False)
        except Exception as error:
            errors.append(str(error))
        try:
            run(DOCKER + ['rm', '-f', container])
        except Exception as error:
            errors.append(str(error))
    return errors


def live_demo(scenario, checksum='none', spec=None, observer=None):
    progress_callback = observer
    check()
    folder = ROOT / 'artifacts' / 'runs' / (
        datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-live-' + uuid.uuid4().hex[:8])
    folder.mkdir(parents=True)
    if progress_callback:
        progress_callback('STARTING', folder)
    manifest = dict(run_id=folder.name, scenario_id=scenario, mode='live',
                    started_at=now(), status='RUNNING', rule='1:1000001:1',
                    checksum=checksum, containers={})
    owned = []
    validation = dict(status='FAIL')
    mode = spec['execution_mode'] if spec else 'live'
    manifest['mode'] = mode
    if spec:
        manifest.update(scenario_metadata=spec, rule_profile=spec['rule_profile'],
                        rule=spec['expected_rule_or_inspector'])
    try:
        compose('up', '-d', 'web', 'traffic', 'sensor', folder=folder, label='start')
        ensure_sensor_namespace(folder)
        web = inspect(compose('ps', '-q', 'web'))
        traffic = inspect(compose('ps', '-q', 'traffic'))
        network = json.loads(run(DOCKER + ['network', 'inspect', 'snort3-ids-lab_lab']))[0]
        if not network['Internal']:
            raise RuntimeError('Lab network must be internal')
        for endpoint in (web, traffic):
            if endpoint['HostConfig']['PortBindings'] or len(endpoint['NetworkSettings']['Networks']) != 1:
                raise RuntimeError('Endpoint isolation check failed')
        src = next(iter(traffic['NetworkSettings']['Networks'].values()))['IPAddress']
        dst = next(iter(web['NetworkSettings']['Networks'].values()))['IPAddress']
        route = json.loads(compose('exec', '-T', 'sensor', 'ip', '-j', 'route', 'get', src))[0]
        interface = route['dev']
        manifest.update(source=src, destination=dst, port=8080, interface=interface, daq='afpacket',
                        web_container=web['Id'], traffic_container=traffic['Id'])
        write_json(folder / 'network.json', network)
        # Probe readiness on loopback, before live capture, keeping test traffic separate.
        probe = "import urllib.request; assert urllib.request.urlopen('http://127.0.0.1:8080/health',timeout=1).status==200"
        deadline = time.monotonic() + 15
        while True:
            try:
                compose('exec', '-T', 'web', 'python', '-c', probe)
                break
            except RuntimeError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(.2)
        image = inspect(compose('ps', '-q', 'sensor'))['Image']
        manifest['image_digest'] = image
        manifest['upstream_image'] = 'ciscotalos/snort3@sha256:f15f714fd61ade114b1039687dd43352cae26cd6401b89f2b03404e0d21e322f'
        if spec:
            from scenarios import prepare
            prepare(folder, spec, dst)
        else:
            for name in ('snort.lua', 'local.rules'):
                shutil.copy2(ROOT / 'snort' / name, folder / name)
        base = DOCKER + ['run', '--rm', '--network', 'none', '--cap-drop', 'ALL',
                         '-v', f'{folder}:/out', image, SNORT]
        manifest['snort_version'] = run(base + ['-V'], folder, 'version')
        run(base + ['--daq-list'], folder, 'daq')
        run(base + ['-T', '-c', '/out/snort.lua', '-R', '/out/local.rules'],
            folder, 'config')
        check_snort_files(folder, 'config')
        config = ['-c', '/config/snort.lua', '-R', '/config/local.rules']
        container_prefix = DOCKER + ['run', '-d', '--init', '--network', 'container:' + web['Id'],
            '--cap-drop', 'ALL', '--cap-add', 'NET_RAW', '--security-opt', 'no-new-privileges:true',
            '--label', 'it4015.live.run=' + folder.name,
            '--label', 'it4015.live.project=snort3-ids-lab',
            '-v', f'{folder}:/out', '-v', f'{folder}:/config:ro']

        def launch(label, command):
            name = 'snort3-ids-lab-' + label + '-' + uuid.uuid4().hex[:10]
            # Register the exact owned name before launch so Ctrl+C can still clean it up.
            owned.append([name, label, False])
            prefix = list(container_prefix)
            runtime_image = image
            if label == 'nmap':
                prefix[prefix.index('--network') + 1] = 'container:' + traffic['Id']
                cap_index = prefix.index('--cap-add')
                del prefix[cap_index:cap_index + 2]
                runtime_image = traffic['Image']
            run(prefix + ['--name', name, '--label', 'it4015.live.process=' + label,
                runtime_image] + command, folder, label + '_launch')
            owned[-1][2] = True
            identity = inspect(name)
            manifest['containers'][label] = identity['Id']
            write_json(folder / (label + '_process.json'), identity)
            write_json(folder / 'manifest.json', manifest)
            return name

        packet_filter = f'tcp and host {src} and host {dst}'
        if not spec or spec['scenario_type'] == 'http':
            packet_filter += ' and port 8080'
        manifest['capture_buffer_kib']=4096
        capture = launch('capture', ['tcpdump', '--immediate-mode', '-B', '4096', '-Z', 'root', '-p', '-U', '-i', interface,
            '-s', '0', '-w', '/out/capture.pcap', packet_filter])
        ready(capture, folder, 'capture', 'listening on')
        command = ['stdbuf', '-oL', '-eL', SNORT] + config + [
            '--daq', 'afpacket', '--daq-mode', 'passive', '-i', interface,
            '-A', 'alert_json', '-l', '/out', '-k', checksum, '--bpf', packet_filter]
        manifest['snort_command'] = command if mode == 'live' else None
        sensor = None
        if mode == 'live':
            sensor = launch('snort', command)
            ready(sensor, folder, 'snort', '++ [0] ' + interface)
            if 'afpacket DAQ configured to passive.' not in (folder / 'snort_stdout.log').read_text():
                raise RuntimeError('DAQ did not confirm passive mode')
        manifest['ready_at'] = now()
        observer = sensor or compose('ps', '-q', 'sensor')
        sensor_ns = run(DOCKER + ['exec', observer, 'readlink', '/proc/self/ns/net'])
        web_ns = compose('exec', '-T', 'web', 'readlink', '/proc/self/ns/net')
        if sensor_ns != web_ns:
            raise RuntimeError('Snort and web namespace mismatch')
        manifest['network_namespace'] = sensor_ns
        run(DOCKER + ['exec', observer, 'sh', '-c', 'grep CapEff /proc/self/status'],
            folder, 'capabilities')
        write_json(folder / 'process.json', inspect(observer))
        path = spec['path'] if spec else ('/health' if scenario == 'LIVE-001' else '/admin')
        manifest.update(request=(spec['method'] if spec else 'GET') + ' ' + path, request_at=now())
        write_json(folder / 'manifest.json', manifest)
        print('READY', folder, flush=True)
        if progress_callback:
            progress_callback('READY', folder)
            progress_callback('RUNNING', folder)
        if spec and spec.get('scan'):
            # Target comes only from this verified Compose web endpoint, never CLI input.
            current = inspect(compose('ps', '-q', 'web'))
            if current['Id'] != web['Id'] or current['NetworkSettings']['Networks'] != web['NetworkSettings']['Networks']:
                raise RuntimeError('Web endpoint changed before scan')
            manifest['traffic_image_digest'] = traffic['Image']
            manifest.update(request=None, ports=list(range(8064, 8096)))
            compose('exec', '-T', 'traffic', 'nmap', '--version', folder=folder, label='nmap_version')
            rate = spec.get('scan_rate', 10)
            if rate not in (2, 10):
                raise ValueError('Unsupported controlled scan rate')
            scan_command = ['nmap', '--unprivileged', '-sT', '-Pn', '-n', '--max-retries', '1',
                '--max-rate', str(rate), '--host-timeout', '60s', '-p', '8064-8095', dst]
            manifest['traffic_command'] = scan_command
            scanner = launch('nmap', scan_command)
            deadline = time.monotonic() + 65
            while inspect(scanner)['State']['Running']:
                if time.monotonic() >= deadline:
                    raise TimeoutError('Nmap exceeded bounded scan duration')
                time.sleep(.2)
            finish(scanner, folder, 'nmap')
            nmap_output = logs(scanner, folder, 'nmap')
            from scenarios import validate_nmap
            validate_nmap(nmap_output)
        elif spec and spec.get('tcp_probe'):
            ports = spec['probe_ports']
            if not ports or not set(ports).issubset(set(range(8064, 8096))):
                raise ValueError('TCP probe ports must remain in the lab port set')
            manifest.update(request=None, ports=ports)
            client = (
                "import socket,time,json,errno; results=[]\n"
                f"for _ in range({spec['count']}):\n"
                f" for port in {ports!r}:\n"
                "  s=socket.socket(); s.settimeout(2)\n"
                f"  code=s.connect_ex(('{dst}',port)); s.close()\n"
                "  assert code == (0 if port==8080 else errno.ECONNREFUSED), (port,code)\n"
                f"  results.append([port,code]); time.sleep({spec['interval']})\n"
                "print(json.dumps(results))")
            manifest['traffic_command'] = ['python', '-c', client]
            compose('exec', '-T', 'traffic', 'python', '-c', client, folder=folder, label='tcp')
        else:
            method = spec['method'] if spec else 'GET'
            response = spec['response'] if spec else 200
            count = spec.get('count', 1) if spec else 1
            interval = spec.get('interval', .2) if spec else .2
            client = ("import http.client,time\n" + f"for _ in range({count}):\n"
                f" c=http.client.HTTPConnection('{dst}',8080,timeout=5); c.request({method!r},{path!r})\n"
                f" r=c.getresponse(); print(r.status); print(r.read().decode()); assert r.status=={response}\n"
                f" c.close(); time.sleep({interval})")
            manifest['traffic_command'] = ['python', '-c', client]
            compose('exec', '-T', 'traffic', 'python', '-c', client, folder=folder, label='http')
        # Wait for a new live record, bounded by the packet-processing timeout.
        deadline = time.monotonic() + (5 if sensor else .5)
        while time.monotonic() < deadline:
            if sensor and not inspect(sensor)['State']['Running']:
                raise RuntimeError('Snort exited during the request')
            expects_alert = spec['expected_alert'] if spec else scenario == 'LIVE-002'
            if sensor and expects_alert and (folder / 'alert_json.txt').exists() and records(folder):
                manifest['alert_observed_while_running_at'] = now()
                break
            time.sleep(.2)
        manifest['alive_after_request'] = inspect(sensor)['State']['Running'] if sensor else None
        if sensor and expects_alert and 'alert_observed_while_running_at' not in manifest:
            raise RuntimeError('No JSON alert became visible while Snort was running')
        if sensor:
            finish(sensor, folder, 'snort')
            manifest['snort_exit_code'] = inspect(sensor)['State']['ExitCode']
        deadline = time.monotonic() + 5
        while (not (folder / 'capture.pcap').exists() or (folder / 'capture.pcap').stat().st_size <= 24):
            if time.monotonic() >= deadline:
                raise RuntimeError('Capture did not write packet data')
            time.sleep(.1)
        finish(capture, folder, 'capture')
        manifest['capture_counters']=check_capture_counters((folder/'capture_stderr.log').read_text(encoding='utf-8'))
        packet_output = run(DOCKER + ['run', '--rm', '--network', 'none', '--cap-drop', 'ALL',
            '-v', f'{folder}:/out:ro', image, 'tcpdump', '-Z', 'root', '-nn', '-A',
            '-r', '/out/capture.pcap'], folder, 'packets')
        if spec and spec.get('scan'):
            ports = set(re.findall(re.escape(dst) + r'\.(\d+): Flags \[S\]', packet_output))
            if set(map(int, ports)) != set(range(8064, 8096)) or 'Flags [R' not in packet_output:
                raise RuntimeError('PCAP does not confirm 32 destination ports and negative replies')
            manifest['observed_scan_ports'] = sorted(map(int, ports))
            tokens = (f'{src}.', f'{dst}.8080 > {src}.')
        elif spec and spec.get('tcp_probe'):
            ports = set(map(int, re.findall(re.escape(dst) + r'\.(\d+): Flags \[S\]', packet_output)))
            if ports != set(spec['probe_ports']):
                raise RuntimeError('TCP probe capture port set differs from specification')
            tokens = (f'{src}.', f'{dst}.')
        else:
            tokens = ((spec['method'] if spec else 'GET') + ' ' + path,
                'HTTP/1.1 ' + str(spec['response'] if spec else 200), f'{src}.', f'{dst}.8080 > {src}.')
        for token in tokens:
            if token not in packet_output:
                raise RuntimeError('Capture evidence missing: ' + token)
        compose('logs', '--no-color', 'web', folder=folder, label='web')
        if mode == 'offline':
            from lab import analyze
            analyze(folder / 'capture.pcap', folder, prepared=True)
            manifest['daq'] = 'pcap'
            manifest['snort_exit_code'] = 0
            manifest['snort_command'] = json.loads((folder / 'snort_command.json').read_text())
        alerts = records(folder)
        if spec:
            from scenarios import matching, validate_alerts
            custom = matching(alerts, spec)
            validation.update(validate_alerts(alerts, spec))
        else:
            custom = [a for a in alerts if a.get('rule') == '1:1000001:1']
        for alert in custom:
            if (not spec or spec['scenario_type'] == 'http') and (not alert['src_ap'].startswith(src + ':') or alert['dst_ap'] != dst + ':8080'):
                raise RuntimeError('Wrong live alert endpoint')
            if spec and spec['scenario_type'] == 'scan':
                if {alert['src_ap'].rsplit(':', 1)[0], alert['dst_ap'].rsplit(':', 1)[0]} != {src, dst}:
                    raise RuntimeError('Port scan event endpoints differ from lab endpoints')
        observed = len(custom)
        expected_count = spec['expected_alert'] if spec else scenario == 'LIVE-002'
        validation.update(expected_custom_alerts='>=1' if expected_count else 0,
                          observed_custom_alerts=observed, total_alerts=len(alerts))
        if not spec and ((scenario == 'LIVE-001' and observed) or (scenario == 'LIVE-002' and not observed)):
            raise RuntimeError('Live alert count does not meet scenario expectation')
        counters = re.search(r'analyzed:\s+(\d+)', (folder / 'snort_stdout.log').read_text())
        if not counters or int(counters[1]) == 0:
            raise RuntimeError('Missing positive Snort packet counter')
        validation.update(status='PASS', analyzed_packets=int(counters[1]))
        manifest['status'] = 'PASS'
    except BaseException as error:
        manifest.update(status='FAIL', error=str(error) or type(error).__name__)
        manifest['failure_category'] = 'detection_mismatch' if isinstance(error, AssertionError) else 'execution_failure'
        validation['error'] = manifest['error']
        raise
    finally:
        cleanup_errors = cleanup_owned(owned, folder)
        if cleanup_errors:
            manifest.update(status='FAIL', cleanup_errors=cleanup_errors)
            validation.update(status='FAIL', cleanup_errors=cleanup_errors)
        manifest['finished_at'] = now()
        write_json(folder / 'validation.json', validation)
        manifest['sha256'] = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
            for p in folder.iterdir() if p.is_file() and p.name != 'manifest.json'}
        write_json(folder / 'manifest.json', manifest)
        print(folder, flush=True)
        if cleanup_errors:
            raise RuntimeError('Live process cleanup failed; see manifest')
    for alert in records(folder):
        print(json.dumps(dict(scenario_id=scenario, **alert), ensure_ascii=False))
    return folder


def show(folder, alerts_only=False):
    manifest = json.loads((folder / 'manifest.json').read_text(encoding='utf-8'))
    if manifest.get('mode') != 'live':
        raise ValueError('Expected a live run directory')
    if not alerts_only:
        state = dict(run_id=manifest['run_id'], status=manifest['status'])
        if manifest['status'] == 'RUNNING' and manifest['containers'].get('snort'):
            state['process'] = inspect(manifest['containers']['snort'])['State']
        print(json.dumps(state, indent=2))
    else:
        for alert in records(folder):
            print(json.dumps(dict(scenario_id=manifest['scenario_id'],
                scenario_source='manifest', **alert), ensure_ascii=False))


def stop_owned():
    """Recover only live containers carrying this project's explicit ownership label."""
    containers = run(DOCKER + ['ps', '-aq', '--filter',
        'label=it4015.live.project=snort3-ids-lab']).splitlines()
    for container in containers:
        info = inspect(container)
        run_id = info['Config']['Labels']['it4015.live.run']
        if not re.fullmatch(r'\d{8}T\d{6}Z-live-[a-f0-9]{8}', run_id):
            raise RuntimeError('Unexpected live run identity')
        folder = ROOT / 'artifacts' / 'runs' / run_id
        label = info['Config']['Labels'].get('it4015.live.process',
            'snort' if SNORT in info['Args'] else 'capture')
        try:
            finish(container, folder, label, require_success=False)
        finally:
            run(DOCKER + ['rm', '-f', container])
        path = folder / 'manifest.json'
        manifest = json.loads(path.read_text())
        manifest.update(status='FAIL', error='Recovered abandoned live session', finished_at=now())
        write_json(folder / 'validation.json', dict(status='FAIL', error=manifest['error']))
        manifest['sha256'] = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
            for p in folder.iterdir() if p.is_file() and p.name != 'manifest.json'}
        write_json(path, manifest)

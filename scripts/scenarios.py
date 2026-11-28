"""Scenario registry and explicit rule/configuration profiles."""
import hashlib
import json
import shutil
import uuid
from datetime import datetime, timezone

from lab import ROOT, DOCKER, SNORT, analyze, check, run, write_json


SCENARIOS = {}
for index, path in enumerate(('/health', '/admin', '/administrator', '/admin?source=lab', '/admin/', '/'), 1):
    SCENARIOS[f'HTTP-{index:03}'] = dict(method='GET', path=path,
        response=200 if path in ('/health', '/admin') else 404,
        tuned_alert=path in ('/admin', '/admin?source=lab'), baseline_alert=path.startswith('/admin'))
SCENARIOS['HTTP-007'] = dict(method='POST', path='/admin', response=501,
    tuned_alert=False, baseline_alert=True)
SCENARIOS['HTTP-008'] = dict(method='GET', path='/%61dmin', response=404,
    tuned_alert=True, baseline_alert=True)
for number in range(1, 5):
    SCENARIOS[f'SCAN-{number:03}'] = dict(method='GET', path='/health', response=200,
        scan=number != 1, tuned_alert=number != 1, baseline_alert=number != 1)

# Evaluation labels and extra traffic definitions are frozen before execution.
EVALUATION_CASES = {case['scenario_id']: case for case in
    json.loads((ROOT / 'evaluation' / 'protocol.json').read_text(encoding='utf-8'))['cases']}
for identifier, case in EVALUATION_CASES.items():
    if identifier not in SCENARIOS:
        traffic = case['traffic_spec']
        SCENARIOS[identifier] = dict(method=traffic.get('method', 'GET'),
            path=traffic.get('path', '/health'), response=traffic.get('response', 200),
            scan=traffic['kind'] == 'nmap', tcp_probe=traffic['kind'] == 'tcp',
            count=traffic.get('count', 1), interval=traffic.get('interval', .2),
            probe_ports=traffic.get('ports') if traffic['kind'] == 'tcp' else None,
            scan_rate=traffic.get('max_rate', 10),
            baseline_alert=case['expected_signature_match']['baseline'],
            tuned_alert=case['expected_signature_match']['tuned'])


def validate_nmap(output):
    if 'timed out' in output.lower() or 'host timeout' in output.lower():
        raise TimeoutError('Nmap reported a host timeout')
    if '8080/tcp open' not in output:
        raise RuntimeError('Nmap did not confirm the expected open port')


def specification(identifier, profile, mode):
    if identifier not in SCENARIOS:
        raise ValueError('Unknown scenario: ' + identifier)
    if profile not in ('baseline', 'tuned') or mode not in ('live', 'offline'):
        raise ValueError('Invalid rule profile or execution mode')
    spec = dict(SCENARIOS[identifier])
    scan = identifier.startswith('SCAN')
    spec.update(scenario_id=identifier, scenario_type='scan' if scan else 'http',
        description=('Limited TCP connect scan' if spec.get('scan') else spec['method'] + ' ' + spec['path']),
        traffic_spec=(dict(kind='nmap', ports='8064-8095', max_rate=10, max_retries=1,
                           host_timeout_seconds=60, target_source='verified Compose web endpoint')
                      if spec.get('scan') else dict(kind='http', method=spec['method'],
                                                   path=spec['path'], port=8080)),
        detection_goal='port_scan inspector' if scan else 'HTTP signature match',
        expected_rule_or_inspector='122:1 or 122:5' if scan else '1:1000001:' + ('1' if profile == 'baseline' else '2'),
        expected_alert=spec[profile + '_alert'],
        benign_or_suspicious_label='suspicious_lab_scan' if spec.get('scan') else 'benign_signature_test',
        rule_profile=profile, execution_mode=mode)
    if identifier in EVALUATION_CASES:
        spec['traffic_spec'] = EVALUATION_CASES[identifier]['traffic_spec']
        spec['evaluation_case_id'] = identifier
    return spec


def prepare(folder, spec, destination):
    shutil.copy2(ROOT / 'snort' / 'profiles' / (spec['rule_profile'] + '.rules'), folder / 'local.rules')
    config = (ROOT / 'snort' / 'snort.lua').read_text()
    if spec['scenario_type'] == 'scan':
        config += '\n' + (ROOT / 'snort' / 'profiles' / ('scan-' + spec['rule_profile'] + '.lua')).read_text().replace('@WEB_IP@', destination)
    (folder / 'snort.lua').write_text(config, encoding='utf-8')


def matching(alerts, spec):
    if spec['scenario_type'] == 'scan':
        return [a for a in alerts if a.get('rule', '').split(':')[:2] in (['122', '1'], ['122', '5'])]
    return [a for a in alerts if a.get('rule') == spec['expected_rule_or_inspector']]


def validate_alerts(alerts, spec):
    matches = matching(alerts, spec)
    observed = len(matches)
    result = dict(expected_alert=spec['expected_alert'], observed_custom_alerts=observed,
                  total_alerts=len(alerts), event_types=sorted({a.get('rule') for a in alerts}))
    if bool(observed) != spec['expected_alert']:
        raise AssertionError('Detection expectation mismatch: ' + json.dumps(result))
    return result


def execute(identifier, profile, mode, pcap=None, observer=None):
    spec = specification(identifier, profile, mode)
    if pcap is None:
        from live import live_demo
        return live_demo(identifier, spec=spec, observer=observer)
    if mode != 'offline' or not pcap.is_file():
        raise ValueError('Replay requires an existing PCAP and offline mode')
    check()
    parent = json.loads((pcap.parent / 'manifest.json').read_text())
    if parent['scenario_id'] != identifier and not (identifier == 'SCAN-003' and parent['scenario_id'] in ('SCAN-002', 'SCAN-004')):
        raise ValueError('PCAP scenario identity does not match selected scenario')
    digest = hashlib.sha256(pcap.read_bytes()).hexdigest()
    if parent['sha256'].get(pcap.name) != digest:
        raise ValueError('Input PCAP hash differs from its source manifest')
    folder = ROOT / 'artifacts' / 'runs' / (
        datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-replay-' + uuid.uuid4().hex[:8])
    folder.mkdir()
    if observer:
        observer('RUNNING', folder)
    manifest = dict(spec, run_id=folder.name, scenario_metadata=spec, status='FAIL',
                    mode='offline', started_at=datetime.now(timezone.utc).isoformat(),
                    source_run_id=parent['run_id'], source=parent['source'], destination=parent['destination'])
    validation = dict(status='FAIL')
    try:
        shutil.copy2(pcap, folder / 'capture.pcap')
        prepare(folder, spec, parent['destination'])
        alerts, image = analyze(folder / 'capture.pcap', folder, prepared=True)
        manifest.update(image_digest=image, snort_exit_code=0,
            snort_version=run(DOCKER + ['run', '--rm', '--network', 'none', image, SNORT, '-V'], folder, 'version'))
        validation.update(validate_alerts(alerts, spec), status='PASS')
        manifest['status'] = 'PASS'
        for alert in alerts:
            print(json.dumps(alert))
    except BaseException as error:
        manifest.update(error=str(error), failure_category='detection_mismatch' if isinstance(error, AssertionError) else 'execution_failure')
        validation['error'] = str(error)
        raise
    finally:
        manifest['finished_at'] = datetime.now(timezone.utc).isoformat()
        write_json(folder / 'validation.json', validation)
        manifest['sha256'] = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
            for p in folder.iterdir() if p.is_file() and p.name != 'manifest.json'}
        write_json(folder / 'manifest.json', manifest)
        print(folder, flush=True)
    return folder

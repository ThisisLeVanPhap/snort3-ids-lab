"""Pure standard-library evaluation of frozen, hash-verified Snort evidence."""
import argparse
import csv
import hashlib
import json
import re
import struct
import uuid
from datetime import datetime, timezone
from pathlib import Path
if __package__:
    from .runtime_checks import check_snort_files
else:
    from runtime_checks import check_snort_files

ROOT = Path(__file__).resolve().parents[1]


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load(path):
    return json.loads(path.read_text(encoding='utf-8'))


def save(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False), encoding='utf-8')


def classify(label, prediction):
    if type(label) is not bool or type(prediction) is not bool:
        raise ValueError('Ground truth and prediction must be explicit booleans')
    return ('TP' if prediction else 'FN') if label else ('FP' if prediction else 'TN')


def metrics(rows, excluded=0, unverified=0):
    counts = dict.fromkeys(('TP', 'FP', 'TN', 'FN'), 0)
    for row in rows:
        counts[classify(row['ground_truth_label'], row['prediction'])] += 1
    reasons = {}

    def ratio(name, numerator, denominator):
        if denominator == 0:
            reasons[name] = 'N/A because denominator is zero'
            return None
        return numerator / denominator

    tp, fp, tn, fn = (counts[name] for name in ('TP', 'FP', 'TN', 'FN'))
    precision = ratio('precision', tp, tp + fp)
    recall = ratio('recall', tp, tp + fn)
    f1 = None
    if precision is None or recall is None:
        reasons['f1'] = 'N/A because precision or recall is undefined'
    else:
        f1 = ratio('f1', 2 * precision * recall, precision + recall)
    return dict(counts, precision=precision, recall=recall,
        fpr=ratio('fpr', fp, fp + tn), specificity=ratio('specificity', tn, tn + fp),
        f1=f1, na_reasons=reasons, evaluated_cases=len(rows),
        excluded_runs=excluded, unverified_runs=unverified,
        actual_snort_alerts=sum(r['actual_alert_count'] for r in rows),
        relevant_alerts=sum(r['relevant_alert_count'] for r in rows))


def pcap_times(path):
    """Read original classic-PCAP record timestamps, without packet synthesis."""
    data = path.read_bytes()
    formats = {b'\xd4\xc3\xb2\xa1': ('<', 1e6), b'\xa1\xb2\xc3\xd4': ('>', 1e6),
               b'\x4d\x3c\xb2\xa1': ('<', 1e9), b'\xa1\xb2\x3c\x4d': ('>', 1e9)}
    if len(data) <= 24 or data[:4] not in formats:
        raise ValueError('Missing or unsupported PCAP data')
    endian, scale = formats[data[:4]]
    cursor = 24
    times = []
    while cursor < len(data):
        if cursor + 16 > len(data):
            raise ValueError('Truncated PCAP record header')
        seconds, fraction, size, original_size = struct.unpack_from(endian + 'IIII', data, cursor)
        cursor += 16
        if size > original_size or cursor + size > len(data):
            raise ValueError('Truncated PCAP record')
        times.append(seconds + fraction / scale)
        cursor += size
    if not times:
        raise ValueError('Empty PCAP')
    return times


def relevant_alerts(alerts, group, profile, source, destination, times):
    relevant = []
    revision = '1' if profile == 'baseline' else '2'
    local_rule = '1:1000001:' + revision
    for alert in alerts:
        if not isinstance(alert, dict) or not isinstance(alert.get('rule'), str):
            raise ValueError('Malformed Snort JSON record')
        if alert.get('proto') != 'TCP':
            raise ValueError('Alert protocol is not the required TCP')
        parts = alert['rule'].split(':')
        known_local = alert['rule'] == local_rule
        known_scan = len(parts) == 3 and parts[0] == '122' and parts[1].isdigit() and 1 <= int(parts[1]) <= 27 and parts[2] == '1'
        if not known_local and not (group == 'scan' and known_scan):
            raise ValueError('Unknown SID or wrong detector revision: ' + alert['rule'])
        src, dst = alert.get('src_ap', ''), alert.get('dst_ap', '')
        if known_local:
            if not src.startswith(source + ':') or dst != destination + ':8080':
                raise ValueError('Alert endpoint does not match HTTP flow')
        elif {src.rsplit(':', 1)[0], dst.rsplit(':', 1)[0]} != {source, destination}:
            raise ValueError('Alert endpoint does not match lab flow')
        packet = alert.get('pkt_num')
        if type(packet) is not int or not 1 <= packet <= len(times):
            raise ValueError('Alert packet index outside captured traffic')
        year = datetime.fromtimestamp(times[0], timezone.utc).year
        stamp = datetime.strptime(alert['timestamp'], '%m/%d-%H:%M:%S.%f').replace(
            year=year, tzinfo=timezone.utc).timestamp()
        if not min(times) - 1 <= stamp <= max(times) + 1:
            raise ValueError('Alert timestamp outside PCAP scope')
        if (group == 'http' and known_local) or (group == 'scan' and parts[:2] in (['122', '1'], ['122', '5'])):
            relevant.append(alert)
    return relevant


def check_protocol(protocol):
    if protocol.get('revision') not in (1, 2) or protocol.get('security_quantitative') is not False:
        raise ValueError('Unsupported evaluation protocol')
    identities = set()
    for case in protocol['cases']:
        if case['case_id'] in identities:
            raise ValueError('Duplicate protocol case ID')
        identities.add(case['case_id'])
        if type(case.get('ground_truth_label')) is not bool:
            raise ValueError('Missing explicit ground-truth label')
        if case['group'] not in ('http', 'scan') or case['valid_mode'] != 'offline':
            raise ValueError('Invalid case group/mode')
        if case['scenario_id'] != case['case_id'] or not re.fullmatch(r'HTTP-0(0[1-9]|1[0-2])|SCAN-10[1-8]', case['scenario_id']):
            raise ValueError('Invalid frozen scenario identifier')
        if case['repetitions'] < 1 or case['detection_profiles'] != ['baseline', 'tuned']:
            raise ValueError('Invalid repetition/profile design')
        if not case.get('ground_truth_rationale') or not case.get('traffic_spec'):
            raise ValueError('Incomplete ground truth')
    if (protocol['planned_cases'] != len(protocol['cases'])
        or protocol['planned_primary_cases'] != sum('A' in c['evaluation_layers'] for c in protocol['cases'])
        or protocol['planned_captures'] != sum(c['repetitions'] for c in protocol['cases'])
        or protocol['planned_runs'] != 2 * protocol['planned_captures']):
        raise ValueError('Inconsistent protocol dataset counts')


def evidence(folder, expected_manifest_hash, requirements):
    manifest_path = folder / 'manifest.json'
    if sha(manifest_path) != expected_manifest_hash:
        raise ValueError('Run manifest hash mismatch')
    manifest = load(manifest_path)
    hashes = manifest['sha256']
    for name in requirements:
        if name != 'manifest.json' and name not in hashes:
            raise ValueError('Required evidence missing from hash inventory: ' + name)
    for name, digest in hashes.items():
        path = (folder / name).resolve()
        if path.parent != folder.resolve() or not path.is_file():
            raise ValueError('Missing or unsafe evidence path: ' + name)
        if sha(path) != digest:
            raise ValueError('Evidence hash mismatch: ' + name)
    return manifest


def verify_run(root, evaluation_folder, protocol, case, entry):
    relative = Path(entry['manifest_path'])
    folder = (root / relative).resolve().parent
    if folder.parent != (root / 'artifacts' / 'runs').resolve() or folder.name != entry['run_id']:
        raise ValueError('Invalid run evidence path')
    manifest = evidence(folder, entry['manifest_sha256'], case['evidence_requirements'])
    if manifest['run_id'] != entry['run_id'] or manifest['scenario_id'] != case['scenario_id']:
        raise ValueError('Run/scenario identity mismatch')
    if manifest.get('mode') != 'offline' or manifest.get('rule_profile') != entry['profile']:
        raise ValueError('Wrong detector profile or mode')
    metadata = manifest['scenario_metadata']
    if metadata.get('traffic_spec') != case['traffic_spec'] or metadata.get('rule_profile') != entry['profile']:
        raise ValueError('Traffic specification or scenario profile mismatch')
    if metadata.get('evaluation_case_id') != case['case_id']:
        raise ValueError('Missing evaluation case identity')
    if manifest.get('status') not in ('PASS', 'FAIL'):
        raise ValueError('Incomplete run')
    if manifest['status'] == 'FAIL' and manifest.get('failure_category') != 'detection_mismatch':
        raise ValueError('Infrastructure/test execution failure: ' + str(manifest.get('error')))
    for name in ('config_exit.json', 'snort_exit.json'):
        if load(folder / name) != 0:
            raise ValueError('Snort configuration or execution failed')
    if manifest.get('snort_exit_code') != 0:
        raise ValueError('Snort exit code is unverified')
    if 'Version 3.10.0.0' not in manifest.get('snort_version', '') or 'DAQ version 3.0.23' not in manifest['snort_version']:
        raise ValueError('Snort/DAQ version differs from evaluation design')
    image = manifest.get('image_digest', '')
    if not re.fullmatch(r'sha256:[a-f0-9]{64}', image):
        raise ValueError('Missing immutable image identity')
    profile = entry['profile']
    snapshot = evaluation_folder / 'detector_snapshot'
    rule_source = 'snort/profiles/' + profile + '.rules'
    if sha(folder / 'local.rules') != protocol['profile_hashes'][rule_source]:
        raise ValueError('Wrong rule hash for selected profile')
    config = (snapshot / 'snort/snort.lua').read_text()
    if case['group'] == 'scan':
        config += '\n' + (snapshot / ('snort/profiles/scan-' + profile + '.lua')).read_text().replace(
            '@WEB_IP@', manifest['destination'])
    if (folder / 'snort.lua').read_text() != config:
        raise ValueError('Wrong materialized inspector configuration')
    stdout = (folder / 'snort_stdout.log').read_text()
    try:
        check_snort_files(folder)
    except RuntimeError as error:
        raise ValueError(str(error)) from error
    counter = re.search(r'analyzed:\s+(\d+)', stdout)
    if not counter or int(counter[1]) == 0:
        raise ValueError('Missing positive Snort packet counter')
    times = pcap_times(folder / 'capture.pcap')
    if int(counter[1]) != len(times):
        raise ValueError('Snort analyzed count differs from PCAP record count')
    alerts = [json.loads(line) for line in (folder / 'alert_json.txt').read_text().splitlines() if line.strip()]
    relevant = relevant_alerts(alerts, case['group'], profile, manifest['source'], manifest['destination'], times)
    source_run = manifest.get('source_run_id')
    if not source_run:
        traffic = case['traffic_spec']
        if load(folder / 'capture_state.json').get('ExitCode') != 0:
            raise ValueError('Capture did not close cleanly')
        if load(folder / 'packets_exit.json') != 0:
            raise ValueError('Packet inspection did not succeed')
        packet_text = (folder / 'packets_stdout.log').read_text()
        if traffic['kind'] == 'http':
            if load(folder / 'http_exit.json') != 0:
                raise ValueError('HTTP traffic failed')
            if (folder / 'http_stdout.log').read_text().splitlines().count(str(traffic['response'])) != traffic['count']:
                raise ValueError('HTTP response/count not verified')
            if traffic['method'] + ' ' + traffic['path'] not in packet_text:
                raise ValueError('HTTP target not present in captured traffic')
        elif traffic['kind'] == 'tcp':
            if load(folder / 'tcp_exit.json') != 0:
                raise ValueError('TCP traffic failed')
            connections = load(folder / 'tcp_stdout.log')
            expected_ports = traffic['ports'] * traffic['count']
            if [item[0] for item in connections] != expected_ports:
                raise ValueError('Wrong TCP connection set')
            if any(code != (0 if port == 8080 else 111) for port, code in connections):
                raise ValueError('TCP response status not verified')
        else:
            output = (folder / 'nmap_stdout.log').read_text()
            if load(folder / 'nmap_state.json').get('ExitCode') != 0:
                raise ValueError('Nmap execution failed')
            if '8080/tcp open' not in output or '31 closed tcp ports' not in output or 'host timeout' in output:
                raise ValueError('Incomplete Nmap result')
            command = manifest['traffic_command']
            expected = ['nmap', '--unprivileged', '-sT', '-Pn', '-n', '--max-retries', '1',
                '--max-rate', str(traffic['max_rate']), '--host-timeout', '60s', '-p', '8064-8095', manifest['destination']]
            if command != expected or manifest.get('observed_scan_ports') != list(range(8064, 8096)):
                raise ValueError('Wrong scan command or port evidence')
    return dict(prediction=bool(relevant), actual_alert_count=len(alerts),
        relevant_alert_count=len(relevant), pcap_sha256=sha(folder / 'capture.pcap'),
        source_run_id=source_run, image_digest=image,
        detection_points=[{k: a[k] for k in ('rule', 'pkt_num', 'timestamp')} for a in relevant],
        run_status=manifest['status'], manifest_sha256=entry['manifest_sha256'],
        source=manifest['source'], destination=manifest['destination'])


def csv_file(path, rows):
    if not rows:
        path.write_text('', encoding='utf-8')
        return
    fields = list(dict.fromkeys(key for row in rows for key in row))
    with path.open('w', newline='', encoding='utf-8') as handle:
        writer = csv.DictWriter(handle, fields)
        writer.writeheader()
        for row in rows:
            writer.writerow({key: ('N/A' if value is None else json.dumps(value) if isinstance(value, (dict, list)) else value)
                             for key, value in row.items()})


def evaluate(evaluation_folder, root=ROOT):
    dataset = load(evaluation_folder / 'dataset_manifest.json')
    protocol = load(evaluation_folder / 'protocol_snapshot.json')
    check_protocol(protocol)
    if sha(evaluation_folder / 'protocol_snapshot.json') != dataset['protocol_sha256']:
        raise ValueError('Protocol snapshot hash mismatch')
    if sha(evaluation_folder / 'protocol_document.md') != dataset['protocol_document_sha256']:
        raise ValueError('Protocol document hash mismatch')
    for name, digest in protocol['profile_hashes'].items():
        if sha(evaluation_folder / 'detector_snapshot' / name) != digest:
            raise ValueError('Frozen detector snapshot hash mismatch: ' + name)
    cases = {case['case_id']: case for case in protocol['cases']}
    expected_slots = {(c['case_id'], r, p) for c in cases.values()
                      for r in range(1, c['repetitions'] + 1) for p in c['detection_profiles']}
    slots, run_ids, rows = set(), set(), []
    errors = []
    for entry in dataset['entries']:
        slot = (entry['case_id'], entry['repetition'], entry['profile'])
        if slot in slots:
            raise ValueError('Duplicate case/repetition/profile slot')
        slots.add(slot)
        if entry.get('run_id') in run_ids:
            raise ValueError('Duplicate run ID')
        if entry.get('run_id'):
            run_ids.add(entry['run_id'])
        case = cases.get(entry['case_id'])
        row = dict(entry, status='INVALID')
        if case:
            row.update(group=case['group'], ground_truth_label=case['ground_truth_label'],
                security_label=case['security_label'], evaluation_layers=case['evaluation_layers'],
                primary='A' in case['evaluation_layers'] and entry['repetition'] == 1,
                native_expected=case['expected_signature_match'].get(entry['profile']))
        try:
            if case is None or slot not in expected_slots or entry['scenario_id'] != case['scenario_id']:
                raise ValueError('Invalid scenario/profile/repetition in dataset')
            if entry.get('mode') != 'offline':
                raise ValueError('Evaluation requires the frozen offline mode')
            row.update(verify_run(root, evaluation_folder, protocol, case, entry), status='VALID')
        except (ValueError, KeyError, OSError, TypeError, struct.error) as error:
            row['error'] = str(error)
            errors.append(dict(run_id=entry.get('run_id'), slot=slot, error=str(error)))
        rows.append(row)
    by_run = {row['run_id']: row for row in rows if row.get('run_id')}
    for row in rows:
        if row['status'] == 'VALID' and row.get('source_run_id'):
            parent = by_run.get(row['source_run_id'])
            if (not parent or parent['status'] != 'VALID' or parent.get('source_run_id')
                or parent['case_id'] != row['case_id'] or parent['repetition'] != row['repetition']
                or parent['profile'] == row['profile'] or parent['pcap_sha256'] != row['pcap_sha256']
                or parent['image_digest'] != row['image_digest']):
                row.update(status='INVALID', error='Invalid paired PCAP source')
                errors.append(dict(run_id=row['run_id'], error=row['error']))
    missing = sorted(expected_slots - slots)
    for case_id, repetition, profile in missing:
        case = cases[case_id]
        rows.append(dict(case_id=case_id, scenario_id=case['scenario_id'], repetition=repetition,
            profile=profile, group=case['group'], status='UNVERIFIED', error='Missing planned execution',
            primary='A' in case['evaluation_layers'] and repetition == 1,
            ground_truth_label=case['ground_truth_label'], evaluation_layers=case['evaluation_layers']))
    quantitative = {}
    for group in ('http', 'scan'):
        quantitative[group] = {}
        for profile in protocol['profiles']:
            selected = [r for r in rows if r.get('group') == group and r['profile'] == profile and r.get('primary')]
            valid = [r for r in selected if r['status'] == 'VALID']
            quantitative[group][profile] = metrics(valid,
                excluded=sum(r['status'] == 'INVALID' for r in selected),
                unverified=sum(r['status'] == 'UNVERIFIED' for r in selected))
            for row in valid:
                row['confusion_class'] = classify(row['ground_truth_label'], row['prediction'])
    comparison = []
    for case in cases.values():
        for repetition in range(1, case['repetitions'] + 1):
            pair = [r for r in rows if r['case_id'] == case['case_id'] and r['repetition'] == repetition]
            if len(pair) == 2 and all(r['status'] == 'VALID' for r in pair):
                comparison.append(dict(case_id=case['case_id'], repetition=repetition,
                    primary='A' in case['evaluation_layers'] and repetition == 1,
                    same_pcap=pair[0]['pcap_sha256'] == pair[1]['pcap_sha256'],
                    profiles={r['profile']: dict(prediction=r['prediction'], alerts=r['relevant_alert_count'],
                        detection_points=r['detection_points'], run_id=r['run_id']) for r in pair}))
    output = evaluation_folder / ('derived-' + uuid.uuid4().hex[:8])
    output.mkdir()
    summary = dict(evaluation_A=quantitative, evaluation_B=dict(status='QUALITATIVE_ONLY',
        metrics=None, reason='No enforced authentication/access policy; security labels are assumptions'),
        named_cases=len(cases), primary_cases=sum('A' in c['evaluation_layers'] for c in cases.values()),
        planned_runs=len(expected_slots), recorded_runs=len(dataset['entries']),
        valid_runs=sum(r['status'] == 'VALID' for r in rows),
        excluded_runs=sum(r['status'] == 'INVALID' for r in rows),
        unverified_runs=sum(r['status'] == 'UNVERIFIED' for r in rows),
        independent_captures=len({r['run_id'] for r in rows if r['status'] == 'VALID' and not r.get('source_run_id')}),
        actual_alerts_all_valid_runs=sum(r['actual_alert_count'] for r in rows if r['status'] == 'VALID'))
    summary['native_profile_expectations'] = {}
    for group in ('http', 'scan'):
        for profile in protocol['profiles']:
            selected = [r for r in rows if r.get('group') == group and r['profile'] == profile
                        and r['status'] == 'VALID' and r.get('primary')]
            summary['native_profile_expectations'][group + '/' + profile] = dict(
                agreed=sum(r['prediction'] == r['native_expected'] for r in selected),
                valid_primary_cases=len(selected))
    save(output / 'metrics.json', summary)
    save(output / 'comparison.json', comparison)
    save(output / 'evidence_index.json', rows)
    csv_file(output / 'case_results.csv', rows)
    csv_file(output / 'metrics.csv', [dict(group=g, profile=p, **m) for g, profiles in quantitative.items() for p, m in profiles.items()])
    status = 'PASS' if not errors and not missing else 'INVALID'
    save(output / 'validation.json', dict(status=status, errors=errors, missing_slots=missing,
        dataset_manifest_sha256=sha(evaluation_folder / 'dataset_manifest.json'),
        protocol_sha256=dataset['protocol_sha256']))
    save(output / 'hashes.json', {p.name: sha(p) for p in output.iterdir() if p.is_file()})
    return output, summary, status


def report(derived):
    for name, digest in load(derived / 'hashes.json').items():
        if sha(derived / name) != digest:
            raise ValueError('Derived result hash mismatch: ' + name)
    summary = load(derived / 'metrics.json')
    rows = load(derived / 'evidence_index.json')
    pairs = load(derived / 'comparison.json')
    validation = load(derived / 'validation.json')
    lines = ['# Kết quả đánh giá thực nghiệm', '', 'Trạng thái evidence/dataset ' + validation['status'] + '.', '',
        f"Dataset có {summary['named_cases']} case, {summary['primary_cases']} case primary, "
        f"{summary['valid_runs']} run hợp lệ, {summary['independent_captures']} capture độc lập.", '',
        f"INVALID/EXCLUDED {summary['excluded_runs']} run, UNVERIFIED {summary['unverified_runs']} run.", '',
        '| Nhóm/profile | TP | FP | TN | FN | Precision | Recall | FPR | Specificity | F1 |',
        '| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |']
    for group, profiles in summary['evaluation_A'].items():
        for profile, result in profiles.items():
            values = [str(result[key]) for key in ('TP', 'FP', 'TN', 'FN')]
            values += ['N/A' if result[key] is None else f"{result[key]:.6f}"
                       for key in ('precision', 'recall', 'fpr', 'specificity', 'f1')]
            lines.append('| ' + group + '/' + profile + ' | ' + ' | '.join(values) + ' |')
            for name, reason in result['na_reasons'].items():
                lines.append(f"N/A {group}/{profile}/{name}. {reason}.")
    lines += ['', 'Evaluation B chỉ phân tích định tính. Nhãn quyền truy cập là giả định, '
              'không có hệ xác thực/phân quyền được thực thi để tính security metrics.',
              '', 'Repetition 2/3 nằm trong evidence_index và comparison, được tách khỏi metrics primary.',
              'Các chỉ số chỉ mô tả dataset Docker lab theo protocol đã chốt.']
    lines += ['', '## Functional agreement với thiết kế riêng của profile', '']
    for name, value in summary.get('native_profile_expectations', {}).items():
        lines.append(f"- {name}. {value['agreed']}/{value['valid_primary_cases']} case hợp lệ đúng native expectation.")
    lines += ['', '## Kết quả theo case primary', '',
              '| Case | Ground truth | Baseline alerts | Tuned alerts | Cùng PCAP |',
              '| --- | --- | --- | --- | --- |']
    for pair in pairs:
        if pair['primary']:
            label = next(r['ground_truth_label'] for r in rows if r['case_id'] == pair['case_id'])
            lines.append(f"| {pair['case_id']} | {label} | {pair['profiles']['baseline']['alerts']} | "
                         f"{pair['profiles']['tuned']['alerts']} | {pair['same_pcap']} |")
    lines += ['', '## Sai khác theo mục tiêu signature', '']
    for group in ('http', 'scan'):
        for profile in ('baseline', 'tuned'):
            selected = [r for r in rows if r.get('group') == group and r['profile'] == profile and r.get('primary')]
            fp = [r['case_id'] for r in selected if r.get('confusion_class') == 'FP']
            fn = [r['case_id'] for r in selected if r.get('confusion_class') == 'FN']
            lines.append(f"- {group}/{profile}. FP={fp}, FN={fn}.")
    lines += ['', '## Lặp độc lập', '',
              '| Case/profile | Repetitions hợp lệ | Relevant alert counts theo lượt |',
              '| --- | --- | --- |']
    cases = sorted({r['case_id'] for r in rows if r['repetition'] > 1})
    for case in cases:
        for profile in ('baseline', 'tuned'):
            selected = sorted([r for r in rows if r['case_id'] == case and r['profile'] == profile
                               and r['status'] == 'VALID'], key=lambda r: r['repetition'])
            lines.append(f"| {case}/{profile} | {len(selected)} | {[r['relevant_alert_count'] for r in selected]} |")
    lines += ['', '## Điểm phát hiện scan', '',
              '| Case/repetition/profile | Packet index thực | Timestamp alert thực |',
              '| --- | --- | --- |']
    for row in rows:
        if row.get('group') == 'scan' and row['status'] == 'VALID':
            for point in row['detection_points']:
                lines.append(f"| {row['case_id']}/{row['repetition']}/{row['profile']} | "
                             f"{point['pkt_num']} | {point['timestamp']} |")
    lines += ['', '## Nhãn chính sách giả định', '',
              '| Case/profile | Nhãn giả định | Alert quan sát |',
              '| --- | --- | --- |']
    for row in rows:
        if row['status'] == 'VALID' and 'A' not in row['evaluation_layers']:
            lines.append(f"| {row['case_id']}/{row['profile']} | {row['security_label']} | {row['prediction']} |")
    path = derived / ('report-' + uuid.uuid4().hex[:8] + '.md')
    path.write_text('\n'.join(lines) + '\n', encoding='utf-8')
    path.with_suffix('.sha256').write_text(sha(path) + '  ' + path.name + '\n', encoding='utf-8')
    return path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=['evaluate', 'report'])
    parser.add_argument('path', type=Path)
    args = parser.parse_args()
    if args.action == 'report':
        print(report(args.path.resolve()))
        return
    try:
        output, summary, status = evaluate(args.path.resolve())
    except (ValueError, KeyError, OSError, TypeError, struct.error) as error:
        error_path = args.path / ('evaluation-error-' + uuid.uuid4().hex[:8] + '.json')
        save(error_path, dict(status='INVALID', error=str(error)))
        parser.exit(1, str(error) + '\n' + str(error_path) + '\n')
    print(output)
    print(json.dumps(summary, indent=2))
    if status != 'PASS':
        parser.exit(1, 'Evidence invalid or dataset incomplete; see validation.json\n')


if __name__ == '__main__':
    main()

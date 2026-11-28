"""Local analytics plus allowlisted lab controls on the separate Live Demo page."""
import json
import re
import sys
from datetime import datetime, time, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pandas as pd
import plotly.express as px
import streamlit as st

from dashboard import components as ui
from dashboard import study_mode as study
from dashboard.evidence_view import evidence_page
from dashboard.analytics import display_time, filter_alerts, metric_text, overview
from dashboard.data_loader import (SMALL_FILE_LIMIT, catalog, evidence_files, fingerprint,
    load_alerts, load_bundle, pcap_metadata, safe_path, stable_bytes, verify_hash)

st.set_page_config(page_title='Snort IDS Analytics · IT4015', layout='wide',
                   initial_sidebar_state='expanded')
ui.theme()


@st.cache_data(show_spinner=False, max_entries=16)
def cached_bundle(root, evaluation_id, derived_id, signature):
    return load_bundle(Path(root), evaluation_id, derived_id)


@st.cache_data(show_spinner=False, max_entries=24)
def cached_alerts(root, evaluation_id, derived_id, signature, runs):
    bundle = cached_bundle(root, evaluation_id, derived_id, signature)
    return load_alerts(Path(root), bundle, runs)


def table(rows, columns=None):
    frame = pd.DataFrame(rows)
    if columns:
        frame = frame.reindex(columns=columns)
    frame = frame.astype(object).where(pd.notna(frame), 'N/A')
    st.dataframe(frame, width='stretch', hide_index=True)


def profile_label(group, profile):
    if group == 'scan':
        return 'Medium' if profile == 'baseline' else 'High'
    return 'Baseline · rev 1' if profile == 'baseline' else 'Tuned · rev 2'


def overview_page(bundle, alert_data, zone, study_slot=None):
    stats = overview(bundle, alert_data)
    study.explain(study_slot, "overview", stats=stats, evaluation=bundle.evaluation_id, derived=bundle.derived_id, zone=zone)
    st.title('Tổng quan thực nghiệm')
    st.caption('Snort 3 · offline evaluation · dữ liệu lịch sử · ' + zone)
    columns = st.columns(5)
    for column, label, value in zip(columns,
        ['Evaluation cases', 'Run hợp lệ', 'PCAP độc lập', 'Alert records', 'Detector / profile'],
        [stats['cases'], stats['runs'], stats['pcaps'], stats['alerts'], stats['detector_profiles']]):
        column.metric(label, value, border=True)
    versions = sorted({re.search(r'Version\s+([\d.]+)', m.get('snort_version', '')).group(1)
        for m in bundle.manifests.values() if re.search(r'Version\s+([\d.]+)', m.get('snort_version', ''))})
    st.caption(f"Snort {', '.join(versions) or 'N/A'} · Protocol {bundle.protocol.get('revision', 'N/A')} · "
        f"{stats['primary_cases']} case primary · {stats['excluded_runs']} run ngoài thống kê hợp lệ")
    st.caption('Thực nghiệm bắt đầu ' + str(bundle.dataset.get('started_at', 'N/A')) +
               ' · kết thúc ' + str(bundle.dataset.get('finished_at', 'N/A')))
    st.caption('Alert ≠ xâm nhập thành công · 1 case có thể có nhiều run/profile; replay dùng lại PCAP.')
    ui.issues(alert_data.issues)
    if not stats['records']:
        st.info('Không có alert hợp lệ trong phạm vi run đang xem.')
    else:
        records = pd.DataFrame(stats['records'])
        left, right = st.columns(2)
        with left:
            st.subheader('Alert theo detector')
            counts = records.groupby('detector').size().reset_index(name='records')
            ui.chart(px.bar(counts, x='detector', y='records', color='detector',
                color_discrete_sequence=[ui.TEAL, ui.BLUE, '#B9A1E8']), 'overview-detectors')
        with right:
            st.subheader('Alert theo thời gian')
            timed = records[records.timestamp_utc.notna()].copy()
            if timed.empty:
                st.info('Không có timestamp đủ điều kiện để vẽ biểu đồ.')
            else:
                timed['Thời điểm'] = pd.to_datetime(timed.timestamp_utc, utc=True)
                if zone.startswith('UTC+7'):
                    timed['Thời điểm'] = timed['Thời điểm'].dt.tz_convert('Asia/Bangkok')
                timed['Thời điểm'] = timed['Thời điểm'].dt.floor('min')
                counts = timed.groupby('Thời điểm').size().reset_index(name='records')
                ui.chart(px.bar(counts, x='Thời điểm', y='records', color_discrete_sequence=[ui.TEAL]),
                         'overview-time')
                st.caption(f"{zone} · {len(records) - len(timed)} record thiếu timestamp bị loại khỏi biểu đồ. "
                           'Năm của timestamp Snort được lấy từ PCAP; timestamp nguồn được giữ nguyên.')
    if stats['valid_rows']:
        left, right = st.columns([1, 2])
        frame = pd.DataFrame(stats['valid_rows'])
        with left:
            st.subheader('Phân bố run')
            counts = frame.groupby('group').size().reset_index(name='runs')
            ui.chart(px.pie(counts, names='group', values='runs', hole=.62,
                           color_discrete_sequence=[ui.TEAL, ui.BLUE]), 'overview-groups')
        with right:
            st.subheader('Run theo scenario')
            counts = frame.groupby('scenario_id').size().reset_index(name='runs')
            ui.chart(px.bar(counts, x='runs', y='scenario_id', orientation='h',
                color_discrete_sequence=[ui.BLUE]).update_layout(height=380), 'overview-runs')



def explorer_page(bundle, alert_data, zone, study_slot=None):
    st.title('Khám phá cảnh báo')
    st.caption('JSON Snort · HTTP / Port Scan · GID:SID:REV · ' + zone)
    ui.issues(alert_data.issues)
    records = alert_data.records
    if not records:
        study.explain(study_slot, 'alerts', selected_count=0)
        st.info('Không tìm thấy alert · file rỗng, thiếu hoặc lỗi được kiểm tra riêng.')
        return
    filters = {}
    for row in ([('scenario_id', 'Scenario'), ('rule', 'GID:SID:REV'), ('detector', 'Detector')],
                [('profile', 'Profile'), ('source_ip', 'Source IP'), ('destination_ip', 'Destination IP')]):
        for column, (key, label) in zip(st.columns(3), row):
            values = sorted({r[key] for r in records if r.get(key) is not None})
            filters[key] = column.multiselect(label, values, key='alert-' + key, placeholder='Tất cả')
    search = st.text_input('Tìm kiếm trong alert', placeholder='Rule message, endpoint, run ID…')
    dated = [datetime.fromisoformat(r['timestamp_utc']) for r in records if r.get('timestamp_utc')]
    start = end = None
    if dated:
        tz = timezone(timedelta(hours=7)) if zone.startswith('UTC+7') else timezone.utc
        dates = st.date_input('Khoảng ngày · ' + zone,
            value=(min(dated).astimezone(tz).date(), max(dated).astimezone(tz).date()), format='DD/MM/YYYY')
        if isinstance(dates, tuple) and len(dates) == 2:
            start = datetime.combine(dates[0], time.min, tzinfo=tz)
            end = datetime.combine(dates[1], time.max, tzinfo=tz)
    selected = filter_alerts(records, filters, search, start, end)
    st.caption(f"{len(selected)} / {len(records)} record theo bộ lọc · "
               f"{alert_data.empty_runs} run có file alert rỗng")
    if not selected:
        study.explain(study_slot, 'alerts', selected_count=0)
        st.info('Không có dữ liệu cho các bộ lọc đã chọn.')
        return
    table([{**{k: v for k, v in r.items() if k != 'raw'},
            'Hiển thị thời gian': display_time(r['timestamp_utc'], zone)} for r in selected],
          ['Hiển thị thời gian', 'rule', 'message', 'source_ip', 'source_port', 'destination_ip',
           'destination_port', 'protocol', 'profile', 'run_id', 'scenario_id', 'evaluation_status'])
    chosen = st.selectbox('Chọn alert để xem JSON gốc', [r['alert_id'] for r in selected],
        format_func=lambda value: next(r['rule'] + ' · ' + r['run_id'] + ' · #' + r['alert_id'].rsplit('#', 1)[-1] for r in selected if r['alert_id'] == value))
    record = next(r for r in selected if r['alert_id'] == chosen)
    study.explain(study_slot, 'alerts', record=record, selected_count=len(selected), manifests=bundle.manifests)
    left, right = st.columns(2)
    with left:
        st.subheader('Nguồn và ngữ cảnh')
        st.code(record['evidence_path'], language=None)
        st.write('Timestamp nguồn', record['timestamp_raw'] or 'N/A')
        st.caption(record['time_source'] or 'N/A')
        table([{'Trường': key, 'Giá trị': str(record.get(key)) if record.get(key) is not None else 'N/A'}
               for key in ['gid', 'sid', 'revision', 'message', 'protocol', 'packet_index']])
    with right:
        st.subheader('Event đã chọn')
        st.caption(f"{record['source_ip'] or 'N/A'}:{record['source_port'] or 'N/A'} → "
                   f"{record['destination_ip'] or 'N/A'}:{record['destination_port'] or 'N/A'}")
        with st.expander('JSON nguồn'):
            st.json(record['raw'])


def evaluation_page(bundle, study_slot=None):
    st.title('Đánh giá thực nghiệm')
    st.caption('Case primary · repetition 1 · mỗi detector/profile đánh giá riêng')
    layer = st.radio('Evaluation layer', ['A · Signature correctness', 'B · Security effectiveness'], horizontal=True)
    if layer.startswith('B'):
        study.explain(study_slot, 'evaluation', layer=layer)
        st.info('N/A · Lab chưa thực thi xác thực/phân quyền để chứng thực ground truth security.')
        for column, name in zip(st.columns(5), ['Precision', 'Recall', 'FPR', 'Specificity', 'F1']):
            column.metric(name, 'N/A')
        with st.expander('Evaluation B · dữ liệu nguồn'):
            st.json(bundle.metrics.get('evaluation_B', {}))
        return
    if not bundle.metrics_verified:
        study.explain(study_slot, 'evaluation', layer=layer)
        st.error('Metrics chưa được xác minh đầy đủ. Xem lỗi dữ liệu trước khi diễn giải kết quả.')
        return
    detector_column, profile_column = st.columns(2, gap='small')
    group = detector_column.selectbox('Detector', ['http', 'scan'], format_func=lambda v: 'HTTP' if v == 'http' else 'Port Scan')
    profiles = bundle.metrics['evaluation_A'][group]
    profile = profile_column.selectbox('Detection profile', list(profiles), index=len(profiles) - 1,
        format_func=lambda p: profile_label(group, p))
    result = profiles[profile]
    study.explain(study_slot, "evaluation", layer=layer, result=result, group=group, profile=profile, index=bundle.index)
    left, right = st.columns([1, 1.3])
    with left:
        for column, name in zip(st.columns(4), ['TP', 'FP', 'TN', 'FN']):
            column.metric(name, result[name], border=True)
        ui.chart(ui.confusion(result), 'evaluation-confusion')
    with right:
        for row in ([('precision', 'Precision'), ('recall', 'Recall'), ('fpr', 'FPR')],
                    [('specificity', 'Specificity'), ('f1', 'F1-score')]):
            for column, (key, name) in zip(st.columns(len(row)), row):
                column.metric(name, metric_text(result.get(key)), border=True)
        st.write(f"**{result['evaluated_cases']} case được đánh giá** · {result['excluded_runs']} run bị loại · "
                 f"{result['unverified_runs']} run chưa xác minh")
        st.caption(f"Toàn dataset derived · {bundle.metrics.get('valid_runs', 'N/A')} run hợp lệ / "
            f"{bundle.metrics.get('recorded_runs', 'N/A')} run đã ghi. Các lượt lặp không cộng vào mẫu số case primary.")
        if result.get('na_reasons'):
            st.json(result['na_reasons'])
    st.subheader('So sánh profile trên cùng tập case')
    values = [dict(profile=profile_label(group, p), metric=name, value=m.get(key))
              for p, m in profiles.items() for key, name in
              [('precision', 'Precision'), ('recall', 'Recall'), ('fpr', 'FPR'),
               ('specificity', 'Specificity'), ('f1', 'F1')]]
    frame = pd.DataFrame(values).dropna(subset=['value'])
    if not frame.empty:
        ui.chart(px.bar(frame, x='metric', y='value', color='profile', barmode='group',
            color_discrete_sequence=[ui.BLUE, ui.TEAL]).update_yaxes(range=[0, 1], tickformat='.0%'),
            'evaluation-profiles')
    st.caption('Phạm vi: signature correctness trong lab · không suy rộng hiệu quả an ninh thực tế.')


def scenarios_page(bundle, study_slot=None):
    st.title('Phân tích rule & scenario')
    st.caption('HTTP baseline rev 1 / tuned rev 2 · port_scan medium / high')
    cases = {case['case_id']: case for case in bundle.protocol.get('cases', [])}
    if not cases:
        st.info('Không có scenario metadata hợp lệ.')
        return
    chosen = st.selectbox('Scenario', ['Tất cả'] + list(cases))
    rows = []
    for row in bundle.index:
        case = cases.get(row['case_id'], {})
        if chosen != 'Tất cả' and row['case_id'] != chosen:
            continue
        rows.append(dict(case_id=row['case_id'], description=case.get('description'),
            traffic=json.dumps(case.get('traffic_spec', {})), ground_truth=case.get('ground_truth_label'),
            native_expected=case.get('expected_signature_match', {}).get(row['profile']),
            observed=row.get('prediction'), mode=row.get('mode'), profile=row['profile'],
            repetition=row['repetition'], primary=row.get('primary'), validation=row['status'],
            security_label=case.get('security_label')))
    with st.expander('Run index · ground truth / traffic / validation'):
        table(rows)
    st.subheader('HTTP baseline / tuned · repetition 1')
    pairs = [pair for pair in bundle.comparison if pair['repetition'] == 1 and pair['case_id'].startswith('HTTP')
             and (chosen == 'Tất cả' or pair['case_id'] == chosen)]
    study.explain(study_slot, 'rules', selected=chosen, case=cases.get(chosen), pairs=pairs)
    table([dict(case_id=p['case_id'], request=cases[p['case_id']]['description'],
        baseline_alerts=p['profiles']['baseline']['alerts'], tuned_alerts=p['profiles']['tuned']['alerts'],
        baseline_only=p['profiles']['baseline']['prediction'] and not p['profiles']['tuned']['prediction'],
        same_pcap=p['same_pcap']) for p in pairs])
    st.subheader('Port Scan · medium / high')
    points = []
    for row in bundle.index:
        if row.get('group') == 'scan' and (chosen == 'Tất cả' or row['case_id'] == chosen):
            for point in row.get('detection_points', []):
                points.append(dict(case_id=row['case_id'], repetition=row['repetition'],
                    profile=profile_label('scan', row['profile']), rule=point.get('rule'),
                    packet_index=point.get('pkt_num'), timestamp_raw=point.get('timestamp'), run_id=row['run_id']))
    table(points)
    st.caption('Packet index ≠ detection latency.')
    with st.expander('Rule/config profiles · nguồn hiện tại'):
        for name in ['baseline.rules', 'tuned.rules', 'scan-baseline.lua', 'scan-tuned.lua']:
            st.caption('snort/profiles/' + name)
            st.code((ROOT / 'snort/profiles' / name).read_text(encoding='utf-8'),
                    language='lua' if name.endswith('.lua') else None)



def main():
    with st.sidebar:
        st.caption('IT4015 · HUST')
        st.title('Snort IDS')
        st.caption('THỰC NGHIỆM / PHÂN TÍCH')
        page = st.radio('Điều hướng', ['Live Demo', 'Tổng quan', 'Khám phá cảnh báo', 'Đánh giá thực nghiệm',
                                      'Rule & Scenario', 'Bằng chứng'], index=1, key='page')
        study_slot = study.mount()
        study.settings()
    if page == 'Live Demo':
        from dashboard.demo_page import render
        render(study_slot=study_slot)
        return
    if page in ('Khám phá cảnh báo', 'Bằng chứng'):
        with st.sidebar:
            source = st.selectbox('Nguồn dữ liệu', ['Evaluation', 'Phiên demo'], key='source-' + page)
        if source == 'Phiên demo':
            from dashboard.demo_data import demo_bundle
            bundle = demo_bundle(ROOT)
            ui.issues(bundle.issues)
            if page == 'Khám phá cảnh báo':
                ids = st.sidebar.multiselect('Phạm vi Run ID', list(bundle.manifests), key='demo-explorer-runs')
                explorer_page(bundle, load_alerts(ROOT, bundle, ids or None), 'UTC', study_slot)
            else:
                evidence_page(ROOT, bundle, study_slot=study_slot)
            return
    with st.sidebar:
        st.divider()
        options = catalog(ROOT)
        if not options:
            st.info('Chưa có evaluation trong artifacts/evaluations/.')
            st.title('Chưa có dữ liệu thực nghiệm')
            return
        labels = {item['id']: f"{item['id']} · protocol {item['revision'] or 'N/A'}" for item in options}
        evaluation_id = st.selectbox('Evaluation dataset', ['Chưa chọn'] + list(labels),
            index=1, format_func=lambda value: labels.get(value, value), key='evaluation')
        if evaluation_id == 'Chưa chọn':
            st.info('Chọn evaluation để xem dữ liệu.')
            return
        item = next(item for item in options if item['id'] == evaluation_id)
        if not item['derived']:
            st.warning('Evaluation chưa có derived report đọc được.')
            return
        default = next((i for i, d in enumerate(item['derived']) if d['status'] == 'PASS'), 0)
        derived_id = st.selectbox('Derived report', [d['id'] for d in item['derived']], index=default,
            format_func=lambda value: value + ' · ' + next(d['status'] for d in item['derived'] if d['id'] == value),
            key='derived-' + evaluation_id)
        zone = st.selectbox('Múi giờ hiển thị', ['UTC', 'UTC+7 · Việt Nam'], key='zone')
        if st.button('Làm mới dữ liệu'):
            cached_bundle.clear()
            cached_alerts.clear()
            st.rerun()
        st.caption('Evaluation lịch sử · không phải live monitoring')
    signature = fingerprint(ROOT, evaluation_id, derived_id)
    bundle = cached_bundle(str(ROOT), evaluation_id, derived_id, signature)
    ui.issues(bundle.issues)
    with st.sidebar.expander('Nguồn & integrity scope'):
        st.caption(evaluation_id + ' / ' + derived_id)
        st.caption('Derived + manifests: tự động · alerts: khi tải · PCAP/config/log: theo yêu cầu')
    if not bundle.protocol or not bundle.index or any(i.scope == 'dataset' and i.level == 'error' for i in bundle.issues):
        st.error('Không có dữ liệu hợp lệ để hiển thị. Xem lỗi nguồn và thử làm mới.')
        return
    if page in ('Tổng quan', 'Khám phá cảnh báo'):
        selected_runs = None
        if page == 'Khám phá cảnh báo':
            selected_runs = st.sidebar.multiselect('Phạm vi Run ID', list(bundle.manifests), key='scope-' + evaluation_id)
        alert_data = cached_alerts(str(ROOT), evaluation_id, derived_id, signature,
                                   tuple(selected_runs) if selected_runs else None)
        if page == 'Tổng quan':
            overview_page(bundle, alert_data, zone, study_slot)
        else:
            explorer_page(bundle, alert_data, zone, study_slot)
    elif page == 'Đánh giá thực nghiệm':
        evaluation_page(bundle, study_slot)
    elif page == 'Rule & Scenario':
        scenarios_page(bundle, study_slot)
    else:
        evidence_page(ROOT, bundle, study_slot=study_slot)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError, OverflowError) as error:
        st.error('Nguồn dữ liệu thiếu, thay đổi hoặc không đúng schema. Phần hiển thị đã dừng; '
                 'không diễn giải kết quả như dataset đầy đủ. Hãy kiểm tra evidence và làm mới.')
        st.code(f'{type(error).__name__}: {error}', language=None)

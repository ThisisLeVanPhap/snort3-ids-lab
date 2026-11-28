"""Session-only view mode and a conditional, context-specific sidebar panel.

This module never submits jobs, invokes Docker, or writes evaluation evidence.
"""
import hashlib
import json
from collections import Counter
from pathlib import Path

import streamlit as st
import streamlit.components.v2 as components
from dashboard.data_loader import safe_path, stable_bytes

ROOT = Path(__file__).resolve().parents[1]
ENABLED = 'study.enabled'
BRIDGE = 'study.keyboard'
_component = components.component('ids_study_shortcut',
    html='<span aria-hidden="true"></span>',
    js=(Path(__file__).with_name('study_shortcut.js')).read_text(encoding='utf-8'))


def consume_event(event):
    if not isinstance(event, dict):
        return
    token, sequence, enabled = (event.get(k) for k in ('document_id','sequence','enabled'))
    if not isinstance(token, str) or len(token) > 100 or type(sequence) is not int or sequence < 0 or type(enabled) is not bool:
        return
    if token != st.session_state.get('study.document_id'):
        st.session_state['study.document_id'] = token
        st.session_state['study.sequence'] = -1
        st.session_state[ENABLED] = False
    if sequence <= st.session_state.get('study.sequence', -1):
        return
    st.session_state['study.sequence'] = sequence
    st.session_state[ENABLED] = enabled if sequence else False


def _on_event():
    consume_event(st.session_state.get(BRIDGE, {}).get('event'))


def toggle():
    st.session_state[ENABLED] = not st.session_state.get(ENABLED, False)


def mount():
    st.session_state.setdefault(ENABLED, False)
    _component(key=BRIDGE, data=dict(enabled=st.session_state[ENABLED],
        document_id=st.session_state.get('study.document_id'),
        sequence=st.session_state.get('study.sequence', 0)),
        height=0, on_event_change=_on_event)
    return st.empty()


def settings():
    with st.expander('Giao diện'):
        st.caption('F8 · Ctrl+Alt+G · không áp dụng khi đang nhập liệu')
        st.button('Đổi chế độ hiển thị', key='study-accessible-toggle', on_click=toggle)


def _snippet(topic, part):
    snippets = json.loads(stable_bytes(ROOT / 'dashboard/assets/study_snippets.json'))
    return snippets.get(f'{topic}:{part}',
        'Unavailable · chưa có nội dung được đối chiếu trong Study Guide.')


def _fmt(value):
    return 'N/A' if value is None else str(value)


def facts(topic, data):
    """Explanations use only the same selected objects consumed by the page."""
    if topic == 'overview':
        stats = data['stats']
        counts = Counter(r['detector'] for r in stats['records'])
        return (f"**{stats['cases']} cases · {stats['primary_cases']} primary · {stats['runs']} valid runs · "
            f"{stats['pcaps']} source PCAP · {stats['alerts']} JSON records · {stats['detector_profiles']} detector/profile.**\n\n"
            f"Phân bố alert hiện tại: {dict(counts)}. Nguồn `{data['evaluation']}/{data['derived']}`; "
            '`analytics.overview` đếm valid index rows và alert đã hash-verify. Không cộng chúng thành số attacks. '
            f"Biểu đồ theo phút dùng {data['zone']}; replay có thể giữ cùng timestamp PCAP.")
    if topic == 'alerts':
        row = data.get('record')
        if not row:
            return f"**{data.get('selected_count',0)} records theo bộ lọc.** Không có selected alert để giải thích; không suy đây là TN."
        return (f"**Event `{row['rule']}` · `{row['alert_id']}`**\n\n"
            f"GID={row['gid']}, SID={row['sid']}, REV={row['revision']}; detector={row['detector']}. "
            f"`{_fmt(row['source_ip'])}:{_fmt(row['source_port'])} → {_fmt(row['destination_ip'])}:{_fmt(row['destination_port'])}` "
            f"({row.get('protocol') or 'N/A'}). Packet number={_fmt(row.get('packet_index'))}.\n\n"
            f"Timestamp nguồn `{row.get('timestamp_raw')}`; {row.get('time_source') or 'unverified timezone/year'}. "
            f"Nguồn `{row['evidence_path']}` → `normalize_alert` / `alert_time`. Message: {row.get('message')}. "
            'HTTP method/normalized URI không được export trong JSON hiện tại; không tự điền các field này từ message.')
    if topic == 'evaluation':
        if data.get('layer','').startswith('B'):
            return '**Security effectiveness: N/A.** `metrics.json/evaluation_B` là QUALITATIVE_ONLY; chưa có authentication/access policy được thực thi để kiểm chứng unauthorized access.'
        result = data.get('result')
        if not result:
            return '**UNVERIFIED.** Không giải thích tỷ lệ như kết quả đầy đủ khi metrics chưa qua kiểm tra nguồn.'
        fp = [r['case_id'] for r in data['index'] if r.get('primary') and r.get('group')==data['group']
              and r.get('profile')==data['profile'] and r.get('confusion_class')=='FP']
        ratios = '; '.join(f"{k}="+('N/A' if result.get(k) is None else f"{result[k]:.2%}")
                          for k in ['precision','recall','fpr','specificity','f1'])
        return (f"**{data['group']} / {data['profile']} · {result['evaluated_cases']} primary cases.**\n\n"
            + ', '.join(f'{k}={result[k]}' for k in ['TP','FP','TN','FN']) + f'. {ratios}.\n\n'
            f"FP cases trong index: {fp or 'không có'}. Excluded={result['excluded_runs']}; unverified={result['unverified_runs']}. "
            'Đọc `derived/metrics.json`; `load_bundle` kiểm lại bằng hàm thuần `scripts.evaluation.metrics`, '
            'không chạy experiment/evaluation mới. Mẫu số là case primary của profile, không phải 56 runs hay số JSON records.')
    if topic == 'rules':
        pairs = data.get('pairs',[])
        changed = [p['case_id'] for p in pairs if p['profiles']['baseline']['prediction'] and not p['profiles']['tuned']['prediction']]
        selected = data.get('case')
        return (f"**Scenario: {data['selected']} · {len(pairs)} HTTP pairs đang xem.**\n\n"
            f"Baseline-only cases: {changed or 'không có trong lựa chọn'}. "
            f"Cùng PCAP theo từng pair: {[p['same_pcap'] for p in pairs]}. "
            + (f"Traffic đã chốt: `{selected.get('traffic_spec')}`; ground truth={selected.get('ground_truth_label')}; "
               f"native expected={selected.get('expected_signature_match')}. " if selected else '')
            + 'Nguồn protocol_snapshot, comparison và evidence_index. Ground truth chung khác native expectation; '
            'baseline đúng phạm vi rule riêng vẫn có thể là FP theo mục tiêu exact GET /admin.')
    if topic == 'evidence':
        manifest = data['manifest']; item = data.get('item') or {}; checked = data.get('checked')
        return (f"**Run `{data['run_id']}` · {manifest.get('scenario_id')} · {manifest.get('mode')} / {manifest.get('rule_profile')}.**\n\n"
            f"Manifest status={manifest.get('status','N/A')}; selected file=`{item.get('name','N/A')}`, "
            f"size={item.get('size_bytes','N/A')} bytes; available={item.get('available','N/A')}. "
            f"Expected SHA-256=`{item.get('expected_sha256','N/A')}`. "
            f"Full-file check hiện tại: {checked.get('status') if checked else 'chưa kiểm / unverified'}. "
            'Header PCAP chỉ 40 bytes và file size; không xác nhận toàn capture. Hash theo yêu cầu tại `verify_hash`; '
            'bật/tắt mode không tự đọc toàn PCAP hoặc chạy detector.')
    if topic == 'live':
        job = data.get('job')
        if not job:
            return '**IDLE.** Controller chưa có job đọc được; không có observed detection để kết luận.'
        v = job.get('validation') or {}
        history = ' → '.join(h['state'] for h in job.get('history',[]))
        return (f"**Job `{job['job_id']}` · {job['state']} · `{job.get('run_id') or 'N/A'}`.**\n\n"
            f"{job.get('scenario') or job['action']} / {job['mode']} / {job['profile']}. "
            f"Expected={_fmt(v.get('expected_alert'))}; matching={_fmt(v.get('observed_custom_alerts'))}; "
            f"total JSON={_fmt(v.get('total_alerts'))}; validation={v.get('status','N/A')}; event_types={v.get('event_types',[])}. "
            f"History thực: {history}. "
            + (f"Lỗi đã ghi: {job.get('error') or job.get('cleanup_error')}. " if job.get('error') or job.get('cleanup_error') else '')
            + (f"Records: {data['note']} " if data.get('note') else '')
            + 'Nguồn job.json của persistent controller; worker gọi `scenarios.execute` / `live.live_demo`. '
            'Selectors cấu hình lần tiếp theo không thay expectation hay kết quả job lịch sử đang xem.')
    return '**Unavailable / unverified.** Chưa có context phù hợp để giải thích.'


def explain(slot, topic, **data):
    if slot is None or not st.session_state.get(ENABLED, False):
        return
    with slot.container():
        with st.expander('Study Mode · ' + {'overview':'Tổng quan','alerts':'Khám phá cảnh báo',
            'evaluation':'Đánh giá thực nghiệm','rules':'Rule & Scenario','evidence':'Bằng chứng',
            'live':'Live Demo'}.get(topic,topic), expanded=True):
            with st.container(height=390, border=False):
                st.markdown(f'<div id="ids-study-context" data-study-topic="{topic}"></div>',unsafe_allow_html=True)
                st.markdown(facts(topic,data))
                with st.expander('Cơ chế & diễn giải', expanded=True):
                    try:
                        st.markdown(_snippet(topic,'mechanism'))
                    except (OSError,ValueError) as error:
                        st.warning('Unavailable · không đọc được Study Guide: '+str(error))
                with st.expander('Giới hạn & câu hỏi kỹ thuật'):
                    try:
                        st.markdown(_snippet(topic,'limits'))
                    except OSError:
                        st.caption('Unavailable · Study Guide không đọc được.')
                manifest = data.get('manifest')
                if topic == 'alerts':
                    row = data.get('record')
                    manifest = data.get('manifests',{}).get(row['run_id']) if row else None
                if manifest and manifest.get('run_id'):
                    with st.expander('Rule/config snapshot của run'):
                        for name in ['local.rules','snort.lua']:
                            try:
                                path=safe_path(ROOT,f"artifacts/runs/{manifest['run_id']}/{name}",'artifacts/runs')
                                content=stable_bytes(path)
                                if hashlib.sha256(content).hexdigest()!=manifest.get('sha256',{}).get(name):
                                    raise ValueError('SHA-256 mismatch / unverified')
                                st.caption(str(path.relative_to(ROOT)))
                                st.code(content.decode('utf-8'),language=None)
                            except (OSError,ValueError) as error:
                                st.warning(f'{name}: {error}')
                st.caption('Nội dung trợ giúp theo ngữ cảnh của trang hiện tại.')

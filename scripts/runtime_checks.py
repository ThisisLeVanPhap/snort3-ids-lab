"""Reject explicit Snort failure diagnostics even when a process returns zero."""
import re

FAILURE = re.compile(r'^\s*(?:ERROR|FATAL)(?::|\s)', re.MULTILINE | re.IGNORECASE)


def check_snort_diagnostics(text):
    match = FAILURE.search(text)
    if match:
        line = text[match.start():].splitlines()[0].strip()
        raise RuntimeError('Snort failure diagnostic: ' + line[:400])


def check_snort_files(folder, label='snort'):
    check_snort_diagnostics('\n'.join(
        (folder/(label+'_'+stream+'.log')).read_text(encoding='utf-8')
        for stream in ('stdout','stderr')))


def check_capture_counters(text):
    captured=re.search(r'(\d+) packets captured',text)
    dropped=re.search(r'(\d+) packets dropped by kernel',text)
    if not captured or not dropped or int(captured[1])<=0:
        raise RuntimeError('Capture completeness unverified: missing/empty final counters')
    dropped=int(dropped[1])
    if dropped!=0:
        raise RuntimeError('Capture kernel packet drops: '+str(dropped))
    return dict(captured=int(captured[1]),dropped_by_kernel=dropped)

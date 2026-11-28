// Streamlit Components v2, local asset. No iframe hacks or private DOM selectors.
export default function ({data, setTriggerValue}) {
  const stateKey = Symbol.for('ids.study.document');
  const ownerKey = Symbol.for('ids.study.listener');
  const state = window[stateKey] ||= {
    documentId: crypto.randomUUID(), sequence: 0, enabled: false,
    initialized: false, installations: 0, cleanups: 0, accepted: 0
  };
  if (window[ownerKey]) window[ownerKey].dispose();
  const abort = new AbortController();
  const held = new Set();
  if (data.document_id === state.documentId && data.sequence >= state.sequence) {
    state.enabled = Boolean(data.enabled);
  }
  const emit = () => setTriggerValue('event', {
    document_id: state.documentId, sequence: state.sequence, enabled: state.enabled
  });
  if (!state.initialized) {
    state.initialized = true;
    state.enabled = false;
    emit();
  }
  const editable = event => event.composedPath().some(node =>
    node instanceof Element && (node.isContentEditable || node.matches(
      'input, textarea, select, [role="combobox"], [role="textbox"], [role="listbox"], [contenteditable]:not([contenteditable="false"])'
    )));
  const keydown = event => {
    const primary = event.key === 'F8' && !event.ctrlKey && !event.altKey && !event.metaKey && !event.shiftKey;
    const fallback = event.key.toLowerCase() === 'g' && event.ctrlKey && event.altKey && !event.metaKey && !event.shiftKey;
    if (!(primary || fallback) || event.repeat || event.isComposing || editable(event)) return;
    const code = event.code || event.key;
    if (held.has(code)) return;
    held.add(code);
    event.preventDefault();
    state.sequence++;
    state.accepted++;
    state.enabled = !state.enabled;
    emit();
  };
  document.addEventListener('keydown', keydown, {capture: true, signal: abort.signal});
  document.addEventListener('keyup', e => held.delete(e.code || e.key), {capture: true, signal: abort.signal});
  window.addEventListener('blur', () => held.clear(), {signal: abort.signal});
  state.installations++;
  const owner = {
    dispose: () => {
      if (!abort.signal.aborted) { abort.abort(); held.clear(); state.cleanups++; }
      if (window[ownerKey] === owner) delete window[ownerKey];
    }
  };
  window[ownerKey] = owner;
  return owner.dispose;
}

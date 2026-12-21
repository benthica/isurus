(() => {
  const base = new URL('.', document.currentScript.src);
  const source = document.getElementById('source');
  const report = document.getElementById('report');
  const check = document.getElementById('check');
  const samples = {
    hello: source.value,
    missing: source.value.replace(' uses [IO]', ''),
    types: 'mod demo\n\nfn count() -> i64 {\n    return false\n}'
  };
  document.getElementById('sample').onchange = event => {
    source.value = samples[event.target.value];
    check.click();
  };
  document.getElementById('save').onclick = () => {
    const link = document.createElement('a');
    link.download = 'playground.ur';
    link.href = URL.createObjectURL(new Blob([source.value], {type: 'text/plain'}));
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  };
  source.oninput = () => { report.textContent = 'Edited. Check again to update the result.'; };
  check.onclick = () => {
    const text = source.value;
    const bytes = new TextEncoder().encode(text);
    if (bytes.length > 16384) {
      report.textContent = 'The playground accepts up to 16 KiB. Use ur check for larger files.';
      return;
    }
    const worker = new Worker(new URL('worker.js', base));
    check.disabled = true;
    report.textContent = 'Checking…';
    const timer = setTimeout(() => finish('Time limit reached. Try a smaller example.'), 10000);
    function finish(message) {
      clearTimeout(timer);
      worker.terminate();
      check.disabled = false;
      if (text === source.value) report.textContent = message;
    }
    worker.onerror = () => finish('Could not load the checker. Reload and try again.');
    worker.onmessage = ({data}) => {
      if (data.error) return finish(data.error);
      finish(data.ok ? 'Passed · No diagnostics' : data.diagnostics.map(d =>
        d.code + ' at ' + d.line + ':' + d.col + '\n' + d.message +
        (d.suggested_patch ? '\nHint: ' + d.suggested_patch : '')
      ).join('\n\n'));
    };
    worker.postMessage(bytes);
  };
})();

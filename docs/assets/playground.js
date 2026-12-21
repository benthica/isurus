(() => {
  const th = document.documentElement.lang === 'th';
  const t = (en, thai) => th ? thai : en;
  const $ = id => document.getElementById(id);
  const source = $('source');
  const report = $('report');
  const state = $('state');
  const sample = $('sample');
  const base = new URL('.', document.currentScript.src);
  const drafts = new Map();
  if (/Mac/.test(navigator.platform)) document.querySelector('kbd').textContent = '⌘';
  let active = sample.value;
  let cancel;

  function syncScroll() {
    $('highlight').scrollTop = $('lines').scrollTop = source.scrollTop;
    $('highlight').scrollLeft = source.scrollLeft;
  }

  function highlight() {
    const code = source.value;
    $('lines').textContent = code.split('\n').map((_, i) => i + 1).join('\n');
    const view = $('highlight');
    view.replaceChildren();
    const tokens = /\/\/[^\n]*|"(?:[^"\\\n]|\\.)*"|\b(?:mod|pub|fn|uses|let|mut|if|else|return|while|pre|post|true|false)\b|\b(?:i64|str|bool|IO|\d+)\b|\b\w+(?=\()/g;
    let offset = 0;
    for (const match of code.matchAll(tokens)) {
      view.append(code.slice(offset, match.index));
      const span = document.createElement('span');
      const word = match[0];
      span.className = word.startsWith('//') ? 'comment' : word.startsWith('"') ? 'str'
        : /^(i64|str|bool|IO|\d+)$/.test(word) ? 'num'
        : code[match.index + word.length] === '(' ? 'fn' : 'kw';
      span.textContent = word;
      view.append(span);
      offset = match.index + word.length;
    }
    view.append(code.slice(offset) + '\u200b');
    syncScroll();
  }

  function show(kind, title, text, info = '') {
    state.textContent = title;
    state.dataset.kind = report.parentElement.dataset.kind = kind;
    report.textContent = text;
    report.scrollTop = 0;
    $('exit').textContent = info;
  }

  function start(action) {
    cancel?.();
    const bytes = new TextEncoder().encode(source.value);
    const fail = message => show('bad', t('Error', 'ผิดพลาด'), message);
    if (bytes.length > 16384) return fail(t('File exceeds 16 KiB.', 'ไฟล์เกิน 16 KiB'));
    const loadError = t('Could not load WebAssembly. Check your connection and try again.',
      'โหลด WebAssembly ไม่สำเร็จ ตรวจสอบการเชื่อมต่อแล้วลองอีกครั้ง');
    let worker;
    try {
      worker = new Worker(new URL('worker.js?v=2.5.1-run1', base));
    } catch {
      return fail(loadError);
    }
    $('run').disabled = $('check').disabled = true;
    show('busy', action === 'run' ? t('Running…', 'กำลังรัน…') : t('Checking…', 'กำลังตรวจ…'), '');
    const timer = setTimeout(() => {
      stop();
      fail(t('Time limit reached. Try again with a smaller file.', 'หมดเวลา ลองอีกครั้งด้วยไฟล์ที่เล็กลง'));
    }, 10000);
    function stop() {
      clearTimeout(timer);
      worker.terminate();
      cancel = null;
      $('run').disabled = $('check').disabled = false;
    }
    cancel = stop;
    worker.onerror = () => { stop(); fail(loadError); };
    worker.onmessage = ({data}) => {
      stop();
      if (data.error) return fail(data.error === 'complex'
        ? t('Program too complex. Try the CLI.', 'โค้ดซับซ้อนเกินไป ลองใช้ CLI') : loadError);
      if (data.runtime) return fail(data.runtime);
      if (!data.ok) return fail(data.diagnostics.map(d =>
        d.code + ' · ' + t('Line ', 'บรรทัด ') + d.line + ':' + d.col + '\n' + d.message +
        (d.suggested_patch ? '\n\n' + t('Hint — ', 'คำแนะนำ — ') + d.suggested_patch : '')
      ).join('\n\n'));
      if (action === 'check') {
        show('ok', t('✓ Checked', '✓ ผ่าน'), t('No diagnostics.', 'ไม่พบข้อผิดพลาด'));
      } else {
        const ok = data.exit === '0';
        show(ok ? 'ok' : 'bad', ok ? t('✓ Success', '✓ สำเร็จ') : t('Nonzero exit', 'จบด้วยรหัสผิดพลาด'),
          data.stdout || t('(no output)', '(ไม่มีผลลัพธ์)'), t('Exit code ', 'รหัสจบการทำงาน ') + data.exit);
      }
    };
    worker.postMessage({bytes, action});
  }

  function loadSample() {
    active = sample.value;
    source.value = drafts.get(active) ?? samples[active];
    source.scrollTop = source.scrollLeft = 0;
    highlight();
    start('run');
  }
  sample.onchange = loadSample;
  $('reset').onclick = () => {
    drafts.delete(active);
    loadSample();
  };
  $('save').onclick = () => {
    const link = document.createElement('a');
    link.download = 'playground.yant';
    link.href = URL.createObjectURL(new Blob([source.value], {type: 'text/plain'}));
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  };
  source.onscroll = syncScroll;
  source.oninput = () => {
    cancel?.();
    drafts.set(active, source.value);
    highlight();
    show('idle', t('Edited', 'แก้ไขแล้ว'), t('Run to see the new output.', 'กดรันเพื่อดูผลลัพธ์ใหม่'));
  };
  source.onkeydown = event => {
    if ((event.ctrlKey || event.metaKey) && event.key === 'Enter') {
      event.preventDefault();
      $('run').click();
    }
  };
  $('run').onclick = () => start('run');
  $('check').onclick = () => start('check');
  loadSample();
})();

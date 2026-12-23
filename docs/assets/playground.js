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
  let tab = 'run';
  let cancel;

  function setTab(next) {
    tab = next;
    for (const btn of document.querySelectorAll('.tab')) {
      const on = btn.dataset.tab === tab;
      btn.classList.toggle('active', on);
      btn.setAttribute('aria-selected', on ? 'true' : 'false');
    }
  }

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
      worker = new Worker(new URL('worker.js?v=2.7.0-tabs1', base));
    } catch {
      return fail(loadError);
    }
    $('run').disabled = $('check').disabled = true;
    const busyLabel = action === 'run' ? t('Running…', 'กำลังรัน…')
      : action === 'audit' ? t('Auditing…', 'กำลัง Audit…')
      : action === 'prove' ? t('Emitting SMT2…', 'กำลังสร้าง SMT2…')
      : action === 'emit_c' ? t('Generating C99…', 'กำลังสร้าง C99…')
      : t('Checking…', 'กำลังตรวจ…');
    show('busy', busyLabel, '');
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
      } else if (action === 'audit') {
        show('ok', t('✓ 10% Audit', '✓ Audit 10%'), data.text, t('Capabilities, types & contracts', 'สิทธิ์ โครงสร้างข้อมูล และสัญญา'));
      } else if (action === 'prove') {
        show('ok', t('✓ SMT-LIB2', '✓ SMT-LIB2'), data.text, t('Run locally with isurus prove --emit-smt2', 'รันพิสูจน์บนเครื่องด้วย isurus prove --emit-smt2'));
      } else if (action === 'emit_c') {
        show('ok', t('✓ ISO C99', '✓ ISO C99'), data.text, t('Generated from playground.isr', 'สร้างจาก playground.isr'));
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
    start(tab);
  }
  sample.onchange = loadSample;
  $('reset').onclick = () => {
    drafts.delete(active);
    loadSample();
  };
  $('save').onclick = () => {
    const link = document.createElement('a');
    link.download = 'playground.isr';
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
  $('run').onclick = () => { setTab('run'); start('run'); };
  $('check').onclick = () => start('check');
  for (const btn of document.querySelectorAll('.tab')) {
    btn.onclick = () => {
      setTab(btn.dataset.tab);
      start(btn.dataset.tab);
    };
  }
  loadSample();
})();

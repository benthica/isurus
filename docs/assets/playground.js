(() => {
  const isTh = document.documentElement.lang === 'th';
  const msg = isTh ? {
    edited: 'แก้ไขโค้ดแล้ว กด "ตรวจสอบโค้ด" เพื่ออัปเดตผลลัพธ์',
    tooLarge: 'Playground รองรับไฟล์ขนาดไม่เกิน 16 KiB สำหรับไฟล์ใหญ่กว่านี้ให้ใช้คำสั่ง yant check',
    checking: 'กำลังตรวจสอบ…',
    timeout: 'หมดเวลาการตรวจสอบ ลองใช้ตัวอย่างที่สั้นลง',
    loadErr: 'ไม่สามารถโหลดตัวตรวจสอบได้ กรุณารีโหลดหน้าใหม่แล้วลองอีกครั้ง',
    passed: 'ผ่าน · ไม่พบข้อผิดพลาด (0 diagnostics)',
    at: 'ที่บรรทัด',
    hint: 'คำแนะนำ: '
  } : {
    edited: 'Edited. Check again to update the result.',
    tooLarge: 'The playground accepts up to 16 KiB. Use yant check for larger files.',
    checking: 'Checking…',
    timeout: 'Time limit reached. Try a smaller example.',
    loadErr: 'Could not load the checker. Reload and try again.',
    passed: 'Passed · No diagnostics',
    at: 'at',
    hint: 'Hint: '
  };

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
    link.download = 'playground.yant';
    link.href = URL.createObjectURL(new Blob([source.value], {type: 'text/plain'}));
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  };
  source.oninput = () => { report.textContent = msg.edited; };
  check.onclick = () => {
    const text = source.value;
    const bytes = new TextEncoder().encode(text);
    if (bytes.length > 16384) {
      report.textContent = msg.tooLarge;
      return;
    }
    const worker = new Worker(new URL('worker.js', base));
    check.disabled = true;
    report.textContent = msg.checking;
    const timer = setTimeout(() => finish(msg.timeout), 10000);
    function finish(message) {
      clearTimeout(timer);
      worker.terminate();
      check.disabled = false;
      if (text === source.value) report.textContent = message;
    }
    worker.onerror = () => finish(msg.loadErr);
    worker.onmessage = ({data}) => {
      if (data.error) return finish(data.error);
      finish(data.ok ? msg.passed : data.diagnostics.map(d =>
        d.code + ' ' + msg.at + ' ' + d.line + ':' + d.col + '\n' + d.message +
        (d.suggested_patch ? '\n' + msg.hint + d.suggested_patch : '')
      ).join('\n\n'));
    };
    worker.postMessage(bytes);
  };
})();

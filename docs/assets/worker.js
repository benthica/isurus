onmessage = async ({data: {bytes, action}}) => {
  try {
    const response = await fetch('check.wasm?v=2.7.0-tabs1');
    if (!response.ok) throw new Error('download');
    const {instance} = await WebAssembly.instantiate(await response.arrayBuffer());
    const api = instance.exports;
    new Uint8Array(api.memory.buffer, api.input(), bytes.length).set(bytes);
    const fnMap = {
      run: api.run,
      check: api.check,
      audit: api.audit_view,
      prove: api.prove_view,
      emit_c: api.emit_c_view,
    };
    const start = (fnMap[action] || api.check)(bytes.length);
    const output = new Uint8Array(api.memory.buffer, start);
    postMessage(JSON.parse(new TextDecoder().decode(output.subarray(0, output.indexOf(0)))));
  } catch (error) {
    postMessage({error: error instanceof WebAssembly.RuntimeError ? 'complex' : 'load'});
  }
};

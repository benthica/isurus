onmessage = async ({data: {bytes, action}}) => {
  try {
    const response = await fetch('check.wasm?v=2.5.1-run1');
    if (!response.ok) throw new Error('download');
    const {instance} = await WebAssembly.instantiate(await response.arrayBuffer());
    const api = instance.exports;
    new Uint8Array(api.memory.buffer, api.input(), bytes.length).set(bytes);
    const start = action === 'run' ? api.run(bytes.length) : api.check(bytes.length);
    const output = new Uint8Array(api.memory.buffer, start);
    postMessage(JSON.parse(new TextDecoder().decode(output.subarray(0, output.indexOf(0)))));
  } catch (error) {
    postMessage({error: error instanceof WebAssembly.RuntimeError ? 'complex' : 'load'});
  }
};

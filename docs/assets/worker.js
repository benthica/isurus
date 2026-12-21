onmessage = async ({data}) => {
  try {
    const response = await fetch('check.wasm');
    if (!response.ok) throw new Error('download');
    const {instance} = await WebAssembly.instantiate(await response.arrayBuffer());
    const api = instance.exports;
    const input = api.input();
    new Uint8Array(api.memory.buffer, input, data.length).set(data);
    const start = api.check(data.length);
    const output = new Uint8Array(api.memory.buffer, start);
    postMessage(JSON.parse(new TextDecoder().decode(output.subarray(0, output.indexOf(0)))));
  } catch {
    postMessage({error: 'Checker unavailable or input too complex. Try yant check locally.'});
  }
};

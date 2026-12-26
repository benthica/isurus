const vscode = require('vscode');
const assert = require('node:assert/strict');

exports.run = async function () {
  const root = vscode.workspace.workspaceFolders[0].uri;
  const open = async name => {
    const doc = await vscode.workspace.openTextDocument(vscode.Uri.joinPath(root, name));
    await vscode.window.showTextDocument(doc);
    assert.equal(doc.languageId, 'isurus');
    return doc;
  };
  const bad = await open('bad_cap.isr');
  const extension = vscode.extensions.getExtension('Bitx.isurus');
  assert.ok(extension, 'Extension Bitx.isurus not found');
  await extension.activate();
  const execute = vscode.commands.executeCommand;
  for (let n = 0; n < 100 && !vscode.languages.getDiagnostics(bad.uri).length; n++) {
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  const problems = vscode.languages.getDiagnostics(bad.uri);
  assert.ok(problems.some(d => d.code === 'E204_MISSING_CAPABILITY'), JSON.stringify(problems));
  const hello = await open('hello.isr');
  const point = new vscode.Position(2, 8);
  let hovers;
  for (let n = 0; n < 12; n++) {
    hovers = await execute('vscode.executeHoverProvider', hello.uri, point);
    if (hovers.length) break;
    await new Promise(resolve => setTimeout(resolve, 250));
  }
  assert.ok(hovers.some(h => h.contents.some(c => (c.value || c).includes('fn main'))));
  const locations = await execute('vscode.executeDefinitionProvider', hello.uri, point);
  assert.ok(locations.length);
  const messy = await vscode.workspace.openTextDocument({ language: 'isurus', content: 'mod test\npub fn main() uses [IO] {print("hello")}' });
  const edits = await execute('vscode.executeFormatDocumentProvider', messy.uri, { tabSize: 4, insertSpaces: true });
  assert.ok(edits.length);
  for (const cmd of ['isurus.check', 'isurus.audit']) {
    const exit = new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('Task timeout: ' + cmd)), 15000);
      const sub = vscode.tasks.onDidEndTaskProcess(event => {
        if (event.execution.task.source !== 'Isurus') return;
        clearTimeout(timer);
        sub.dispose();
        resolve(event.exitCode);
      });
    });
    await execute(cmd);
    assert.equal(await exit, 0);
  }
  console.log('Isurus VS Code smoke tests passed');
  if (process.env.ISURUS_SMOKE_RESULT) require('node:fs').writeFileSync(process.env.ISURUS_SMOKE_RESULT, 'passed');
};

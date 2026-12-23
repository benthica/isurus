'use strict';
const vscode = require('vscode');
const path = require('node:path');
const { LanguageClient } = require('vscode-languageclient/node');

let client;
let pending = Promise.resolve();

function compiler() {
  const exe = vscode.workspace.getConfiguration('isurus').get('executablePath', 'isurus').trim();
  if (exe === 'isurus' || path.isAbsolute(exe)) return exe;
  throw new Error('Set isurus.executablePath to isurus or an absolute file path.');
}

function restart() {
  pending = pending.then(async () => {
    if (client?.needsStop()) await client.stop();
    client = undefined;
    if (!vscode.workspace.isTrusted ||
        !vscode.workspace.getConfiguration('isurus').get('languageServer.enabled', true)) return;
    client = new LanguageClient('isurus', 'Isurus Language Server',
      { command: compiler(), args: ['lsp'], options: { shell: false } },
      { documentSelector: [{ language: 'isurus', scheme: 'file' }, { language: 'isurus', scheme: 'untitled' }],
        initializationFailedHandler: () => false });
    await client.start();
  }).catch(() => {
    vscode.window.showWarningMessage('Could not start isurus lsp. Install Isurus or set isurus.executablePath, then restart the language server.',
      'Settings', 'Download Isurus').then(choice => {
      if (choice === 'Settings') vscode.commands.executeCommand('workbench.action.openSettings', 'isurus.executablePath');
      if (choice === 'Download Isurus') vscode.env.openExternal(vscode.Uri.parse('https://__ORG_ISURUSNA__.github.io/isurus/download'));
    });
  });
  return pending;
}

async function run(command) {
  const doc = vscode.window.activeTextEditor?.document;
  if (!vscode.workspace.isTrusted || doc?.languageId !== 'isurus' || doc.uri.scheme !== 'file') {
    return vscode.window.showInformationMessage('Open a saved Isurus file in a trusted workspace.');
  }
  if (doc.isDirty && !await doc.save()) return;
  const folder = vscode.workspace.getWorkspaceFolder(doc.uri);
  const cwd = folder?.uri.fsPath || path.dirname(doc.fileName);
  const process = new vscode.ProcessExecution(compiler(), [command, doc.fileName], { cwd });
  const task = new vscode.Task({ type: 'isurus', command }, folder || vscode.TaskScope.Global,
    command, 'Isurus', process);
  return vscode.tasks.executeTask(task);
}

function activate(context) {
  context.subscriptions.push(
    vscode.commands.registerCommand('isurus.check', () => run('check')),
    vscode.commands.registerCommand('isurus.audit', () => run('audit')),
    vscode.commands.registerCommand('isurus.restart', restart),
    vscode.workspace.onDidGrantWorkspaceTrust(restart),
    vscode.workspace.onDidChangeConfiguration(event => {
      if (event.affectsConfiguration('isurus')) restart();
    }));
  return restart();
}

async function deactivate() {
  await pending;
  if (client?.needsStop()) await client.stop();
}

module.exports = { activate, deactivate };

'use strict';
const vscode = require('vscode');
const path = require('node:path');
const { LanguageClient } = require('vscode-languageclient/node');

let client;
let pending = Promise.resolve();

function compiler() {
  const exe = vscode.workspace.getConfiguration('ur').get('executablePath', 'ur').trim();
  if (exe === 'ur' || path.isAbsolute(exe)) return exe;
  throw new Error('Set ur.executablePath to ur or an absolute file path.');
}

function restart() {
  pending = pending.then(async () => {
    if (client?.needsStop()) await client.stop();
    client = undefined;
    if (!vscode.workspace.isTrusted ||
        !vscode.workspace.getConfiguration('ur').get('languageServer.enabled', true)) return;
    client = new LanguageClient('ur', 'Ur Language Server',
      { command: compiler(), args: ['lsp'], options: { shell: false } },
      { documentSelector: [{ language: 'ur', scheme: 'file' }, { language: 'ur', scheme: 'untitled' }],
        initializationFailedHandler: () => false });
    await client.start();
  }).catch(() => {
    vscode.window.showWarningMessage('Could not start ur lsp. Install Ur or set ur.executablePath, then restart the language server.',
      'Settings', 'Download Ur').then(choice => {
      if (choice === 'Settings') vscode.commands.executeCommand('workbench.action.openSettings', 'ur.executablePath');
      if (choice === 'Download Ur') vscode.env.openExternal(vscode.Uri.parse('https://dek1billiontoken.github.io/ur/download'));
    });
  });
  return pending;
}

async function run(command) {
  const doc = vscode.window.activeTextEditor?.document;
  if (!vscode.workspace.isTrusted || doc?.languageId !== 'ur' || doc.uri.scheme !== 'file') {
    return vscode.window.showInformationMessage('Open a saved Ur file in a trusted workspace.');
  }
  if (doc.isDirty && !await doc.save()) return;
  const folder = vscode.workspace.getWorkspaceFolder(doc.uri);
  const cwd = folder?.uri.fsPath || path.dirname(doc.fileName);
  const process = new vscode.ProcessExecution(compiler(), [command, doc.fileName], { cwd });
  const task = new vscode.Task({ type: 'ur', command }, folder || vscode.TaskScope.Global,
    command, 'Ur', process);
  return vscode.tasks.executeTask(task);
}

function activate(context) {
  context.subscriptions.push(
    vscode.commands.registerCommand('ur.check', () => run('check')),
    vscode.commands.registerCommand('ur.audit', () => run('audit')),
    vscode.commands.registerCommand('ur.restart', restart),
    vscode.workspace.onDidGrantWorkspaceTrust(restart),
    vscode.workspace.onDidChangeConfiguration(event => {
      if (event.affectsConfiguration('ur')) restart();
    }));
  return restart();
}

async function deactivate() {
  await pending;
  if (client?.needsStop()) await client.stop();
}

module.exports = { activate, deactivate };

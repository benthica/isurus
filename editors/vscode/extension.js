'use strict';
const vscode = require('vscode');
const path = require('node:path');
const { LanguageClient } = require('vscode-languageclient/node');

let client;
let pending = Promise.resolve();

function compiler() {
  const exe = vscode.workspace.getConfiguration('yant').get('executablePath', 'yant').trim();
  if (exe === 'yant' || path.isAbsolute(exe)) return exe;
  throw new Error('Set yant.executablePath to yant or an absolute file path.');
}

function restart() {
  pending = pending.then(async () => {
    if (client?.needsStop()) await client.stop();
    client = undefined;
    if (!vscode.workspace.isTrusted ||
        !vscode.workspace.getConfiguration('yant').get('languageServer.enabled', true)) return;
    client = new LanguageClient('yant', 'Yant Language Server',
      { command: compiler(), args: ['lsp'], options: { shell: false } },
      { documentSelector: [{ language: 'yant', scheme: 'file' }, { language: 'yant', scheme: 'untitled' }],
        initializationFailedHandler: () => false });
    await client.start();
  }).catch(() => {
    vscode.window.showWarningMessage('Could not start yant lsp. Install Yant or set yant.executablePath, then restart the language server.',
      'Settings', 'Download Yant').then(choice => {
      if (choice === 'Settings') vscode.commands.executeCommand('workbench.action.openSettings', 'yant.executablePath');
      if (choice === 'Download Yant') vscode.env.openExternal(vscode.Uri.parse('https://dek1billiontoken.github.io/yant/download'));
    });
  });
  return pending;
}

async function run(command) {
  const doc = vscode.window.activeTextEditor?.document;
  if (!vscode.workspace.isTrusted || doc?.languageId !== 'yant' || doc.uri.scheme !== 'file') {
    return vscode.window.showInformationMessage('Open a saved Yant file in a trusted workspace.');
  }
  if (doc.isDirty && !await doc.save()) return;
  const folder = vscode.workspace.getWorkspaceFolder(doc.uri);
  const cwd = folder?.uri.fsPath || path.dirname(doc.fileName);
  const process = new vscode.ProcessExecution(compiler(), [command, doc.fileName], { cwd });
  const task = new vscode.Task({ type: 'yant', command }, folder || vscode.TaskScope.Global,
    command, 'Yant', process);
  return vscode.tasks.executeTask(task);
}

function activate(context) {
  context.subscriptions.push(
    vscode.commands.registerCommand('yant.check', () => run('check')),
    vscode.commands.registerCommand('yant.audit', () => run('audit')),
    vscode.commands.registerCommand('yant.restart', restart),
    vscode.workspace.onDidGrantWorkspaceTrust(restart),
    vscode.workspace.onDidChangeConfiguration(event => {
      if (event.affectsConfiguration('yant')) restart();
    }));
  return restart();
}

async function deactivate() {
  await pending;
  if (client?.needsStop()) await client.stop();
}

module.exports = { activate, deactivate };

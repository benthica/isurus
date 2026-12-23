# Isurus Language for Visual Studio Code

Open a `.isr` file for syntax highlighting, bracket matching and the `urmain`, `urfn` and `urcontract` snippets.

## Enable language features

Install the [Isurus compiler](https://__ORG_ISURUSNA__.github.io/isurus/download) and make sure `isurus --version` works in your terminal. Alternatively, set **Isurus › Executable Path** to the absolute path of `isurus` or `isurus.exe`.

In a trusted workspace the extension starts `isurus lsp` over standard input and output. Use the Problems panel for diagnostics, hover over a declaration, press F12 to find a definition, or run **Format Document**. The language server checks individual open files. Use **Isurus: Check Current File** for imports and project policy checks.

## Commands

- **Isurus: Check Current File** saves the active file and runs `isurus check` as a VS Code task.
- **Isurus: Audit Current File** saves the file and runs `isurus audit` in the task terminal.
- **Isurus: Restart Language Server** reloads the compiler after installation.

Disable **Isurus › Language Server: Enabled** for syntax and snippets only. The extension does not install a compiler.

## First program

```isurus
mod hello

pub fn main() uses [IO] {
    print("Hello, Isurus!")
}
```

[Language guide](https://__ORG_ISURUSNA__.github.io/isurus/language) · [Playground](https://__ORG_ISURUSNA__.github.io/isurus/playground) · [Report issues](https://github.com/__ORG_ISURUSNA__/isurus/issues)

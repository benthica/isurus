# Ur Language for Visual Studio Code

Open a `.ur` file for syntax highlighting, bracket matching and the `urmain`, `urfn` and `urcontract` snippets.

## Enable language features

Install the [Ur compiler](https://dek1billiontoken.github.io/ur/download) and make sure `ur --version` works in your terminal. Alternatively, set **Ur › Executable Path** to the absolute path of `ur` or `ur.exe`.

In a trusted workspace the extension starts `ur lsp` over standard input and output. Use the Problems panel for diagnostics, hover over a declaration, press F12 to find a definition, or run **Format Document**. The language server checks individual open files. Use **Ur: Check Current File** for imports and project policy checks.

## Commands

- **Ur: Check Current File** saves the active file and runs `ur check` as a VS Code task.
- **Ur: Audit Current File** saves the file and runs `ur audit` in the task terminal.
- **Ur: Restart Language Server** reloads the compiler after installation.

Disable **Ur › Language Server: Enabled** for syntax and snippets only. The extension does not install a compiler.

## First program

```ur
mod hello

pub fn main() uses [IO] {
    print("Hello, Ur!")
}
```

[Language guide](https://dek1billiontoken.github.io/ur/language) · [Playground](https://dek1billiontoken.github.io/ur/playground) · [Report issues](https://github.com/dek1billiontoken/ur/issues)

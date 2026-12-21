# Yant Language for Visual Studio Code

Open a `.yant` file for syntax highlighting, bracket matching and the `urmain`, `urfn` and `urcontract` snippets.

## Enable language features

Install the [Yant compiler](https://dek1billiontoken.github.io/yant/download) and make sure `yant --version` works in your terminal. Alternatively, set **Yant › Executable Path** to the absolute path of `yant` or `yant.exe`.

In a trusted workspace the extension starts `yant lsp` over standard input and output. Use the Problems panel for diagnostics, hover over a declaration, press F12 to find a definition, or run **Format Document**. The language server checks individual open files. Use **Yant: Check Current File** for imports and project policy checks.

## Commands

- **Yant: Check Current File** saves the active file and runs `yant check` as a VS Code task.
- **Yant: Audit Current File** saves the file and runs `yant audit` in the task terminal.
- **Yant: Restart Language Server** reloads the compiler after installation.

Disable **Yant › Language Server: Enabled** for syntax and snippets only. The extension does not install a compiler.

## First program

```yant
mod hello

pub fn main() uses [IO] {
    print("Hello, Yant!")
}
```

[Language guide](https://dek1billiontoken.github.io/yant/language) · [Playground](https://dek1billiontoken.github.io/yant/playground) · [Report issues](https://github.com/dek1billiontoken/yant/issues)

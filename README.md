# 🛡️ Secure Code Linter & AI Code Reviewer

![Python](https://img.shields.io/badge/Python-3.12%2B-blue?style=flat-square&logo=python&logoColor=white)
![GUI](https://img.shields.io/badge/GUI-CustomTkinter-orange?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![AST](https://img.shields.io/badge/Engine-AST-purple?style=flat-square)

A modular, desktop static code analysis utility built in Python with a modern dark-theme GUI. It scans Python code and project directories using Abstract Syntax Trees (AST) to uncover security vulnerabilities, hardcoded secrets, and dangerous anti-patterns, providing interactive AI-powered recommendations and auto-fixes.

---

## 🚀 Key Features

* **AST-Based Static Analysis:** Parses code structure securely without executing it.
* **Security Checks:** Hunts down hardcoded secrets (`API_KEY`, passwords), dangerous execution sinks (`eval`, `exec`), and risky module imports (`pickle`, `subprocess`).
* **Modern GUI:** Built with `CustomTkinter` featuring a clean borderless design, live metrics dashboard, and smooth progress animations.
* **Recursive Folder Scan:** Inspects multi-file Python projects automatically.
* **Interactive AI Auto-Fixer:** Click any warning card to review expert remediation advice and apply safe patches instantly.
* **Report Export:** Save detailed audit reports to local text files.

---

## 🛠️ Tech Stack

* **Language:** Python 3.12+
* **GUI Framework:** CustomTkinter
* **Core Engine:** AST (Abstract Syntax Tree)
* **Styling & Utilities:** Rich (CLI version support)

---

## 📦 Installation & Setup

1. Clone the repository:
   ```bash
   git clone https://github.com/gri3ex/AICodeReviewer.git
   cd AICodeReviewer

2. Create a virtual environment and activate it:
    ```bash
    python -m venv .venv
    .venv\Scripts\Activate.ps1   # On Windows PowerShell

3. Install dependencies:
    ```bash
    pip install customtkinter tkinter rich
    
4. If Linux:
   ```bash
   sudo apt install python3-tk

5. Run the GUI application:
    ```bash
    python gui_app.py

import ast
import argparse
from analyzer.checkers import SecurityCodeVisitor
from analyzer.reporter import console, print_audit_report

def main():
    parser = argparse.ArgumentParser(description="modular ai-powered python code reviewer & security linter")
    parser.add_argument("file", nargs="?", default="sample_bad_code.py", help="path to python file to review")
    args = parser.parse_args()

    console.print("[bold green]=== Nexus AI Code Reviewer // Modular Edition ===[/bold green]")

    try:
        with open(args.file, 'r', encoding='utf-8') as f:
            source_code = f.read()
            total_lines = len(source_code.splitlines())
    except FileNotFoundError:
        console.print(f"[bold red][!] error: file '{args.file}' not found, bro.[/bold red]")
        return

    try:
        tree = ast.parse(source_code, filename=args.file)
    except SyntaxError as e:
        console.print(f"[bold red][!] syntax error in code: {e}[/bold red]")
        return

    # run visitor
    visitor = SecurityCodeVisitor()
    visitor.visit(tree)

    # generate report
    print_audit_report(args.file, visitor.issues, visitor.metrics, total_lines)

if __name__ == "__main__":
    main()
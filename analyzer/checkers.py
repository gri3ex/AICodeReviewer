import ast

class SecurityCodeVisitor(ast.NodeVisitor):
    """ast visitor to detect vulnerabilities and provide exact auto-fix patches."""
    def __init__(self):
        self.issues = []
        self.metrics = {"functions": 0, "classes": 0, "imports": 0}

    def visit_FunctionDef(self, node):
        self.metrics["functions"] += 1
        self.generic_visit(node)

    def visit_ClassDef(self, node):
        self.metrics["classes"] += 1
        self.generic_visit(node)

    def visit_Import(self, node):
        self.metrics["imports"] += len(node.names)
        for alias in node.names:
            if alias.name in ['pickle', 'telnetlib', 'shelve', 'subprocess', 'os']:
                self.issues.append({
                    'line': node.lineno,
                    'severity': 'HIGH 🔴',
                    'message': f"potentially risky module imported: '{alias.name}'.",
                    'fix_tip': f"# Recommendation: Review usage of '{alias.name}' for security implications.",
                    'auto_fix_target': f"import {alias.name}",
                    'auto_fix_replacement': f"# import {alias.name}  # securely disabled by linter"
                })
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        if node.module in ['pickle', 'telnetlib', 'subprocess']:
            self.issues.append({
                'line': node.lineno,
                'severity': 'HIGH 🔴',
                'message': f"potentially risky module imported: '{node.module}'.",
                'fix_tip': f"# Recommendation: Avoid insecure imports.",
                'auto_fix_target': f"from {node.module}",
                'auto_fix_replacement': f"# from {node.module}  # securely disabled"
            })
        self.generic_visit(node)

    def visit_Call(self, node):
        if isinstance(node.func, ast.Name):
            func_name = node.func.id
            if func_name in ['eval', 'exec']:
                self.issues.append({
                    'line': node.lineno,
                    'severity': 'CRITICAL 🚨',
                    'message': f"dangerous use of '{func_name}()' detected.",
                    'fix_tip': "Recommendation: Replace 'eval()' with safe ast.literal_eval().",
                    'auto_fix_target': f"{func_name}(",
                    'auto_fix_replacement': f"ast.literal_eval("  # note: requires import ast
                })
            elif func_name == 'input':
                self.issues.append({
                    'line': node.lineno,
                    'severity': 'LOW 🟡',
                    'message': "raw 'input()' used.",
                    'fix_tip': "Recommendation: Strip and sanitize user input.",
                    'auto_fix_target': "input(",
                    'auto_fix_replacement': "input().strip()  # sanitized"
                })
        self.generic_visit(node)

    def visit_Assign(self, node):
        for target in node.targets:
            if isinstance(target, ast.Name):
                var_name = target.id.lower()
                if any(word in var_name for word in ['password', 'secret', 'api_key', 'token', 'passwd']):
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                        self.issues.append({
                            'line': node.lineno,
                            'severity': 'CRITICAL 🚨',
                            'message': f"hardcoded secret found in variable '{target.id}'.",
                            'fix_tip': "Recommendation: Use environment variables via os.getenv().",
                            'auto_fix_target': f"{target.id} = ",
                            'auto_fix_replacement': f"{target.id} = os.getenv('{target.id.upper()}')  # "
                        })
        self.generic_visit(node)
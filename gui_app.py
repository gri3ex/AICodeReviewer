import ast
# import os  # securely disabled by linter
import time
import threading
from tkinter import filedialog, messagebox
import customtkinter as ctk
from analyzer.checkers import SecurityCodeVisitor

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

class AICodeReviewerGUI(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.overrideredirect(True)
        self.geometry("1200x740")
        self.minsize(950, 600)

        self.main_container = ctk.CTkFrame(self, corner_radius=16, border_width=2, border_color="#2b2b2b", fg_color="#121212")
        self.main_container.pack(fill="both", expand=True)

        self.titlebar = ctk.CTkFrame(self.main_container, height=45, fg_color="transparent")
        self.titlebar.pack(fill="x", padx=15, pady=(10, 0))
        self.titlebar.bind("<Button-1>", self.start_move)
        self.titlebar.bind("<B1-Motion>", self.do_move)

        self.logo_label = ctk.CTkLabel(
            self.titlebar,
            text="🛡️ SECURE_CODE_LINTER // AUTO_FIX EDITION",
            font=ctk.CTkFont(family="Segoe UI", size=15, weight="bold"),
            text_color="#00e5ff"
        )
        self.logo_label.pack(side="left", padx=5)
        self.logo_label.bind("<Button-1>", self.start_move)
        self.logo_label.bind("<B1-Motion>", self.do_move)

        self.close_btn = ctk.CTkButton(
            self.titlebar,
            text="✕",
            width=35,
            height=30,
            fg_color="transparent",
            hover_color="#ff3333",
            font=ctk.CTkFont(size=14, weight="bold"),
            command=self.destroy
        )
        self.close_btn.pack(side="right")

        self.body_frame = ctk.CTkFrame(self.main_container, fg_color="transparent")
        self.body_frame.pack(fill="both", expand=True, padx=20, pady=10)
        self.body_frame.columnconfigure(0, weight=1)
        self.body_frame.columnconfigure(1, weight=1)
        self.body_frame.rowconfigure(0, weight=1)

        # --- LEFT PANEL ---
        self.left_panel = ctk.CTkFrame(self.body_frame, corner_radius=12, fg_color="#181818")
        self.left_panel.grid(row=0, column=0, sticky="nsew", padx=(0, 10))

        self.left_header = ctk.CTkFrame(self.left_panel, fg_color="transparent")
        self.left_header.pack(fill="x", padx=15, pady=(12, 5))

        ctk.CTkLabel(
            self.left_header,
            text="📝 Active Code Editor",
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color="#e0e0e0"
        ).pack(side="left")

        btn_box = ctk.CTkFrame(self.left_header, fg_color="transparent")
        btn_box.pack(side="right")

        self.load_file_btn = ctk.CTkButton(
            btn_box, text="Open File", width=75, height=28,
            fg_color="#262626", hover_color="#333333", command=self.open_file_dialog
        )
        self.load_file_btn.pack(side="left", padx=(0, 5))

        self.load_folder_btn = ctk.CTkButton(
            btn_box, text="Open Folder", width=80, height=28,
            fg_color="#1f538d", hover_color="#14375e", command=self.open_folder_dialog
        )
        self.load_folder_btn.pack(side="left")

        self.code_editor = ctk.CTkTextbox(
            self.left_panel, font=ctk.CTkFont(family="Consolas", size=13),
            fg_color="#0e0e0e", text_color="#d4d4d4", border_width=1, border_color="#262626", wrap="none"
        )
        self.code_editor.pack(fill="both", expand=True, padx=15, pady=(5, 10))

        if os.path.exists("sample_bad_code.py"):
            with open("sample_bad_code.py", "r", encoding="utf-8") as f:
                self.code_editor.insert("0.0", f.read())

        self.analyze_btn = ctk.CTkButton(
            self.left_panel, text="🚀 Run Deep Code Review", height=40,
            font=ctk.CTkFont(size=14, weight="bold"), fg_color="#00a86b", hover_color="#008f5a",
            command=self.start_analysis_flow
        )
        self.analyze_btn.pack(fill="x", padx=15, pady=(0, 15))

        # --- RIGHT PANEL ---
        self.right_panel = ctk.CTkFrame(self.body_frame, corner_radius=12, fg_color="#181818")
        self.right_panel.grid(row=0, column=1, sticky="nsew", padx=(10, 0))

        self.metrics_frame = ctk.CTkFrame(self.right_panel, fg_color="#202020", corner_radius=8)
        self.metrics_frame.pack(fill="x", padx=15, pady=12)

        self.m_lines = self.create_metric_badge(self.metrics_frame, "Lines", "0")
        self.m_funcs = self.create_metric_badge(self.metrics_frame, "Funcs", "0")
        self.m_classes = self.create_metric_badge(self.metrics_frame, "Classes", "0")
        self.m_imports = self.create_metric_badge(self.metrics_frame, "Imports", "0")

        status_row = ctk.CTkFrame(self.right_panel, fg_color="transparent")
        status_row.pack(fill="x", padx=15, pady=(0, 4))

        self.status_label = ctk.CTkLabel(
            status_row, text="Ready to inspect AST tree...",
            font=ctk.CTkFont(size=12, slant="italic"), text_color="#888888"
        )
        self.status_label.pack(side="left")

        self.save_btn = ctk.CTkButton(
            status_row, text="💾 Save Report", width=90, height=24,
            font=ctk.CTkFont(size=11), fg_color="#262626", hover_color="#333333",
            state="disabled", command=self.save_report_file
        )
        self.save_btn.pack(side="right")

        self.progress = ctk.CTkProgressBar(self.right_panel, mode="determinate", height=6)
        self.progress.pack(fill="x", padx=15, pady=(0, 10))
        self.progress.set(0)

        ctk.CTkLabel(
            self.right_panel, text="🔍 Detected Security Smells (Click card for Auto-Fix)",
            font=ctk.CTkFont(size=14, weight="bold"), text_color="#e0e0e0"
        ).pack(anchor="w", padx=15, pady=(5, 5))

        self.issues_scroll = ctk.CTkScrollableFrame(self.right_panel, fg_color="#0e0e0e", corner_radius=8)
        self.issues_scroll.pack(fill="both", expand=True, padx=15, pady=(0, 15))

        self.latest_issues = []
        self.current_file_path = None

    def create_metric_badge(self, parent, title, val):
        f = ctk.CTkFrame(parent, fg_color="transparent")
        f.pack(side="left", expand=True, pady=8)
        ctk.CTkLabel(f, text=title, font=ctk.CTkFont(size=11), text_color="#777777").pack()
        lbl = ctk.CTkLabel(f, text=val, font=ctk.CTkFont(size=15, weight="bold"), text_color="#00e5ff")
        lbl.pack()
        return lbl

    def start_move(self, event):
        self.x = event.x
        self.y = event.y

    def do_move(self, event):
        x = event.x_root - self.x
        y = event.y_root - self.y
        self.geometry(f"+{x}+{y}")

    def open_file_dialog(self):
        file_path = filedialog.askopenfilename(filetypes=[("Python Files", "*.py"), ("All Files", "*.*")])
        if file_path:
            self.current_file_path = file_path
            with open(file_path, "r", encoding="utf-8") as f:
                content = f.read()
                self.code_editor.delete("0.0", "end")
                self.code_editor.insert("0.0", content)
            self.status_label.configure(text=f"Loaded: {os.path.basename(file_path)}", text_color="#00e5ff")

    def open_folder_dialog(self):
        folder_path = filedialog.askdirectory()
        if folder_path:
            self.current_file_path = None
            self.status_label.configure(text=f"Folder: {os.path.basename(folder_path)}", text_color="#00e5ff")
            self.code_editor.delete("0.0", "end")
            self.code_editor.insert("0.0", f"# Folder mode: {folder_path}\n# Click 'Run Deep Code Review' to scan.")

    def save_report_file(self):
        if not self.latest_issues:
            return
        file_path = filedialog.asksaveasfilename(defaultextension=".txt", filetypes=[("Text Files", "*.txt")])
        if file_path:
            with open(file_path, "w", encoding="utf-8") as f:
                f.write("=== AUDIT REPORT ===\n\n")
                for item in self.latest_issues:
                    f.write(f"Line {item['line']} | [{item['severity']}] | {item['message']}\n")
            self.status_label.configure(text="Report saved!", text_color="#00e5ff")

    def start_analysis_flow(self):
        self.analyze_btn.configure(state="disabled", text="Analyzing...")
        self.save_btn.configure(state="disabled")
        self.progress.set(0)

        for widget in self.issues_scroll.winfo_children():
            widget.destroy()

        source_code = self.code_editor.get("0.0", "end")
        threading.Thread(target=self.run_single_analysis, args=(source_code,), daemon=True).start()

    def run_single_analysis(self, source_code):
        for i in range(1, 11):
            time.sleep(0.03)
            self.progress.set(i / 10)

        total_lines = len(source_code.strip().splitlines())
        try:
            tree = ast.parse(source_code)
            visitor = SecurityCodeVisitor()
            visitor.visit(tree)
            self.latest_issues = visitor.issues
            metrics = visitor.metrics
            for item in self.latest_issues:
                item['file'] = 'editor'

            self.after(0, self.render_results, self.latest_issues, metrics, total_lines)
        except SyntaxError as e:
            self.progress.set(1.0)
            self.after(0, self.render_syntax_error, str(e))

    def render_syntax_error(self, err_msg):
        self.status_label.configure(text="Syntax error!", text_color="#ff3333")
        self.analyze_btn.configure(state="normal", text="🚀 Run Deep Code Review")
        card = ctk.CTkFrame(self.issues_scroll, fg_color="#2b1111", corner_radius=8)
        card.pack(fill="x", padx=5, pady=5)
        ctk.CTkLabel(card, text=f"🚨 Syntax Error: {err_msg}", text_color="#ff5555").pack(padx=10, pady=10)

    def show_ai_fix_modal(self, item):
        modal = ctk.CTkToplevel(self)
        modal.geometry("540x380")
        modal.title("AI Auto-Fix Advisor")
        modal.attributes("-topmost", True)
        modal.grab_set()

        ctk.CTkLabel(
            modal, text=f"✨ AI Auto-Fix for Line {item['line']}",
            font=ctk.CTkFont(size=15, weight="bold"), text_color="#00e5ff"
        ).pack(anchor="w", padx=20, pady=(20, 5))

        ctk.CTkLabel(
            modal, text=f"Issue: {item['message']}",
            font=ctk.CTkFont(size=12), text_color="#ff5555"
        ).pack(anchor="w", padx=20, pady=(0, 10))

        fix_box = ctk.CTkTextbox(
            modal, font=ctk.CTkFont(family="Consolas", size=12),
            fg_color="#0e0e0e", text_color="#00ff66", height=130
        )
        fix_box.pack(fill="x", padx=20, pady=(0, 15))
        fix_box.insert("0.0", item.get('fix_tip', 'No fix info'))
        fix_box.configure(state="disabled")

        btn_row = ctk.CTkFrame(modal, fg_color="transparent")
        btn_row.pack(fill="x", padx=20)

        ctk.CTkButton(
            btn_row, text="Close", width=100, command=modal.destroy,
            fg_color="#262626", hover_color="#333333"
        ).pack(side="left")

        ctk.CTkButton(
            btn_row, text="✨ Apply Auto-Fix", width=140,
            command=lambda: self.apply_auto_fix(item, modal),
            fg_color="#00a86b", hover_color="#008f5a"
        ).pack(side="right")

    def apply_auto_fix(self, item, modal):
        target = item.get('auto_fix_target')
        replacement = item.get('auto_fix_replacement')
        line_num = item['line']

        code_lines = self.code_editor.get("0.0", "end").splitlines()
        if 0 < line_num <= len(code_lines):
            target_line = code_lines[line_num - 1]
            if target in target_line:
                code_lines[line_num - 1] = target_line.replace(target, replacement)
                new_code = "\n".join(code_lines) + "\n"

                self.code_editor.delete("0.0", "end")
                self.code_editor.insert("0.0", new_code)

                if self.current_file_path:
                    try:
                        with open(self.current_file_path, "w", encoding="utf-8") as f:
                            f.write(new_code)
                    except Exception:
                        pass

                modal.destroy()
                self.status_label.configure(text=f"Auto-fix applied on line {line_num}!", text_color="#00ff66")
                self.start_analysis_flow()
            else:
                messagebox.showerror("Error", "Could not safely locate target snippet for replacement.")
        else:
            messagebox.showerror("Error", "Line number out of range.")

    def render_results(self, issues, metrics, total_lines):
        self.m_lines.configure(text=str(total_lines))
        self.m_funcs.configure(text=str(metrics["functions"]))
        self.m_classes.configure(text=str(metrics["classes"]))
        self.m_imports.configure(text=str(metrics["imports"]))

        if not issues:
            self.status_label.configure(text="Scan completed: clean code!", text_color="#00a86b")
            card = ctk.CTkFrame(self.issues_scroll, fg_color="#102618", corner_radius=8)
            card.pack(fill="x", padx=5, pady=10)
            ctk.CTkLabel(
                card, text="✨ Perfect! No security vulnerabilities found.",
                text_color="#00ff66", font=ctk.CTkFont(size=13, weight="bold")
            ).pack(padx=15, pady=15)
        else:
            self.status_label.configure(text=f"Scan completed: found {len(issues)} issue(s)", text_color="#ffaa00")
            self.save_btn.configure(state="normal")

            for item in issues:
                sev = item["severity"]
                bg_color = "#2a1414" if "CRITICAL" in sev else ("#2a2010" if "HIGH" in sev else "#1e1e24")
                border_col = "#ff3333" if "CRITICAL" in sev else ("#ff9900" if "HIGH" in sev else "#5555ff")

                card = ctk.CTkFrame(self.issues_scroll, fg_color=bg_color, corner_radius=8, border_width=1, border_color=border_col, cursor="hand2")
                card.pack(fill="x", padx=5, pady=6)
                card.bind("<Button-1>", lambda e, it=item: self.show_ai_fix_modal(it))

                header = ctk.CTkFrame(card, fg_color="transparent")
                header.pack(fill="x", padx=10, pady=(8, 2))
                header.bind("<Button-1>", lambda e, it=item: self.show_ai_fix_modal(it))

                lbl_file = ctk.CTkLabel(
                    header, text=f"Line {item['line']}",
                    font=ctk.CTkFont(size=12, weight="bold"), text_color="#00e5ff"
                )
                lbl_file.pack(side="left")
                lbl_file.bind("<Button-1>", lambda e, it=item: self.show_ai_fix_modal(it))

                lbl_sev = ctk.CTkLabel(header, text=sev, font=ctk.CTkFont(size=11, weight="bold"))
                lbl_sev.pack(side="right")
                lbl_sev.bind("<Button-1>", lambda e, it=item: self.show_ai_fix_modal(it))

                lbl_msg = ctk.CTkLabel(
                    card, text=item["message"] + " (Click for Auto-Fix ✨)",
                    font=ctk.CTkFont(size=12), text_color="#e0e0e0", wraplength=450, justify="left"
                )
                lbl_msg.pack(padx=10, pady=(2, 8), anchor="w")
                lbl_msg.bind("<Button-1>", lambda e, it=item: self.show_ai_fix_modal(it))

        self.analyze_btn.configure(state="normal", text="🚀 Run Deep Code Review")

if __name__ == "__main__":
    app = AICodeReviewerGUI()
    app.mainloop()

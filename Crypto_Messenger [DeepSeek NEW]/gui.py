"""
GUI for Crypto Messenger using Tkinter
FIXED: Debounced Sending and Event Handling
"""
import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext
import threading
import socket
import datetime
from auth import AuthManager
from storage import Storage
from network import MessageServer
from message_handler import MessageHandler
from config import DEFAULT_HOST, get_available_port, save_user_port, get_user_port

class CryptoMessengerGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("Crypto Messenger - Secure")
        self.root.geometry("900x600")
        
        self.auth_manager = AuthManager()
        self.message_handler = None
        self.server = None
        self.current_conversation_user = None
        self._last_msg_count = 0
        self.is_sending = False  # Lock to prevent double sends
        
        Storage.init_storage()
        self.show_login_screen()
        
    def show_login_screen(self):
        for widget in self.root.winfo_children(): widget.destroy()
        
        tk.Label(self.root, text="🔐 Crypto Messenger", font=("Arial", 24)).pack(pady=20)
        
        frame = tk.Frame(self.root)
        frame.pack(pady=10)
        
        tk.Label(frame, text="Username:").pack()
        self.login_username = tk.Entry(frame)
        self.login_username.pack()
        
        tk.Label(frame, text="Password:").pack()
        self.login_password = tk.Entry(frame, show="*")
        self.login_password.pack()
        
        tk.Label(frame, text="Port (Leave blank for auto):").pack()
        self.login_port = tk.Entry(frame)
        self.login_port.pack()
        
        tk.Button(frame, text="Login / Register", command=self.handle_login_or_register).pack(pady=20)

    def handle_login_or_register(self):
        u = self.login_username.get().strip()
        p = self.login_password.get()
        port_str = self.login_port.get().strip()
        
        if not u or not p:
            messagebox.showerror("Error", "Fields required")
            return
            
        success, msg = self.auth_manager.sign_in(u, p)
        if not success:
            if "not found" in msg:
                if messagebox.askyesno("Register?", "User not found. Create new account?"):
                    success, msg = self.auth_manager.sign_up(u, p)
                    if success: success, msg = self.auth_manager.sign_in(u, p)
            else:
                messagebox.showerror("Error", msg)
                return

        if success:
            if port_str: port = int(port_str)
            else:
                saved = get_user_port(u)
                port = saved if saved else get_available_port(5000)
            
            if not self.is_port_available(port):
                 messagebox.showerror("Error", f"Port {port} is busy.")
                 return

            save_user_port(u, port)
            self.initialize_messenger(u, port)
            self.show_main_screen()

    def is_port_available(self, port):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(('127.0.0.1', port))
                return True
            except socket.error:
                return False

    def initialize_messenger(self, username, port):
        self.message_handler = MessageHandler(username, DEFAULT_HOST, port)
        self.server = MessageServer(host=DEFAULT_HOST, port=port, message_handler=self.message_handler)
        if not self.server.start():
            messagebox.showerror("Error", f"Server failed to start on port {port}.")
            return
        self.message_handler.generate_rsa_keys()
        self.check_incoming_messages()

    def check_incoming_messages(self):
        if self.auth_manager.is_user_authenticated() and self.current_conversation_user:
            self.refresh_conversation_view_silent()
        self.root.after(2000, self.check_incoming_messages)

    def show_main_screen(self):
        for widget in self.root.winfo_children(): widget.destroy()
        
        header = tk.Frame(self.root, bg="#eee", height=40)
        header.pack(fill="x")
        tk.Label(header, text=f"User: {self.auth_manager.current_user} (Port: {self.message_handler.port})", bg="#eee").pack(side="left", padx=10)
        tk.Button(header, text="Logout", command=self.handle_signout).pack(side="right", padx=10)
        
        paned = tk.PanedWindow(self.root, orient=tk.HORIZONTAL)
        paned.pack(fill="both", expand=True)
        
        left_frame = tk.Frame(paned, width=200, bg="#ccc")
        right_frame = tk.Frame(paned, bg="white")
        paned.add(left_frame)
        paned.add(right_frame)
        
        tk.Button(left_frame, text="Start New Conversation", command=self.show_new_conv_dialog, bg="green", fg="white").pack(fill="x", padx=5, pady=5)
        self.conv_list_frame = tk.Frame(left_frame)
        self.conv_list_frame.pack(fill="both", expand=True)
        self.load_conversations()
        
        self.chat_label = tk.Label(right_frame, text="Select a chat", font=("Arial", 12))
        self.chat_label.pack(pady=5)
        
        self.msg_text = scrolledtext.ScrolledText(right_frame, state="disabled")
        self.msg_text.pack(fill="both", expand=True, padx=5)
        
        bottom = tk.Frame(right_frame)
        bottom.pack(fill="x", pady=5)
        
        self.msg_entry = tk.Entry(bottom)
        self.msg_entry.pack(side="left", fill="x", expand=True, padx=5)
        
        # CORRECT BINDING: Prevents newline insertion AND double submission
        def on_enter(e):
            self.send_message()
            return "break"
            
        self.msg_entry.bind("<Return>", on_enter)
        
        self.algo_var = tk.StringVar(value="AES")
        ttk.Combobox(bottom, textvariable=self.algo_var, values=["AES", "DES"], width=5).pack(side="left")
        
        tk.Button(bottom, text="Send", command=self.send_message).pack(side="right", padx=5)

    def load_conversations(self):
        for w in self.conv_list_frame.winfo_children(): w.destroy()
        convs = Storage.get_conversations(self.auth_manager.current_user)
        for c in convs:
            u = c['other_user']
            tk.Button(self.conv_list_frame, text=u, command=lambda x=u: self.open_conversation(x)).pack(fill="x", pady=1)

    def open_conversation(self, user):
        self.current_conversation_user = user
        self.chat_label.config(text=f"Chat with {user}")
        self._last_msg_count = -1
        self.refresh_conversation_view_silent()

    def refresh_conversation_view_silent(self):
        if not self.current_conversation_user: return
        conv = Storage.get_conversation(self.auth_manager.current_user, self.current_conversation_user)
        msgs = conv.get("messages", [])
        
        if len(msgs) != self._last_msg_count:
            self._last_msg_count = len(msgs)
            self.msg_text.config(state="normal")
            self.msg_text.delete(1.0, tk.END)
            for m in msgs:
                sender = "You" if m['sender'] == self.auth_manager.current_user else m['sender']
                self.msg_text.insert(tk.END, f"[{sender}]: {m['content']}\n")
            self.msg_text.config(state="disabled")
            self.msg_text.see(tk.END)

    def show_new_conv_dialog(self):
        d = tk.Toplevel(self.root)
        d.title("Connect")
        d.geometry("300x300")
        
        tk.Label(d, text="Target Username:").pack(pady=5)
        u_ent = tk.Entry(d)
        u_ent.pack()
        
        tk.Label(d, text="Target Port:").pack(pady=5)
        p_ent = tk.Entry(d)
        p_ent.pack()
        
        def do_connect():
            target_u = u_ent.get().strip()
            target_p = p_ent.get().strip()
            if not target_u or not target_p: return
            try: port = int(target_p)
            except: return
            threading.Thread(target=self._threaded_exchange, args=(target_u, port, d)).start()
            
        tk.Button(d, text="Connect", command=do_connect).pack(pady=20)

    def _threaded_exchange(self, user, port, dialog):
        try:
            success, msg = self.message_handler.perform_rsa_key_exchange(user, "127.0.0.1", port)
            self.root.after(0, lambda: self._after_exchange(success, msg, user, port, dialog))
        except Exception as e:
            self.root.after(0, lambda: messagebox.showerror("Error", str(e)))

    def _after_exchange(self, success, msg, user, port, dialog):
        if success:
            save_user_port(user, port)
            dialog.destroy()
            self.open_conversation(user)
            messagebox.showinfo("Success", "Connected!")
        else:
            messagebox.showerror("Connection Failed", msg)

    def send_message(self):
        # 1. Check if we are already sending (Debounce)
        if self.is_sending: return
        
        if not self.current_conversation_user: return
        msg = self.msg_entry.get().strip()
        if not msg: return
        
        # 2. Lock sending
        self.is_sending = True
        
        user = self.current_conversation_user
        port = get_user_port(user)
        algo = self.algo_var.get()
        
        if not port:
            messagebox.showerror("Error", "Port not found.")
            self.is_sending = False
            return
            
        self.msg_entry.delete(0, tk.END)
        threading.Thread(target=self._threaded_send, args=(user, port, msg, algo)).start()

    def _threaded_send(self, user, port, msg, algo):
        try:
            success, resp = self.message_handler.send_message(user, "127.0.0.1", port, msg, algo)
            if success:
                self.root.after(0, self.refresh_conversation_view_silent)
            else:
                self.root.after(0, lambda: messagebox.showerror("Send Error", resp))
        except Exception as e:
            self.root.after(0, lambda: messagebox.showerror("Error", str(e)))
        finally:
            # 3. Unlock sending when done
            self.root.after(0, self._unlock_sending)

    def _unlock_sending(self):
        self.is_sending = False

    def handle_signout(self):
        if self.server: self.server.stop()
        self.show_login_screen()
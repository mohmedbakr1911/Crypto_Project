"""
Main entry point for Crypto Messenger Application
"""
import tkinter as tk
from gui import CryptoMessengerGUI
import sys

def main():
    """Main function"""
    try:
        root = tk.Tk()
        app = CryptoMessengerGUI(root)
        
        def on_closing():
            if app.server:
                app.server.stop()
            root.destroy()
            sys.exit(0)
        
        root.protocol("WM_DELETE_WINDOW", on_closing)
        root.mainloop()
        
    except Exception as e:
        print(f"Error starting application: {e}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    main()
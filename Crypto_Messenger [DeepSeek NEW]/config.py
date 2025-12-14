"""
Configuration settings for the Crypto Messenger application
UPDATED: Supports per-user data directories for true sandboxing
"""
import os
import json

# Base directory for data storage
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
USERS_FILE = os.path.join(DATA_DIR, "users.json")
SETTINGS_FILE = os.path.join(DATA_DIR, "settings.json")

# Create base data directory
os.makedirs(DATA_DIR, exist_ok=True)

# Default settings
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 5000

# Server configuration
BUFFER_SIZE = 4096

def get_user_dir(username):
    """Get base directory for specific user"""
    # Sanitize username to be safe for filenames
    safe_username = "".join(c for c in username if c.isalnum() or c in ('-', '_'))
    user_dir = os.path.join(DATA_DIR, safe_username)
    os.makedirs(user_dir, exist_ok=True)
    return user_dir

def get_user_conversations_dir(username):
    """Get conversations directory for specific user"""
    user_dir = get_user_dir(username)
    conv_dir = os.path.join(user_dir, "conversations")
    os.makedirs(conv_dir, exist_ok=True)
    return conv_dir

def get_user_keys_dir(username):
    """Get keys directory for specific user"""
    user_dir = get_user_dir(username)
    keys_dir = os.path.join(user_dir, "keys")
    os.makedirs(keys_dir, exist_ok=True)
    return keys_dir

def get_available_port(start_port=5000):
    """Find an available port starting from start_port"""
    import socket
    from contextlib import closing
    
    for port in range(start_port, 65535):
        with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as sock:
            try:
                # Bind to empty host to check availability on all interfaces
                sock.bind(('', port))
                return port
            except OSError:
                continue
    return start_port

def save_user_port(username, port):
    """Save the port a user is running on"""
    settings = load_settings()
    if 'user_ports' not in settings:
        settings['user_ports'] = {}
    
    settings['user_ports'][username] = port
    
    with open(SETTINGS_FILE, 'w') as f:
        json.dump(settings, f, indent=2)

def load_settings():
    """Load settings from file"""
    if os.path.exists(SETTINGS_FILE):
        try:
            with open(SETTINGS_FILE, 'r') as f:
                return json.load(f)
        except:
            return {}
    return {}

def get_user_port(username):
    """Get the port for a user"""
    settings = load_settings()
    return settings.get('user_ports', {}).get(username)
"""
Local storage system with Sandboxing (Per-user directories)
"""
import json
import os
import glob
from datetime import datetime
from config import DATA_DIR, USERS_FILE, get_user_conversations_dir, get_user_keys_dir
from crypto.md5 import MD5

class Storage:
    @staticmethod
    def init_storage():
        if not os.path.exists(USERS_FILE):
            with open(USERS_FILE, 'w') as f:
                json.dump({}, f)
    
    @staticmethod
    def register_user(username, password):
        if not os.path.exists(USERS_FILE):
            Storage.init_storage()
        with open(USERS_FILE, 'r') as f:
            try: users = json.load(f)
            except: users = {}
        
        if username in users: return False, "Username exists"
        
        users[username] = {
            "password": MD5.hash_password(password),
            "created_at": datetime.now().isoformat()
        }
        with open(USERS_FILE, 'w') as f:
            json.dump(users, f, indent=2)
        return True, "Registered"
    
    @staticmethod
    def authenticate_user(username, password):
        if not os.path.exists(USERS_FILE): return False, "No users"
        with open(USERS_FILE, 'r') as f:
            try: users = json.load(f)
            except: return False, "DB Error"
        
        if username not in users: return False, "User not found"
        if users[username]["password"] == MD5.hash_password(password):
            return True, "Authenticated"
        return False, "Invalid password"
    
    @staticmethod
    def save_conversation(owner_user, other_user, messages):
        # SANDBOXED: Save to owner's folder
        conv_dir = get_user_conversations_dir(owner_user)
        filename = os.path.join(conv_dir, f"{other_user}.json")
        
        if os.path.exists(filename):
            with open(filename, 'r') as f: conversation = json.load(f)
        else:
            conversation = {"participants": [owner_user, other_user], "messages": []}
        
        conversation["messages"].extend(messages)
        with open(filename, 'w') as f: json.dump(conversation, f, indent=2)

    @staticmethod
    def get_conversations(username):
        conv_dir = get_user_conversations_dir(username)
        conversations = []
        files = glob.glob(os.path.join(conv_dir, "*.json"))
        
        for filepath in files:
            other_user = os.path.splitext(os.path.basename(filepath))[0]
            try:
                with open(filepath, 'r') as f: data = json.load(f)
                last_msg = data["messages"][-1] if data.get("messages") else None
                conversations.append({
                    "other_user": other_user,
                    "last_message": last_msg
                })
            except: pass
        return conversations

    @staticmethod
    def get_conversation(owner_user, other_user):
        conv_dir = get_user_conversations_dir(owner_user)
        filename = os.path.join(conv_dir, f"{other_user}.json")
        if not os.path.exists(filename):
            return {"participants": [owner_user, other_user], "messages": []}
        with open(filename, 'r') as f: return json.load(f)

    @staticmethod
    def save_symmetric_key(owner_user, other_user, key_data, algorithm):
        keys_dir = get_user_keys_dir(owner_user)
        filename = os.path.join(keys_dir, f"{other_user}_{algorithm}.json")
        
        if isinstance(key_data, str): key_bytes = key_data.encode('utf-8')
        else: key_bytes = key_data
        
        info = {
            "algorithm": algorithm,
            "key": key_bytes.hex(),
            "created_at": datetime.now().isoformat()
        }
        with open(filename, 'w') as f: json.dump(info, f)

    @staticmethod
    def get_symmetric_key(owner_user, other_user, algorithm):
        keys_dir = get_user_keys_dir(owner_user)
        filename = os.path.join(keys_dir, f"{other_user}_{algorithm}.json")
        if not os.path.exists(filename): return None
        try:
            with open(filename, 'r') as f: info = json.load(f)
            return bytes.fromhex(info["key"])
        except: return None
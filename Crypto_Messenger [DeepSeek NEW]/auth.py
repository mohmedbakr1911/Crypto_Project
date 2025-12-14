"""
User authentication system
"""
from storage import Storage

class AuthManager:
    """Manages user authentication"""
    
    def __init__(self):
        self.current_user = None
        self.is_authenticated = False
    
    def sign_up(self, username, password):
        if not username or not password:
            return False, "Username and password are required"
        if len(username) < 3:
            return False, "Username must be at least 3 characters"
        if len(password) < 6:
            return False, "Password must be at least 6 characters"
            
        return Storage.register_user(username, password)
    
    def sign_in(self, username, password):
        if not username or not password:
            return False, "Username and password are required"
            
        success, message = Storage.authenticate_user(username, password)
        if success:
            self.current_user = username
            self.is_authenticated = True
        return success, message
    
    def sign_out(self):
        self.current_user = None
        self.is_authenticated = False
        return True, "Signed out successfully"
    
    def get_current_user(self):
        return self.current_user
    
    def is_user_authenticated(self):
        return self.is_authenticated
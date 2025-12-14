"""
HTTP server and client for instance-to-instance communication
FIXED: Uses SO_REUSEADDR to prevent 'Address already in use' errors
"""
import http.server
import socketserver
import json
import threading
import requests
import socket
from config import DEFAULT_HOST, DEFAULT_PORT

class ReusableTCPServer(socketserver.TCPServer):
    """TCP Server that allows address reuse to prevent binding errors"""
    allow_reuse_address = True

class MessageServer:
    """HTTP server for receiving messages"""
    
    def __init__(self, host=DEFAULT_HOST, port=DEFAULT_PORT, message_handler=None):
        self.host = host
        self.port = port
        self.message_handler = message_handler
        self.server = None
        self.running = False
        
        # Custom request handler
        class RequestHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(handler):
                self.handle_post(handler)
            
            def do_GET(handler):
                self.handle_get(handler)
            
            def log_message(self, format, *args):
                # Suppress default log messages to keep console clean
                pass
        
        self.RequestHandler = RequestHandler
    
    def handle_post(self, handler):
        """Handle POST requests (incoming messages)"""
        try:
            content_length = int(handler.headers['Content-Length'])
            post_data = handler.rfile.read(content_length)
            
            try:
                data = json.loads(post_data.decode('utf-8'))
                
                # Call message handler if available
                if self.message_handler:
                    response_data = self.message_handler.handle_incoming(data)
                else:
                    response_data = {"status": "received", "message": "No handler configured"}
                
                handler.send_response(200)
                handler.send_header('Content-Type', 'application/json')
                handler.end_headers()
                handler.wfile.write(json.dumps(response_data).encode('utf-8'))
                
            except json.JSONDecodeError:
                handler.send_response(400)
                handler.end_headers()
                
        except Exception as e:
            print(f"Server Error: {e}")
            try:
                handler.send_response(500)
                handler.end_headers()
            except: pass
    
    def handle_get(self, handler):
        """Handle GET requests (for connection testing)"""
        handler.send_response(200)
        handler.send_header('Content-Type', 'application/json')
        handler.end_headers()
        handler.wfile.write(json.dumps({"status": "running"}).encode('utf-8'))
    
    def start(self):
        """Start the HTTP server in a separate thread"""
        try:
            # Use the ReusableTCPServer class defined above
            self.server = ReusableTCPServer((self.host, self.port), self.RequestHandler)
            self.running = True
            
            server_thread = threading.Thread(target=self.server.serve_forever, name=f"Server-{self.port}")
            server_thread.daemon = True
            server_thread.start()
            
            print(f"DEBUG: Server started successfully on {self.host}:{self.port}")
            return True
            
        except Exception as e:
            print(f"CRITICAL ERROR: Failed to start server on port {self.port}: {str(e)}")
            return False
    
    def stop(self):
        """Stop the HTTP server"""
        if self.server:
            self.server.shutdown()
            self.server.server_close()
            self.running = False

class MessageClient:
    """HTTP client for sending messages"""
    
    @staticmethod
    def send_http_post(host, port, endpoint, data):
        """Send HTTP POST request with robust error handling"""
        url = f"http://{host}:{port}/{endpoint}" if endpoint else f"http://{host}:{port}/"
        
        try:
            # Short timeout to fail fast if connection is broken
            response = requests.post(url, json=data, timeout=3)
            
            if response.status_code == 200:
                return True, response.json()
            else:
                return False, f"HTTP {response.status_code}: {response.text}"
                
        except requests.exceptions.ConnectionError:
            return False, f"Connection refused at {host}:{port}. Is the other app running?"
        except Exception as e:
            return False, f"Error: {str(e)}"
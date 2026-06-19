# V Hunt Gunicorn Configuration
bind = "0.0.0.0:5000"
workers = 2
worker_class = "sync"
worker_connections = 1000
timeout = 300
keepalive = 5
max_requests = 500
max_requests_jitter = 50
preload_app = False
accesslog = "/tmp/vhunt_access.log"
errorlog = "/tmp/vhunt_error.log"
loglevel = "info"
capture_output = True
enable_stdio_inheritance = True
worker_tmp_dir = "/dev/shm"
